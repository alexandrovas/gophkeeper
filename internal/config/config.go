// Пакет config объединяет настройки из YAML, флагов Cobra и переменных окружения.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-viper/mapstructure/v2"
	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/env/v2"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/providers/posflag"
	"github.com/knadh/koanf/v2"
	"github.com/spf13/pflag"
)

// Server содержит параметры gRPC, PostgreSQL, сессий и журналирования.
type Server struct {
	Address    string        `koanf:"address"`
	DSN        string        `koanf:"database_url"`
	SessionTTL time.Duration `koanf:"session_ttl"`
	LogLevel   slog.Level    `koanf:"log_level"`
}

// Client задаёт адрес сервера, доверенный сертификат и таймаут одного вызова.
type Client struct {
	Address     string        `koanf:"address"`
	TLSCA       string        `koanf:"tls_ca"`
	GRPCTimeout time.Duration `koanf:"grpc_timeout"`
}

// ServerFlags регистрирует параметры запуска сервера и их значения по умолчанию.
func ServerFlags(f *pflag.FlagSet) {
	f.StringP("config", "c", "", "server YAML configuration file")
	f.StringP("address", "a", "127.0.0.1:8080", "internal gRPC listen address (plaintext)")
	f.StringP("database-url", "d", "", "PostgreSQL connection URL (prefer DATABASE_URL for credentials)")
	f.String("session-ttl", "24h", "session lifetime (duration or seconds)")
	f.String("log-level", "info", "minimum log level (debug, info, warn, error)")
}

// ClientFlags регистрирует общие параметры клиентских команд.
func ClientFlags(f *pflag.FlagSet) {
	f.StringP("config", "c", "", "client YAML configuration file")
	f.StringP("address", "a", "127.0.0.1:8443", "gRPC server address")
	f.String("tls-ca", "", "trusted CA certificate file (default: system trust store)")
	f.String("grpc-timeout", "10s", "gRPC request timeout (duration or seconds)")
}

// LoadServer проверяет адрес сервера, строку подключения и срок действия сессии.
func LoadServer(flags *pflag.FlagSet) (Server, error) {
	var cfg Server
	if err := loadInto(flags, &cfg); err != nil {
		return Server{}, err
	}

	if _, _, err := parseAddress(cfg.Address); err != nil {
		return Server{}, err
	}
	if cfg.DSN == "" {
		return Server{}, errors.New("DATABASE_URL is required")
	}
	if cfg.SessionTTL < time.Second {
		return Server{}, errors.New("session_ttl must be at least 1s")
	}
	return cfg, nil
}

// LoadClient проверяет адрес сервера и таймаут, не устанавливая соединение.
func LoadClient(flags *pflag.FlagSet) (Client, error) {
	var cfg Client
	if err := loadInto(flags, &cfg); err != nil {
		return Client{}, err
	}

	host, port, err := parseAddress(cfg.Address)
	if err != nil {
		return Client{}, err
	}
	if host == "" || port == 0 {
		return Client{}, errors.New("server address requires a host and a nonzero port")
	}
	if cfg.GRPCTimeout <= 0 {
		return Client{}, errors.New("grpc_timeout must be positive")
	}
	return cfg, nil
}

func parseAddress(address string) (string, uint16, error) {
	host, port, err := net.SplitHostPort(address)
	invalidHost := strings.IndexFunc(host, unicode.IsSpace) >= 0 || strings.ContainsAny(host, `/\@?#`)
	if err != nil || invalidHost {
		return "", 0, errors.New("invalid address: expected host:port")
	}

	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return "", 0, errors.New("invalid port: expected a number from 0 to 65535")
	}
	return host, uint16(portNumber), nil
}

// durationDecodeHook трактует целые числа без единиц измерения как секунды.
func durationDecodeHook(from, to reflect.Type, data any) (any, error) {
	if to != reflect.TypeFor[time.Duration]() || from == to {
		return data, nil
	}
	switch value := data.(type) {
	case string:
		if _, err := strconv.ParseInt(value, 10, 64); err == nil {
			value += "s"
		}
		return time.ParseDuration(value)
	case int, int64, uint64:
		// Числа в YAML приходят без единиц. ParseDuration проверяет переполнение.
		return time.ParseDuration(fmt.Sprint(value) + "s")
	default:
		return nil, errors.New("expected a duration or an integer number of seconds")
	}
}

type configuration interface {
	Server | Client
}

// loadInto объединяет настройки в порядке возрастания приоритета: YAML, флаги, окружение.
func loadInto[T configuration](flags *pflag.FlagSet, out *T) error {
	k := koanf.New(".")
	if flags.Changed("config") {
		path, err := flags.GetString("config")
		if err != nil {
			return err
		}
		if path == "" {
			return errors.New("config path cannot be empty")
		}
		if err := k.Load(file.Provider(path), yaml.Parser()); err != nil {
			return fmt.Errorf("load config %q: %w", path, err)
		}
	}

	// Передаём провайдеру уже загруженный koanf: если флаг не задан явно,
	// его значение по умолчанию не должно затереть настройку из YAML.
	// Для сравнения приводим имена вроде grpc-timeout к ключам вида grpc_timeout.
	provider := posflag.ProviderWithFlag(flags, ".", k, func(f *pflag.Flag) (string, any) {
		if f.Name == "config" || f.Name == "help" || f.Name == "version" {
			return "", nil
		}
		return strings.ReplaceAll(f.Name, "-", "_"), posflag.FlagVal(flags, f)
	})
	if err := k.Load(provider, nil); err != nil {
		return fmt.Errorf("load flags: %w", err)
	}

	// Окружение загружаем последним. Даже пустая переменная переопределяет
	// значение флага или YAML.
	if err := k.Load(env.Provider(".", env.Opt{
		TransformFunc: func(key, value string) (string, any) {
			// Двойное подчёркивание разделяет уровни вложенности: KEY__SUBKEY → key.subkey.
			key = strings.ReplaceAll(strings.ToLower(key), "__", ".")
			return strings.ReplaceAll(key, "-", "_"), value
		},
	}), nil); err != nil {
		return fmt.Errorf("load environment: %w", err)
	}

	if err := k.UnmarshalWithConf("", out, koanf.UnmarshalConf{
		DecoderConfig: &mapstructure.DecoderConfig{
			DecodeHook: mapstructure.ComposeDecodeHookFunc(durationDecodeHook, mapstructure.TextUnmarshallerHookFunc()),
		},
	}); err != nil {
		return fmt.Errorf("decode configuration: %w", err)
	}
	return nil
}
