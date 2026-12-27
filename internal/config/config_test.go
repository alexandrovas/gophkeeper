package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/pflag"
)

func unsetEnv(t *testing.T, keys ...string) {
	t.Helper()
	for _, key := range keys {
		// Setenv восстановит исходное значение после теста.
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIgnoreImplicitConfig(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("config.yaml", []byte("invalid: ["), 0600); err != nil {
		t.Fatal(err)
	}
	for name, register := range map[string]func(*pflag.FlagSet){"server": ServerFlags, "client": ClientFlags} {
		t.Run(name, func(t *testing.T) {
			flags := pflag.NewFlagSet(name, pflag.ContinueOnError)
			register(flags)
			var cfg struct{}
			if err := loadInto(flags, &cfg); err != nil {
				t.Fatalf("unexpected implicit config load: %v", err)
			}
			if err := flags.Parse([]string{"-c", "config.yaml"}); err != nil {
				t.Fatal(err)
			}
			if err := loadInto(flags, &cfg); err == nil {
				t.Fatal("explicitly selected invalid YAML was ignored")
			}
		})
	}
}

func TestLoadIntoMultipleDurations(t *testing.T) {
	unsetEnv(t, "TIMEOUT", "INTERVAL", "LABEL")
	t.Setenv("RETRY__BACKOFF", "45")
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("timeout: 30\ninterval: 250ms\nlabel: '15'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.String("config", "", "")
	if err := flags.Set("config", path); err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Timeout  time.Duration `koanf:"timeout"`
		Interval time.Duration `koanf:"interval"`
		Label    string        `koanf:"label"`
		Retry    struct {
			Backoff time.Duration `koanf:"backoff"`
		} `koanf:"retry"`
	}
	if err := loadInto(flags, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Timeout != 30*time.Second || cfg.Interval != 250*time.Millisecond || cfg.Retry.Backoff != 45*time.Second || cfg.Label != "15" {
		t.Fatalf("unexpected configuration: %+v", cfg)
	}
}

func TestInvalidYAMLDuration(t *testing.T) {
	unsetEnv(t, "GRPC_TIMEOUT", "ADDRESS")
	path := filepath.Join(t.TempDir(), "client.yaml")
	flags := pflag.NewFlagSet("client", pflag.ContinueOnError)
	ClientFlags(flags)
	if err := flags.Set("config", path); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"true", "[30]", "9223372036854775807", "1.5"} {
		if err := os.WriteFile(path, []byte("grpc_timeout: "+value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadClient(flags); err == nil {
			t.Errorf("accepted invalid timeout %s", value)
		}
	}
}
