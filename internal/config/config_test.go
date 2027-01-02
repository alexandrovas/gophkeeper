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
	unsetEnv(t, "ADDRESS", "SESSION_TTL", "LOG_LEVEL", "GRPC_TIMEOUT", "TLS_CA")
	t.Run("server", func(t *testing.T) { checkExplicitConfig[Server](t, ServerFlags) })
	t.Run("client", func(t *testing.T) { checkExplicitConfig[Client](t, ClientFlags) })
}

func checkExplicitConfig[T configuration](t *testing.T, register func(*pflag.FlagSet)) {
	t.Helper()
	flags := pflag.NewFlagSet(t.Name(), pflag.ContinueOnError)
	register(flags)
	var cfg T
	if err := loadInto(flags, &cfg); err != nil {
		t.Fatalf("unexpected implicit config load: %v", err)
	}
	if err := flags.Parse([]string{"-c", "config.yaml"}); err != nil {
		t.Fatal(err)
	}
	if err := loadInto(flags, &cfg); err == nil {
		t.Fatal("explicitly selected invalid YAML was ignored")
	}
}

func TestConfigDurations(t *testing.T) {
	unsetEnv(t, "ADDRESS", "SESSION_TTL", "LOG_LEVEL", "GRPC_TIMEOUT", "TLS_CA", "DATABASE_URL")
	path := filepath.Join(t.TempDir(), "config.yaml")
	data := "session_ttl: 30\ngrpc_timeout: 250ms\ntls_ca: '15'\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.String("config", "", "")
	if err := flags.Set("config", path); err != nil {
		t.Fatal(err)
	}
	var server Server
	if err := loadInto(flags, &server); err != nil || server.SessionTTL != 30*time.Second {
		t.Fatalf("server TTL: %v, %v", server.SessionTTL, err)
	}
	var client Client
	if err := loadInto(flags, &client); err != nil || client.GRPCTimeout != 250*time.Millisecond || client.TLSCA != "15" {
		t.Fatalf("client configuration: %+v, %v", client, err)
	}
	t.Setenv("GRPC_TIMEOUT", "45")
	if err := loadInto(flags, &client); err != nil || client.GRPCTimeout != 45*time.Second {
		t.Fatalf("timeout from environment: %v, %v", client.GRPCTimeout, err)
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
