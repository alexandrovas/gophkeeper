package config

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/pflag"
)

func TestLoadServer(t *testing.T) {
	f := pflag.NewFlagSet("server", pflag.ContinueOnError)
	ServerFlags(f)
	unsetEnv(t, "ADDRESS", "SESSION_TTL", "LOG_LEVEL")
	t.Setenv("DATABASE_URL", "postgres://localhost/test")
	cfg, err := LoadServer(f)
	if err != nil || cfg.SessionTTL != 24*time.Hour || cfg.Address != "127.0.0.1:8080" || cfg.LogLevel != slog.LevelInfo {
		t.Fatalf("unexpected defaults: %v", err)
	}
	t.Setenv("SESSION_TTL", "45m")
	if cfg, err := LoadServer(f); err != nil || cfg.SessionTTL != 45*time.Minute {
		t.Fatalf("custom TTL: %v", err)
	}
	for name, value := range map[string]string{
		"ADDRESS": "localhost", "DATABASE_URL": "", "SESSION_TTL": "-1h", "LOG_LEVEL": "invalid",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			if _, err := LoadServer(f); err == nil {
				t.Fatal("accepted invalid configuration")
			}
		})
	}
}

func TestServerPriority(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yaml")
	data := "address: localhost:9000\ndatabase_url: postgres://localhost/test\nsession_ttl: 90\nlog_level: debug\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	unsetEnv(t, "ADDRESS", "DATABASE_URL", "SESSION_TTL", "LOG_LEVEL")
	f := pflag.NewFlagSet("server", pflag.ContinueOnError)
	ServerFlags(f)
	if err := f.Parse([]string{"-c", path, "-a", "localhost:9001"}); err != nil {
		t.Fatal(err)
	}
	if c, err := LoadServer(f); err != nil || c.LogLevel != slog.LevelDebug {
		t.Fatalf("YAML log level: %v, %v", c.LogLevel, err)
	}
	if err := f.Set("log-level", "warn"); err != nil {
		t.Fatal(err)
	}
	c, err := LoadServer(f)
	if err != nil || c.LogLevel != slog.LevelWarn || c.SessionTTL != 90*time.Second || c.Address != "localhost:9001" || c.DSN != "postgres://localhost/test" {
		t.Fatalf("flags over YAML: %v", err)
	}
	t.Setenv("ADDRESS", "localhost:9002")
	t.Setenv("LOG_LEVEL", "ERROR")
	c, err = LoadServer(f)
	if err != nil || c.Address != "localhost:9002" || c.LogLevel != slog.LevelError {
		t.Fatalf("environment over flags: %v", err)
	}
	t.Setenv("LOG_LEVEL", "")
	if _, err := LoadServer(f); err == nil {
		t.Fatal("accepted empty log level")
	}
}
