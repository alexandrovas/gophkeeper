package transport

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/alexandrovas/gophkeeper/internal/config"
)

func TestConnection(t *testing.T) {
	cfg := config.Client{Address: "localhost:8443", GRPCTimeout: time.Second}
	conn, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.TLSCA = filepath.Join(t.TempDir(), "ca.pem")
	if _, err := New(cfg); err == nil {
		t.Fatal("missing CA accepted")
	}
	if err := os.WriteFile(cfg.TLSCA, []byte("not a certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(cfg); err == nil {
		t.Fatal("malformed CA accepted")
	}
}

func TestTimeout(t *testing.T) {
	parent, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	deadline, _ := parent.Deadline()
	invoke := func(ctx context.Context, _ string, _, _ any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
		if got, ok := ctx.Deadline(); !ok || got != deadline {
			t.Fatal("interceptor changed an earlier deadline")
		}
		return nil
	}
	if err := timeout(time.Minute)(parent, "test", nil, nil, nil, invoke); err != nil {
		t.Fatal(err)
	}
}
