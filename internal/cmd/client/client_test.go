package client

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClientConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.yaml")
	if err := os.WriteFile(path, []byte("address: localhost:8000\ntls_ca: ca.pem\ngrpc_timeout: 5s\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DATABASE_URL", "private")
	t.Setenv("ADDRESS", "localhost:9001")
	t.Setenv("TLS_CA", "ca.pem")
	t.Setenv("GRPC_TIMEOUT", "20")
	var out, diag bytes.Buffer
	args := []string{"-c", path, "config", "-a", "localhost:9000", "--grpc-timeout", "15s"}
	want := "Address: localhost:9001\nTLS CA: ca.pem\ngRPC timeout: 20s\n"
	if code := Run(args, &out, &diag); code != 0 || out.String() != want || diag.Len() != 0 {
		t.Fatalf("exit code %d, output %q, error %q", code, out.String(), diag.String())
	}
}

func TestClientConfigErrors(t *testing.T) {
	for _, key := range []string{"ADDRESS", "GRPC_TIMEOUT"} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"config", "-c", filepath.Join(t.TempDir(), "missing.yaml")},
		{"config", "--config="},
		{"config", "--grpc-timeout", "0"},
		{"config", "--grpc-timeout", "invalid"},
		{"config", "--address", ":8443"},
		{"config", "--address", "bad host:443"},
		{"config", "--address", "localhost:0"},
		{"config", "--address", "localhost:65536"},
		{"config", "--unknown"},
	} {
		var out, diag bytes.Buffer
		if code := Run(args, &out, &diag); code != 2 || out.Len() != 0 || !strings.HasPrefix(diag.String(), "Error:") {
			t.Errorf("%v: exit code %d, stdout %q, stderr %q", args, code, out.String(), diag.String())
		}
	}
}
