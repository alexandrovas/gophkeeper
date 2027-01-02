//go:build integration

package integration

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/zalando/go-keyring"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/alexandrovas/gophkeeper/internal/client"
	"github.com/alexandrovas/gophkeeper/internal/client/grpc"
	storage "github.com/alexandrovas/gophkeeper/internal/client/keyring"
	cli "github.com/alexandrovas/gophkeeper/internal/cmd/client"
	"github.com/alexandrovas/gophkeeper/internal/config"
	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

func clientConfig(t *testing.T) config.Client {
	t.Helper()
	cfg := config.Client{Address: os.Getenv("TEST_ADDRESS"), TLSCA: os.Getenv("TEST_CERT"), GRPCTimeout: 10 * time.Second}
	if cfg.Address == "" || cfg.TLSCA == "" {
		t.Fatal("run make integration to start nginx and the server")
	}
	return cfg
}

func TestIntegrationDevices(t *testing.T) {
	cfg := clientConfig(t)
	keyring.MockInit()
	device := func() *client.Client {
		conn, err := transport.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return client.New(conn, cfg.Address, t.TempDir(), storage.New(uuid.NewString()))
	}
	ctx := t.Context()
	first, second, other := device(), device(), device()
	login := uuid.NewString()
	account := []byte("account passphrase")
	master := []byte("master passphrase")
	if err := first.Register(ctx, login, account, master); err != nil {
		t.Fatal(err)
	}
	if err := second.Login(ctx, login, account); err != nil {
		t.Fatal(err)
	}
	if err := other.Register(ctx, uuid.NewString(), account, master); err != nil {
		t.Fatal(err)
	}
	unlock := func(c *client.Client) *client.Vault {
		v, err := c.Unlock(func() ([]byte, error) { return bytes.Clone(master), nil })
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	a, b, stranger := unlock(first), unlock(second), unlock(other)
	e := client.Entry{ID: uuid.New(), Header: &pb.Header{Title: "note", Type: pb.EntryType_ENTRY_TYPE_TEXT},
		Content: &pb.Content{Data: &pb.Content_Text{Text: "original"}}}
	if err := a.Save(ctx, e); err != nil {
		t.Fatal(err)
	}
	left, err := a.Get(ctx, e.ID)
	if err != nil {
		t.Fatal(err)
	}
	right, err := b.Get(ctx, e.ID)
	if err != nil || right.Version != 1 || right.Content.GetText() != "original" {
		t.Fatalf("second device read: %v", err)
	}
	if err := stranger.List(ctx, func(client.Entry) error { return fmt.Errorf("foreign entry listed") }); err != nil {
		t.Fatal(err)
	}
	if _, err := stranger.Get(ctx, e.ID); status.Code(err) != codes.NotFound {
		t.Fatalf("foreign read: %v", err)
	}
	if err := stranger.Save(ctx, left); status.Code(err) != codes.NotFound {
		t.Fatalf("foreign update: %v", err)
	}
	if err := stranger.Delete(ctx, left); status.Code(err) != codes.NotFound {
		t.Fatalf("foreign delete: %v", err)
	}
	left.Content.Metadata = "winner"
	if err := a.Save(ctx, left); err != nil {
		t.Fatal(err)
	}
	if err := b.Save(ctx, right); status.Code(err) != codes.Aborted {
		t.Fatalf("stale update: %v", err)
	}
	if err := b.Delete(ctx, right); status.Code(err) != codes.Aborted {
		t.Fatalf("stale delete: %v", err)
	}
	if err := first.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Get(ctx, e.ID); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked token: %v", err)
	}
	current, err := b.Get(ctx, e.ID)
	if err != nil || current.Version != 2 || current.Content.GetMetadata() != "winner" {
		t.Fatalf("lost update: %v", err)
	}
	if err := b.Delete(ctx, current); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationCLI(t *testing.T) {
	binary := os.Getenv("TEST_CLIENT")
	cfg := clientConfig(t)
	login := uuid.NewString()
	dir := t.TempDir()
	t.Setenv("ADDRESS", cfg.Address)
	t.Setenv("TLS_CA", cfg.TLSCA)
	t.Setenv("GRPC_TIMEOUT", "10s")
	if binary != "" && runtime.GOOS == "darwin" {
		// security ищет Keychain в HOME. Не заменяем уже существующий профиль.
		root, err := os.UserConfigDir()
		if err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("%x.json", sha256.Sum256([]byte(cfg.Address)))
		path := filepath.Join(root, "gophkeeper", name)
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("test profile path is not available")
		}
	} else {
		t.Setenv("HOME", dir)
	}
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("AppData", dir)
	if binary == "" {
		keyring.MockInit()
	}
	run := func(input string, args ...string) string {
		t.Helper()
		var diag bytes.Buffer
		if binary == "" {
			var out bytes.Buffer
			if code := cli.RunWithInput(args, strings.NewReader(input), &out, &diag); code != 0 {
				t.Fatalf("%v: exit %d, %s", args, code, &diag)
			}
			return out.String()
		}
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Stdin = strings.NewReader(input)
		cmd.Stderr = &diag
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v: %v, %s", args, err, &diag)
		}
		return string(out)
	}
	// Только дочерние процессы обращаются к настоящему хранилищу ОС.
	account, master := uuid.NewString()+"\n", uuid.NewString()+"\n"
	run(account+account+master+master, "register", login)
	run("", "logout")
	run(account, "login", login)
	defer run("", "logout")
	file := filepath.Join(dir, "source.bin")
	// Проверяем, что nginx пропускает файл предельного размера с накладными расходами gRPC.
	data := bytes.Repeat([]byte{0, 255, 10, 0}, (10<<20)/4)
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		kind, fields, want string
	}{
		{"login", "user\nexample-secret\n", "example-secret"},
		{"text", "test note\n", "test note"},
		{"card", "123456789012\nAlice\n05/2030\n", "Expires: 05/2030"},
		{"binary", "", "Saved"},
	} {
		args := []string{"add", tc.kind}
		if tc.kind == "binary" {
			args = append(args, "--file", file)
		}
		out := run(master+"title\n"+tc.fields+"metadata\n", args...)
		id := strings.TrimSpace(strings.TrimPrefix(out, "Saved "))
		if uuid.Validate(id) != nil || !strings.Contains(run(master, "list"), id) {
			t.Fatalf("missing %s entry", tc.kind)
		}
		get := []string{"get", id}
		dest := filepath.Join(dir, "copy.bin")
		if tc.kind == "binary" {
			get = append(get, "-o", dest)
		}
		if got := run(master, get...); !strings.Contains(got, tc.want) || !strings.Contains(got, "Metadata: metadata") {
			t.Fatalf("wrong %s content", tc.kind)
		}
		if tc.kind == "binary" {
			if got, err := os.ReadFile(dest); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("binary export: %v", err)
			}
		}
		if tc.kind == "text" {
			run(master+"\nupdated\n\n", "edit", id)
			if !strings.Contains(run(master, get...), "updated") {
				t.Fatal("edit lost")
			}
		}
		run(master+"yes\n", "delete", id)
	}
	if strings.Join(strings.Fields(run(master, "list")), " ") != "ID TYPE TITLE" {
		t.Fatal("expected only column headers after deletion")
	}
}
