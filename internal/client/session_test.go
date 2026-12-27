package client

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

type tokens struct {
	login, token string
	failure      error
}

func (s *tokens) Save(login, token string) error {
	if s.failure != nil {
		return s.failure
	}
	s.login, s.token = login, token
	return nil
}

func (s *tokens) Get(login string) (string, error) {
	if login != s.login {
		return "", errors.New("missing credential")
	}
	return s.token, s.failure
}

func (s *tokens) Delete(login string) error {
	if login != s.login {
		return errors.New("wrong account")
	}
	s.token = ""
	return nil
}

type authStub struct {
	key     *pb.VaultKey
	revoked bool
	failure error
}

const testToken = "test-session-value-not-for-disk"

func (a *authStub) Register(ctx context.Context, req *pb.RegisterRequest, _ ...grpc.CallOption) (*pb.Session, error) {
	a.key = req.VaultKey
	return a.Login(ctx, nil)
}

func (a *authStub) Login(context.Context, *pb.LoginRequest, ...grpc.CallOption) (*pb.Session, error) {
	return &pb.Session{Token: testToken, VaultKey: a.key, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))}, nil
}

func (a *authStub) Logout(ctx context.Context, _ *emptypb.Empty, _ ...grpc.CallOption) (*emptypb.Empty, error) {
	md, _ := metadata.FromOutgoingContext(ctx)
	if values := md.Get("authorization"); len(values) != 1 || values[0] != "Bearer "+testToken {
		return nil, errors.New("wrong session token")
	}
	a.revoked = true
	return &emptypb.Empty{}, a.failure
}

func TestSessionLifecycle(t *testing.T) {
	ctx := t.Context()
	auth, store := &authStub{}, &tokens{}
	c := New(nil, "localhost:8443", t.TempDir(), store)
	c.auth = auth
	account, master := []byte("account-passphrase"), []byte("master-passphrase")
	if err := c.Register(ctx, "alice", account, account); err == nil || auth.key != nil {
		t.Fatal("accepted identical passwords")
	}
	if err := c.Register(ctx, "alice", account, master); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(c.path)
	if err != nil || store.token != testToken || store.login != "alice" {
		t.Fatalf("missing session: %v", err)
	}
	for _, secret := range [][]byte{[]byte(testToken), account, master} {
		if bytes.Contains(data, secret) {
			t.Fatal("plaintext secret in profile")
		}
	}
	input := bytes.Clone(master)
	if _, err := c.Unlock(func() ([]byte, error) { return input, nil }); err != nil || !bytes.Equal(input, make([]byte, len(master))) {
		t.Fatalf("unlock or buffer cleanup failed: %v", err)
	}
	auth.failure = status.Error(codes.Unavailable, "offline")
	if err := c.Logout(ctx); status.Code(err) != codes.Unavailable || store.token == "" {
		t.Fatal("network failure discarded session")
	}
	auth.failure = nil
	if err := c.Logout(ctx); err != nil || store.token != "" || !auth.revoked {
		t.Fatalf("logout: %v", err)
	}
	if _, err := os.Stat(c.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("profile not removed")
	}
	if err := c.Login(ctx, "alice", account); err != nil {
		t.Fatal(err)
	}
	auth.failure = status.Error(codes.Unauthenticated, "expired")
	if err := c.Logout(ctx); err != nil || store.token != "" {
		t.Fatalf("expired session cleanup: %v", err)
	}
}

func TestKeyringFailure(t *testing.T) {
	store := &tokens{failure: errors.New("keyring locked")}
	auth := &authStub{}
	c := New(nil, "localhost:8443", t.TempDir(), store)
	c.auth = auth
	err := c.Register(t.Context(), "alice", []byte("account"), []byte("master"))
	if !errors.Is(err, store.failure) || !auth.revoked {
		t.Fatalf("expected rollback after keyring error: %v", err)
	}
	if _, err := os.Stat(c.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected profile after keyring failure")
	}
}
