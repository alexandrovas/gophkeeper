package handler

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/alexandrovas/gophkeeper/internal/models"
	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

type authStub struct {
	AuthService
}

func (authStub) Register(_ context.Context, _, _ string, k models.VaultKey) (models.LoginResult, error) {
	return models.LoginResult{Token: "test", VaultKey: k, Session: models.Session{ExpiresAt: time.Unix(123, 0)}}, nil
}

func (authStub) Login(context.Context, string, string) (models.LoginResult, error) {
	return models.LoginResult{}, models.ErrCredentials
}

func TestAuth(t *testing.T) {
	h := NewAuth(authStub{})
	key := &pb.VaultKey{WrappedKey: []byte{1}, Salt: []byte{2}, Parallelism: 4, Iterations: 3, MemoryKib: 65536}
	req := &pb.RegisterRequest{VaultKey: key}
	s, err := h.Register(t.Context(), req)
	if err != nil || s.Token != "test" || s.ExpiresAt.Seconds != 123 || !proto.Equal(key, s.VaultKey) {
		t.Fatalf("registration response mismatch: %v", err)
	}
	key.Parallelism = 260
	if _, err := h.Register(t.Context(), req); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("parallelism overflow: %v", err)
	}
	if _, err := h.Login(t.Context(), &pb.LoginRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("login failure: %v", err)
	}
	if _, err := h.Logout(t.Context(), nil); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("missing session: %v", err)
	}
}
