package middleware

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/alexandrovas/gophkeeper/internal/models"
	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

func TestProtectedMethods(t *testing.T) {
	id := uuid.New()
	intercept := Auth(func(_ context.Context, token string) (models.Session, error) {
		if token != "valid" {
			return models.Session{}, models.ErrSession
		}
		return models.Session{UserID: id}, nil
	})
	info := &grpc.UnaryServerInfo{FullMethod: pb.AuthService_Logout_FullMethodName}
	next := func(ctx context.Context, _ any) (any, error) {
		s, ok := Session(ctx)
		if !ok || s.UserID != id {
			t.Fatal("handler called without an authenticated user")
		}
		return s.UserID, nil
	}
	const scheme = "Bearer "
	valid := scheme + "valid"
	for _, values := range [][]string{nil, {"Basic valid"}, {scheme}, {scheme + "invalid"}, {valid, valid}} {
		ctx := metadata.NewIncomingContext(t.Context(), metadata.MD{"authorization": values})
		if _, err := intercept(ctx, nil, info, next); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("expected Unauthenticated, got %v", err)
		}
	}
	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", valid))
	if got, err := intercept(ctx, nil, info, next); err != nil || got != id {
		t.Fatalf("authenticated request: %v", err)
	}
}

func TestPublicMethods(t *testing.T) {
	intercept := Auth(nil)
	for _, method := range []string{pb.AuthService_Register_FullMethodName, pb.AuthService_Login_FullMethodName} {
		info := &grpc.UnaryServerInfo{FullMethod: method}
		_, err := intercept(t.Context(), nil, info, func(ctx context.Context, _ any) (any, error) {
			if _, ok := Session(ctx); ok {
				t.Fatal("unexpected session on public method")
			}
			return nil, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestRequestLimits(t *testing.T) {
	next := func(ctx context.Context, _ any) (any, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("request has no deadline")
		}
		return nil, nil
	}
	info := &grpc.UnaryServerInfo{FullMethod: pb.AuthService_Login_FullMethodName}
	login := &pb.LoginRequest{Login: strings.Repeat("a", 16<<10)}
	if _, err := RequestLimits(t.Context(), login, info, next); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("oversized login: %v", err)
	}
	info.FullMethod = pb.VaultService_Create_FullMethodName
	if _, err := RequestLimits(t.Context(), &pb.CreateRequest{Body: make([]byte, 32<<10)}, info, next); err != nil {
		t.Fatalf("entry upload: %v", err)
	}
}

func TestRPCError(t *testing.T) {
	for err, want := range map[error]codes.Code{
		models.ErrInvalidEntry:    codes.InvalidArgument,
		models.ErrEntryExists:     codes.AlreadyExists,
		models.ErrEntryNotFound:   codes.NotFound,
		models.ErrEntryTooLarge:   codes.ResourceExhausted,
		models.ErrVersionConflict: codes.Aborted,
		models.ErrLoginTaken:      codes.AlreadyExists,
		models.ErrCredentials:     codes.Unauthenticated,
		models.ErrInvalidInput:    codes.InvalidArgument,
		context.Canceled:          codes.Canceled,
		context.DeadlineExceeded:  codes.DeadlineExceeded,
		errors.New("private"):     codes.Internal,
	} {
		got := RPCError(err)
		if status.Code(got) != want || strings.Contains(got.Error(), "private") {
			t.Errorf("expected %s, got %v", want, got)
		}
	}
}
