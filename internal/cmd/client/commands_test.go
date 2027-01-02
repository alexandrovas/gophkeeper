package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/zalando/go-keyring"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

// Заглушка хранит только одну запись и проверяет запросы, сформированные командами.
type commandAPI struct {
	pb.UnimplementedAuthServiceServer
	pb.UnimplementedVaultServiceServer
	mu      sync.Mutex
	session *pb.Session
	entry   *pb.Entry
}

func (s *commandAPI) intercept(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch info.FullMethod {
	case pb.AuthService_Register_FullMethodName, pb.AuthService_Login_FullMethodName:
	default:
		values := metadata.ValueFromIncomingContext(ctx, "authorization")
		if len(values) != 1 || values[0] != "Bearer "+s.session.GetToken() {
			return nil, status.Error(codes.Unauthenticated, "invalid authorization")
		}
	}
	return next(ctx, req)
}

func (s *commandAPI) Register(_ context.Context, req *pb.RegisterRequest) (*pb.Session, error) {
	k := req.GetVaultKey()
	if req.GetLogin() != "alice" || req.GetPassword() != "account" || len(k.GetSalt()) != 16 || len(k.GetWrappedKey()) == 0 ||
		k.GetMemoryKib() != 65536 || k.GetIterations() != 3 || k.GetParallelism() != 4 {
		return nil, status.Error(codes.InvalidArgument, "unexpected registration data")
	}
	s.session = &pb.Session{Token: "test-token", VaultKey: k, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))}
	return s.session, nil
}

func (s *commandAPI) Login(_ context.Context, req *pb.LoginRequest) (*pb.Session, error) {
	if req.GetLogin() != "alice" || req.GetPassword() != "account" {
		return nil, status.Error(codes.Unauthenticated, "invalid credentials")
	}
	return s.session, nil
}

func (s *commandAPI) Logout(context.Context, *emptypb.Empty) (*emptypb.Empty, error) {
	return &emptypb.Empty{}, nil
}

func (s *commandAPI) Create(_ context.Context, req *pb.CreateRequest) (*pb.Revision, error) {
	s.entry = &pb.Entry{Header: &pb.EntryHeader{Id: req.GetId(), Version: 1, Header: req.GetHeader()}, Body: req.GetBody()}
	return &pb.Revision{Version: 1}, nil
}

func (s *commandAPI) List(context.Context, *pb.ListRequest) (*pb.ListResponse, error) {
	if s.entry == nil {
		return &pb.ListResponse{}, nil
	}
	return &pb.ListResponse{Entries: []*pb.EntryHeader{s.entry.Header}}, nil
}

func (s *commandAPI) Get(_ context.Context, req *pb.GetRequest) (*pb.Entry, error) {
	if req.GetId() != s.entry.GetHeader().GetId() {
		return nil, status.Error(codes.NotFound, "entry missing")
	}
	return s.entry, nil
}

func (s *commandAPI) Update(_ context.Context, req *pb.UpdateRequest) (*pb.Revision, error) {
	h := s.entry.GetHeader()
	if req.GetId() != h.GetId() || req.GetExpectedVersion() != h.GetVersion() || bytes.Equal(req.GetHeader(), h.GetHeader()) {
		return nil, status.Error(codes.Aborted, "invalid update")
	}
	s.entry = &pb.Entry{Header: &pb.EntryHeader{Id: req.GetId(), Version: h.Version + 1, Header: req.GetHeader()}, Body: req.GetBody()}
	return &pb.Revision{Version: h.Version + 1}, nil
}

func (s *commandAPI) Delete(_ context.Context, req *pb.DeleteRequest) (*emptypb.Empty, error) {
	h := s.entry.GetHeader()
	if req.GetId() != h.GetId() || req.GetExpectedVersion() != h.GetVersion() {
		return nil, status.Error(codes.Aborted, "invalid delete")
	}
	s.entry = nil
	return &emptypb.Empty{}, nil
}

func TestCommands(t *testing.T) {
	api := &commandAPI{}
	srv := grpc.NewServer(grpc.UnaryInterceptor(api.intercept))
	defer srv.Stop()
	pb.RegisterAuthServiceServer(srv, api)
	pb.RegisterVaultServiceServer(srv, api)
	server := httptest.NewUnstartedServer(srv)
	server.EnableHTTP2 = true
	// Без ограничения сверху клиент и тестовый сервер выбрали бы TLS 1.3.
	server.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(ca, cert, 0600); err != nil {
		t.Fatal(err)
	}
	keyring.MockInit()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("AppData", dir)
	t.Setenv("ADDRESS", server.Listener.Addr().String())
	t.Setenv("TLS_CA", ca)
	t.Setenv("GRPC_TIMEOUT", "5s")
	check := func(code int, want, input string, args ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		got := RunWithInput(args, strings.NewReader(input), &out, &diag)
		if got != code || !strings.Contains(out.String()+diag.String(), want) || (got != 0 && out.Len() != 0) {
			t.Fatalf("%v: exit %d, stdout %q, stderr %q", args, got, &out, &diag)
		}
		return out.String()
	}
	check(1, "not signed in", "", "list")
	check(1, "invalid entry ID", "", "get", "invalid")
	check(1, "do not match", "first\nsecond\n", "register", "alice")
	check(1, "must differ", "same\nsame\nsame\nsame\n", "register", "alice")
	check(0, "Account created", "account\naccount\nmaster\nmaster\n", "register", "alice")
	check(1, "unlock vault", "wrong\n", "add", "text")
	check(1, "title cannot be empty", "master\n\n", "add", "text")
	result := check(0, "Saved ", "master\nnote\nprivate\nmeta\n", "add", "text")
	id := strings.TrimSpace(strings.TrimPrefix(result, "Saved "))
	if uuid.Validate(id) != nil {
		t.Fatalf("bad ID: %q", id)
	}
	check(0, "Signed out", "", "logout")
	check(1, "not signed in", "", "logout")
	check(1, "invalid credentials", "wrong\n", "login", "alice")
	check(0, "Signed in", "account\n", "login", "alice")
	out := check(0, id, "master\n", "list")
	header, data, _ := strings.Cut(out, "\n")
	if strings.Join(strings.Fields(header), " ") != "ID TYPE TITLE" || strings.Join(strings.Fields(data), " ") != id+` text "note"` {
		t.Fatalf("unexpected list: %q", out)
	}
	check(0, "Saved "+id, "master\n\nchanged\n\n", "edit", id)
	check(0, "[y/N]", "master\n\n", "delete", id)
	check(0, "Title: note\nchanged\nMetadata: meta", "master\n", "get", id)
	check(0, "Deleted "+id, "master\ny\n", "delete", id)
	check(1, "entry missing", "master\n", "get", id)
}
