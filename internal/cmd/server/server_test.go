package server

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	"github.com/alexandrovas/gophkeeper/internal/middleware/grpc"
	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

func TestHealthLifecycle(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	srv := grpc.NewServer(
		grpc.ChainUnaryInterceptor(middleware.LogRequests(logger), middleware.RequestLimits, middleware.Auth(nil)),
		grpc.StreamInterceptor(middleware.LogStreams(logger)),
	)
	pb.RegisterAuthServiceServer(srv, pb.UnimplementedAuthServiceServer{})
	pb.RegisterVaultServiceServer(srv, pb.UnimplementedVaultServiceServer{})
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- runServer(ctx, srv, lis) }()
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	rpc, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	checks := healthpb.NewHealthClient(conn)
	for _, name := range []string{"", pb.AuthService_ServiceDesc.ServiceName, pb.VaultService_ServiceDesc.ServiceName} {
		resp, err := checks.Check(rpc, &healthpb.HealthCheckRequest{Service: name})
		if err != nil || resp.GetStatus() != healthpb.HealthCheckResponse_SERVING {
			t.Fatalf("Check(%q): %v, %v", name, resp, err)
		}
	}
	if _, err := checks.Check(rpc, &healthpb.HealthCheckRequest{Service: "missing"}); status.Code(err) != codes.NotFound {
		t.Fatalf("unknown service: %v", err)
	}
	if _, err := pb.NewVaultServiceClient(conn).List(rpc, &pb.ListRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("anonymous vault access: %v", err)
	}
	watch, err := checks.Watch(rpc, &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := watch.Recv(); err != nil || resp.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("initial status: %v, %v", resp, err)
	}
	stop()
	if resp, err := watch.Recv(); err != nil || resp.GetStatus() != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Fatalf("shutdown status: %v, %v", resp, err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{healthpb.Health_Watch_FullMethodName, pb.VaultService_List_FullMethodName} {
		if strings.Count(logs.String(), method) != 1 {
			t.Errorf("expected one log for %s, got %s", method, &logs)
		}
	}
}

func TestServeDatabaseErrors(t *testing.T) {
	t.Setenv("ADDRESS", "127.0.0.1:0")
	t.Setenv("SESSION_TTL", "24h")
	t.Setenv("LOG_LEVEL", "info")
	t.Setenv("DATABASE_URL", "")
	var diag bytes.Buffer
	if code := Run([]string{"serve"}, io.Discard, &diag); code != 2 || !strings.Contains(diag.String(), "DATABASE_URL") {
		t.Fatalf("missing configuration: exit code %d, stderr %q", code, diag.String())
	}
	t.Setenv("DATABASE_URL", "postgres://private@localhost:invalid/db")
	diag.Reset()
	if code := Run([]string{"serve"}, io.Discard, &diag); code != 1 || !strings.Contains(diag.String(), "PostgreSQL") || strings.Contains(diag.String(), "private") {
		t.Fatalf("invalid DSN: exit code %d, stderr %q", code, diag.String())
	}
}
