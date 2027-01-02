package middleware

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/alexandrovas/gophkeeper/internal/models"
	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

type logRecord struct {
	Level    string   `json:"level"`
	Method   string   `json:"method"`
	Code     string   `json:"code"`
	Duration *float64 `json:"duration_ms"`
	User     *string  `json:"user"`
	Session  *string  `json:"session"`
}

func TestLogAuthenticatedSession(t *testing.T) {
	var out bytes.Buffer
	logRequest := LogRequests(slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug})))
	id := uuid.New()
	auth := Auth(func(_ context.Context, token string) (models.Session, error) {
		if token == "expired" {
			return models.Session{}, models.ErrSession
		}
		return models.Session{UserID: id, Login: "alice", TokenHash: sha256.Sum256([]byte(token))}, nil
	})
	info := &grpc.UnaryServerInfo{FullMethod: pb.VaultService_Get_FullMethodName}
	for _, token := range []string{"first-device", "second-device", "expired"} {
		out.Reset()
		ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", "Bearer "+token, "user", "forged", "session", "forged"))
		_, err := logRequest(ctx, nil, info, func(ctx context.Context, req any) (any, error) {
			return auth(ctx, req, info, func(context.Context, any) (any, error) {
				return nil, status.Error(codes.Internal, "operation failed")
			})
		})
		if token == "expired" {
			// RawMessage отличает отсутствующее поле от явного null.
			var fields map[string]json.RawMessage
			if decodeErr := json.Unmarshal(out.Bytes(), &fields); decodeErr != nil {
				t.Fatal(decodeErr)
			}
			if status.Code(err) != codes.Unauthenticated || fields["user"] != nil || fields["session"] != nil {
				t.Fatalf("unexpected identity on rejected request: %s", &out)
			}
			continue
		}
		var record logRecord
		if decodeErr := json.Unmarshal(out.Bytes(), &record); decodeErr != nil {
			t.Fatal(decodeErr)
		}
		hash := sha256.Sum256([]byte(token))
		if status.Code(err) != codes.Internal || record.User == nil || *record.User != "alice" ||
			record.Session == nil || *record.Session != hex.EncodeToString(hash[:16]) {
			t.Fatalf("incorrect identity on handler error: %s", &out)
		}
		if strings.Contains(out.String(), token) || strings.Contains(out.String(), hex.EncodeToString(hash[:])) {
			t.Fatal("token or full hash in request log")
		}
	}
}

func TestLogRequests(t *testing.T) {
	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", "Bearer "+"private-token"))
	for _, tc := range []struct {
		method string
		code   codes.Code
		level  string
	}{
		{pb.AuthService_Login_FullMethodName, codes.OK, "DEBUG"},
		{pb.AuthService_Login_FullMethodName, codes.Unauthenticated, "DEBUG"},
		{pb.VaultService_Create_FullMethodName, codes.ResourceExhausted, "DEBUG"},
		{pb.VaultService_Update_FullMethodName, codes.Aborted, "DEBUG"},
		{pb.VaultService_Get_FullMethodName, codes.Internal, "ERROR"},
		{healthpb.Health_Check_FullMethodName, codes.OK, "DEBUG"},
		{healthpb.Health_Check_FullMethodName, codes.NotFound, "DEBUG"},
	} {
		t.Run(tc.method+"/"+tc.code.String(), func(t *testing.T) {
			var out bytes.Buffer
			intercept := LogRequests(slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug})))
			info := &grpc.UnaryServerInfo{FullMethod: tc.method}
			want := &pb.Session{Token: "private-session"}
			wantErr := status.Error(tc.code, "private-error")
			got, err := intercept(ctx, &pb.LoginRequest{Login: "private-login"}, info, func(context.Context, any) (any, error) {
				return want, wantErr
			})
			if got != want || err != wantErr {
				t.Fatal("interceptor changed the handler result")
			}
			if strings.Contains(out.String(), "private-") {
				t.Fatal("private data in request log")
			}
			var record logRecord
			if err := json.Unmarshal(out.Bytes(), &record); err != nil {
				t.Fatal(err)
			}
			if record.Method != tc.method || record.Code != tc.code.String() || record.Level != tc.level || record.Duration == nil || *record.Duration < 0 {
				t.Fatalf("unexpected log: %s", &out)
			}
		})
	}
}
