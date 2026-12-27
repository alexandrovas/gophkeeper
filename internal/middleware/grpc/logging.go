package middleware

import (
	"context"
	"encoding/hex"
	"log/slog"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/alexandrovas/gophkeeper/internal/models"
)

type logSessionKey struct{}

type logSession struct {
	user string
	id   [16]byte
}

// SetLogSession связывает запрос с пользователем и сессией после аутентификации.
func SetLogSession(ctx context.Context, session models.Session) {
	if fields, ok := ctx.Value(logSessionKey{}).(*logSession); ok {
		fields.user = session.Login
		// Для сопоставления запросов достаточно первых 128 бит хеша токена.
		copy(fields.id[:], session.TokenHash[:])
	}
}

// LogRequests записывает результат унарного вызова вместе со временем обработки.
func LogRequests(logger *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		// Auth создаёт дочерний контекст, который не возвращается во внешний
		// перехватчик. Поэтому выделяем поля журнала до проверки сессии.
		ctx = context.WithValue(ctx, logSessionKey{}, &logSession{})
		start := time.Now()
		resp, err := next(ctx, req)
		logRPC(ctx, logger, info.FullMethod, time.Since(start), err)
		return resp, err
	}
}

// LogStreams записывает одну строку при завершении потока, включая Health/Watch.
func LogStreams(logger *slog.Logger) grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, next grpc.StreamHandler) error {
		start := time.Now()
		err := next(srv, stream)
		logRPC(stream.Context(), logger, info.FullMethod, time.Since(start), err)
		return err
	}
}

func logRPC(ctx context.Context, logger *slog.Logger, method string, elapsed time.Duration, err error) {
	code := status.Code(err)
	level := slog.LevelDebug
	switch code {
	case codes.Internal, codes.Unknown, codes.DataLoss, codes.Unavailable:
		level = slog.LevelError
	}
	// В сообщениях, метаданных и тексте ошибки могут быть секреты пользователя.
	if !logger.Enabled(ctx, level) {
		return
	}
	attrs := []slog.Attr{
		slog.String("method", method),
		slog.String("code", code.String()),
		slog.Float64("duration_ms", float64(elapsed)/float64(time.Millisecond)),
	}
	if fields, ok := ctx.Value(logSessionKey{}).(*logSession); ok && fields.user != "" {
		attrs = append(attrs, slog.String("user", fields.user), slog.String("session", hex.EncodeToString(fields.id[:])))
	}
	logger.LogAttrs(ctx, level, "gRPC request", attrs...)
}
