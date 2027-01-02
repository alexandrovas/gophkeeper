// Пакет middleware проверяет доступ к методам gRPC до вызова обработчиков.
package middleware

import (
	"context"
	"errors"
	"strings"
	"time"

	"golang.org/x/time/rate"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/alexandrovas/gophkeeper/internal/models"
	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

type sessionKey struct{}

// Session возвращает проверенную сессию из контекста защищённого вызова.
func Session(ctx context.Context) (models.Session, bool) {
	session, ok := ctx.Value(sessionKey{}).(models.Session)
	return session, ok
}

// RequestLimits ограничивает время обработки RPC и размер служебных запросов.
// Для записи больших блоков действует общий лимит транспорта gRPC.
func RequestLimits(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
	const maxControlSize = 16 << 10
	// Только Create и Update передают тело записи. Для остальных вызовов
	// после декодирования применяем более строгий лимит, чем у транспорта gRPC.
	upload := info.FullMethod == pb.VaultService_Create_FullMethodName ||
		info.FullMethod == pb.VaultService_Update_FullMethodName
	if !upload {
		if msg, ok := req.(proto.Message); ok && proto.Size(msg) > maxControlSize {
			return nil, status.Error(codes.ResourceExhausted, "request exceeds size limit")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return next(ctx, req)
}

// Auth ограничивает частоту регистрации и входа на экземпляр сервера.
// Проверка состояния доступна без сессии. Для защищённых методов проверяет токен.
func Auth(check func(context.Context, string) (models.Session, error)) grpc.UnaryServerInterceptor {
	limiter := rate.NewLimiter(2, 10)
	// Лимитер допускает короткие всплески запросов. Отдельно ограничиваем число
	// одновременных вычислений Argon2id, поскольку каждое выделяет память.
	slots := make(chan struct{}, 4)
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		switch info.FullMethod {
		case healthpb.Health_Check_FullMethodName, healthpb.Health_List_FullMethodName:
			return next(ctx, req)
		case pb.AuthService_Register_FullMethodName, pb.AuthService_Login_FullMethodName:
			if !limiter.Allow() {
				return nil, status.Error(codes.ResourceExhausted, "too many authentication attempts")
			}
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			default:
				return nil, status.Error(codes.ResourceExhausted, "authentication service busy")
			}
		default:
			values := metadata.ValueFromIncomingContext(ctx, "authorization")
			if len(values) != 1 {
				return nil, RPCError(models.ErrSession)
			}
			token, ok := strings.CutPrefix(values[0], "Bearer ")
			if !ok || token == "" {
				return nil, RPCError(models.ErrSession)
			}

			session, err := check(ctx, token)
			if err != nil {
				return nil, RPCError(err)
			}
			SetLogSession(ctx, session)
			ctx = context.WithValue(ctx, sessionKey{}, session)
		}
		return next(ctx, req)
	}
}

// RPCError преобразует прикладные ошибки в статусы gRPC без деталей запросов к БД.
func RPCError(err error) error {
	switch {
	case errors.Is(err, models.ErrInvalidEntry):
		return status.Error(codes.InvalidArgument, models.ErrInvalidEntry.Error())
	case errors.Is(err, models.ErrEntryTooLarge):
		return status.Error(codes.ResourceExhausted, models.ErrEntryTooLarge.Error())
	case errors.Is(err, models.ErrEntryExists):
		return status.Error(codes.AlreadyExists, models.ErrEntryExists.Error())
	case errors.Is(err, models.ErrEntryNotFound):
		return status.Error(codes.NotFound, models.ErrEntryNotFound.Error())
	case errors.Is(err, models.ErrVersionConflict):
		return status.Error(codes.Aborted, models.ErrVersionConflict.Error())
	case errors.Is(err, models.ErrInvalidInput):
		return status.Error(codes.InvalidArgument, models.ErrInvalidInput.Error())
	case errors.Is(err, models.ErrLoginTaken):
		return status.Error(codes.AlreadyExists, models.ErrLoginTaken.Error())
	case errors.Is(err, models.ErrCredentials):
		return status.Error(codes.Unauthenticated, models.ErrCredentials.Error())
	case errors.Is(err, models.ErrSession):
		return status.Error(codes.Unauthenticated, models.ErrSession.Error())
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, "request canceled")
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, "request timed out")
	default:
		return status.Error(codes.Internal, "internal server error")
	}
}
