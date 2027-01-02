// Пакет handler связывает контракты gRPC с прикладными сервисами.
package handler

import (
	"context"
	"math"

	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/alexandrovas/gophkeeper/internal/middleware/grpc"
	"github.com/alexandrovas/gophkeeper/internal/models"
	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

// AuthService выполняет операции с учётными записями и сессиями.
type AuthService interface {
	Register(context.Context, string, string, models.VaultKey) (models.LoginResult, error)
	Login(context.Context, string, string) (models.LoginResult, error)
	Logout(context.Context, models.Session) error
}

var _ pb.AuthServiceServer = (*Auth)(nil)

// Auth обрабатывает запросы к AuthService версии v1.
type Auth struct {
	pb.UnimplementedAuthServiceServer
	service AuthService
}

// NewAuth создаёт обработчик для указанного сервиса авторизации.
func NewAuth(service AuthService) *Auth {
	return &Auth{service: service}
}

// Register передаёт данные пользователя и зашифрованный ключ сервису регистрации.
func (a *Auth) Register(ctx context.Context, req *pb.RegisterRequest) (*pb.Session, error) {
	key := req.GetVaultKey()
	if key == nil || key.Parallelism > math.MaxUint8 {
		return nil, middleware.RPCError(models.ErrInvalidInput)
	}

	result, err := a.service.Register(ctx, req.Login, req.Password, models.VaultKey{
		WrappedKey:  key.WrappedKey,
		Salt:        key.Salt,
		MemoryKiB:   key.MemoryKib,
		Iterations:  key.Iterations,
		Parallelism: uint8(key.Parallelism),
	})
	return sessionResponse(ctx, result, err)
}

// Login возвращает новую сессию и данные для открытия хранилища на клиенте.
func (a *Auth) Login(ctx context.Context, req *pb.LoginRequest) (*pb.Session, error) {
	result, err := a.service.Login(ctx, req.GetLogin(), req.GetPassword())
	return sessionResponse(ctx, result, err)
}

// Logout отзывает проверенную перехватчиком сессию текущего устройства.
func (a *Auth) Logout(ctx context.Context, _ *emptypb.Empty) (*emptypb.Empty, error) {
	session, ok := middleware.Session(ctx)
	if !ok {
		return nil, middleware.RPCError(models.ErrSession)
	}
	if err := a.service.Logout(ctx, session); err != nil {
		return nil, middleware.RPCError(err)
	}
	return &emptypb.Empty{}, nil
}

func sessionResponse(ctx context.Context, result models.LoginResult, err error) (*pb.Session, error) {
	if err != nil {
		return nil, middleware.RPCError(err)
	}
	middleware.SetLogSession(ctx, result.Session)

	key := result.VaultKey
	return &pb.Session{
		Token:     result.Token,
		ExpiresAt: timestamppb.New(result.ExpiresAt),
		VaultKey: &pb.VaultKey{
			WrappedKey:  key.WrappedKey,
			Salt:        key.Salt,
			MemoryKib:   key.MemoryKiB,
			Iterations:  key.Iterations,
			Parallelism: uint32(key.Parallelism),
		},
	}, nil
}
