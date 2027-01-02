// Пакет server обрабатывает параметры запуска сервера GophKeeper.
package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/alexandrovas/gophkeeper/internal/cmd/helper"
	"github.com/alexandrovas/gophkeeper/internal/config"
	handler "github.com/alexandrovas/gophkeeper/internal/handler/grpc"
	middleware "github.com/alexandrovas/gophkeeper/internal/middleware/grpc"
	"github.com/alexandrovas/gophkeeper/internal/models"
	pb "github.com/alexandrovas/gophkeeper/internal/proto"
	"github.com/alexandrovas/gophkeeper/internal/repository"
	"github.com/alexandrovas/gophkeeper/internal/service"
)

var (
	_ service.AuthStore    = (*repository.Postgres)(nil)
	_ service.EntryStore   = (*repository.Postgres)(nil)
	_ handler.AuthService  = (*service.Auth)(nil)
	_ handler.VaultService = (*service.Vault)(nil)
)

// Run принимает аргументы без имени программы и возвращает код завершения сервера.
func Run(args []string, stdout, stderr io.Writer) int {
	root := helper.NewRoot("gophkeeper-server", "GophKeeper gRPC server")
	config.ServerFlags(root.PersistentFlags())
	root.AddCommand(&cobra.Command{
		Use:   "serve",
		Short: "Start the gRPC server behind a TLS proxy",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.LoadServer(cmd.Flags())
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return helper.RuntimeError(serve(ctx, cfg, cmd.OutOrStdout()))
		},
	})
	return helper.Execute(root, args, stdout, stderr)
}

func serve(ctx context.Context, cfg config.Server, out io.Writer) error {
	startup, cancel := context.WithTimeout(ctx, 10*time.Second)
	store, err := repository.OpenPostgres(startup, cfg.DSN)
	cancel()
	if err != nil {
		return err
	}
	defer store.Close()
	auth := service.NewAuth(store, cfg.SessionTTL)
	vault := service.NewVault(store)
	logger := slog.New(slog.NewJSONHandler(
		out,
		&slog.HandlerOptions{
			Level: cfg.LogLevel,
		}))
	srv := grpc.NewServer(
		grpc.ChainUnaryInterceptor(
			middleware.LogRequests(logger),
			middleware.RequestLimits,
			middleware.Auth(auth.Authenticate),
		),
		grpc.StreamInterceptor(middleware.LogStreams(logger)),
		grpc.MaxRecvMsgSize(models.MaxMessageSize),
		grpc.MaxSendMsgSize(models.MaxMessageSize),
	)
	pb.RegisterAuthServiceServer(srv, handler.NewAuth(auth))
	pb.RegisterVaultServiceServer(srv, handler.NewVault(vault))
	lis, err := net.Listen("tcp", cfg.Address)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if _, err := fmt.Fprintf(out, "Listening on %s (gRPC)\n", lis.Addr()); err != nil {
		return errors.Join(fmt.Errorf("write startup message: %w", err), lis.Close())
	}
	// После передачи в Serve за закрытие слушателя отвечает gRPC.
	return runServer(ctx, srv, lis)
}

func runServer(ctx context.Context, srv *grpc.Server, lis net.Listener) error {
	checks := health.NewServer()
	// Пустое имя уже обозначает весь сервер. Добавляем имена прикладных
	// сервисов до регистрации Health, чтобы он не попал в собственный список.
	for name := range srv.GetServiceInfo() {
		checks.SetServingStatus(name, healthpb.HealthCheckResponse_SERVING)
	}
	healthpb.RegisterHealthServer(srv, checks)

	done := make(chan error, 1)
	go func() { done <- srv.Serve(lis) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		// Сначала уведомляем подписчиков Watch о переходе в NOT_SERVING.
		// GracefulStop ждёт закрытия потоков клиентами, поэтому таймер ограничивает
		// ожидание на случай, если клиент оставит подписку открытой.
		checks.Shutdown()
		timer := time.AfterFunc(10*time.Second, srv.Stop)
		defer timer.Stop()
		srv.GracefulStop()
		err := <-done
		if errors.Is(err, grpc.ErrServerStopped) {
			return nil
		}
		return err
	}
}
