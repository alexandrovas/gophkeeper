// Пакет transport создаёт защищённое соединение клиента с сервером GophKeeper.
package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/alexandrovas/gophkeeper/internal/config"
	"github.com/alexandrovas/gophkeeper/internal/models"
)

// New открывает канал с проверкой имени сервера. Соединение устанавливается при
// первом вызове. После выполнения команды вызывающий код должен закрыть канал.
func New(cfg config.Client) (*grpc.ClientConn, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13}
	if cfg.TLSCA != "" {
		data, err := os.ReadFile(cfg.TLSCA)
		if err != nil {
			return nil, fmt.Errorf("read TLS CA: %w", err)
		}
		tlsConfig.RootCAs = x509.NewCertPool()
		if !tlsConfig.RootCAs.AppendCertsFromPEM(data) {
			return nil, errors.New("no valid certificates in TLS CA file")
		}
	}
	return grpc.NewClient(cfg.Address,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)),
		grpc.WithUnaryInterceptor(timeout(cfg.GRPCTimeout)),
		grpc.WithDisableRetry(),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(models.MaxMessageSize), grpc.MaxCallSendMsgSize(models.MaxMessageSize)),
	)
}

func timeout(duration time.Duration) grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, conn *grpc.ClientConn, invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		ctx, cancel := context.WithTimeout(ctx, duration)
		defer cancel()
		return invoke(ctx, method, req, reply, conn, opts...)
	}
}
