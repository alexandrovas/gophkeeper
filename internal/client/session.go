// Пакет client управляет сессиями и шифрует записи перед отправкой на сервер.
package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/alexandrovas/gophkeeper/internal/crypto"
	"github.com/alexandrovas/gophkeeper/internal/models"
	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

// TokenStorage хранит токены пользователей одного сервера вне файла профиля.
type TokenStorage interface {
	Save(login, token string) error
	Get(login string) (string, error)
	Delete(login string) error
}

// Client обслуживает команды для одного сервера и его активного профиля.
type Client struct {
	auth    pb.AuthServiceClient
	entries pb.VaultServiceClient
	tokens  TokenStorage
	address string
	path    string
}

type profile struct {
	Address string          `json:"address"`
	Login   string          `json:"login"`
	Key     models.VaultKey `json:"vault_key"`
}

// New связывает клиент с каналом gRPC, системным хранилищем и каталогом профилей.
func New(conn grpc.ClientConnInterface, address, dir string, tokens TokenStorage) *Client {
	name := fmt.Sprintf("%x.json", sha256.Sum256([]byte(address)))
	return &Client{
		auth:    pb.NewAuthServiceClient(conn),
		entries: pb.NewVaultServiceClient(conn),
		address: address,
		path:    filepath.Join(dir, name),
		tokens:  tokens,
	}
}

// Register создаёт ключ на клиенте. На сервер уходит только его защищённая копия.
func (c *Client) Register(ctx context.Context, login string, password, master []byte) error {
	if bytes.Equal(password, master) {
		return errors.New("account and master passwords must differ")
	}

	_, key, err := crypto.NewVault(master)
	if err != nil {
		return err
	}

	session, err := c.auth.Register(ctx, &pb.RegisterRequest{
		Login:    login,
		Password: string(password),
		VaultKey: &pb.VaultKey{
			WrappedKey:  key.WrappedKey,
			Salt:        key.Salt,
			MemoryKib:   key.MemoryKiB,
			Iterations:  key.Iterations,
			Parallelism: uint32(key.Parallelism),
		},
	})
	if err != nil {
		return err
	}

	if err := c.saveSession(ctx, login, session); err != nil {
		return fmt.Errorf("account created, but login failed: %w", err)
	}
	return nil
}

// Login открывает сессию устройства без передачи мастер-пароля.
func (c *Client) Login(ctx context.Context, login string, password []byte) error {
	session, err := c.auth.Login(ctx, &pb.LoginRequest{Login: login, Password: string(password)})
	if err != nil {
		return err
	}
	return c.saveSession(ctx, login, session)
}

func authorized(ctx context.Context, token string) context.Context {
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
}

func (c *Client) saveSession(ctx context.Context, login string, session *pb.Session) (err error) {
	if session.GetToken() == "" {
		return errors.New("server returned no session token")
	}
	// Сервер уже выдал токен. Именованный результат err позволяет отозвать его
	// при любой последующей ошибке и вернуть обе ошибки, если отзыв тоже не удался.
	defer func() {
		if err != nil {
			_, revokeErr := c.auth.Logout(authorized(ctx, session.Token), &emptypb.Empty{})
			err = errors.Join(err, revokeErr)
		}
	}()

	key := session.GetVaultKey()
	if key == nil || key.Parallelism > math.MaxUint8 {
		return errors.New("invalid session response")
	}
	if !session.GetExpiresAt().AsTime().After(time.Now()) {
		return errors.New("invalid session response")
	}

	active := profile{
		Address: c.address,
		Login:   login,
		Key: models.VaultKey{
			WrappedKey:  key.WrappedKey,
			Salt:        key.Salt,
			MemoryKiB:   key.MemoryKib,
			Iterations:  key.Iterations,
			Parallelism: uint8(key.Parallelism),
		},
	}
	if err := crypto.ValidateVaultKey(active.Key); err != nil {
		return err
	}
	return c.saveProfile(active, session.Token)
}

func (c *Client) saveProfile(active profile, token string) error {
	dir := filepath.Dir(c.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	f, err := os.CreateTemp(dir, ".profile-*")
	if err != nil {
		return err
	}
	defer func() {
		_ = os.Remove(f.Name())
	}()
	if err := errors.Join(json.NewEncoder(f).Encode(active), f.Close()); err != nil {
		return err
	}

	// У файла и системного хранилища нет общей транзакции. Делаем профиль
	// активным только после записи токена. Если переименование не удалось,
	// удаляем новый токен, а отложенный вызов отзывает сессию на сервере.
	if err := c.tokens.Save(active.Login, token); err != nil {
		return fmt.Errorf("save token in system keyring: %w", err)
	}
	if err := os.Rename(f.Name(), c.path); err != nil {
		return errors.Join(err, c.tokens.Delete(active.Login))
	}
	return nil
}

func (c *Client) session() (profile, string, error) {
	data, err := os.ReadFile(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return profile{}, "", errors.New("not signed in; run gophkeeper login")
	}
	if err != nil {
		return profile{}, "", err
	}

	var active profile
	err = json.Unmarshal(data, &active)
	if err != nil || active.Address != c.address || active.Login == "" {
		return active, "", errors.New("invalid profile; sign in again")
	}

	token, err := c.tokens.Get(active.Login)
	if err != nil {
		return active, "", fmt.Errorf("read token from system keyring: %w", err)
	}
	return active, token, nil
}

// Logout отзывает текущую сессию и удаляет локальные данные входа.
// При сетевой ошибке данные сохраняются для повторного вызова.
func (c *Client) Logout(ctx context.Context) error {
	active, token, err := c.session()
	if err != nil {
		return err
	}

	_, err = c.auth.Logout(authorized(ctx, token), &emptypb.Empty{})
	// Истёкший или уже отозванный токен больше не даёт доступа. Локальные
	// данные можно удалить и в том случае, если ответ на первый Logout потерялся.
	if err != nil && status.Code(err) != codes.Unauthenticated {
		return err
	}

	if err := c.tokens.Delete(active.Login); err != nil {
		return fmt.Errorf("delete token from system keyring: %w", err)
	}
	return os.Remove(c.path)
}
