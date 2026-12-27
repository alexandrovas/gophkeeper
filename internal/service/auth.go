// Пакет service реализует правила работы с пользователями, сессиями и записями хранилища.
package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/alexedwards/argon2id"
	"github.com/google/uuid"

	"github.com/alexandrovas/gophkeeper/internal/crypto"
	"github.com/alexandrovas/gophkeeper/internal/models"
)

const tokenSize = 32

// AuthStore хранит учётные записи и сессии. Регистрация должна быть атомарной.
type AuthStore interface {
	Register(context.Context, models.User, models.Session) error
	UserByLogin(context.Context, string) (models.User, error)
	CreateSession(context.Context, models.Session) error
	Session(context.Context, [32]byte) (models.Session, error)
	DeleteSession(context.Context, [32]byte) error
}

// Auth управляет независимыми сессиями устройств.
type Auth struct {
	store AuthStore
	ttl   time.Duration
}

// NewAuth создаёт сервис с фиксированным сроком действия каждой новой сессии.
func NewAuth(store AuthStore, ttl time.Duration) *Auth {
	return &Auth{store: store, ttl: ttl}
}

func validCredentials(login, password string) bool {
	if len(login) == 0 || len(login) > 128 {
		return false
	}
	if strings.TrimSpace(login) != login || strings.ContainsRune(login, 0) {
		return false
	}
	return len(password) > 0 && len(password) <= 1024
}

// Register сохраняет хеш пароля, ключ клиента и первую сессию пользователя.
func (a *Auth) Register(ctx context.Context, login, password string, key models.VaultKey) (models.LoginResult, error) {
	if !validCredentials(login, password) || crypto.ValidateVaultKey(key) != nil {
		return models.LoginResult{}, models.ErrInvalidInput
	}

	hash, err := argon2id.CreateHash(password, argon2id.DefaultParams)
	if err != nil {
		return models.LoginResult{}, err
	}

	user := models.User{
		ID:           uuid.New(),
		Login:        login,
		PasswordHash: hash,
		VaultKey:     key,
	}

	result := a.newSession(user)
	if err := a.store.Register(ctx, user, result.Session); err != nil {
		return models.LoginResult{}, err
	}
	return result, nil
}

// Login проверяет пароль учётной записи и выдаёт отдельный токен устройству.
func (a *Auth) Login(ctx context.Context, login, password string) (models.LoginResult, error) {
	if !validCredentials(login, password) {
		return models.LoginResult{}, models.ErrInvalidInput
	}

	user, err := a.store.UserByLogin(ctx, login)
	if errors.Is(err, models.ErrCredentials) {
		// Быстрый отказ выдал бы отсутствие логина по времени ответа. Выполняем
		// Argon2id и возвращаем ту же ошибку, что и при неверном пароле.
		if _, err := argon2id.CreateHash(password, argon2id.DefaultParams); err != nil {
			return models.LoginResult{}, err
		}
		return models.LoginResult{}, models.ErrCredentials
	}
	if err != nil {
		return models.LoginResult{}, err
	}

	match, err := argon2id.ComparePasswordAndHash(password, user.PasswordHash)
	if err != nil {
		return models.LoginResult{}, err
	}
	if !match {
		return models.LoginResult{}, models.ErrCredentials
	}

	result := a.newSession(user)
	if err := a.store.CreateSession(ctx, result.Session); err != nil {
		return models.LoginResult{}, err
	}
	return result, nil
}

func (a *Auth) newSession(user models.User) models.LoginResult {
	var raw [tokenSize]byte
	rand.Read(raw[:])
	token := base64.RawURLEncoding.EncodeToString(raw[:])

	// PostgreSQL хранит время с точностью до микросекунд. Возвращаем клиенту
	// тот же срок действия, который сервер прочитает из базы при проверке токена.
	expires := time.Now().UTC().Add(a.ttl).Truncate(time.Microsecond)

	// Хешируем строку из заголовка Bearer, чтобы при каждом запросе не пришлось
	// декодировать её из base64. Сам токен получает только клиент.
	session := models.Session{
		UserID:    user.ID,
		Login:     user.Login,
		TokenHash: sha256.Sum256([]byte(token)),
		ExpiresAt: expires,
	}
	return models.LoginResult{Session: session, Token: token, VaultKey: user.VaultKey}
}

// Authenticate возвращает только действующую сессию по предъявленному токену.
func (a *Auth) Authenticate(ctx context.Context, token string) (models.Session, error) {
	if len(token) != base64.RawURLEncoding.EncodedLen(tokenSize) {
		return models.Session{}, models.ErrSession
	}

	session, err := a.store.Session(ctx, sha256.Sum256([]byte(token)))
	if err != nil {
		return models.Session{}, err
	}
	if !time.Now().Before(session.ExpiresAt) {
		return models.Session{}, models.ErrSession
	}
	return session, nil
}

// Logout отзывает сессию, которую проверил перехватчик авторизации.
func (a *Auth) Logout(ctx context.Context, session models.Session) error {
	return a.store.DeleteSession(ctx, session.TokenHash)
}
