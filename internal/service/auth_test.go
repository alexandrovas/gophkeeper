package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/alexandrovas/gophkeeper/internal/crypto"
	"github.com/alexandrovas/gophkeeper/internal/models"
)

type memoryStore struct {
	user     models.User
	sessions map[[32]byte]models.Session
}

func (m *memoryStore) Register(ctx context.Context, u models.User, s models.Session) error {
	if m.user.Login == u.Login {
		return models.ErrLoginTaken
	}
	m.user = u
	return m.CreateSession(ctx, s)
}

func (m *memoryStore) UserByLogin(_ context.Context, login string) (models.User, error) {
	if m.user.Login != login {
		return models.User{}, models.ErrCredentials
	}
	return m.user, nil
}

func (m *memoryStore) CreateSession(_ context.Context, s models.Session) error {
	m.sessions[s.TokenHash] = s
	return nil
}

func (m *memoryStore) Session(_ context.Context, hash [32]byte) (models.Session, error) {
	s, ok := m.sessions[hash]
	if !ok {
		return models.Session{}, models.ErrSession
	}
	return s, nil
}

func (m *memoryStore) DeleteSession(_ context.Context, hash [32]byte) error {
	delete(m.sessions, hash)
	return nil
}

func TestDeviceSessions(t *testing.T) {
	ctx := t.Context()
	store := &memoryStore{sessions: make(map[[32]byte]models.Session)}
	a := NewAuth(store, time.Hour)
	_, key, err := crypto.NewVault([]byte("master passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	const password = "account passphrase"
	first, err := a.Register(ctx, "alice", password, key)
	if err != nil {
		t.Fatal(err)
	}
	if store.user.PasswordHash == password || store.user.PasswordHash == "" {
		t.Fatal("expected a password hash")
	}
	if _, err := a.Register(ctx, "alice", password, key); !errors.Is(err, models.ErrLoginTaken) {
		t.Fatalf("duplicate registration: %v", err)
	}
	for _, login := range []string{"alice", "unknown"} {
		if r, err := a.Login(ctx, login, "incorrect"); !errors.Is(err, models.ErrCredentials) || r.Token != "" {
			t.Fatalf("unexpected login result for %s: %v", login, err)
		}
	}
	if len(store.sessions) != 1 {
		t.Fatal("failed attempts created sessions")
	}
	second, err := a.Login(ctx, "alice", password)
	if err != nil || second.Token == first.Token || !reflect.DeepEqual(second.VaultKey, key) {
		t.Fatalf("second device login: %v", err)
	}
	s, err := a.Authenticate(ctx, first.Token)
	if first.Login != "alice" || second.Login != first.Login || first.Session != s || second.UserID != first.UserID || second.TokenHash == first.TokenHash {
		t.Fatal("expected distinct sessions for the same account")
	}
	if err != nil || s.UserID != store.user.ID || s.TokenHash != sha256.Sum256([]byte(first.Token)) {
		t.Fatalf("first session: %v", err)
	}
	if err := a.Logout(ctx, s); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Authenticate(ctx, first.Token); !errors.Is(err, models.ErrSession) {
		t.Fatalf("revoked token: %v", err)
	}
	s, err = a.Authenticate(ctx, second.Token)
	if err != nil {
		t.Fatal(err)
	}
	s.ExpiresAt = time.Now().Add(-time.Second)
	store.sessions[s.TokenHash] = s
	if _, err := a.Authenticate(ctx, second.Token); !errors.Is(err, models.ErrSession) {
		t.Fatalf("expired token: %v", err)
	}
}

func TestInvalidInput(t *testing.T) {
	a := NewAuth(nil, time.Hour)
	if _, err := a.Register(t.Context(), "alice", "pass", models.VaultKey{}); !errors.Is(err, models.ErrInvalidInput) {
		t.Fatalf("missing vault key: %v", err)
	}
	if _, err := a.Login(t.Context(), " alice", "pass"); !errors.Is(err, models.ErrInvalidInput) {
		t.Fatalf("invalid login: %v", err)
	}
	if _, err := a.Authenticate(t.Context(), ""); !errors.Is(err, models.ErrSession) {
		t.Fatalf("missing token: %v", err)
	}
}
