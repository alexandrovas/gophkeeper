//go:build integration

package repository

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/alexandrovas/gophkeeper/internal/models"
)

func TestIntegrationPostgres(t *testing.T) {
	ctx := t.Context()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("run make integration with a disposable database")
	}
	db, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	u := models.User{ID: uuid.New(), Login: uuid.NewString(), PasswordHash: "hash",
		VaultKey: models.VaultKey{WrappedKey: []byte{1, 0, 255}, Salt: []byte{2}, MemoryKiB: 65536, Iterations: 3, Parallelism: 4}}
	s := models.Session{UserID: u.ID, TokenHash: sha256.Sum256(u.ID[:]), ExpiresAt: time.Now().Add(time.Hour).Truncate(time.Microsecond)}
	if err := db.Register(ctx, u, s); err != nil {
		t.Fatal(err)
	}
	if err := db.Register(ctx, u, s); !errors.Is(err, models.ErrLoginTaken) {
		t.Fatalf("duplicate login: %v", err)
	}
	got, err := db.UserByLogin(ctx, u.Login)
	if err != nil || got.CreatedAt.IsZero() || got.ID != u.ID || got.PasswordHash != u.PasswordHash || !reflect.DeepEqual(got.VaultKey, u.VaultKey) {
		t.Fatalf("account round trip: %v", err)
	}
	// Ошибка вставки сессии должна откатить и создание пользователя.
	other := u
	other.ID, other.Login = uuid.New(), uuid.NewString()
	if err := db.Register(ctx, other, s); err == nil {
		t.Fatal("duplicate token accepted")
	}
	if _, err := db.UserByLogin(ctx, other.Login); !errors.Is(err, models.ErrCredentials) {
		t.Fatalf("partial registration: %v", err)
	}
	second := s
	second.TokenHash = sha256.Sum256(other.ID[:])
	if err := db.CreateSession(ctx, second); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteSession(ctx, s.TokenHash); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Session(ctx, s.TokenHash); !errors.Is(err, models.ErrSession) {
		t.Fatalf("revoked session: %v", err)
	}
	if active, err := db.Session(ctx, second.TokenHash); err != nil || active.UserID != u.ID || active.Login != u.Login || !active.ExpiresAt.Equal(second.ExpiresAt) {
		t.Fatalf("second session: %v", err)
	}
	e := models.Entry{EntryHeader: models.EntryHeader{UserID: u.ID, Version: 1, Header: []byte("header")}, Body: []byte{0, 255}}
	for i := byte(3); i > 0; i-- {
		e.ID = uuid.UUID{15: i}
		if err := db.CreateEntry(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.CreateEntry(ctx, e); !errors.Is(err, models.ErrEntryExists) {
		t.Fatalf("duplicate entry: %v", err)
	}
	page, err := db.ListHeaders(ctx, u.ID, uuid.Nil, 2)
	if err != nil || len(page) != 2 || page[0].ID != e.ID || page[1].ID != (uuid.UUID{15: 2}) {
		t.Fatalf("first page: %v, %v", page, err)
	}
	last, err := db.ListHeaders(ctx, u.ID, page[1].ID, 2)
	if err != nil || len(last) != 1 || last[0].ID != (uuid.UUID{15: 3}) {
		t.Fatalf("last page: %v, %v", last, err)
	}
	results := make(chan error, 2)
	for _, value := range []byte{1, 2} {
		go func(update models.Entry) {
			update.Header, update.Body = []byte{value}, []byte{value, 0}
			_, err := db.UpdateEntry(ctx, update)
			results <- err
		}(e)
	}
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	if a != nil || !errors.Is(b, models.ErrVersionConflict) {
		t.Fatalf("concurrent writes: %v, %v", a, b)
	}
	current, err := db.GetEntry(ctx, u.ID, e.ID)
	if err != nil || current.Version != 2 || len(current.Header) != 1 || !bytes.Equal(current.Body, []byte{current.Header[0], 0}) {
		t.Fatalf("inconsistent update: %v, %v", current, err)
	}
	if err := db.DeleteEntry(ctx, u.ID, e.ID, 1); !errors.Is(err, models.ErrVersionConflict) {
		t.Fatalf("stale delete: %v", err)
	}
	if err := db.DeleteEntry(ctx, u.ID, e.ID, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetEntry(ctx, u.ID, e.ID); !errors.Is(err, models.ErrEntryNotFound) {
		t.Fatalf("deleted entry: %v", err)
	}
}
