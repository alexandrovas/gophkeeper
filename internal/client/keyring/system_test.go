//go:build integration

package keyring

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/zalando/go-keyring"
)

// Запускается в отдельном процессе без подмены системного хранилища.
func TestSystemKeyring(t *testing.T) {
	store := New(uuid.NewString())
	login, token := uuid.NewString(), uuid.NewString()
	if err := store.Save(login, token); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Delete(login); err != nil {
			t.Error(err)
		}
	})
	if got, err := store.Get(login); err != nil || got != token {
		t.Fatalf("credential round trip failed: %v", err)
	}
	if err := store.Delete(login); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(login); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("expected missing credential after deletion: %v", err)
	}
}
