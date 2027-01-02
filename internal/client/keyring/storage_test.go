//go:build !integration

package keyring

import (
	"testing"

	"github.com/zalando/go-keyring"
)

func TestTokenIsolation(t *testing.T) {
	keyring.MockInit()
	a, b := New("localhost:8443"), New("localhost:8444")
	if err := a.Save("alice", "first"); err != nil {
		t.Fatal(err)
	}
	if err := b.Save("alice", "second"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Get("bob"); err == nil {
		t.Fatal("token shared between users")
	}
	if err := a.Delete("alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Get("alice"); err == nil {
		t.Fatal("token still exists after deletion")
	}
	if got, err := b.Get("alice"); err != nil || got != "second" {
		t.Fatal("token for another server was affected")
	}
}
