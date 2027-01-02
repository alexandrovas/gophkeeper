package crypto_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/alexandrovas/gophkeeper/internal/crypto"
	"github.com/alexandrovas/gophkeeper/internal/models"
	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

const password = "тестовая парольная фраза"

func createVault(t *testing.T) (*crypto.Vault, models.VaultKey) {
	t.Helper()
	v, key, err := crypto.NewVault([]byte(password))
	if err != nil {
		t.Fatalf("create vault: %v", err)
	}
	return v, key
}

func TestSecondClient(t *testing.T) {
	first, key := createVault(t)
	second, err := crypto.OpenVault([]byte(password), key)
	if err != nil {
		t.Fatalf("open vault on second client: %v", err)
	}
	id := uuid.New()
	for _, tc := range []struct {
		name string
		part crypto.Part
		msg  proto.Message
	}{
		{"header", crypto.Header, &pb.Header{Title: "Документы", Type: pb.EntryType_ENTRY_TYPE_BINARY}},
		{"login", crypto.Body, &pb.Content{Data: &pb.Content_Login{Login: &pb.Credentials{Login: "alice", Password: "пароль"}}}},
		{"text", crypto.Body, &pb.Content{Data: &pb.Content_Text{Text: "Заметка\nВторая строка"}}},
		{"file", crypto.Body, &pb.Content{Metadata: "архив", Data: &pb.Content_Binary{Binary: &pb.BinaryFile{Name: "a.bin", Data: []byte{0, 255, 1}}}}},
		{"card", crypto.Body, &pb.Content{Data: &pb.Content_Card{Card: &pb.Card{Number: "0123", Holder: "Alice", ExpiryMonth: 9, ExpiryYear: 2030}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := proto.Marshal(tc.msg)
			if err != nil {
				t.Fatalf("marshal entry: %v", err)
			}
			block, err := first.Encrypt(id, 1, tc.part, data)
			if err != nil {
				t.Fatalf("encrypt entry: %v", err)
			}
			got, err := second.Decrypt(id, 1, tc.part, block)
			if err != nil {
				t.Fatalf("decrypt entry on second client: %v", err)
			}
			if !bytes.Equal(got, data) {
				t.Fatal("second client decrypted data that differs from the original")
			}
		})
	}
}

func TestOpenVault(t *testing.T) {
	if _, _, err := crypto.NewVault(nil); err == nil {
		t.Fatal("NewVault accepted an empty master password")
	}
	_, key := createVault(t)
	if v, err := crypto.OpenVault([]byte("другой пароль"), key); v != nil || !errors.Is(err, crypto.ErrDecrypt) {
		t.Fatalf("expected nil vault and ErrDecrypt for incorrect password, got error %v", err)
	}
	for name, change := range map[string]func(*models.VaultKey){
		"missing key":     func(k *models.VaultKey) { k.WrappedKey = nil },
		"invalid version": func(k *models.VaultKey) { k.WrappedKey[0]++ },
		"corrupt key":     func(k *models.VaultKey) { k.WrappedKey[20] ^= 1 },
		"short salt":      func(k *models.VaultKey) { k.Salt = k.Salt[:1] },
		"memory":          func(k *models.VaultKey) { k.MemoryKiB++ },
		"iterations":      func(k *models.VaultKey) { k.Iterations = 0 },
		"parallelism":     func(k *models.VaultKey) { k.Parallelism = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := key
			bad.WrappedKey = bytes.Clone(key.WrappedKey)
			change(&bad)
			if v, err := crypto.OpenVault([]byte(password), bad); v != nil || err == nil {
				t.Fatal("OpenVault accepted invalid parameters")
			}
		})
	}
}

func TestEntryAuthentication(t *testing.T) {
	v, key := createVault(t)
	other, otherKey := createVault(t)
	if bytes.Equal(key.Salt, otherKey.Salt) {
		t.Fatal("independent vaults have identical salts")
	}
	id := uuid.New()
	encrypt := func() []byte {
		block, err := v.Encrypt(id, 2, crypto.Body, []byte("данные"))
		if err != nil {
			t.Fatalf("encrypt entry body: %v", err)
		}
		return block
	}
	block := encrypt()
	if bytes.Equal(block, encrypt()) {
		t.Fatal("repeated encryption produced identical blocks")
	}
	damaged := bytes.Clone(block)
	damaged[len(damaged)-1] ^= 1
	for _, tc := range []struct {
		name    string
		vault   *crypto.Vault
		id      uuid.UUID
		version int64
		part    crypto.Part
		block   []byte
	}{
		{"different vault", other, id, 2, crypto.Body, block},
		{"different entry", v, uuid.New(), 2, crypto.Body, block},
		{"older version", v, id, 1, crypto.Body, block},
		{"body as header", v, id, 2, crypto.Header, block},
		{"corrupt block", v, id, 2, crypto.Body, damaged},
		{"truncated block", v, id, 2, crypto.Body, block[:2]},
		{"empty block", v, id, 2, crypto.Body, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.vault.Decrypt(tc.id, tc.version, tc.part, tc.block)
			if got != nil || !errors.Is(err, crypto.ErrDecrypt) {
				t.Fatalf("expected no plaintext and ErrDecrypt, got error %v", err)
			}
		})
	}
}
