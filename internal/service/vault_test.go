package service

import (
	"bytes"
	"context"
	"errors"
	"math"
	"testing"

	"github.com/google/uuid"

	"github.com/alexandrovas/gophkeeper/internal/crypto"
	"github.com/alexandrovas/gophkeeper/internal/models"
)

type singleEntryStore struct {
	EntryStore
	entry models.Entry
}

func (s *singleEntryStore) CreateEntry(_ context.Context, e models.Entry) error {
	if s.entry.ID != uuid.Nil {
		return models.ErrEntryExists
	}
	s.entry = e
	return nil
}

func (s *singleEntryStore) GetEntry(_ context.Context, owner, id uuid.UUID) (models.Entry, error) {
	if s.entry.UserID != owner || s.entry.ID != id {
		return models.Entry{}, models.ErrEntryNotFound
	}
	return s.entry, nil
}

func (s *singleEntryStore) UpdateEntry(_ context.Context, e models.Entry) (int64, error) {
	if e.Version != s.entry.Version {
		return 0, models.ErrVersionConflict
	}
	e.Version++
	s.entry = e
	return e.Version, nil
}

func (s *singleEntryStore) DeleteEntry(ctx context.Context, owner, id uuid.UUID, version int64) error {
	if _, err := s.GetEntry(ctx, owner, id); err != nil {
		return err
	}
	if version != s.entry.Version {
		return models.ErrVersionConflict
	}
	s.entry = models.Entry{}
	return nil
}

func TestEncryptedEntryLifecycle(t *testing.T) {
	ctx := t.Context()
	v := NewVault(&singleEntryStore{})
	owner, id := uuid.New(), uuid.New()
	client, _, err := crypto.NewVault([]byte("master passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	encrypt := func(version int64, part crypto.Part, data string) []byte {
		t.Helper()
		block, err := client.Encrypt(id, version, part, []byte(data))
		if err != nil {
			t.Fatal(err)
		}
		return block
	}
	e := models.Entry{
		EntryHeader: models.EntryHeader{
			ID:     id,
			UserID: owner,
			Header: encrypt(1, crypto.Header, "note"),
		},
		Body: encrypt(1, crypto.Body, "original"),
	}
	version, err := v.Create(ctx, e)
	if err != nil || version != 1 {
		t.Fatalf("create: version %d, error %v", version, err)
	}
	if _, err := v.Create(ctx, e); !errors.Is(err, models.ErrEntryExists) {
		t.Fatalf("duplicate entry: %v", err)
	}
	e.Version = version
	e.Header = encrypt(2, crypto.Header, "note")
	e.Body = encrypt(2, crypto.Body, "updated")
	if version, err := v.Update(ctx, e); err != nil || version != 2 {
		t.Fatalf("update: version %d, error %v", version, err)
	}
	if _, err := v.Update(ctx, e); !errors.Is(err, models.ErrVersionConflict) {
		t.Fatalf("stale update: %v", err)
	}
	if err := v.Delete(ctx, owner, id, 1); !errors.Is(err, models.ErrVersionConflict) {
		t.Fatalf("stale deletion: %v", err)
	}
	got, err := v.Get(ctx, owner, id)
	if err != nil {
		t.Fatal(err)
	}
	body, err := client.Decrypt(id, got.Version, crypto.Body, got.Body)
	if err != nil || !bytes.Equal(body, []byte("updated")) {
		t.Fatalf("read updated entry: %v", err)
	}
	if err := v.Delete(ctx, owner, id, got.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Get(ctx, owner, id); !errors.Is(err, models.ErrEntryNotFound) {
		t.Fatalf("read after deletion: %v", err)
	}
}

type pageStore struct {
	EntryStore
	owner uuid.UUID
	rows  []models.EntryHeader
}

func (s pageStore) ListHeaders(_ context.Context, owner, after uuid.UUID, limit int) ([]models.EntryHeader, error) {
	if owner != s.owner {
		return nil, models.ErrEntryNotFound
	}
	var result []models.EntryHeader
	for _, h := range s.rows {
		if h.ID.String() > after.String() {
			result = append(result, h)
		}
		if len(result) == limit {
			break
		}
	}
	return result, nil
}

func TestListPages(t *testing.T) {
	s := pageStore{owner: uuid.New()}
	for i := 1; i <= 4; i++ {
		s.rows = append(s.rows, models.EntryHeader{ID: uuid.UUID{byte(i)}})
	}
	v := NewVault(s)
	for _, tc := range []struct {
		after uuid.UUID
		size  uint32
		want  []models.EntryHeader
		next  uuid.UUID
	}{
		{uuid.Nil, 2, s.rows[:2], s.rows[1].ID},
		{s.rows[1].ID, 2, s.rows[2:], uuid.Nil},
		{s.rows[3].ID, 2, nil, uuid.Nil},
		{uuid.Nil, 0, s.rows, uuid.Nil},
	} {
		rows, next, err := v.List(t.Context(), s.owner, tc.after, tc.size)
		if err != nil || len(rows) != len(tc.want) || next != tc.next {
			t.Fatalf("after %s: got %d rows, cursor %s, error %v", tc.after, len(rows), next, err)
		}
		for i, h := range rows {
			if h.ID != tc.want[i].ID {
				t.Errorf("unexpected ID at index %d: %s", i, h.ID)
			}
		}
	}
	if _, _, err := v.List(t.Context(), s.owner, uuid.Nil, math.MaxUint32); !errors.Is(err, models.ErrInvalidEntry) {
		t.Fatalf("oversized page: %v", err)
	}
}

func TestEntryValidation(t *testing.T) {
	v := NewVault(nil)
	ctx := t.Context()
	id, owner := uuid.New(), uuid.New()
	if _, err := v.Get(ctx, uuid.Nil, id); !errors.Is(err, models.ErrInvalidEntry) {
		t.Fatalf("missing owner: %v", err)
	}
	if err := v.Delete(ctx, owner, id, 0); !errors.Is(err, models.ErrInvalidEntry) {
		t.Fatalf("missing delete version: %v", err)
	}
	block := make([]byte, 30)
	block[0] = 1
	e := models.Entry{EntryHeader: models.EntryHeader{ID: id, UserID: owner, Header: block}, Body: block}
	for _, version := range []int64{-1, 0, math.MaxInt64} {
		e.Version = version
		if _, err := v.Update(ctx, e); !errors.Is(err, models.ErrInvalidEntry) {
			t.Fatalf("invalid update version %d: %v", version, err)
		}
	}
	e.Version = 1
	for _, tc := range []struct {
		name   string
		header []byte
		body   []byte
		want   error
	}{
		{"missing header", nil, block, models.ErrInvalidEntry},
		{"truncated body", block, block[:5], models.ErrInvalidEntry},
		{"unknown format", block, make([]byte, 30), models.ErrInvalidEntry},
		{"large header", make([]byte, models.MaxHeaderSize+1), block, models.ErrEntryTooLarge},
		{"large body", block, make([]byte, models.MaxMessageSize), models.ErrEntryTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e.Header, e.Body = tc.header, tc.body
			if _, err := v.Create(ctx, e); !errors.Is(err, tc.want) {
				t.Errorf("create: got %v, want %v", err, tc.want)
			}
			if _, err := v.Update(ctx, e); !errors.Is(err, tc.want) {
				t.Errorf("update: got %v, want %v", err, tc.want)
			}
		})
	}
}
