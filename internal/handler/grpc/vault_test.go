package handler

import (
	"bytes"
	"context"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/alexandrovas/gophkeeper/internal/middleware/grpc"
	"github.com/alexandrovas/gophkeeper/internal/models"
	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

type vaultStub struct {
	entry models.Entry
}

func TestGetResponseSizeBoundary(t *testing.T) {
	// При переходе 127 → 128 поле версии занимает дополнительный байт.
	e := models.Entry{
		EntryHeader: models.EntryHeader{ID: uuid.New(), Version: 127, Header: make([]byte, models.MaxHeaderSize)},
		Body:        make([]byte, models.MaxMessageSize),
	}
	resp := entryResponse(e)
	resp.Header.Version = 128
	overhead := proto.Size(resp) - len(e.Body)
	e.Body = e.Body[:models.MaxMessageSize-overhead]
	if err := checkResponseSize(e); err != nil {
		t.Fatalf("rejected a response at the size limit: %v", err)
	}
	e.Body = e.Body[:len(e.Body)+1]
	if err := checkResponseSize(e); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("oversized response: %v", err)
	}
}

func (s *vaultStub) Create(_ context.Context, e models.Entry) (int64, error) {
	s.entry = e
	return 1, nil
}

func (s *vaultStub) Get(_ context.Context, owner, id uuid.UUID) (models.Entry, error) {
	if owner != s.entry.UserID || id != s.entry.ID {
		return models.Entry{}, models.ErrEntryNotFound
	}
	return s.entry, nil
}

func (s *vaultStub) List(_ context.Context, owner, after uuid.UUID, size uint32) ([]models.EntryHeader, uuid.UUID, error) {
	if owner != s.entry.UserID || after != uuid.Nil || size != 1 {
		return nil, uuid.Nil, models.ErrInvalidEntry
	}
	return []models.EntryHeader{s.entry.EntryHeader}, s.entry.ID, nil
}

func (s *vaultStub) Update(_ context.Context, e models.Entry) (int64, error) {
	if e.Version != s.entry.Version || e.ID != s.entry.ID || e.UserID != s.entry.UserID {
		return 0, models.ErrVersionConflict
	}
	return e.Version + 1, nil
}

func (s *vaultStub) Delete(_ context.Context, owner, id uuid.UUID, version int64) error {
	if owner != s.entry.UserID || id != s.entry.ID || version != s.entry.Version {
		return models.ErrVersionConflict
	}
	return nil
}

func TestVaultSession(t *testing.T) {
	owner, id := uuid.New(), uuid.New()
	stub := &vaultStub{}
	h := NewVault(stub)
	if _, err := h.List(t.Context(), &pb.ListRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("missing session: %v", err)
	}
	intercept := middleware.Auth(func(context.Context, string) (models.Session, error) {
		return models.Session{UserID: owner}, nil
	})
	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", "Bearer "+uuid.NewString()))
	info := &grpc.UnaryServerInfo{FullMethod: pb.VaultService_Create_FullMethodName}
	_, err := intercept(ctx, nil, info, func(ctx context.Context, _ any) (any, error) {
		req := &pb.CreateRequest{Id: id.String(), Header: []byte{1}, Body: []byte{2}}
		rev, err := h.Create(ctx, req)
		if err != nil || rev.Version != 1 || stub.entry.UserID != owner || stub.entry.ID != id {
			t.Fatalf("create with session owner: %v", err)
		}
		stub.entry.Version = 1
		got, err := h.Get(ctx, &pb.GetRequest{Id: req.Id})
		if err != nil || !bytes.Equal(got.Header.Header, req.Header) || !bytes.Equal(got.Body, req.Body) {
			t.Fatalf("get entry: %v", err)
		}
		page, err := h.List(ctx, &pb.ListRequest{PageSize: 1})
		if err != nil || page.NextCursor != req.Id || len(page.Entries) != 1 || page.Entries[0].Id != req.Id {
			t.Fatalf("list headers: %v", err)
		}
		if _, err := h.Get(ctx, &pb.GetRequest{Id: uuid.NewString()}); status.Code(err) != codes.NotFound {
			t.Fatalf("unknown entry: %v", err)
		}
		if _, err := h.Get(ctx, &pb.GetRequest{Id: "bad"}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("invalid UUID: %v", err)
		}
		if _, err := h.List(ctx, &pb.ListRequest{Cursor: "bad"}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("invalid cursor: %v", err)
		}
		rev, err = h.Update(ctx, &pb.UpdateRequest{Id: req.Id, ExpectedVersion: 1})
		if err != nil || rev.Version != 2 {
			t.Fatalf("update: %v", err)
		}
		stub.entry.Version = 2
		if _, err := h.Delete(ctx, &pb.DeleteRequest{Id: req.Id, ExpectedVersion: 1}); status.Code(err) != codes.Aborted {
			t.Fatalf("stale delete: %v", err)
		}
		return h.Delete(ctx, &pb.DeleteRequest{Id: req.Id, ExpectedVersion: 2})
	})
	if err != nil {
		t.Fatal(err)
	}
}
