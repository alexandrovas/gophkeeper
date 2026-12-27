package client

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/alexandrovas/gophkeeper/internal/crypto"
	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

type vaultStub struct {
	entry   *pb.Entry
	deleted *pb.DeleteRequest
	pages   int
}

func (s *vaultStub) Create(_ context.Context, r *pb.CreateRequest, _ ...grpc.CallOption) (*pb.Revision, error) {
	s.entry = &pb.Entry{Header: &pb.EntryHeader{Id: r.Id, Version: 1, Header: r.Header}, Body: r.Body}
	return &pb.Revision{Version: 1}, nil
}

func (s *vaultStub) Get(context.Context, *pb.GetRequest, ...grpc.CallOption) (*pb.Entry, error) {
	return s.entry, nil
}

func (s *vaultStub) List(_ context.Context, r *pb.ListRequest, _ ...grpc.CallOption) (*pb.ListResponse, error) {
	s.pages++
	if r.Cursor == "" {
		return &pb.ListResponse{Entries: []*pb.EntryHeader{s.entry.Header}, NextCursor: s.entry.Header.Id}, nil
	}
	if r.Cursor != s.entry.Header.Id {
		return nil, errors.New("wrong cursor")
	}
	return &pb.ListResponse{}, nil
}

func (s *vaultStub) Update(_ context.Context, r *pb.UpdateRequest, _ ...grpc.CallOption) (*pb.Revision, error) {
	if r.ExpectedVersion != s.entry.Header.Version {
		return nil, status.Error(codes.Aborted, "conflict")
	}
	s.entry = &pb.Entry{Header: &pb.EntryHeader{Id: r.Id, Version: r.ExpectedVersion + 1, Header: r.Header}, Body: r.Body}
	return &pb.Revision{Version: s.entry.Header.Version}, nil
}

func (s *vaultStub) Delete(_ context.Context, req *pb.DeleteRequest, _ ...grpc.CallOption) (*emptypb.Empty, error) {
	s.deleted = req
	return &emptypb.Empty{}, nil
}

func TestVaultRecords(t *testing.T) {
	ctx := t.Context()
	key, _, err := crypto.NewVault([]byte("master"))
	if err != nil {
		t.Fatal(err)
	}
	api := &vaultStub{}
	v := &Vault{api: api, key: key, token: testToken}
	for kind, body := range map[pb.EntryType]*pb.Content{
		pb.EntryType_ENTRY_TYPE_LOGIN:  {Data: &pb.Content_Login{Login: &pb.Credentials{Login: "alice"}}},
		pb.EntryType_ENTRY_TYPE_TEXT:   {Data: &pb.Content_Text{Text: "a\nb"}},
		pb.EntryType_ENTRY_TYPE_BINARY: {Data: &pb.Content_Binary{Binary: &pb.BinaryFile{Name: "x", Data: []byte{0, 255}}}},
		pb.EntryType_ENTRY_TYPE_CARD:   {Data: &pb.Content_Card{Card: &pb.Card{Number: "012345678901"}}},
	} {
		body.Metadata = "private metadata"
		e := Entry{ID: uuid.New(), Header: &pb.Header{Title: "private title", Type: kind}, Content: body}
		if err := v.Save(ctx, e); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(api.entry.Body, []byte(body.Metadata)) || bytes.Contains(api.entry.Header.Header, []byte(e.Header.Title)) {
			t.Fatal("plaintext in RPC request")
		}
		got, err := v.Get(ctx, e.ID)
		if err != nil || got.Version != 1 || !proto.Equal(got.Content, body) || !proto.Equal(got.Header, e.Header) {
			t.Fatalf("round trip %v: %v", kind, err)
		}
		got.Content.Metadata = "edited"
		if err := v.Save(ctx, got); err != nil {
			t.Fatal(err)
		}
		if err := v.Save(ctx, got); status.Code(err) != codes.Aborted {
			t.Fatalf("stale update: %v", err)
		}
		updated, err := v.Get(ctx, e.ID)
		if err != nil || updated.Version != 2 || !proto.Equal(updated.Content, got.Content) {
			t.Fatalf("updated record: %v", err)
		}
		if err := v.Delete(ctx, updated); err != nil || api.deleted.ExpectedVersion != 2 || api.deleted.Id != e.ID.String() {
			t.Fatalf("delete: %v", err)
		}
	}
	api.entry.Body[1] ^= 1
	id := uuid.MustParse(api.entry.Header.Id)
	if _, err := v.Get(ctx, id); !errors.Is(err, crypto.ErrDecrypt) {
		t.Fatalf("damaged body: %v", err)
	}
	count := 0
	err = v.List(ctx, func(e Entry) error {
		if e.Content != nil || e.ID != id {
			t.Fatal("unexpected list entry")
		}
		count++
		return nil
	})
	if err != nil || count != 1 || api.pages != 2 {
		t.Fatalf("pagination: %v", err)
	}
}
