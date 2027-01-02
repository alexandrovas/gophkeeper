package handler

import (
	"context"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/alexandrovas/gophkeeper/internal/middleware/grpc"
	"github.com/alexandrovas/gophkeeper/internal/models"
	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

// VaultService обслуживает запросы к записям владельца текущей сессии.
type VaultService interface {
	List(ctx context.Context, owner, after uuid.UUID, size uint32) ([]models.EntryHeader, uuid.UUID, error)
	Get(ctx context.Context, owner, id uuid.UUID) (models.Entry, error)
	Create(context.Context, models.Entry) (int64, error)
	Update(context.Context, models.Entry) (int64, error)
	Delete(ctx context.Context, owner, id uuid.UUID, version int64) error
}

var _ pb.VaultServiceServer = (*Vault)(nil)

// Vault обрабатывает запросы к VaultService версии v1.
type Vault struct {
	pb.UnimplementedVaultServiceServer
	service VaultService
}

// NewVault создаёт обработчик зашифрованных записей.
func NewVault(service VaultService) *Vault {
	return &Vault{service: service}
}

func entryOwner(ctx context.Context) (uuid.UUID, error) {
	session, ok := middleware.Session(ctx)
	if !ok || session.UserID == uuid.Nil {
		return uuid.Nil, middleware.RPCError(models.ErrSession)
	}
	return session.UserID, nil
}

func parseID(value string) (uuid.UUID, error) {
	id, err := uuid.Parse(value)
	if err != nil || id == uuid.Nil {
		return uuid.Nil, middleware.RPCError(models.ErrInvalidEntry)
	}
	return id, nil
}

func entryKey(ctx context.Context, value string) (models.EntryHeader, error) {
	owner, err := entryOwner(ctx)
	if err != nil {
		return models.EntryHeader{}, err
	}
	id, err := parseID(value)
	if err != nil {
		return models.EntryHeader{}, err
	}
	return models.EntryHeader{UserID: owner, ID: id}, nil
}

func headerResponse(header models.EntryHeader) *pb.EntryHeader {
	return &pb.EntryHeader{Id: header.ID.String(), Version: header.Version, Header: header.Header}
}

func entryResponse(entry models.Entry) *pb.Entry {
	return &pb.Entry{Header: headerResponse(entry.EntryHeader), Body: entry.Body}
}

// Размер ответа Get отличается от размера запроса записи из-за вложенного заголовка.
// Считаем его до сохранения с учётом версии, которую вернёт сервер.
func checkResponseSize(entry models.Entry) error {
	entry.Version++
	if proto.Size(entryResponse(entry)) > models.MaxMessageSize {
		return middleware.RPCError(models.ErrEntryTooLarge)
	}
	return nil
}

// List возвращает только заголовки и курсор следующей страницы, если она есть.
func (v *Vault) List(ctx context.Context, req *pb.ListRequest) (*pb.ListResponse, error) {
	owner, err := entryOwner(ctx)
	if err != nil {
		return nil, err
	}

	var after uuid.UUID
	if req.GetCursor() != "" {
		after, err = parseID(req.Cursor)
		if err != nil {
			return nil, err
		}
	}

	rows, next, err := v.service.List(ctx, owner, after, req.GetPageSize())
	if err != nil {
		return nil, middleware.RPCError(err)
	}

	resp := &pb.ListResponse{Entries: make([]*pb.EntryHeader, len(rows))}
	for i, header := range rows {
		resp.Entries[i] = headerResponse(header)
	}
	if next != uuid.Nil {
		resp.NextCursor = next.String()
	}
	return resp, nil
}

// Get возвращает заголовок и тело одной версии записи.
func (v *Vault) Get(ctx context.Context, req *pb.GetRequest) (*pb.Entry, error) {
	key, err := entryKey(ctx, req.GetId())
	if err != nil {
		return nil, err
	}

	entry, err := v.service.Get(ctx, key.UserID, key.ID)
	if err != nil {
		return nil, middleware.RPCError(err)
	}
	return entryResponse(entry), nil
}

// Create сохраняет новую запись в хранилище текущего пользователя.
func (v *Vault) Create(ctx context.Context, req *pb.CreateRequest) (*pb.Revision, error) {
	header, err := entryKey(ctx, req.GetId())
	if err != nil {
		return nil, err
	}

	header.Header = req.Header
	entry := models.Entry{EntryHeader: header, Body: req.Body}
	if err := checkResponseSize(entry); err != nil {
		return nil, err
	}
	return revisionResponse(v.service.Create(ctx, entry))
}

// Update передаёт ожидаемую версию и обе новые части записи.
func (v *Vault) Update(ctx context.Context, req *pb.UpdateRequest) (*pb.Revision, error) {
	header, err := entryKey(ctx, req.GetId())
	if err != nil {
		return nil, err
	}

	header.Header, header.Version = req.Header, req.ExpectedVersion
	entry := models.Entry{EntryHeader: header, Body: req.Body}
	if err := checkResponseSize(entry); err != nil {
		return nil, err
	}
	return revisionResponse(v.service.Update(ctx, entry))
}

func revisionResponse(version int64, err error) (*pb.Revision, error) {
	if err != nil {
		return nil, middleware.RPCError(err)
	}
	return &pb.Revision{Version: version}, nil
}

// Delete удаляет запись при совпадении версии из запроса с текущей версией.
func (v *Vault) Delete(ctx context.Context, req *pb.DeleteRequest) (*emptypb.Empty, error) {
	key, err := entryKey(ctx, req.GetId())
	if err != nil {
		return nil, err
	}

	if err := v.service.Delete(ctx, key.UserID, key.ID, req.ExpectedVersion); err != nil {
		return nil, middleware.RPCError(err)
	}
	return &emptypb.Empty{}, nil
}
