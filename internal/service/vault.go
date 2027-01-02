package service

import (
	"context"
	"math"

	"github.com/google/uuid"

	"github.com/alexandrovas/gophkeeper/internal/crypto"
	"github.com/alexandrovas/gophkeeper/internal/models"
)

// EntryStore ограничивает каждую операцию записями одного владельца.
// Обновление и удаление проверяют версию атомарно с изменением данных.
type EntryStore interface {
	CreateEntry(context.Context, models.Entry) error
	GetEntry(ctx context.Context, owner, id uuid.UUID) (models.Entry, error)
	ListHeaders(ctx context.Context, owner, after uuid.UUID, limit int) ([]models.EntryHeader, error)
	UpdateEntry(context.Context, models.Entry) (int64, error)
	DeleteEntry(ctx context.Context, owner, id uuid.UUID, version int64) error
}

// Vault управляет зашифрованными записями без доступа к ключам клиента.
type Vault struct {
	store EntryStore
}

// NewVault создаёт сервис записей с указанным хранилищем.
func NewVault(store EntryStore) *Vault {
	return &Vault{store: store}
}

// List возвращает страницу заголовков и UUID последнего элемента для продолжения.
// Нулевой курсор в ответе означает, что следующей страницы нет.
func (v *Vault) List(ctx context.Context, owner, after uuid.UUID, size uint32) ([]models.EntryHeader, uuid.UUID, error) {
	if owner == uuid.Nil || size > models.MaxPageSize {
		return nil, uuid.Nil, models.ErrInvalidEntry
	}
	if size == 0 {
		size = models.MaxPageSize
	}

	// Дополнительная строка позволяет обойтись без отдельного COUNT(*).
	rows, err := v.store.ListHeaders(ctx, owner, after, int(size)+1)
	if err != nil {
		return nil, uuid.Nil, err
	}
	if len(rows) > int(size) {
		// В запросе следующей страницы условие строгое: id > cursor.
		// Курсором служит последняя выданная строка, иначе пропустим дополнительную.
		return rows[:size], rows[size-1].ID, nil
	}
	return rows, uuid.Nil, nil
}

// Get возвращает обе части записи из хранилища владельца.
func (v *Vault) Get(ctx context.Context, owner, id uuid.UUID) (models.Entry, error) {
	if owner == uuid.Nil || id == uuid.Nil {
		return models.Entry{}, models.ErrInvalidEntry
	}
	return v.store.GetEntry(ctx, owner, id)
}

// Create сохраняет новую запись с версией 1. UUID заранее генерирует клиент.
func (v *Vault) Create(ctx context.Context, entry models.Entry) (int64, error) {
	if err := validateEntry(entry); err != nil {
		return 0, err
	}

	entry.Version = 1
	if err := v.store.CreateEntry(ctx, entry); err != nil {
		return 0, err
	}
	return entry.Version, nil
}

// Update заменяет части записи, зашифрованные для версии entry.Version + 1.
// Поле entry.Version содержит версию, которую клиент прочитал до редактирования.
func (v *Vault) Update(ctx context.Context, entry models.Entry) (int64, error) {
	if entry.Version < 1 || entry.Version == math.MaxInt64 {
		return 0, models.ErrInvalidEntry
	}
	if err := validateEntry(entry); err != nil {
		return 0, err
	}
	return v.store.UpdateEntry(ctx, entry)
}

// Delete удаляет только подтверждённую пользователем версию записи.
func (v *Vault) Delete(ctx context.Context, owner, id uuid.UUID, version int64) error {
	if owner == uuid.Nil || id == uuid.Nil || version < 1 {
		return models.ErrInvalidEntry
	}
	return v.store.DeleteEntry(ctx, owner, id, version)
}

func validateEntry(entry models.Entry) error {
	headerSize := len(entry.Header)
	if headerSize > models.MaxHeaderSize || len(entry.Body) > models.MaxMessageSize-headerSize {
		return models.ErrEntryTooLarge
	}

	if entry.UserID == uuid.Nil || entry.ID == uuid.Nil {
		return models.ErrInvalidEntry
	}
	if !crypto.ValidBlock(entry.Header) || !crypto.ValidBlock(entry.Body) {
		return models.ErrInvalidEntry
	}
	return nil
}
