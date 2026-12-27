package repository

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/alexandrovas/gophkeeper/internal/models"
)

// CreateEntry сохраняет новую запись с начальной версией 1 без замены существующей.
func (p *Postgres) CreateEntry(ctx context.Context, entry models.Entry) error {
	const query = `
	INSERT INTO
		entries (user_id, id, header, body, version)
	VALUES ($1,$2,$3,$4,$5)
	ON CONFLICT (user_id, id) DO NOTHING`

	tag, err := p.pool.Exec(ctx, query, entry.UserID, entry.ID, entry.Header, entry.Body, entry.Version)
	if err == nil && tag.RowsAffected() == 0 {
		return models.ErrEntryExists
	}
	return err
}

// GetEntry загружает обе зашифрованные части записи указанного владельца.
func (p *Postgres) GetEntry(ctx context.Context, owner, id uuid.UUID) (models.Entry, error) {
	const query = `
	SELECT
		version, header, body, updated_at
	FROM
		entries
	WHERE
		user_id = $1 AND id = $2`

	entry := models.Entry{EntryHeader: models.EntryHeader{UserID: owner, ID: id}}
	err := p.pool.QueryRow(ctx, query, owner, id).Scan(
		&entry.Version, &entry.Header, &entry.Body, &entry.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return models.Entry{}, models.ErrEntryNotFound
	}
	return entry, err
}

// ListHeaders выбирает заголовки после указанного UUID в порядке составного ключа.
func (p *Postgres) ListHeaders(ctx context.Context, owner, after uuid.UUID, limit int) ([]models.EntryHeader, error) {
	const query = `
	SELECT
		id, version, header, updated_at
	FROM
		entries
	WHERE
		user_id = $1 AND id > $2
	ORDER BY
		id
	LIMIT $3`

	rows, err := p.pool.Query(ctx, query, owner, after, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (models.EntryHeader, error) {
		header := models.EntryHeader{UserID: owner}
		err := row.Scan(&header.ID, &header.Version, &header.Header, &header.UpdatedAt)
		return header, err
	})
}

// UpdateEntry атомарно заменяет оба блока, если entry.Version совпадает с текущей версией.
func (p *Postgres) UpdateEntry(ctx context.Context, entry models.Entry) (int64, error) {
	const query = `
	UPDATE
		entries
	SET
		header = $1,
		body = $2,
		version = version + 1,
		updated_at = now()
	WHERE
		user_id = $3 AND id = $4 AND version = $5
	RETURNING version`

	var version int64
	err := p.pool.QueryRow(ctx, query,
		entry.Header, entry.Body, entry.UserID, entry.ID, entry.Version,
	).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, p.missedEntry(ctx, entry.UserID, entry.ID)
	}
	return version, err
}

// DeleteEntry удаляет запись только при совпадении владельца, UUID и версии.
func (p *Postgres) DeleteEntry(ctx context.Context, owner, id uuid.UUID, version int64) error {
	const query = `
	DELETE FROM
		entries
	WHERE
		user_id = $1 AND id = $2 AND version = $3`

	tag, err := p.pool.Exec(ctx, query, owner, id, version)
	if err == nil && tag.RowsAffected() == 0 {
		return p.missedEntry(ctx, owner, id)
	}
	return err
}

// missedEntry уточняет причину отказа уже после условного UPDATE или DELETE.
// Между запросами запись могли удалить, поэтому ответ отражает её наличие
// на момент проверки. Чужую запись от отсутствующей не отличаем.
func (p *Postgres) missedEntry(ctx context.Context, owner, id uuid.UUID) error {
	const query = `
	SELECT
		EXISTS (
			SELECT
				1
			FROM
				entries
			WHERE
				user_id = $1 AND id = $2
		)`

	var exists bool
	if err := p.pool.QueryRow(ctx, query, owner, id).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return models.ErrVersionConflict
	}
	return models.ErrEntryNotFound
}
