// Пакет repository реализует хранение данных GophKeeper в PostgreSQL.
package repository

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/alexandrovas/gophkeeper/internal/models"
)

// Postgres выполняет запросы через общий пул соединений приложения.
type Postgres struct {
	pool *pgxpool.Pool
}

// OpenPostgres подключается к базе и проверяет состояние миграций перед запуском сервера.
// После завершения работы вызывающий код должен вызвать Close.
func OpenPostgres(ctx context.Context, dsn string) (*Postgres, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		// Ошибка разбора строки подключения может содержать пароль.
		return nil, errors.New("invalid PostgreSQL configuration")
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, errors.New("cannot connect to PostgreSQL")
	}
	// Проверяем и состояние golang-migrate, и наличие таблиц в текущей схеме.
	const query = `
	SELECT
		NOT dirty
		AND to_regclass('users') IS NOT NULL
		AND to_regclass('sessions') IS NOT NULL
		AND to_regclass('entries') IS NOT NULL
	FROM
		schema_migrations`
	var ok bool
	if err := pool.QueryRow(ctx, query).Scan(&ok); err != nil || !ok {
		pool.Close()
		return nil, errors.New("PostgreSQL schema is not ready; check migrations")
	}
	return &Postgres{pool: pool}, nil
}

// Close освобождает соединения с PostgreSQL после остановки обработчиков.
func (p *Postgres) Close() {
	p.pool.Close()
}

// Register атомарно сохраняет пользователя и первую сессию одним SQL-запросом.
func (p *Postgres) Register(ctx context.Context, user models.User, session models.Session) error {
	// При занятом логине RETURNING не выдаёт строку, поэтому INSERT в sessions
	// тоже вставляет ноль строк. Ошибка вставки сессии откатывает весь запрос.
	const query = `
	WITH account AS (
		INSERT INTO
			users (
				id, login, password_hash, wrapped_key, kdf_salt,
				kdf_memory_kib, kdf_iterations, kdf_parallelism
			)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (login) DO NOTHING
		RETURNING id
	)
	INSERT INTO
		sessions (user_id, token_hash, expires_at)
	SELECT
		id, $9, $10
	FROM
		account`

	key := user.VaultKey
	tag, err := p.pool.Exec(ctx, query,
		user.ID, user.Login, user.PasswordHash, key.WrappedKey, key.Salt,
		key.MemoryKiB, key.Iterations, key.Parallelism,
		session.TokenHash[:], session.ExpiresAt,
	)
	if err == nil && tag.RowsAffected() == 0 {
		return models.ErrLoginTaken
	}
	return err
}

// UserByLogin возвращает учётную запись или ErrCredentials для неизвестного логина.
func (p *Postgres) UserByLogin(ctx context.Context, login string) (models.User, error) {
	const query = `
	SELECT
		id, login, password_hash, wrapped_key, kdf_salt,
		kdf_memory_kib, kdf_iterations, kdf_parallelism, created_at
	FROM
		users
	WHERE
		login = $1`

	var user models.User
	key := &user.VaultKey
	err := p.pool.QueryRow(ctx, query, login).Scan(
		&user.ID, &user.Login, &user.PasswordHash, &key.WrappedKey, &key.Salt,
		&key.MemoryKiB, &key.Iterations, &key.Parallelism, &user.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return models.User{}, models.ErrCredentials
	}
	return user, err
}

// CreateSession добавляет сессию, сохраняя доступ с других устройств.
func (p *Postgres) CreateSession(ctx context.Context, session models.Session) error {
	const query = `
	INSERT INTO
		sessions (token_hash, user_id, expires_at)
	VALUES ($1,$2,$3)`

	_, err := p.pool.Exec(ctx, query, session.TokenHash[:], session.UserID, session.ExpiresAt)
	return err
}

// Session ищет сессию по хешу токена. Срок действия проверяет сервис.
func (p *Postgres) Session(ctx context.Context, hash [32]byte) (models.Session, error) {
	const query = `
	SELECT
		s.user_id, u.login, s.expires_at
	FROM
		sessions s
	JOIN users u ON u.id = s.user_id
	WHERE
		s.token_hash = $1`

	session := models.Session{TokenHash: hash}
	err := p.pool.QueryRow(ctx, query, hash[:]).Scan(&session.UserID, &session.Login, &session.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return models.Session{}, models.ErrSession
	}
	return session, err
}

// DeleteSession отзывает только сессию с указанным хешем токена.
func (p *Postgres) DeleteSession(ctx context.Context, hash [32]byte) error {
	const query = `
	DELETE FROM
		sessions
	WHERE
		token_hash = $1`

	_, err := p.pool.Exec(ctx, query, hash[:])
	return err
}
