// Пакет models описывает данные сервера независимо от gRPC и PostgreSQL.
package models

import (
	"time"

	"github.com/google/uuid"
)

// User хранит данные для проверки пароля учётной записи и выдачи ключа клиенту.
type User struct {
	ID           uuid.UUID
	Login        string
	PasswordHash string // Хеш Argon2id вместе с солью и параметрами.
	VaultKey     VaultKey
	CreatedAt    time.Time
}

// VaultKey содержит зашифрованный ключ хранилища и параметры Argon2id клиента.
type VaultKey struct {
	WrappedKey  []byte
	Salt        []byte
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
}

// Session связывает хеш токена SHA-256 с владельцем и сроком действия сессии.
type Session struct {
	TokenHash [32]byte
	UserID    uuid.UUID
	Login     string
	ExpiresAt time.Time
}

// EntryHeader содержит поля для вывода списка записей без загрузки их содержимого.
type EntryHeader struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	Version   int64
	Header    []byte // Зашифрованные название и тип записи.
	UpdatedAt time.Time
}

// Entry объединяет заголовок и зашифрованное тело записи с метаданными.
type Entry struct {
	EntryHeader
	Body []byte
}
