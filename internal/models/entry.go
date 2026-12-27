package models

import "errors"

const (
	// MaxMessageSize ограничивает размер сериализованного сообщения gRPC в байтах.
	MaxMessageSize = 12 << 20
	// MaxHeaderSize ограничивает размер зашифрованного заголовка в байтах.
	MaxHeaderSize = 4 << 10
	// MaxPageSize задаёт максимальное число заголовков в ответе List.
	MaxPageSize = 100
)

var (
	// ErrInvalidEntry означает некорректные параметры операции с записью.
	ErrInvalidEntry = errors.New("invalid entry parameters")
	// ErrEntryTooLarge означает превышение лимита заголовка или всей записи.
	ErrEntryTooLarge = errors.New("entry exceeds size limit")
	// ErrEntryExists означает повторное создание записи с тем же UUID у владельца.
	ErrEntryExists = errors.New("entry already exists")
	// ErrEntryNotFound не раскрывает наличие записи у другого пользователя.
	ErrEntryNotFound = errors.New("entry not found")
	// ErrVersionConflict означает, что другой клиент уже изменил запись.
	ErrVersionConflict = errors.New("entry version conflict")
)
