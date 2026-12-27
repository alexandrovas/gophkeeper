package models

import "errors"

var (
	// ErrInvalidInput означает, что параметры запроса не прошли проверку.
	ErrInvalidInput = errors.New("invalid account data")
	// ErrLoginTaken означает, что логин уже занят.
	ErrLoginTaken = errors.New("login already taken")
	// ErrCredentials не раскрывает, существует ли учётная запись.
	ErrCredentials = errors.New("invalid login or password")
	// ErrSession объединяет отсутствующие, отозванные и истёкшие сессии.
	ErrSession = errors.New("invalid or expired session")
)

// LoginResult содержит данные новой сессии. UserID и TokenHash остаются на сервере.
// Открытый токен нельзя записывать в журнал или базу данных.
type LoginResult struct {
	Session
	Token    string
	VaultKey VaultKey
}
