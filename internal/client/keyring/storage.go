// Пакет keyring хранит токены GophKeeper в системном хранилище учётных данных.
package keyring

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/zalando/go-keyring"
)

// Storage изолирует токены разных серверов в системном хранилище.
type Storage struct {
	service string
}

// New создаёт хранилище для одного адреса сервера, включая порт.
func New(address string) *Storage {
	return &Storage{service: fmt.Sprintf("gophkeeper-%x", sha256.Sum256([]byte(address)))}
}

// Save сохраняет токен для указанного логина.
func (s *Storage) Save(login, token string) error {
	return keyring.Set(s.service, login, token)
}

// Get получает токен без обращения к файловой системе клиента.
func (s *Storage) Get(login string) (string, error) {
	return keyring.Get(s.service, login)
}

// Delete удаляет токен. Повторное удаление безопасно.
func (s *Storage) Delete(login string) error {
	err := keyring.Delete(s.service, login)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return err
}
