// Пакет crypto защищает ключ хранилища мастер-паролем и шифрует
// сериализованные части записей на клиенте.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"

	"github.com/alexandrovas/gophkeeper/internal/models"
)

const (
	formatVersion = 1
	// Версия формата, случайный nonce и тег AES-GCM.
	blockOverhead = 1 + 12 + 16
	keySize       = 32
	saltSize      = 16
	memoryKiB     = 64 * 1024
	iterations    = 3
	parallelism   = 4
	keyAAD        = "gophkeeper/v1/vault-key"
)

// ErrDecrypt означает, что пароль неверен или блок не прошёл проверку подлинности.
var ErrDecrypt = errors.New("failed to decrypt data")

// Vault шифрует и расшифровывает записи одного хранилища.
// Для создания экземпляра используйте NewVault или OpenVault.
type Vault struct {
	aead cipher.AEAD
}

// NewVault генерирует ключ хранилища и возвращает его зашифрованную копию
// для регистрации. За очистку буфера мастер-пароля отвечает вызывающий код.
func NewVault(password []byte) (*Vault, models.VaultKey, error) {
	params := models.VaultKey{
		Salt:        make([]byte, saltSize),
		MemoryKiB:   memoryKiB,
		Iterations:  iterations,
		Parallelism: parallelism,
	}
	rand.Read(params.Salt)
	wrapper, err := deriveWrapper(password, params)
	if err != nil {
		return nil, models.VaultKey{}, err
	}
	// Ключ из мастер-пароля защищает только случайный ключ хранилища.
	// Поэтому при смене мастер-пароля достаточно заново зашифровать один ключ.
	key := make([]byte, keySize)
	defer clear(key)
	rand.Read(key)
	aead, err := newAEAD(key)
	if err != nil {
		return nil, models.VaultKey{}, err
	}
	params.WrappedKey = wrapper.Seal([]byte{formatVersion}, nil, key, []byte(keyAAD))
	return &Vault{aead: aead}, params, nil
}

// ValidateVaultKey проверяет формат блока и параметры Argon2id без мастер-пароля.
func ValidateVaultKey(params models.VaultKey) error {
	if len(params.WrappedKey) != keySize+blockOverhead || !ValidBlock(params.WrappedKey) {
		return errors.New("invalid wrapped vault key format")
	}
	if len(params.Salt) != saltSize || params.MemoryKiB != memoryKiB ||
		params.Iterations != iterations || params.Parallelism != parallelism {
		return errors.New("unsupported Argon2id parameters")
	}
	return nil
}

// OpenVault расшифровывает сохранённый ключ на любом устройстве с тем же мастер-паролем.
func OpenVault(password []byte, params models.VaultKey) (*Vault, error) {
	// Параметры пришли с сервера или из файла профиля. Проверяем их до запуска
	// Argon2id, чтобы подменённый профиль не мог задать произвольный расход памяти.
	if err := ValidateVaultKey(params); err != nil {
		return nil, err
	}
	wrapper, err := deriveWrapper(password, params)
	if err != nil {
		return nil, err
	}
	key, err := wrapper.Open(nil, nil, params.WrappedKey[1:], []byte(keyAAD))
	if err != nil {
		return nil, ErrDecrypt
	}
	defer clear(key)
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	return &Vault{aead: aead}, nil
}

func deriveWrapper(password []byte, params models.VaultKey) (cipher.AEAD, error) {
	if len(password) == 0 {
		return nil, errors.New("master password is required")
	}
	key := argon2.IDKey(password, params.Salt, params.Iterations, params.MemoryKiB, params.Parallelism, keySize)
	defer clear(key)
	return newAEAD(key)
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize AES: %w", err)
	}
	// Seal сам добавляет nonce перед шифротекстом, а Open извлекает его оттуда.
	// Поэтому обоим методам передаём nil вместо отдельного nonce.
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("configure GCM: %w", err)
	}
	return aead, nil
}
