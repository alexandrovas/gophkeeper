package crypto

import (
	"encoding/binary"
	"errors"

	"github.com/google/uuid"
)

// Part задаёт назначение блока записи при проверке подлинности.
type Part byte

const (
	// Header обозначает название и тип записи.
	Header Part = 1
	// Body обозначает содержимое записи и метаданные.
	Body Part = 2
)

// Encrypt шифрует сериализованный блок для указанной версии записи.
// При создании версия равна 1, при обновлении — ожидаемой версии плюс один.
func (v *Vault) Encrypt(id uuid.UUID, version int64, part Part, data []byte) ([]byte, error) {
	aad, err := entryAAD(id, version, part)
	if err != nil {
		return nil, err
	}
	return v.aead.Seal([]byte{formatVersion}, nil, data, aad), nil
}

// ValidBlock проверяет только формат блока: версию, наличие nonce и тега GCM.
// Проверить подлинность содержимого может только клиент с ключом хранилища.
func ValidBlock(block []byte) bool {
	return len(block) >= blockOverhead && block[0] == formatVersion
}

// Decrypt проверяет, что блок относится к указанной записи, версии и части.
// При несовпадении или повреждении блока возвращает nil и ErrDecrypt.
func (v *Vault) Decrypt(id uuid.UUID, version int64, part Part, block []byte) ([]byte, error) {
	aad, err := entryAAD(id, version, part)
	if err != nil {
		return nil, err
	}
	if !ValidBlock(block) {
		return nil, ErrDecrypt
	}
	data, err := v.aead.Open(nil, nil, block[1:], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return data, nil
}

// entryAAD связывает блок с его местом в записи. Если подставить тело из другой
// версии или поменять его местами с заголовком, проверка тега GCM не пройдёт.
// Порядок полей и байтов должен совпадать на всех клиентах одной версии формата.
func entryAAD(id uuid.UUID, version int64, part Part) ([]byte, error) {
	if id == uuid.Nil || version < 1 || (part != Header && part != Body) {
		return nil, errors.New("invalid entry ID, version, or part")
	}
	aad := []byte{formatVersion, byte(part)}
	aad = append(aad, id[:]...)
	return binary.BigEndian.AppendUint64(aad, uint64(version)), nil
}
