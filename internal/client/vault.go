package client

import (
	"context"
	"errors"
	"fmt"
	"math"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/alexandrovas/gophkeeper/internal/crypto"
	"github.com/alexandrovas/gophkeeper/internal/models"
	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

// Vault хранит ключ и токен только в памяти на время одной команды.
type Vault struct {
	api   pb.VaultServiceClient
	key   *crypto.Vault
	token string
}

// Entry содержит расшифрованные поля записи. Для результатов List поле Content пусто.
type Entry struct {
	ID      uuid.UUID
	Version int64
	Header  *pb.Header
	Content *pb.Content
}

// Unlock запрашивает мастер-пароль после загрузки профиля и очищает его буфер после использования.
func (c *Client) Unlock(prompt func() ([]byte, error)) (*Vault, error) {
	active, token, err := c.session()
	if err != nil {
		return nil, err
	}

	password, err := prompt()
	if err != nil {
		return nil, err
	}
	defer clear(password)

	key, err := crypto.OpenVault(password, active.Key)
	if err != nil {
		return nil, fmt.Errorf("unlock vault: %w", err)
	}
	return &Vault{api: c.entries, key: key, token: token}, nil
}

func (v *Vault) encrypt(id uuid.UUID, version int64, part crypto.Part, msg proto.Message) ([]byte, error) {
	data, err := proto.Marshal(msg)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	return v.key.Encrypt(id, version, part, data)
}

func (v *Vault) decrypt(id uuid.UUID, version int64, part crypto.Part, block []byte, msg proto.Message) error {
	data, err := v.key.Decrypt(id, version, part, block)
	if err != nil {
		return err
	}
	defer clear(data)
	return proto.Unmarshal(data, msg)
}

func (v *Vault) readHeader(header *pb.EntryHeader) (Entry, error) {
	id, err := uuid.Parse(header.GetId())
	if err != nil {
		return Entry{}, errors.New("invalid entry ID in response")
	}

	entry := Entry{
		ID:      id,
		Version: header.Version,
		Header:  &pb.Header{},
	}
	if err := v.decrypt(id, entry.Version, crypto.Header, header.Header, entry.Header); err != nil {
		return Entry{}, err
	}
	return entry, nil
}

// List читает страницы по очереди и передаёт расшифрованные заголовки в visit.
func (v *Vault) List(ctx context.Context, visit func(Entry) error) error {
	ctx = authorized(ctx, v.token)
	req := &pb.ListRequest{PageSize: models.MaxPageSize}
	for {
		page, err := v.api.List(ctx, req)
		if err != nil {
			return err
		}

		for _, header := range page.Entries {
			entry, err := v.readHeader(header)
			if err != nil {
				return err
			}
			if err := visit(entry); err != nil {
				return err
			}
		}

		if page.NextCursor == "" {
			return nil
		}
		// Сервер возвращает UUID в канонической записи и сортирует их по возрастанию.
		// Если курсор не продвинулся, следующая страница может повторить предыдущую.
		if page.NextCursor <= req.Cursor {
			return errors.New("invalid pagination cursor")
		}
		req.Cursor = page.NextCursor
	}
}

// Get проверяет UUID и подлинность обеих частей перед возвратом записи.
func (v *Vault) Get(ctx context.Context, id uuid.UUID) (Entry, error) {
	result, err := v.api.Get(authorized(ctx, v.token), &pb.GetRequest{Id: id.String()})
	if err != nil {
		return Entry{}, err
	}
	// Для расшифровки берём UUID из ответа. Без сравнения с запросом проверку
	// подлинности прошла бы и другая целая запись из того же хранилища.
	if result.GetHeader().GetId() != id.String() {
		return Entry{}, errors.New("unexpected entry ID in response")
	}

	entry, err := v.readHeader(result.Header)
	if err != nil {
		return Entry{}, err
	}

	entry.Content = &pb.Content{}
	if err := v.decrypt(id, entry.Version, crypto.Body, result.Body, entry.Content); err != nil {
		return Entry{}, err
	}
	if !matchingType(entry.Header.Type, entry.Content) {
		return Entry{}, errors.New("entry type does not match content")
	}
	return entry, nil
}

func matchingType(kind pb.EntryType, content *pb.Content) bool {
	switch content.GetData().(type) {
	case *pb.Content_Login:
		return kind == pb.EntryType_ENTRY_TYPE_LOGIN && content.GetLogin() != nil
	case *pb.Content_Text:
		return kind == pb.EntryType_ENTRY_TYPE_TEXT
	case *pb.Content_Binary:
		return kind == pb.EntryType_ENTRY_TYPE_BINARY && content.GetBinary() != nil
	case *pb.Content_Card:
		return kind == pb.EntryType_ENTRY_TYPE_CARD && content.GetCard() != nil
	default:
		return false
	}
}

// Save создаёт запись с заранее выбранным UUID при нулевой версии или обновляет
// прочитанную версию. Обе части всегда шифруются заново для следующей версии.
func (v *Vault) Save(ctx context.Context, entry Entry) error {
	if entry.Version < 0 || entry.Version == math.MaxInt64 {
		return models.ErrInvalidEntry
	}
	if entry.Header.GetTitle() == "" || !matchingType(entry.Header.GetType(), entry.Content) {
		return models.ErrInvalidEntry
	}

	// В AAD обеих частей входит будущая версия, даже если изменилось одно поле.
	// В ExpectedVersion отправляем прежнюю версию: по ней сервер проверяет конфликт.
	nextVersion := entry.Version + 1
	header, err := v.encrypt(entry.ID, nextVersion, crypto.Header, entry.Header)
	if err != nil {
		return err
	}
	if len(header) > models.MaxHeaderSize {
		return models.ErrEntryTooLarge
	}

	body, err := v.encrypt(entry.ID, nextVersion, crypto.Body, entry.Content)
	if err != nil {
		return err
	}

	ctx = authorized(ctx, v.token)
	if entry.Version == 0 {
		_, err = v.api.Create(ctx, &pb.CreateRequest{
			Id:     entry.ID.String(),
			Header: header,
			Body:   body,
		})
	} else {
		_, err = v.api.Update(ctx, &pb.UpdateRequest{
			Id:              entry.ID.String(),
			ExpectedVersion: entry.Version,
			Header:          header,
			Body:            body,
		})
	}
	return writeError(entry.ID, err)
}

// Delete удаляет ровно ту версию, которую клиент показал пользователю.
func (v *Vault) Delete(ctx context.Context, entry Entry) error {
	_, err := v.api.Delete(authorized(ctx, v.token), &pb.DeleteRequest{
		Id:              entry.ID.String(),
		ExpectedVersion: entry.Version,
	})
	return writeError(entry.ID, err)
}

func writeError(id uuid.UUID, err error) error {
	switch status.Code(err) {
	case codes.Aborted:
		return fmt.Errorf("entry %s changed; reload it before retrying: %w", id, err)
	case codes.Unavailable, codes.DeadlineExceeded, codes.Canceled:
		// Сервер мог сохранить изменения до обрыва связи. Возвращаем UUID даже
		// для Create, чтобы пользователь мог проверить результат перед повтором.
		return fmt.Errorf("write outcome unknown; check entry %s before retrying: %w", id, err)
	default:
		return err
	}
}
