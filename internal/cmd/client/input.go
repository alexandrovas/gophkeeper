package client

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/alexandrovas/gophkeeper/internal/client"
	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

type inputFiles struct {
	file     string
	metadata string
}

func (f *inputFiles) flags(cmd *cobra.Command) {
	cmd.Flags().StringVarP(&f.file, "file", "f", "", "input file for binary or text entries")
	cmd.Flags().StringVar(&f.metadata, "metadata-file", "", "read metadata from a UTF-8 file")
}

func (c command) save(ctx context.Context, vault *client.Vault, entry client.Entry, files inputFiles) error {
	if err := c.fill(entry, files); err != nil {
		return err
	}
	if err := vault.Save(ctx, entry); err != nil {
		return err
	}
	return c.println("Saved " + entry.ID.String())
}

func (t *terminal) field(label, previous string, mode inputMode) (string, error) {
	data, err := t.read(label+": ", mode)
	defer clear(data)
	if err != nil {
		return "", err
	}
	if len(data) == 0 {
		return previous, nil
	}
	return string(data), nil
}

func (t *terminal) text(label, previous, path string) (string, error) {
	if path == "" {
		return t.field(label, previous, hidden)
	}
	data, err := readFile(path)
	if err != nil {
		return "", err
	}
	defer clear(data)
	if !utf8.Valid(data) {
		return "", fmt.Errorf("%s must be valid UTF-8", label)
	}
	return string(data), nil
}

func (t *terminal) fill(entry client.Entry, files inputFiles) error {
	kind := entry.Header.Type
	isBinary := kind == pb.EntryType_ENTRY_TYPE_BINARY
	if files.file != "" && !isBinary && kind != pb.EntryType_ENTRY_TYPE_TEXT {
		return errors.New("--file requires a binary or text entry")
	}
	if isBinary && files.file == "" && entry.Content.GetBinary() == nil {
		return errors.New("binary entry requires --file <path>")
	}

	if entry.Version > 0 {
		_, err := fmt.Fprintf(t.prompts, "Editing %q. Press Enter to keep a field.\n", entry.Header.Title)
		if err != nil {
			return err
		}
	}

	title, err := t.field("Title", entry.Header.Title, visible)
	if err != nil {
		return err
	}
	if strings.TrimSpace(title) == "" {
		return errors.New("title cannot be empty")
	}
	entry.Header.Title = title

	if err := t.fillContent(kind, entry.Content, files.file); err != nil {
		return err
	}

	metadata, err := t.text("Metadata", entry.Content.Metadata, files.metadata)
	if err != nil {
		return err
	}
	entry.Content.Metadata = metadata
	return nil
}

func (t *terminal) fillContent(kind pb.EntryType, content *pb.Content, path string) error {
	switch kind {
	case pb.EntryType_ENTRY_TYPE_LOGIN:
		credentials, err := t.credentials(content.GetLogin())
		if err != nil {
			return err
		}
		content.Data = &pb.Content_Login{Login: credentials}

	case pb.EntryType_ENTRY_TYPE_TEXT:
		text, err := t.text("Text", content.GetText(), path)
		if err != nil {
			return err
		}
		content.Data = &pb.Content_Text{Text: text}

	case pb.EntryType_ENTRY_TYPE_BINARY:
		if path == "" {
			return nil
		}
		file, err := readBinary(path)
		if err != nil {
			return err
		}
		content.Data = &pb.Content_Binary{Binary: file}

	case pb.EntryType_ENTRY_TYPE_CARD:
		card, err := t.card(content.GetCard())
		if err != nil {
			return err
		}
		content.Data = &pb.Content_Card{Card: card}

	default:
		return errors.New("unsupported entry type")
	}
	return nil
}

func readBinary(path string) (*pb.BinaryFile, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, err
	}
	return &pb.BinaryFile{Name: filepath.Base(path), Data: data}, nil
}

func (t *terminal) credentials(old *pb.Credentials) (*pb.Credentials, error) {
	login, err := t.field("Login", old.GetLogin(), visible)
	if err != nil {
		return nil, err
	}
	secret, err := t.field("Password", old.GetPassword(), hidden)
	if err != nil {
		return nil, err
	}
	if login == "" || secret == "" {
		return nil, errors.New("login and password are required")
	}

	return &pb.Credentials{
		Login:    login,
		Password: secret,
	}, nil
}

func (t *terminal) card(old *pb.Card) (*pb.Card, error) {
	number, err := t.field("Card number", old.GetNumber(), hidden)
	if err != nil {
		return nil, err
	}
	number = strings.NewReplacer(" ", "", "-", "").Replace(number)
	if len(number) < 12 || len(number) > 19 || strings.Trim(number, "0123456789") != "" {
		return nil, errors.New("card number must contain 12 to 19 digits")
	}

	holder, err := t.field("Cardholder", old.GetHolder(), visible)
	if err != nil {
		return nil, err
	}

	previous := fmt.Sprintf("%02d/%04d", old.GetExpiryMonth(), old.GetExpiryYear())
	date, err := t.field("Expiration (MM/YYYY)", previous, visible)
	if err != nil {
		return nil, err
	}

	const invalidDate = "invalid expiration date; use MM/YYYY"
	monthText, yearText, _ := strings.Cut(date, "/")
	month, err := strconv.ParseUint(monthText, 10, 32)
	if err != nil || len(monthText) != 2 || month < 1 || month > 12 {
		return nil, errors.New(invalidDate)
	}
	year, err := strconv.ParseUint(yearText, 10, 32)
	if err != nil || len(yearText) != 4 || year < 1000 {
		return nil, errors.New(invalidDate)
	}

	return &pb.Card{
		Number:      number,
		Holder:      holder,
		ExpiryMonth: uint32(month),
		ExpiryYear:  uint32(year),
	}, nil
}
