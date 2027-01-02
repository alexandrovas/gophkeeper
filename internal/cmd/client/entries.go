package client

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/alexandrovas/gophkeeper/internal/client"
	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

var entryTypes = map[string]pb.EntryType{
	"login":  pb.EntryType_ENTRY_TYPE_LOGIN,
	"text":   pb.EntryType_ENTRY_TYPE_TEXT,
	"binary": pb.EntryType_ENTRY_TYPE_BINARY,
	"card":   pb.EntryType_ENTRY_TYPE_CARD,
}

func entryCommandAdd() *cobra.Command {
	var input inputFiles
	cmd := &cobra.Command{
		Use:       "add <login|text|binary|card>",
		Short:     "Create an encrypted entry",
		ValidArgs: slices.Sorted(maps.Keys(entryTypes)),
		Args:      cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
		RunE: run(func(ctx context.Context, c command, args []string) error {
			vault, err := c.unlock()
			if err != nil {
				return err
			}

			entry := client.Entry{
				ID:      uuid.New(),
				Header:  &pb.Header{Type: entryTypes[args[0]]},
				Content: &pb.Content{},
			}
			return c.save(ctx, vault, entry, input)
		}),
	}
	input.flags(cmd)
	return cmd
}

func entryCommandEdit() *cobra.Command {
	var input inputFiles
	cmd := &cobra.Command{
		Use:   "edit <id>",
		Short: "Edit an entry and check its version",
		Args:  cobra.ExactArgs(1),
		RunE: run(func(ctx context.Context, c command, args []string) error {
			vault, entry, err := c.loadEntry(ctx, args[0])
			if err != nil {
				return err
			}
			return c.save(ctx, vault, entry, input)
		}),
	}
	input.flags(cmd)
	return cmd
}

func entryCommandGet() *cobra.Command {
	var output string
	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "Display an entry or export a binary file",
		Args:  cobra.ExactArgs(1),
		RunE: run(func(ctx context.Context, c command, args []string) error {
			_, entry, err := c.loadEntry(ctx, args[0])
			if err != nil {
				return err
			}
			return c.display(entry, output)
		}),
	}
	cmd.Flags().StringVarP(&output, "out", "o", "", "destination for a binary file")
	return cmd
}

func entryCommandList() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all entry headers",
		Args:  cobra.NoArgs,
		RunE:  run(list),
	}
}

func entryCommandDelete() *cobra.Command {
	return &cobra.Command{
		Use:   "delete <id>",
		Short: "Delete an entry after confirmation",
		Args:  cobra.ExactArgs(1),
		RunE:  run(removeEntry),
	}
}

func entryCommands() []*cobra.Command {
	return []*cobra.Command{
		entryCommandAdd(),
		entryCommandEdit(),
		entryCommandGet(),
		entryCommandList(),
		entryCommandDelete(),
	}
}

func (c command) unlock() (*client.Vault, error) {
	return c.api.Unlock(func() ([]byte, error) {
		return c.password("Master password")
	})
}

func (c command) loadEntry(ctx context.Context, rawID string) (*client.Vault, client.Entry, error) {
	id, err := uuid.Parse(rawID)
	if err != nil || id == uuid.Nil {
		return nil, client.Entry{}, errors.New("invalid entry ID")
	}

	vault, err := c.unlock()
	if err != nil {
		return nil, client.Entry{}, err
	}

	entry, err := vault.Get(ctx, id)
	return vault, entry, err
}

func list(ctx context.Context, c command, _ []string) error {
	vault, err := c.unlock()
	if err != nil {
		return err
	}

	const row = "%-36s  %-6s  %s\n"
	out := bufio.NewWriter(c.out)
	if _, err := fmt.Fprintf(out, row, "ID", "TYPE", "TITLE"); err != nil {
		return err
	}

	err = vault.List(ctx, func(entry client.Entry) error {
		for name, kind := range entryTypes {
			if kind == entry.Header.Type {
				_, err := fmt.Fprintf(out, row, entry.ID, name, strconv.Quote(entry.Header.Title))
				return err
			}
		}
		return errors.New("unsupported entry type")
	})
	if err != nil {
		return err
	}
	return out.Flush()
}

func removeEntry(ctx context.Context, c command, args []string) error {
	vault, entry, err := c.loadEntry(ctx, args[0])
	if err != nil {
		return err
	}

	ok, err := c.confirm(fmt.Sprintf("Delete %q?", entry.Header.Title))
	if err != nil || !ok {
		return err
	}

	if err := vault.Delete(ctx, entry); err != nil {
		return err
	}
	return c.println("Deleted " + entry.ID.String())
}

// Не передаём управляющие последовательности из содержимого записи терминалу.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return '�'
		}
		return r
	}, s)
}

func (t *terminal) display(entry client.Entry, output string) error {
	if output != "" && entry.Content.GetBinary() == nil {
		return errors.New("--out is only supported for binary entries")
	}

	var fields string
	switch data := entry.Content.Data.(type) {
	case *pb.Content_Login:
		fields = fmt.Sprintf("Login: %s\nPassword: %s", data.Login.Login, data.Login.Password)
	case *pb.Content_Text:
		fields = data.Text
	case *pb.Content_Card:
		card := data.Card
		fields = fmt.Sprintf("Number: %s\nHolder: %s\nExpires: %02d/%04d",
			card.Number, card.Holder, card.ExpiryMonth, card.ExpiryYear)
	case *pb.Content_Binary:
		if output == "" {
			return errors.New("binary entry requires --out <path>")
		}
		if err := t.export(output, data.Binary.Data); err != nil {
			return err
		}
		fields = fmt.Sprintf("Saved %q to %q", data.Binary.Name, output)
	default:
		return errors.New("unsupported entry type")
	}
	return t.println(fmt.Sprintf("Title: %s\n%s\nMetadata: %s",
		printable(entry.Header.Title),
		printable(fields),
		printable(entry.Content.Metadata),
	))
}
