package client

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alexandrovas/gophkeeper/internal/client"
	pb "github.com/alexandrovas/gophkeeper/internal/proto"
)

func TestPasswordInput(t *testing.T) {
	for _, input := range []string{"\n", "one\ntwo\n", "one\n"} {
		ui := newTerminal(strings.NewReader(input), io.Discard, io.Discard)
		if _, err := ui.newPassword("Account password"); err == nil {
			t.Fatal("accepted empty or unconfirmed password")
		}
	}
	var prompts bytes.Buffer
	ui := newTerminal(strings.NewReader("  value  \r\n  value  \r\n"), io.Discard, &prompts)
	got, err := ui.newPassword("Master password")
	if err != nil || string(got) != "  value  " || strings.Contains(prompts.String(), "value") {
		t.Fatal("password was changed or echoed")
	}
}

func TestEntryFields(t *testing.T) {
	for _, tc := range []struct {
		kind, input, want string
	}{
		{"login", "alice\npass phrase\n", "Password: pass phrase"},
		{"text", "my note\n", "my note"},
		{"card", "0123 4567 8901 2345\nAlice\n09/2031\n", "0123456789012345"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			var out bytes.Buffer
			e := client.Entry{Header: &pb.Header{Type: entryTypes[tc.kind]}, Content: &pb.Content{}}
			ui := newTerminal(strings.NewReader("Title\n"+tc.input+"private\n"), &out, io.Discard)
			if err := ui.fill(e, inputFiles{}); err != nil {
				t.Fatal(err)
			}
			e.Version = 1
			ui = newTerminal(strings.NewReader("New title\n\n\n\n\n"), &out, io.Discard)
			if err := ui.fill(e, inputFiles{}); err != nil {
				t.Fatal(err)
			}
			if err := ui.display(e, ""); err != nil || !strings.Contains(out.String(), tc.want) || e.Header.Title != "New title" || e.Content.Metadata != "private" {
				t.Fatalf("editing lost fields: %v", err)
			}
		})
	}
}

func TestBinaryFiles(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "input.bin")
	dst := filepath.Join(dir, "output.bin")
	meta := filepath.Join(dir, "metadata.txt")
	payload := []byte{0, 255, 1}
	for name, data := range map[string][]byte{src: payload, meta: []byte("a\nb\n"), dst: []byte("old")} {
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	e := client.Entry{Header: &pb.Header{Type: pb.EntryType_ENTRY_TYPE_BINARY}, Content: &pb.Content{}}
	ui := newTerminal(strings.NewReader("Title\nn\ny\n"), io.Discard, io.Discard)
	if err := ui.fill(e, inputFiles{file: src, metadata: meta}); err != nil {
		t.Fatal(err)
	}
	if e.Content.GetBinary().Name != "input.bin" || e.Content.Metadata != "a\nb\n" {
		t.Fatal("incorrect filename or metadata")
	}
	if err := ui.display(e, ""); err == nil {
		t.Fatal("missing output path accepted")
	}
	if err := ui.display(e, dst); err == nil {
		t.Fatal("overwrite not canceled")
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "old" {
		t.Fatal("existing file modified without confirmation")
	}
	for _, path := range []string{dst, filepath.Join(dir, "new.bin")} {
		if err := ui.display(e, path); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, payload) {
			t.Fatal("binary data differs after export")
		}
	}
	if err := os.Truncate(src, maxFileSize+1); err != nil {
		t.Fatal(err)
	}
	if _, err := readFile(src); err == nil {
		t.Fatal("accepted oversized file")
	}
}
