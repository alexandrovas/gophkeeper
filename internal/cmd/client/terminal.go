package client

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

type terminal struct {
	in      *bufio.Reader
	out     io.Writer
	prompts io.Writer
	fd      int
}

func newTerminal(in io.Reader, out, prompts io.Writer) *terminal {
	t := &terminal{in: bufio.NewReader(in), out: out, prompts: prompts, fd: -1}
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		t.fd = int(f.Fd())
	}
	return t
}

func (t *terminal) print(format string, args ...any) error {
	_, err := fmt.Fprintf(t.out, format, args...)
	return err
}

type inputMode int

const (
	visible inputMode = iota
	hidden
)

func (t *terminal) read(prompt string, mode inputMode) ([]byte, error) {
	if _, err := fmt.Fprint(t.prompts, prompt); err != nil {
		return nil, err
	}
	if mode == hidden && t.fd >= 0 {
		data, err := term.ReadPassword(t.fd)
		_, newlineErr := fmt.Fprintln(t.prompts)
		return data, errors.Join(err, newlineErr)
	}
	line, err := t.in.ReadBytes('\n')
	if errors.Is(err, io.EOF) && len(line) > 0 {
		err = nil
	}
	return bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r")), err
}

func (t *terminal) password(label string) ([]byte, error) {
	value, err := t.read(label+": ", hidden)
	if err != nil {
		clear(value)
		return nil, err
	}
	if len(value) == 0 {
		return nil, errors.New("password cannot be empty")
	}
	return value, nil
}

func (t *terminal) newPassword(label string) ([]byte, error) {
	value, err := t.password(label)
	if err != nil {
		return nil, err
	}
	repeat, err := t.read("Confirm "+strings.ToLower(label)+": ", hidden)
	defer clear(repeat)
	if err != nil {
		clear(value)
		return nil, err
	}
	if !bytes.Equal(value, repeat) {
		clear(value)
		return nil, errors.New("passwords do not match")
	}
	return value, nil
}

func (t *terminal) confirm(prompt string) (bool, error) {
	answer, err := t.read(prompt+" [y/N] ", visible)
	return strings.EqualFold(string(answer), "y") || strings.EqualFold(string(answer), "yes"), err
}
