package helper_test

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/alexandrovas/gophkeeper/internal/cmd/client"
	"github.com/alexandrovas/gophkeeper/internal/cmd/helper"
	"github.com/alexandrovas/gophkeeper/internal/cmd/server"
)

func TestRuntimeErrorPreservesCause(t *testing.T) {
	if !errors.Is(helper.RuntimeError(io.ErrClosedPipe), io.ErrClosedPipe) {
		t.Fatal("runtime error lost the original cause")
	}
}

func TestCommands(t *testing.T) {
	for name, run := range map[string]func([]string, io.Writer, io.Writer) int{
		"gophkeeper":        client.Run,
		"gophkeeper-server": server.Run,
	} {
		t.Run(name, func(t *testing.T) {
			var out, diag bytes.Buffer
			if code := run([]string{"version"}, &out, &diag); code != 0 || diag.Len() != 0 ||
				out.String() != "Version: dev\nBuild date: unknown\n" {
				t.Fatalf("version: exit code %d, stdout %q, stderr %q", code, out.String(), diag.String())
			}
			out.Reset()
			if code := run([]string{"--help"}, &out, &diag); code != 0 || !strings.Contains(out.String(), name+" [command]") || !strings.Contains(out.String(), "--config") {
				t.Fatalf("help: exit code %d, output %q", code, out.String())
			}
			out.Reset()
			if code := run([]string{"--config", "missing.yaml", "--version"}, &out, &diag); code != 0 || out.String() != "Version: dev\nBuild date: unknown\n" {
				t.Fatalf("--version: exit code %d, output %q", code, out.String())
			}
			for _, args := range [][]string{{"unknown"}, {"version", "extra"}} {
				out.Reset()
				diag.Reset()
				if code := run(args, &out, &diag); code != 2 || out.Len() != 0 || diag.Len() == 0 {
					t.Errorf("%v: exit code %d, stdout %q, stderr %q", args, code, out.String(), diag.String())
				}
			}
		})
	}
}
