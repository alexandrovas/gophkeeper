// Пакет helper реализует общие команды клиента и сервера.
package helper

import (
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

// При сборке линковщик подставляет значения через -ldflags -X.
var (
	buildVersion = "dev"
	buildDate    = "unknown"
)

// NewRoot создаёт независимое дерево команд с общей справкой и сведениями о сборке.
func NewRoot(name, description string) *cobra.Command {
	root := &cobra.Command{
		Use:           name,
		Short:         description,
		Version:       fmt.Sprintf("Version: %s\nBuild date: %s\n", buildVersion, buildDate),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetVersionTemplate("{{.Version}}")
	root.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Show version and build date",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := io.WriteString(cmd.OutOrStdout(), cmd.Root().Version)
			return RuntimeError(err)
		},
	})
	return root
}

var _ error = runtimeError{}

type runtimeError struct{ error }

func (e runtimeError) Unwrap() error { return e.error }

// RuntimeError отличает ошибку выполнения команды от неверных аргументов или настроек.
func RuntimeError(err error) error {
	if err == nil {
		return nil
	}
	return runtimeError{err}
}

// Execute запускает Cobra и возвращает:
// 0 - при успехе,
// 1 - при ошибке выполнения,
// 2 - при ошибке ввода.
func Execute(root *cobra.Command, args []string, stdout, stderr io.Writer) int {
	// При nil Cobra читает os.Args, даже если вызывающий код не передал аргументы.
	if args == nil {
		args = []string{}
	}
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)
	if err := root.Execute(); err != nil {
		if _, writeErr := fmt.Fprintf(stderr, "Error: %v\n", err); writeErr != nil {
			return 1
		}
		var failure runtimeError
		if errors.As(err, &failure) {
			return 1
		}
		return 2
	}
	return 0
}
