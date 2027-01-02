// Пакет client обрабатывает команды консольного клиента GophKeeper.
package client

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/alexandrovas/gophkeeper/internal/client"
	"github.com/alexandrovas/gophkeeper/internal/client/grpc"
	"github.com/alexandrovas/gophkeeper/internal/client/keyring"
	"github.com/alexandrovas/gophkeeper/internal/cmd/helper"
	"github.com/alexandrovas/gophkeeper/internal/config"
)

var _ client.TokenStorage = (*keyring.Storage)(nil)

// Run принимает аргументы без имени программы и возвращает код завершения клиента.
func Run(args []string, stdout, stderr io.Writer) int {
	return RunWithInput(args, os.Stdin, stdout, stderr)
}

// RunWithInput запускает команды с заданными потоками ввода и вывода.
func RunWithInput(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	root := helper.NewRoot("gophkeeper", "GophKeeper password manager")
	root.SetIn(stdin)
	config.ClientFlags(root.PersistentFlags())
	root.AddCommand(accountCommands()...)
	root.AddCommand(entryCommands()...)
	root.AddCommand(&cobra.Command{
		Use:   "config",
		Short: "Validate and show client connection settings",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.LoadClient(cmd.Flags())
			if err != nil {
				return err
			}
			ca := cfg.TLSCA
			if ca == "" {
				ca = "system trust store"
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Address: %s\nTLS CA: %s\ngRPC timeout: %s\n", cfg.Address, ca, cfg.GRPCTimeout)
			return helper.RuntimeError(err)
		},
	})
	return helper.Execute(root, args, stdout, stderr)
}

type command struct {
	*terminal
	api *client.Client
}

func run(fn func(context.Context, command, []string) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		cfg, err := config.LoadClient(cmd.Flags())
		if err != nil {
			return err
		}
		dir, err := os.UserConfigDir()
		if err != nil {
			return helper.RuntimeError(err)
		}
		conn, err := transport.New(cfg)
		if err != nil {
			return helper.RuntimeError(err)
		}
		defer func() { _ = conn.Close() }()
		api := client.New(conn, cfg.Address, filepath.Join(dir, "gophkeeper"), keyring.New(cfg.Address))
		term := newTerminal(cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr())
		return helper.RuntimeError(fn(cmd.Context(), command{term, api}, args))
	}
}
