package client

import (
	"context"

	"github.com/spf13/cobra"
)

func accountCommands() []*cobra.Command {
	return []*cobra.Command{
		{
			Use:   "register <login>",
			Short: "Create an account and sign in",
			Args:  cobra.ExactArgs(1),
			RunE:  run(register),
		},
		{
			Use:   "login <login>",
			Short: "Sign in on this device",
			Args:  cobra.ExactArgs(1),
			RunE:  run(login),
		},
		{
			Use:   "logout",
			Short: "Revoke the current session",
			Args:  cobra.NoArgs,
			RunE:  run(logout),
		},
	}
}

func register(ctx context.Context, c command, args []string) error {
	password, err := c.newPassword("Account password")
	if err != nil {
		return err
	}
	defer clear(password)
	master, err := c.newPassword("Master password")
	if err != nil {
		return err
	}
	defer clear(master)
	if err := c.api.Register(ctx, args[0], password, master); err != nil {
		return err
	}
	return c.println("Account created. Signed in.")
}

func login(ctx context.Context, c command, args []string) error {
	password, err := c.password("Account password")
	if err != nil {
		return err
	}
	defer clear(password)
	if err := c.api.Login(ctx, args[0], password); err != nil {
		return err
	}
	return c.println("Signed in.")
}

func logout(ctx context.Context, c command, _ []string) error {
	if err := c.api.Logout(ctx); err != nil {
		return err
	}
	return c.println("Signed out.")
}
