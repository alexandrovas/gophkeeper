// Команда gophkeeper-server запускает сервер GophKeeper.
package main

import (
	"os"

	"github.com/alexandrovas/gophkeeper/internal/cmd/server"
)

func main() {
	os.Exit(server.Run(os.Args[1:], os.Stdout, os.Stderr))
}
