// Команда gophkeeper запускает консольный клиент GophKeeper.
package main

import (
	"os"

	"github.com/alexandrovas/gophkeeper/internal/cmd/client"
)

func main() {
	os.Exit(client.Run(os.Args[1:], os.Stdout, os.Stderr))
}
