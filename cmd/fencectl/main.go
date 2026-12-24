package main

import (
	"os"

	"github.com/pineandpeat/fencectl/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:]))
}
