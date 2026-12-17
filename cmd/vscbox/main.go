// Command vscbox is the vscbox CLI.
// install.sh builds it offline from this checkout and installs it into ~/.vscbox/bin/vscbox.
package main

import (
	"os"

	"github.com/cbegin/vscbox/internal/cli"
)

func main() { os.Exit(cli.Main(os.Args)) }
