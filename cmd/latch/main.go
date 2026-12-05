// Command latch is the Latchkey server and CLI.
package main

import (
	"fmt"
	"os"
)

const usage = `latch — Latchkey identity provider

Usage:
  latch <command> [flags]

Commands:
  version     Print version information
  migrate     Apply database migrations (migrate status: list them)
  explain     Explain an authorization decision (-db DSN, or offline -f bundle.yaml)
  help        Show this help

Planned (see docs/14-roadmap.md): serve, plan, apply, export,
import authentik, admin, keys, audit, user.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "version", "--version", "-v":
		err = cmdVersion()
	case "migrate":
		err = cmdMigrate(os.Args[2:])
	case "explain":
		err = cmdExplain(os.Args[2:])
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "latch: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "latch:", err)
		os.Exit(1)
	}
}
