// main.go
//
// Entry point for the auth-cli command-line tool.
//
// This CLI is intended for administrative and bootstrap tasks for the
// go-bfauthservice. It deliberately avoids frameworks and uses explicit
// command dispatching to keep behavior transparent and predictable.
//
// Supported commands:
//   - init-config   : create a default configuration file
//   - init-db       : initialize / verify database connectivity
//   - user-create   : create a new user
//   - user-delete   : delete a user by ID
//   - user-list     : list all users
//   - user-count    : print the number of users
//
// Notes:
// - Configuration handling is centralized in the global CFG variable
// - Each subcommand is responsible for loading the configuration it needs
// - This is a CLI program, so panics via fatal() are acceptable
// - No implicit global context is used; context.Background() is used explicitly

package main

import (
	"fmt"
	"os"

	"github.com/bennof/gobfwebservice/config"
	"github.com/bennof/gobfauthservice"
)

// CFG holds the application configuration for the CLI.
//
// It is a generic config wrapper that:
// - stores the filename internally
// - exposes a mutable reference to the actual config via Get()
//
// The zero value is valid; the config is loaded explicitly by each command.
var CFG config.Config[gobfauthservice.Config]

func main() {
	// A command is required as the first argument.
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	// Dispatch subcommands explicitly.
	switch cmd {
	case "init-config":
		runInitConfig(args)

	case "init-db":
		runInitDB(args)

	case "user-create":
		runUserCreate(args)

	case "user-delete":
		runUserDelete(args)

	case "user-list":
		runUserList(args)

	case "user-count":
		runUserCount(args)

	case "serve":
		runServer(args)

	default:
		fmt.Printf("unknown command: %s\n\n", cmd)
		usage()
		os.Exit(1)
	}
}

// usage prints a short help text describing available commands.
func usage() {
	fmt.Println(`auth-cli commands:

	serve

  init-config   -out config.json
  init-db       -config config.json

  user-create   -config config.json -username u -email e -password p [-role user]
  user-delete   -config config.json -id <uuid>
  user-list     -config config.json
  user-count    -config config.json
`)
}

// fatal terminates the program on unrecoverable errors.
//
// In a CLI context this is acceptable and keeps the control flow simple.
func fatal(err error) {
	if err != nil {
		panic(err)
	}
}
