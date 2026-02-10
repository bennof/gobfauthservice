// user.go
//
// This file contains CLI commands for user management.
// Since this is an administrative CLI tool, the functions are intentionally
// verbose and explicit to make behavior clear and debuggable.
//
// Supported commands:
// - user-create : create a new user
// - user-delete : delete a user by ID
// - user-list   : list all users
// - user-count  : print total number of users
//
// Notes:
// - All commands load the configuration from disk
// - context.Background() is used (CLI root context)
// - CFG.Get() returns a mutable reference to the configuration
// - Flag values are pointers and MUST be dereferenced

package main

import (
	"context"
	"flag"
	"fmt"

	"github.com/bennof/gobfauthservice/store"
	"github.com/bennof/gobfauthservice/store/factory"
)

// -----------------------------------------------------------------------------
// user-create
// -----------------------------------------------------------------------------

// runUserCreate creates a new user and stores it in the database.
//
// Example:
//
//	auth-cli user-create -config config.json \
//	  -username alice -email alice@example.com -password secret [-role user]
func runUserCreate(args []string) {
	fs := flag.NewFlagSet("user-create", flag.ExitOnError)
	cfgPath := fs.String("config", "config.json", "config file")
	username := fs.String("username", "", "username")
	email := fs.String("email", "", "email address")
	password := fs.String("password", "", "password")
	role := fs.String("role", "user", "user role")
	fs.Parse(args)

	fmt.Println("Loading configuration...")

	if err := CFG.Load(*cfgPath); err != nil {
		fatal(err)
	}
	cfg := CFG.Get()

	fmt.Println("Opening database...")

	st, err := factory.Open(context.Background(), cfg.Auth.Store)
	if err != nil {
		fatal(err)
	}
	defer st.Close()

	fmt.Printf("Creating user '%s'...\n", *username)

	user, err := store.NewUser(
		*username,
		*email,
		*role,
		*password,
	)
	if err != nil {
		fatal(err)
	}

	if err := st.CreateUser(context.Background(), user); err != nil {
		fatal(err)
	}

	fmt.Printf("User created successfully:\n  ID: %s\n", user.ID)
}

// -----------------------------------------------------------------------------
// user-delete
// -----------------------------------------------------------------------------

// runUserDelete deletes a user by ID.
//
// Example:
//
//	auth-cli user-delete -config config.json -id <uuid>
func runUserDelete(args []string) {
	fs := flag.NewFlagSet("user-delete", flag.ExitOnError)
	cfgPath := fs.String("config", "config.json", "config file")
	id := fs.String("id", "", "user ID to delete")
	fs.Parse(args)

	fmt.Println("Loading configuration...")

	if err := CFG.Load(*cfgPath); err != nil {
		fatal(err)
	}
	cfg := CFG.Get()

	fmt.Println("Opening database...")

	st, err := factory.Open(context.Background(), cfg.Auth.Store)
	if err != nil {
		fatal(err)
	}
	defer st.Close()

	fmt.Printf("Deleting user with ID %s...\n", *id)

	if err := st.DeleteUser(context.Background(), *id); err != nil {
		fatal(err)
	}

	fmt.Println("User deleted successfully.")
}

// -----------------------------------------------------------------------------
// user-list
// -----------------------------------------------------------------------------

// runUserList prints all known users.
//
// Example:
//
//	auth-cli user-list -config config.json
func runUserList(args []string) {
	fs := flag.NewFlagSet("user-list", flag.ExitOnError)
	cfgPath := fs.String("config", "config.json", "config file")
	fs.Parse(args)

	fmt.Println("Loading configuration...")

	if err := CFG.Load(*cfgPath); err != nil {
		fatal(err)
	}
	cfg := CFG.Get()

	fmt.Println("Opening database...")

	st, err := factory.Open(context.Background(), cfg.Auth.Store)
	if err != nil {
		fatal(err)
	}
	defer st.Close()

	fmt.Println("Fetching users...")

	users, err := st.ListUsers(context.Background())
	if err != nil {
		fatal(err)
	}

	if len(users) == 0 {
		fmt.Println("No users found.")
		return
	}

	for i, u := range users {
		fmt.Printf(
			"%03d  %s  %s  %s  active=%v\n",
			i,
			u.Username,
			u.Email,
			u.Role,
			u.Active,
		)
	}
}

// -----------------------------------------------------------------------------
// user-count
// -----------------------------------------------------------------------------

// runUserCount prints the total number of users.
//
// Example:
//
//	auth-cli user-count -config config.json
func runUserCount(args []string) {
	fs := flag.NewFlagSet("user-count", flag.ExitOnError)
	cfgPath := fs.String("config", "config.json", "config file")
	fs.Parse(args)

	fmt.Println("Loading configuration...")

	if err := CFG.Load(*cfgPath); err != nil {
		fatal(err)
	}
	cfg := CFG.Get()

	fmt.Println("Opening database...")

	st, err := factory.Open(context.Background(), cfg.Auth.Store)
	if err != nil {
		fatal(err)
	}
	defer st.Close()

	fmt.Println("Counting users...")

	count, err := st.UserCount(context.Background())
	if err != nil {
		fatal(err)
	}

	fmt.Printf("Total users: %d\n", count)
}
