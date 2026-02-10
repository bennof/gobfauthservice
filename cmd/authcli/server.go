package main

import (
	"context"
	"flag"
	"log"
	"net/http"

	"github.com/bennof/gobfwebservice/logging"
	"github.com/bennof/gobfwebservice/middleware"
	"github.com/bennof/gobfwebservice/server"
	"github.com/bennof/gobfwebservice/templates"
	"github.com/bennof/gobfauthservice/api"
	"github.com/bennof/gobfauthservice/auth"
	auth_middleware "github.com/bennof/gobfauthservice/middleware"
	"github.com/bennof/gobfauthservice/store/factory"
)

func runServer(args []string) {
	fs := flag.NewFlagSet("init-config", flag.ExitOnError)
	cfgFile := fs.String("config", "config.json", "path to config file")
	fs.Parse(args)

	// ------------------------------------------------------------
	// Load config
	// ------------------------------------------------------------
	if err := CFG.Load(*cfgFile); err != nil {
		fatal(err)
	}

	cfg := CFG.Get()

	// ------------------------------------------------------------
	// Init logging (global)
	// ------------------------------------------------------------
	if err := logging.Init(cfg.Log); err != nil {
		log.Fatalf("failed to init logging: %v", err)
	}

	// ------------------------------------------------------------
	// Templates + error handling
	// ------------------------------------------------------------
	tmpl, err := templates.LoadTemplates(cfg.TemplateFolder.Folder)
	if err != nil {
		log.Fatalf("failed to load templates: %v", err)
	}

	server.SetErrorTemplate(
		templates.Must(tmpl.Get(cfg.ErrorTemplate)),
		cfg.ErrorTemplate,
	)

	// ------------------------------------------------------------
	// Auth
	// ------------------------------------------------------------
	st, err := factory.Open(context.Background(), cfg.Auth.Store)
	if err != nil {
		log.Fatalf("failed to open auth db: %v", err)
	}
	defer st.Close()
	authServ, err := auth.NewService(context.Background(), st, cfg.Auth.Service)
	if err != nil {
		log.Fatalf("failed to init auth service: %v", err)
	}

	// ------------------------------------------------------------
	// Routing
	// ------------------------------------------------------------
	mux := http.NewServeMux()

	// plain HTML
	mux.HandleFunc("/", HelloHTML)

	// API with middleware stack
	mux.Handle("/api/",
		middleware.CORS(cfg.Cors)(
			middleware.RateLimit(cfg.Rates)(
				middleware.Recovery(
					middleware.RequestID(
						middleware.Logging(
							auth_middleware.JWTAuth(authServ)(
								http.HandlerFunc(HelloJSON),
							),
						),
					),
				),
			),
		),
	)

	mux.Handle(cfg.AuthApi.UrlPath, api.NewAuthApi(authServ, tmpl, cfg.AuthApi))

	// ------------------------------------------------------------
	// Server
	// ------------------------------------------------------------
	srv, err := server.NewServer(&cfg.Server, mux)
	if err != nil {
		log.Fatalf("failed to create server: %v", err)
	}

	if err := srv.Run(); err != nil {
		log.Fatalf("server error: %v", err)
	}

}
