package gobfauthservice

import (
	"github.com/bennof/gobfwebservice/logging"
	"github.com/bennof/gobfwebservice/middleware"
	"github.com/bennof/gobfwebservice/server"
	"github.com/bennof/gobfwebservice/templates"
	"github.com/bennof/gobfauthservice/api"
	"github.com/bennof/gobfauthservice/auth"
)

type Config struct {
	Auth           auth.Config                 `json:"auth"`
	AuthApi        api.AuthApiHandlerConfig    `json:"auth_api"`
	Server         server.ServerConfig         `json:"server"`
	TemplateFolder templates.TemplateSetConfig `json:"templates"`
	ErrorTemplate  string                      `json:"error_template"`
	Log            logging.Config              `json:"logging"`
	Cors           middleware.CORSConfig       `json:"cors"`
	Rates          middleware.RateLimitConfig  `json:"rate_limit"`
}
