// Copyright 2026 Kaio Fonseca
// SPDX-License-Identifier: Apache-2.0

package conjurextension

import (
	"errors"
	"net/url"

	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/config/configtls"

	"github.com/LeonardoDiKaio/otel-secret-extensions/internal/secretcache"
)

var (
	errEndpoint    = errors.New("`endpoint` must be an https URL")
	errAccount     = errors.New("`account` is required")
	errVariables   = errors.New("exactly one of `variable_id` and `variables` is required")
	errVariableID  = errors.New("`variables` must not have an empty key or variable ID")
	errAuth        = errors.New("exactly one of `auth.jwt` and `auth.api_key` is required")
	errJWT         = errors.New("`auth.jwt` requires `service_id` and `token_file`")
	errAPIKey      = errors.New("`auth.api_key` requires `login` and `api_key_file`")
	errInsecureTLS = errors.New("`tls.insecure` and `tls.insecure_skip_verify` are not allowed: use `tls.ca_file` for a private CA")
)

// Config of the conjur extension.
type Config struct {
	// Endpoint is the base URL of Conjur.
	Endpoint string `mapstructure:"endpoint"`
	// Account is the Conjur organization account.
	Account string `mapstructure:"account"`
	// VariableID is the variable to read. Its value is supplied as it is.
	VariableID string `mapstructure:"variable_id"`
	// Variables maps a key to a variable ID. All of them are read in one request
	// and supplied as one JSON object, which is what basic_auth expects.
	Variables map[string]string `mapstructure:"variables"`
	// Auth says how the Collector proves its identity to Conjur.
	Auth AuthConfig `mapstructure:"auth"`
	// TLS settings of the connection.
	TLS configtls.ClientConfig `mapstructure:"tls"`

	secretcache.Settings `mapstructure:",squash"`
}

// AuthConfig holds one authentication method.
type AuthConfig struct {
	JWT    configoptional.Optional[JWTConfig]    `mapstructure:"jwt"`
	APIKey configoptional.Optional[APIKeyConfig] `mapstructure:"api_key"`
	// prevent unkeyed literal initialization
	_ struct{}
}

// JWTConfig signs in with a short-lived token issued by the platform, such as a
// projected Kubernetes service account token.
type JWTConfig struct {
	// ServiceID of the authn-jwt authenticator.
	ServiceID string `mapstructure:"service_id"`
	// HostID is only needed when Conjur does not take the identity from a claim.
	HostID string `mapstructure:"host_id"`
	// TokenFile is read again on every sign-in, because the platform rotates it.
	TokenFile string `mapstructure:"token_file"`
	// prevent unkeyed literal initialization
	_ struct{}
}

// APIKeyConfig signs in with a long-lived API key.
type APIKeyConfig struct {
	// Login of the workload, such as host/otel/collector.
	Login string `mapstructure:"login"`
	// APIKeyFile holds the key. There is no option for an inline key, so that it
	// cannot end up in a configuration repository.
	APIKeyFile string `mapstructure:"api_key_file"`
	// prevent unkeyed literal initialization
	_ struct{}
}

// Validate implements confmap.Validator.
func (cfg *Config) Validate() error {
	var errs []error
	if u, err := url.Parse(cfg.Endpoint); err != nil || u.Scheme != "https" || u.Host == "" {
		errs = append(errs, errEndpoint)
	}
	if cfg.Account == "" {
		errs = append(errs, errAccount)
	}
	if (cfg.VariableID == "") == (len(cfg.Variables) == 0) {
		errs = append(errs, errVariables)
	}
	for key, id := range cfg.Variables {
		if key == "" || id == "" {
			errs = append(errs, errVariableID)
			break
		}
	}
	if cfg.Auth.JWT.HasValue() == cfg.Auth.APIKey.HasValue() {
		errs = append(errs, errAuth)
	}
	if cfg.TLS.Insecure || cfg.TLS.InsecureSkipVerify {
		errs = append(errs, errInsecureTLS)
	}
	return errors.Join(append(errs, cfg.Settings.Validate())...)
}

// Validate implements confmap.Validator.
func (cfg *JWTConfig) Validate() error {
	if cfg.ServiceID == "" || cfg.TokenFile == "" {
		return errJWT
	}
	return nil
}

// Validate implements confmap.Validator.
func (cfg *APIKeyConfig) Validate() error {
	if cfg.Login == "" || cfg.APIKeyFile == "" {
		return errAPIKey
	}
	return nil
}
