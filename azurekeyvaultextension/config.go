// Copyright 2026 Kaio Fonseca
// SPDX-License-Identifier: Apache-2.0

package azurekeyvaultextension

import (
	"errors"
	"net/url"

	"go.opentelemetry.io/collector/component"

	"github.com/LeonardoDiKaio/otel-secret-extensions/internal/secretcache"
)

var (
	errVaultURL   = errors.New("`vault_url` must be an https URL, such as https://my-vault.vault.azure.net")
	errSecretName = errors.New("`secret_name` is required")
	errAuth       = errors.New("`auth` is required: set the ID of an azure_auth extension")
)

// Config of the azure_key_vault extension.
type Config struct {
	// VaultURL is the address of the vault.
	VaultURL string `mapstructure:"vault_url"`
	// SecretName is the name of the secret. The latest version is always read,
	// which is what makes rotation work.
	SecretName string `mapstructure:"secret_name"`
	// Auth is the ID of the azure_auth extension that signs in to Azure. This
	// extension takes no credential of its own.
	Auth component.ID `mapstructure:"auth"`

	secretcache.Settings `mapstructure:",squash"`
}

// Validate implements confmap.Validator.
func (cfg *Config) Validate() error {
	var errs []error
	if u, err := url.Parse(cfg.VaultURL); err != nil || u.Scheme != "https" || u.Host == "" {
		errs = append(errs, errVaultURL)
	}
	if cfg.SecretName == "" {
		errs = append(errs, errSecretName)
	}
	if cfg.Auth == (component.ID{}) {
		errs = append(errs, errAuth)
	}
	return errors.Join(append(errs, cfg.Settings.Validate())...)
}
