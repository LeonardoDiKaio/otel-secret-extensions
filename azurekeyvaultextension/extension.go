// Copyright 2026 Kaio Fonseca
// SPDX-License-Identifier: Apache-2.0

package azurekeyvaultextension

import (
	"context"
	"fmt"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
	"go.opentelemetry.io/collector/extension/extensioncapabilities"
	"go.uber.org/zap"

	"github.com/LeonardoDiKaio/otel-secret-extensions/internal/secretcache"
)

var (
	_ extension.Extension             = (*keyVaultExtension)(nil)
	_ extensioncapabilities.Dependent = (*keyVaultExtension)(nil)
)

type keyVaultExtension struct {
	*secretcache.Cache
	cfg           *Config
	clientOptions *azsecrets.ClientOptions // set by tests
}

func newExtension(cfg *Config, logger *zap.Logger) *keyVaultExtension {
	return &keyVaultExtension{Cache: secretcache.New(cfg.Settings, logger), cfg: cfg}
}

// Dependencies makes the Collector start azure_auth first.
func (e *keyVaultExtension) Dependencies() []component.ID {
	return []component.ID{e.cfg.Auth}
}

func (e *keyVaultExtension) Start(ctx context.Context, host component.Host) error {
	auth, ok := host.GetExtensions()[e.cfg.Auth]
	if !ok {
		return fmt.Errorf("extension %q not found, is it listed in service::extensions?", e.cfg.Auth)
	}
	credential, ok := auth.(azcore.TokenCredential)
	if !ok {
		return fmt.Errorf("extension %q does not supply Azure credentials", e.cfg.Auth)
	}
	client, err := azsecrets.NewClient(e.cfg.VaultURL, credential, e.clientOptions)
	if err != nil {
		return fmt.Errorf("create the Key Vault client: %w", err)
	}

	return e.Cache.Start(ctx, func(ctx context.Context) (string, error) {
		resp, err := client.GetSecret(ctx, e.cfg.SecretName, "", nil)
		if err != nil {
			return "", fmt.Errorf("read secret %q: %w", e.cfg.SecretName, err)
		}
		if resp.Value == nil {
			return "", fmt.Errorf("secret %q has no value", e.cfg.SecretName)
		}
		return *resp.Value, nil
	})
}
