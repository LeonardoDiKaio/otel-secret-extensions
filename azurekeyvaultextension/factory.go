// Copyright 2026 Kaio Fonseca
// SPDX-License-Identifier: Apache-2.0

package azurekeyvaultextension

import (
	"context"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"

	"github.com/LeonardoDiKaio/otel-secret-extensions/azurekeyvaultextension/internal/metadata"
	"github.com/LeonardoDiKaio/otel-secret-extensions/internal/secretcache"
)

// NewFactory creates a factory for the azure_key_vault extension.
func NewFactory() extension.Factory {
	return extension.NewFactory(
		metadata.Type,
		func() component.Config {
			return &Config{Settings: secretcache.Settings{RefreshInterval: secretcache.DefaultRefreshInterval}}
		},
		func(_ context.Context, set extension.Settings, cfg component.Config) (extension.Extension, error) {
			return newExtension(cfg.(*Config), set.Logger), nil
		},
		metadata.ExtensionStability,
	)
}
