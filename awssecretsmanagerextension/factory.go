// Copyright 2026 Kaio Fonseca
// SPDX-License-Identifier: Apache-2.0

package awssecretsmanagerextension

import (
	"context"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"

	"github.com/LeonardoDiKaio/otel-secret-extensions/awssecretsmanagerextension/internal/metadata"
	"github.com/LeonardoDiKaio/otel-secret-extensions/internal/secretcache"
)

// NewFactory creates a factory for the aws_secrets_manager extension.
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
