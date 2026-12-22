// Copyright 2026 Kaio Fonseca
// SPDX-License-Identifier: Apache-2.0

package conjurextension

import (
	"context"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
	"go.uber.org/zap"

	"github.com/LeonardoDiKaio/otel-secret-extensions/internal/secretcache"
)

var _ extension.Extension = (*conjurExtension)(nil)

type conjurExtension struct {
	*secretcache.Cache
	cfg    *Config
	logger *zap.Logger
	client *client
}

func newExtension(cfg *Config, logger *zap.Logger) *conjurExtension {
	return &conjurExtension{Cache: secretcache.New(cfg.Settings, logger), cfg: cfg, logger: logger}
}

func (e *conjurExtension) Start(ctx context.Context, _ component.Host) error {
	var err error
	if e.client, err = newClient(ctx, e.cfg); err != nil {
		return err
	}
	if err := e.Cache.Start(ctx, e.client.fetch); err != nil {
		return err
	}
	if e.cfg.Auth.APIKey.HasValue() {
		e.logger.Warn("Signed in to Conjur with a long-lived API key. Anyone who copies it can read these variables. " +
			"Prefer auth.jwt, or limit the host with restricted_to in the Conjur policy.")
	}
	return nil
}

func (e *conjurExtension) Shutdown(ctx context.Context) error {
	err := e.Cache.Shutdown(ctx)
	if e.client != nil {
		e.client.http.CloseIdleConnections()
	}
	return err
}
