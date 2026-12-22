// Copyright 2026 Kaio Fonseca
// SPDX-License-Identifier: Apache-2.0

package awssecretsmanagerextension

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
	"go.uber.org/zap"

	"github.com/LeonardoDiKaio/otel-secret-extensions/internal/secretcache"
)

var _ extension.Extension = (*secretsManagerExtension)(nil)

type secretsManagerExtension struct {
	*secretcache.Cache
	cfg    *Config
	logger *zap.Logger
}

func newExtension(cfg *Config, logger *zap.Logger) *secretsManagerExtension {
	return &secretsManagerExtension{Cache: secretcache.New(cfg.Settings, logger), cfg: cfg, logger: logger}
}

func (e *secretsManagerExtension) Start(ctx context.Context, _ component.Host) error {
	awsCfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(e.cfg.Region))
	if err != nil {
		return fmt.Errorf("load the AWS configuration: %w", err)
	}
	client := secretsmanager.NewFromConfig(awsCfg)

	err = e.Cache.Start(ctx, func(ctx context.Context) (string, error) {
		// Without a version the service returns AWSCURRENT.
		out, err := client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: &e.cfg.SecretARN})
		if err != nil {
			return "", fmt.Errorf("read secret %q: %w", e.cfg.SecretARN, err)
		}
		if out.SecretString == nil {
			return "", fmt.Errorf("secret %q is binary, only text secrets are supported", e.cfg.SecretARN)
		}
		return *out.SecretString, nil
	})
	if err != nil {
		return err
	}

	// The keys were just used, so this comes from the cache of the SDK.
	if creds, err := awsCfg.Credentials.Retrieve(ctx); err == nil && !creds.CanExpire {
		e.logger.Warn("Signed in to AWS with a long-lived access key. Anyone who copies it can read this secret "+
			"from elsewhere. Prefer an IAM role.", zap.String("credential_source", creds.Source))
	}
	return nil
}
