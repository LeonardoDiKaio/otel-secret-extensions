// Copyright 2026 Kaio Fonseca
// SPDX-License-Identifier: Apache-2.0

package awssecretsmanagerextension

import (
	"errors"

	"github.com/LeonardoDiKaio/otel-secret-extensions/internal/secretcache"
)

var (
	errSecretARN = errors.New("`secret_arn` is required")
	errRegion    = errors.New("`region` is required")
)

// Config of the aws_secrets_manager extension. It has no field for access keys:
// credentials come from the default chain of the AWS SDK.
type Config struct {
	// SecretARN is the ARN of the secret.
	SecretARN string `mapstructure:"secret_arn"`
	// Region of the secret.
	Region string `mapstructure:"region"`

	secretcache.Settings `mapstructure:",squash"`
}

// Validate implements confmap.Validator.
func (cfg *Config) Validate() error {
	var errs []error
	if cfg.SecretARN == "" {
		errs = append(errs, errSecretARN)
	}
	if cfg.Region == "" {
		errs = append(errs, errRegion)
	}
	return errors.Join(append(errs, cfg.Settings.Validate())...)
}
