// Copyright 2026 Kaio Fonseca
// SPDX-License-Identifier: Apache-2.0

package conjurextension

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/confmap/confmaptest"

	"github.com/LeonardoDiKaio/otel-secret-extensions/conjurextension/internal/metadata"
)

func TestConfig(t *testing.T) {
	conf, err := confmaptest.LoadConf(filepath.Join("testdata", "config.yaml"))
	require.NoError(t, err)
	// Every invalid example names the error it expects.
	for name, want := range map[string]string{
		"jwt":            "",
		"api_key":        "",
		"http":           "endpoint",
		"skip_verify":    "insecure_skip_verify",
		"both_variables": "exactly one of `variable_id`",
		"empty_variable": "empty key or variable ID",
		"no_auth":        "exactly one of `auth.jwt`",
		"both_auth":      "exactly one of `auth.jwt`",
		"bad_jwt":        "token_file",
		"bad_api_key":    "api_key_file",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := NewFactory().CreateDefaultConfig()
			sub, err := conf.Sub(component.MustNewIDWithName(metadata.Type.String(), name).String())
			require.NoError(t, err)
			require.NoError(t, sub.Unmarshal(cfg))
			err = confmap.Validate(cfg)
			if want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, want)
		})
	}
}
