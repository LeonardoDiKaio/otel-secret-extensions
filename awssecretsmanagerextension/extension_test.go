// Copyright 2026 Kaio Fonseca
// SPDX-License-Identifier: Apache-2.0

package awssecretsmanagerextension

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// newAWS serves Secrets Manager and, under /creds, the credentials endpoint that
// ECS and EKS give to a workload with a role.
func newAWS(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/creds" {
			fmt.Fprintf(w, `{"AccessKeyId":"ASIA","SecretAccessKey":"k","Token":"t","Expiration":%q}`,
				time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
			return
		}
		var in struct{ SecretId string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		switch {
		case r.Header.Get("X-Amz-Target") != "secretsmanager.GetSecretValue" || r.Header.Get("Authorization") == "":
			w.WriteHeader(http.StatusBadRequest)
		case in.SecretId == "arn:text":
			fmt.Fprint(w, `{"SecretString":"{\"username\":\"u\",\"password\":\"p\"}"}`)
		case in.SecretId == "arn:binary":
			fmt.Fprint(w, `{"SecretBinary":"AAEC"}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"__type":"ResourceNotFoundException","Message":"not found"}`)
		}
	}))
	t.Cleanup(srv.Close)
	// Keep the AWS settings of the developer out of the test.
	none := filepath.Join(t.TempDir(), "none")
	for key, value := range map[string]string{
		"AWS_CONFIG_FILE": none, "AWS_SHARED_CREDENTIALS_FILE": none, "AWS_PROFILE": "",
		"AWS_ACCESS_KEY_ID": "", "AWS_SECRET_ACCESS_KEY": "", "AWS_SESSION_TOKEN": "",
		"AWS_EC2_METADATA_DISABLED":        "true",
		"AWS_ENDPOINT_URL_SECRETS_MANAGER": srv.URL,
	} {
		t.Setenv(key, value)
	}
	return srv
}

func start(t *testing.T, arn string) (*secretsManagerExtension, *observer.ObservedLogs, error) {
	cfg := NewFactory().CreateDefaultConfig().(*Config)
	cfg.SecretARN, cfg.Region = arn, "us-east-1"
	core, logs := observer.New(zap.WarnLevel)
	e := newExtension(cfg, zap.New(core))
	t.Cleanup(func() { require.NoError(t, e.Shutdown(t.Context())) })
	return e, logs, e.Start(t.Context(), componenttest.NewNopHost())
}

func TestStaticKeyWorksButWarns(t *testing.T) {
	newAWS(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIA")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "static-key-sentinel")
	e, logs, err := start(t, "arn:text")
	require.NoError(t, err)
	got, err := e.GetSecret(t.Context())
	require.NoError(t, err)
	assert.JSONEq(t, `{"username":"u","password":"p"}`, got)
	require.Equal(t, 1, logs.FilterMessageSnippet("long-lived access key").Len())
	assert.NotContains(t, fmt.Sprint(logs.All()), "static-key-sentinel")
}

func TestRoleDoesNotWarn(t *testing.T) {
	srv := newAWS(t)
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", srv.URL+"/creds")
	_, logs, err := start(t, "arn:text")
	require.NoError(t, err)
	assert.Zero(t, logs.Len())
}

func TestStartErrors(t *testing.T) {
	newAWS(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIA")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "k")
	_, _, err := start(t, "arn:missing")
	require.ErrorContains(t, err, "ResourceNotFoundException")
	_, _, err = start(t, "arn:binary")
	require.ErrorContains(t, err, "only text secrets")
}
