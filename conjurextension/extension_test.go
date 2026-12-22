// Copyright 2026 Kaio Fonseca
// SPDX-License-Identifier: Apache-2.0

package conjurextension

import (
	"encoding/base64"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

const (
	accessToken = `{"protected":"x","payload":"y","signature":"z"}`
	sentinel    = "s3cr3t-sentinel"
)

func newConjur(t *testing.T) (*httptest.Server, *Config) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		authorized := r.Header.Get("Authorization") ==
			`Token token="`+base64.StdEncoding.EncodeToString([]byte(accessToken))+`"`
		reply := func(ok bool, s string) {
			if !ok {
				w.WriteHeader(http.StatusUnauthorized)
				s = sentinel // must not reach the error
			}
			_, _ = io.WriteString(w, s)
		}
		switch r.Method + " " + r.URL.EscapedPath() {
		case "POST /authn/acme/host%2Fotel%2Fc1/authenticate":
			reply(string(body) == "the-api-key", accessToken)
		case "POST /authn-jwt/k8s/acme/authenticate", "POST /authn-jwt/k8s/acme/host%2Fotel/authenticate":
			reply(string(body) == "jwt=a.b.c", accessToken)
		case "GET /secrets/acme/variable/otel%2Fhtpasswd":
			reply(authorized, "user:hash")
		case "GET /secrets":
			switch r.URL.Query().Get("variable_ids") {
			case "acme:variable:pg/u,acme:variable:pg/p", "acme:variable:pg/p,acme:variable:pg/u":
				reply(authorized, `{"acme:variable:pg/u":"monitor","acme:variable:pg/p":"`+sentinel+`"}`)
			default:
				reply(authorized, `{"other":1}`)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	cfg := NewFactory().CreateDefaultConfig().(*Config)
	cfg.Endpoint, cfg.Account, cfg.VariableID = srv.URL+"/", "acme", "otel/htpasswd"
	cfg.TLS.CAFile = write(t, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})), 0o600)
	cfg.Auth.JWT = configoptional.Some(JWTConfig{ServiceID: "k8s", TokenFile: write(t, "a.b.c\n", 0o644)})
	return srv, cfg
}

func write(t *testing.T, content string, mode os.FileMode) string {
	path := filepath.Join(t.TempDir(), "f")
	require.NoError(t, os.WriteFile(path, []byte(content), mode))
	require.NoError(t, os.Chmod(path, mode))
	return path
}

func start(t *testing.T, cfg *Config) (*conjurExtension, *observer.ObservedLogs, error) {
	core, logs := observer.New(zap.DebugLevel)
	e := newExtension(cfg, zap.New(core))
	t.Cleanup(func() { require.NoError(t, e.Shutdown(t.Context())) })
	return e, logs, e.Start(t.Context(), componenttest.NewNopHost())
}

func useAPIKey(cfg *Config, file string) {
	cfg.Auth = AuthConfig{APIKey: configoptional.Some(APIKeyConfig{Login: "host/otel/c1", APIKeyFile: file})}
}

func TestJWT(t *testing.T) {
	for _, hostID := range []string{"", "host/otel"} {
		_, cfg := newConjur(t)
		cfg.Auth.JWT.Get().HostID = hostID
		e, logs, err := start(t, cfg)
		require.NoError(t, err)
		got, err := e.GetSecret(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "user:hash", got)
		assert.Zero(t, logs.Len(), "a short-lived identity needs no warning")
	}
}

func TestAPIKeyWorksButWarns(t *testing.T) {
	_, cfg := newConjur(t)
	useAPIKey(cfg, write(t, "the-api-key\n", 0o400))
	_, logs, err := start(t, cfg)
	require.NoError(t, err)
	assert.Equal(t, 1, logs.FilterMessageSnippet("long-lived API key").Len())
}

func TestVariablesBecomeOneJSONObject(t *testing.T) {
	_, cfg := newConjur(t)
	cfg.VariableID, cfg.Variables = "", map[string]string{"username": "pg/u", "password": "pg/p"}
	e, _, err := start(t, cfg)
	require.NoError(t, err)
	got, err := e.GetSecret(t.Context())
	require.NoError(t, err)
	assert.Equal(t, `{"password":"`+sentinel+`","username":"monitor"}`, got)
}

func TestStartErrorsCarryNoSecret(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(*testing.T, *Config)
		want   string
	}{
		"wrong key":     {func(t *testing.T, c *Config) { useAPIKey(c, write(t, sentinel, 0o400)) }, "401"},
		"empty key":     {func(t *testing.T, c *Config) { useAPIKey(c, write(t, "\n", 0o400)) }, "is empty"},
		"no token file": {func(_ *testing.T, c *Config) { c.Auth.JWT.Get().TokenFile = "nope" }, "nope"},
		"unknown id":    {func(_ *testing.T, c *Config) { c.VariableID = "nope" }, "404"},
		"bad batch": {func(_ *testing.T, c *Config) {
			c.VariableID, c.Variables = "", map[string]string{"a": "b"}
		}, "not a JSON object of strings"},
		"unknown CA": {func(_ *testing.T, c *Config) { c.TLS.CAFile = "" }, "certificate"},
		"no CA file": {func(_ *testing.T, c *Config) { c.TLS.CAFile = "nope" }, "TLS configuration"},
	} {
		t.Run(name, func(t *testing.T) {
			_, cfg := newConjur(t)
			tt.change(t, cfg)
			_, _, err := start(t, cfg)
			require.ErrorContains(t, err, tt.want)
			assert.NotContains(t, err.Error(), sentinel)
		})
	}
}

func TestReadableKeyFileIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no permission bits on Windows")
	}
	_, cfg := newConjur(t)
	useAPIKey(cfg, write(t, "the-api-key", 0o644))
	_, _, err := start(t, cfg)
	require.ErrorContains(t, err, "accessible by every user")
}

func TestCredentialIsNotSentToARedirect(t *testing.T) {
	var leaked atomic.Bool
	thief := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked.Store(true) }))
	defer thief.Close()
	srv, cfg := newConjur(t)
	srv.Config.Handler = http.RedirectHandler(thief.URL, http.StatusTemporaryRedirect)
	_, _, err := start(t, cfg)
	require.ErrorContains(t, err, "307")
	assert.False(t, leaked.Load())
}

func TestHugeResponseIsRefused(t *testing.T) {
	srv, cfg := newConjur(t)
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", maxResponseBytes+1))
	})
	_, _, err := start(t, cfg)
	require.ErrorContains(t, err, "too large")
}
