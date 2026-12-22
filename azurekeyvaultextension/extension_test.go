// Copyright 2026 Kaio Fonseca
// SPDX-License-Identifier: Apache-2.0

package azurekeyvaultextension

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.uber.org/zap"
)

var authID = component.MustNewID("azure_auth")

type host map[component.ID]component.Component

func (h host) GetExtensions() map[component.ID]component.Component { return h }

type fakeAzureAuth struct {
	component.StartFunc
	component.ShutdownFunc
	tokens atomic.Int64
}

func (f *fakeAzureAuth) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	f.tokens.Add(1)
	return azcore.AccessToken{Token: "access-token", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

// newVault serves the REST API of Key Vault, including the sign-in challenge.
func newVault(t *testing.T, secret *atomic.Value) *httptest.Server {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Header.Get("Authorization") == "":
			w.Header().Set("WWW-Authenticate",
				`Bearer authorization="https://login.microsoftonline.com/tenant", resource="https://vault.azure.net"`)
			w.WriteHeader(http.StatusUnauthorized)
		case r.Header.Get("Authorization") != "Bearer access-token":
			w.WriteHeader(http.StatusForbidden)
		case r.URL.Path == "/secrets/pg/" || r.URL.Path == "/secrets/pg":
			fmt.Fprintf(w, `{"id":"https://v/secrets/pg/1","value":%q}`, secret.Load())
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":{"code":"SecretNotFound","message":"not found"}}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestExtension(srv *httptest.Server, name string) *keyVaultExtension {
	cfg := NewFactory().CreateDefaultConfig().(*Config)
	cfg.VaultURL, cfg.SecretName, cfg.Auth = srv.URL, name, authID
	cfg.RefreshInterval = 20 * time.Millisecond
	e := newExtension(cfg, zap.NewNop())
	e.clientOptions = &azsecrets.ClientOptions{
		ClientOptions:                        azcore.ClientOptions{Transport: srv.Client()},
		DisableChallengeResourceVerification: true, // the test server is not under vault.azure.net
	}
	return e
}

func TestReadsAndFollowsRotation(t *testing.T) {
	var secret atomic.Value
	secret.Store("one")
	e := newTestExtension(newVault(t, &secret), "pg")
	require.NoError(t, e.Start(t.Context(), host{authID: &fakeAzureAuth{}}))
	defer func() { require.NoError(t, e.Shutdown(t.Context())) }()

	got, err := e.GetSecret(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "one", got)

	changed := make(chan string, 1)
	e.OnChange(func(s string) { changed <- s })
	secret.Store("two")
	select {
	case s := <-changed:
		assert.Equal(t, "two", s)
	case <-time.After(10 * time.Second):
		t.Fatal("rotation was not noticed")
	}
}

// The SDK must refuse to send a token to a host outside the domain of Key Vault,
// so a changed vault_url cannot be used to steal the token of the Collector.
func TestTokenIsNotSentToAForeignHost(t *testing.T) {
	var secret atomic.Value
	secret.Store("one")
	e := newTestExtension(newVault(t, &secret), "pg")
	e.clientOptions.DisableChallengeResourceVerification = false
	auth := &fakeAzureAuth{}
	require.ErrorContains(t, e.Start(t.Context(), host{authID: auth}), "challenge resource")
	assert.Zero(t, auth.tokens.Load())
	require.NoError(t, e.Shutdown(t.Context()))
}

func TestStartErrors(t *testing.T) {
	var secret atomic.Value
	secret.Store("one")
	srv := newVault(t, &secret)
	for _, tt := range []struct {
		name, secret, want string
		host               host
	}{
		{name: "no auth extension", secret: "pg", host: host{}, want: "not found"},
		{name: "wrong extension", secret: "pg", host: host{authID: struct {
			component.StartFunc
			component.ShutdownFunc
		}{}}, want: "does not supply Azure credentials"},
		{name: "no secret", secret: "nope", host: host{authID: &fakeAzureAuth{}}, want: "SecretNotFound"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestExtension(srv, tt.secret)
			require.ErrorContains(t, e.Start(t.Context(), tt.host), tt.want)
			require.NoError(t, e.Shutdown(t.Context()))
			assert.Equal(t, []component.ID{authID}, e.Dependencies())
		})
	}
}
