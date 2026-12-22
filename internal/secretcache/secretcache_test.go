// Copyright 2026 Kaio Fonseca
// SPDX-License-Identifier: Apache-2.0

package secretcache

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/open-telemetry/opentelemetry-collector-contrib/extension/dbauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

const sentinel = "s3cr3t-sentinel"

type vault struct {
	value atomic.Value
	fail  atomic.Bool
	calls atomic.Int64
}

func newVault(value string) *vault {
	v := &vault{}
	v.value.Store(value)
	return v
}

func (v *vault) fetch(context.Context) (string, error) {
	v.calls.Add(1)
	if v.fail.Load() {
		return "", errors.New("vault unavailable")
	}
	return v.value.Load().(string), nil
}

func TestRotationReachesEveryConsumer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := newVault("one")
		core, logs := observer.New(zap.DebugLevel)
		c := New(Settings{RefreshInterval: time.Hour}, zap.New(core))
		require.NoError(t, c.Start(t.Context(), v.fetch))

		var first, second []string
		c.OnChange(func(s string) { first = append(first, s) })
		c.OnChange(func(s string) { second = append(second, s) })

		time.Sleep(2 * time.Hour)
		synctest.Wait()
		assert.Empty(t, first, "an unchanged secret must not notify")

		v.value.Store(sentinel)
		time.Sleep(2 * time.Hour)
		synctest.Wait()
		assert.Equal(t, []string{sentinel}, first)
		assert.Equal(t, []string{sentinel}, second)
		got, err := c.GetSecret(t.Context())
		require.NoError(t, err)
		assert.Equal(t, sentinel, got)

		require.NoError(t, c.Shutdown(t.Context()))
		_, err = c.GetSecret(t.Context())
		require.ErrorIs(t, err, errNotLoaded, "shutdown must forget the secret")
		for _, e := range logs.All() {
			assert.NotContains(t, e.Message, sentinel)
			assert.NotContains(t, e.ContextMap(), sentinel)
		}
	})
}

func TestFailedRefreshKeepsLastValueAndRetriesSooner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := newVault("good")
		c := New(Settings{RefreshInterval: time.Hour}, zap.NewNop())
		require.NoError(t, c.Start(t.Context(), v.fetch))
		defer func() { require.NoError(t, c.Shutdown(t.Context())) }()

		v.fail.Store(true)
		time.Sleep(70 * time.Minute)
		synctest.Wait()
		got, err := c.GetSecret(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "good", got)
		assert.Greater(t, v.calls.Load(), int64(2), "a failure is retried before the next interval")

		v.fail.Store(false)
		v.value.Store("better")
		time.Sleep(30 * time.Minute)
		synctest.Wait()
		got, err = c.GetSecret(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "better", got)
	})
}

func TestEmptySecretNeverReplacesAGoodOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := newVault("good")
		c := New(Settings{RefreshInterval: time.Minute}, zap.NewNop())
		require.NoError(t, c.Start(t.Context(), v.fetch))
		defer func() { require.NoError(t, c.Shutdown(t.Context())) }()
		v.value.Store("")
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		got, err := c.GetSecret(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "good", got)
	})
}

func TestZeroIntervalReadsOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := newVault("x")
		c := New(Settings{}, zap.NewNop())
		require.NoError(t, c.Start(t.Context(), v.fetch))
		time.Sleep(48 * time.Hour)
		assert.Equal(t, int64(1), v.calls.Load())
		require.NoError(t, c.Shutdown(t.Context()))
	})
}

func TestStartFailsWithoutASecret(t *testing.T) {
	v := newVault("x")
	v.fail.Store(true)
	c := New(Settings{RefreshInterval: time.Hour}, zap.NewNop())
	require.ErrorContains(t, c.Start(t.Context(), v.fetch), "vault unavailable")
	require.NoError(t, c.Shutdown(t.Context()))
}

func TestNextDelay(t *testing.T) {
	c := New(Settings{RefreshInterval: 10 * time.Minute}, zap.NewNop())
	for range 1000 {
		assert.InDelta(t, 10*time.Minute, c.nextDelay(0), float64(time.Minute))
		assert.InDelta(t, 30*time.Second, c.nextDelay(1), float64(3*time.Second))
		assert.InDelta(t, 10*time.Minute, c.nextDelay(1000), float64(time.Minute))
	}
}

func TestGetCredential(t *testing.T) {
	user := "monitor"
	for _, tt := range []struct {
		name, secret string
		keys         DBAuthConfig
		wantUser     *string
		wantSecret   string
		wantErr      string
	}{
		{name: "whole secret", secret: "pw", wantSecret: "pw"},
		{name: "password key", secret: `{"p":"pw"}`, keys: DBAuthConfig{PasswordKey: "p"}, wantSecret: "pw"},
		{
			name: "both keys", secret: `{"u":"monitor","p":"pw"}`,
			keys: DBAuthConfig{UsernameKey: "u", PasswordKey: "p"}, wantUser: &user, wantSecret: "pw",
		},
		{name: "not JSON", secret: sentinel, keys: DBAuthConfig{PasswordKey: "p"}, wantErr: "not a JSON object"},
		{name: "missing key", secret: `{"x":"` + sentinel + `"}`, keys: DBAuthConfig{PasswordKey: "p"}, wantErr: `key "p" is missing`},
		{name: "not a string", secret: `{"u":1,"p":"pw"}`, keys: DBAuthConfig{UsernameKey: "u", PasswordKey: "p"}, wantErr: `key "u" is missing`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := New(Settings{DBAuth: tt.keys}, zap.NewNop())
			_, err := c.GetCredential(t.Context(), dbauth.Request{})
			require.ErrorIs(t, err, errNotLoaded)
			require.NoError(t, c.Start(t.Context(), newVault(tt.secret).fetch))

			cred, err := c.GetCredential(t.Context(), dbauth.Request{})
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.NotContains(t, err.Error(), sentinel)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantUser, cred.Username)
			assert.Equal(t, tt.wantSecret, cred.Secret)

			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			_, err = c.GetCredential(canceled, dbauth.Request{})
			require.ErrorIs(t, err, context.Canceled)
		})
	}
}

func TestSettingsValidate(t *testing.T) {
	require.NoError(t, (&Settings{RefreshInterval: time.Minute}).Validate())
	require.ErrorIs(t, (&Settings{RefreshInterval: -1}).Validate(), errNegativeInterval)
	require.ErrorIs(t, (&Settings{DBAuth: DBAuthConfig{UsernameKey: "u"}}).Validate(), errUsernameKeyOnly)
}
