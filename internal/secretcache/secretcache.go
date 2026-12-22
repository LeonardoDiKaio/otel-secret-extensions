// Copyright 2026 Kaio Fonseca
// SPDX-License-Identifier: Apache-2.0

// Package secretcache keeps one secret in memory, refreshes it in the
// background and hands it to other Collector components.
//
// A Cache satisfies two contracts of opentelemetry-collector-contrib:
//
//   - SecretProvider (GetSecret and OnChange), used by the basic_auth extension.
//     That interface lives in an internal package upstream, so it is matched
//     structurally instead of imported.
//   - dbauth.Provider (GetCredential), used by the database receivers.
package secretcache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/open-telemetry/opentelemetry-collector-contrib/extension/dbauth"
	"go.uber.org/zap"
)

const (
	// DefaultRefreshInterval bounds how long a rotated secret stays unnoticed.
	DefaultRefreshInterval = 15 * time.Minute

	fetchTimeout = 30 * time.Second
	minRetry     = 30 * time.Second
	// jitter spreads the refreshes of a large fleet so that Collectors started
	// together do not reach the vault together.
	jitter = 0.1
)

var (
	errNotLoaded        = errors.New("secret not loaded yet")
	errNegativeInterval = errors.New("`refresh_interval` must not be negative")
	errUsernameKeyOnly  = errors.New("`db_auth.password_key` is required when `db_auth.username_key` is set")
)

// Settings are the options shared by every extension of this module.
type Settings struct {
	// RefreshInterval is the time between two reads of the vault. Zero disables
	// the refresh, so the secret is read only once, at start.
	RefreshInterval time.Duration `mapstructure:"refresh_interval"`
	// DBAuth maps the secret to a database credential.
	DBAuth DBAuthConfig `mapstructure:"db_auth"`
	// prevent unkeyed literal initialization
	_ struct{}
}

// DBAuthConfig says how a database receiver reads the secret. When it is empty
// the whole secret is the password and the receiver keeps its own username.
type DBAuthConfig struct {
	// UsernameKey is the JSON key of the username. Optional.
	UsernameKey string `mapstructure:"username_key"`
	// PasswordKey is the JSON key of the password.
	PasswordKey string `mapstructure:"password_key"`
	// prevent unkeyed literal initialization
	_ struct{}
}

// Validate checks the shared options.
func (s *Settings) Validate() error {
	var errs []error
	if s.RefreshInterval < 0 {
		errs = append(errs, errNegativeInterval)
	}
	if s.DBAuth.UsernameKey != "" && s.DBAuth.PasswordKey == "" {
		errs = append(errs, errUsernameKeyOnly)
	}
	return errors.Join(errs...)
}

// FetchFunc reads the current secret from the vault. Its errors are logged, so
// they must never contain secret material.
type FetchFunc func(ctx context.Context) (string, error)

// Cache holds the last good value of one secret.
type Cache struct {
	settings Settings
	logger   *zap.Logger
	fetch    FetchFunc

	mu        sync.RWMutex
	value     string
	loaded    bool
	callbacks []func(string)

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

var _ dbauth.Provider = (*Cache)(nil)

// New returns a Cache that is empty until Start.
func New(settings Settings, logger *zap.Logger) *Cache {
	return &Cache{settings: settings, logger: logger}
}

// Start reads the secret once and then refreshes it in the background. It fails
// when the first read fails: running without credentials would only move the
// error to every component that depends on this one.
func (c *Cache) Start(ctx context.Context, fetch FetchFunc) error {
	c.fetch = fetch
	if _, err := c.refresh(ctx); err != nil {
		return fmt.Errorf("initial secret fetch: %w", err)
	}
	if c.settings.RefreshInterval == 0 {
		return nil
	}
	// The start context ends when the Collector has started.
	loopCtx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.wg.Go(func() { c.loop(loopCtx) })
	return nil
}

// Shutdown stops the refresh and forgets the secret.
func (c *Cache) Shutdown(context.Context) error {
	if c.cancel != nil {
		c.cancel()
	}
	c.wg.Wait()

	c.mu.Lock()
	defer c.mu.Unlock()
	c.value, c.loaded, c.callbacks = "", false, nil
	return nil
}

// GetSecret returns the cached secret.
func (c *Cache) GetSecret(context.Context) (string, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.loaded {
		return "", errNotLoaded
	}
	return c.value, nil
}

// OnChange registers a callback for new values. Every callback is kept, since
// several components may share one extension.
func (c *Cache) OnChange(fn func(newValue string)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.callbacks = append(c.callbacks, fn)
}

// GetCredential returns the cached secret as a database credential.
func (c *Cache) GetCredential(ctx context.Context, _ dbauth.Request) (*dbauth.Credential, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raw, err := c.GetSecret(ctx)
	if err != nil {
		return nil, err
	}
	keys := c.settings.DBAuth
	if keys.PasswordKey == "" {
		return &dbauth.Credential{Secret: raw}, nil
	}

	var fields map[string]any
	if json.Unmarshal([]byte(raw), &fields) != nil {
		// The JSON error can quote the input, so it is left out.
		return nil, errors.New("`db_auth.password_key` is set but the secret is not a JSON object")
	}
	password, err := stringField(fields, keys.PasswordKey)
	if err != nil {
		return nil, err
	}
	cred := &dbauth.Credential{Secret: password}
	if keys.UsernameKey != "" {
		username, err := stringField(fields, keys.UsernameKey)
		if err != nil {
			return nil, err
		}
		cred.Username = &username
	}
	return cred, nil
}

func stringField(fields map[string]any, key string) (string, error) {
	value, ok := fields[key].(string)
	if !ok {
		return "", fmt.Errorf("key %q is missing from the secret or is not a string", key)
	}
	return value, nil
}

func (c *Cache) loop(ctx context.Context) {
	failures := 0
	timer := time.NewTimer(c.nextDelay(failures))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		changed, err := c.refresh(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			failures++
			c.logger.Error("Failed to refresh the secret, keeping the last good value",
				zap.Int("consecutive_failures", failures), zap.Error(err))
		default:
			failures = 0
			if changed {
				c.logger.Info("Secret rotated")
			}
		}
		timer.Reset(c.nextDelay(failures))
	}
}

// nextDelay returns the refresh interval, or a shorter exponential backoff
// after a failure, with jitter.
func (c *Cache) nextDelay(failures int) time.Duration {
	delay := c.settings.RefreshInterval
	if failures > 0 {
		delay = min(delay, minRetry<<min(failures-1, 10))
	}
	return time.Duration(float64(delay) * (1 - jitter + 2*jitter*rand.Float64()))
}

func (c *Cache) refresh(ctx context.Context) (changed bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	value, err := c.fetch(ctx)
	if err != nil {
		return false, err
	}
	if value == "" {
		return false, errors.New("the vault returned an empty secret")
	}

	c.mu.Lock()
	if c.loaded && c.value == value {
		c.mu.Unlock()
		return false, nil
	}
	c.value, c.loaded = value, true
	callbacks := slices.Clone(c.callbacks)
	c.mu.Unlock()

	// Called without the lock, so a callback may use the Cache.
	for _, fn := range callbacks {
		fn(value)
	}
	return true, nil
}
