// Copyright 2026 Kaio Fonseca
// SPDX-License-Identifier: Apache-2.0

package conjurextension

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
)

// maxResponseBytes is far above the size of any credential.
const maxResponseBytes = 1 << 20

// client speaks the two calls of the Conjur REST API that are needed: sign in
// and read variables.
type client struct {
	cfg  *Config
	http *http.Client
}

func newClient(ctx context.Context, cfg *Config) (*client, error) {
	tlsConfig, err := cfg.TLS.LoadTLSConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("load the TLS configuration: %w", err)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	return &client{cfg: cfg, http: &http.Client{
		Transport: transport,
		// A redirect could send the API key or the JWT to another server.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// fetch signs in and reads the configured variables. The access token lives for
// a few minutes only, so it is not kept between refreshes.
func (c *client) fetch(ctx context.Context) (string, error) {
	token, err := c.authenticate(ctx)
	if err != nil {
		return "", fmt.Errorf("sign in to Conjur: %w", err)
	}
	value, err := c.read(ctx, token)
	if err != nil {
		return "", fmt.Errorf("read from Conjur: %w", err)
	}
	return value, nil
}

func (c *client) authenticate(ctx context.Context) ([]byte, error) {
	if c.cfg.Auth.JWT.HasValue() {
		jwt := c.cfg.Auth.JWT.Get()
		token, err := readCredentialFile(jwt.TokenFile)
		if err != nil {
			return nil, err
		}
		path := []string{"authn-jwt", jwt.ServiceID, c.cfg.Account}
		if jwt.HostID != "" {
			path = append(path, jwt.HostID)
		}
		return c.do(ctx, http.MethodPost, c.url(append(path, "authenticate")...),
			url.Values{"jwt": {token}}.Encode(), "Content-Type", "application/x-www-form-urlencoded")
	}

	apiKey := c.cfg.Auth.APIKey.Get()
	if err := checkPrivate(apiKey.APIKeyFile); err != nil {
		return nil, err
	}
	key, err := readCredentialFile(apiKey.APIKeyFile)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, http.MethodPost, c.url("authn", c.cfg.Account, apiKey.Login, "authenticate"),
		key, "Content-Type", "text/plain")
}

func (c *client) read(ctx context.Context, token []byte) (string, error) {
	authorization := fmt.Sprintf("Token token=%q", base64.StdEncoding.EncodeToString(token))
	if c.cfg.VariableID != "" {
		body, err := c.do(ctx, http.MethodGet, c.url("secrets", c.cfg.Account, "variable", c.cfg.VariableID),
			"", "Authorization", authorization)
		return string(body), err
	}

	// One request for all variables, so that a rotation cannot pair the old
	// username with the new password.
	ids := make([]string, 0, len(c.cfg.Variables))
	for _, id := range c.cfg.Variables {
		ids = append(ids, c.fullID(id))
	}
	body, err := c.do(ctx, http.MethodGet,
		c.url("secrets")+"?variable_ids="+url.QueryEscape(strings.Join(ids, ",")), "", "Authorization", authorization)
	if err != nil {
		return "", err
	}
	var values map[string]string
	if json.Unmarshal(body, &values) != nil {
		// The JSON error can quote the input, so it is left out.
		return "", errors.New("the response is not a JSON object of strings")
	}
	secret := make(map[string]string, len(c.cfg.Variables))
	for key, id := range c.cfg.Variables {
		value, ok := values[c.fullID(id)]
		if !ok {
			return "", fmt.Errorf("variable %q is missing from the response", id)
		}
		secret[key] = value
	}
	out, err := json.Marshal(secret) // map keys are sorted, so equal secrets compare equal
	return string(out), err
}

func (c *client) fullID(id string) string {
	return c.cfg.Account + ":variable:" + id
}

func (c *client) url(segments ...string) string {
	var b strings.Builder
	b.WriteString(strings.TrimRight(c.cfg.Endpoint, "/"))
	for _, s := range segments {
		b.WriteString("/" + url.PathEscape(s))
	}
	return b.String()
}

func (c *client) do(ctx context.Context, method, target, body, header, value string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set(header, value)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// The body is left out: errors are logged.
		return nil, fmt.Errorf("%s %s: unexpected status %s", method, req.URL.Path, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxResponseBytes {
		return nil, errors.New("the response is too large")
	}
	return data, nil
}

func readCredentialFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(data))
	if value == "" {
		return "", fmt.Errorf("file %q is empty", path)
	}
	return value, nil
}

// checkPrivate refuses a long-lived key that every user of the host can read,
// as ssh does. Windows has no equivalent permission bits.
func checkPrivate(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if perm := info.Mode().Perm(); perm&0o007 != 0 {
		return fmt.Errorf("file %q is accessible by every user (mode %#o), use 0400 or 0440", path, perm)
	}
	return nil
}
