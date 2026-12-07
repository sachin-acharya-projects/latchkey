package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// cliConfig is saved by `latch login` (0600) and can be overridden with
// LATCH_SERVER / LATCH_TOKEN.
type cliConfig struct {
	Server string `json:"server"`
	Token  string `json:"token"`
}

func cliConfigPath() (string, error) {
	if p := os.Getenv("LATCH_CLI_CONFIG"); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "latchkey", "cli.json"), nil
}

func loadCLIConfig() (cliConfig, error) {
	var c cliConfig
	if p, err := cliConfigPath(); err == nil {
		if b, err := os.ReadFile(p); err == nil { //nolint:gosec // user's own config file
			_ = json.Unmarshal(b, &c)
		}
	}
	if v := os.Getenv("LATCH_SERVER"); v != "" {
		c.Server = v
	}
	if v := os.Getenv("LATCH_TOKEN"); v != "" {
		c.Token = v
	}
	c.Server = strings.TrimRight(c.Server, "/")
	return c, nil
}

func saveCLIConfig(c cliConfig) (string, error) {
	p, err := cliConfigPath()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return p, os.WriteFile(p, b, 0o600)
}

// apiClient talks to a Latchkey server's REST API.
type apiClient struct {
	cfg  cliConfig
	http *http.Client
}

func newClient() (*apiClient, error) {
	c, err := loadCLIConfig()
	if err != nil {
		return nil, err
	}
	if c.Server == "" || c.Token == "" {
		return nil, errors.New("not logged in: run `latch login -server https://auth.example.com` (or set LATCH_SERVER and LATCH_TOKEN)")
	}
	return &apiClient{cfg: c, http: &http.Client{Timeout: 30 * time.Second}}, nil
}

// apiError is a problem document returned by the server.
type apiError struct {
	Status int    `json:"status"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Errors []struct {
		Field   string `json:"field"`
		Message string `json:"message"`
	} `json:"errors"`
}

func (e *apiError) Error() string {
	var b strings.Builder
	b.WriteString(e.Title)
	if e.Detail != "" {
		b.WriteString(": " + e.Detail)
	}
	for _, f := range e.Errors {
		fmt.Fprintf(&b, "\n  - %s: %s", f.Field, f.Message)
	}
	return b.String()
}

// do sends a request; out (optional) receives the JSON response.
func (c *apiClient) do(method, path string, query url.Values, body, out any) error {
	u := c.cfg.Server + "/api/v1" + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "latch-cli")
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach %s: %w", c.cfg.Server, err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if res.StatusCode >= 400 {
		var e apiError
		if json.Unmarshal(raw, &e) != nil || e.Title == "" {
			return fmt.Errorf("HTTP %d: %s", res.StatusCode, strings.TrimSpace(string(raw)))
		}
		return &e
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// resolveUser accepts a user id or a username and returns the id.
func (c *apiClient) resolveUser(ref string) (string, error) {
	ref = strings.TrimPrefix(ref, "user:")
	if len(ref) == 36 && strings.Count(ref, "-") == 4 {
		return ref, nil
	}
	var page struct {
		Data []map[string]any `json:"data"`
	}
	if err := c.do("GET", "/users", url.Values{"q": {ref}, "limit": {"500"}}, nil, &page); err != nil {
		return "", err
	}
	for _, u := range page.Data {
		if strings.EqualFold(fmt.Sprint(u["username"]), ref) {
			return fmt.Sprint(u["id"]), nil
		}
	}
	return "", fmt.Errorf("no user named %q", ref)
}

// resolvePrincipal turns "alice", "user:alice", "group:family" or
// "sa:ci" into the principal form the API expects.
func (c *apiClient) resolvePrincipal(ref string) (string, error) {
	switch {
	case strings.HasPrefix(ref, "group:"), strings.HasPrefix(ref, "sa:"):
		return ref, nil
	default:
		id, err := c.resolveUser(ref)
		return "user:" + id, err
	}
}

func newClientHTTP() *http.Client { return &http.Client{Timeout: 30 * time.Second} }

// raw sends a non-JSON body (e.g. an image).
func (c *apiClient) raw(method, path, contentType string, body []byte) error {
	req, err := http.NewRequest(method, c.cfg.Server+"/api/v1"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	req.Header.Set("Content-Type", contentType)
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach %s: %w", c.cfg.Server, err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		var e apiError
		if json.Unmarshal(raw, &e) != nil || e.Title == "" {
			return fmt.Errorf("HTTP %d", res.StatusCode)
		}
		return &e
	}
	return nil
}
