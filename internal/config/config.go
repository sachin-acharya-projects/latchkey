// Package config loads Latchkey's static (bootstrap) configuration from an
// optional TOML file and LATCH_* environment variables (env wins).
//
// It is shaped to fit the home-server repo (server-configs): database name
// and user arrive as plain env vars generated from services.conf, and every
// secret is a file under /run/secrets. See docs/13-operations.md.
package config

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

// Config is the whole static configuration.
type Config struct {
	Server    Server    `toml:"server"`
	Database  Database  `toml:"database"`
	Security  Security  `toml:"security"`
	Features  Features  `toml:"features"`
	Log       Log       `toml:"log"`
	Bootstrap Bootstrap `toml:"bootstrap"`
}

// Server settings.
type Server struct {
	ExternalURL    string   `toml:"external_url" env:"LATCH_SERVER_EXTERNAL_URL"`
	HTTPListen     string   `toml:"http_listen" env:"LATCH_SERVER_HTTP_LISTEN"`
	CookieDomain   string   `toml:"cookie_domain" env:"LATCH_SERVER_COOKIE_DOMAIN"`
	TrustedProxies []string `toml:"trusted_proxies" env:"LATCH_SERVER_TRUSTED_PROXIES"`
}

// Database settings. Either DSN/DSNFile, or the parts (host, port, name,
// user, password file) — the parts match how server-configs provisions
// every other service.
type Database struct {
	DSN          string `toml:"dsn" env:"LATCH_DATABASE_DSN"`
	DSNFile      string `toml:"dsn_file" env:"LATCH_DATABASE_DSN_FILE"`
	Host         string `toml:"host" env:"LATCH_DATABASE_HOST"`
	Port         int    `toml:"port" env:"LATCH_DATABASE_PORT"`
	Name         string `toml:"name" env:"LATCH_DATABASE_NAME"`
	User         string `toml:"user" env:"LATCH_DATABASE_USER"`
	Password     string `toml:"password" env:"LATCH_DATABASE_PASSWORD"`
	PasswordFile string `toml:"password_file" env:"LATCH_DATABASE_PASSWORD_FILE"`
	SSLMode      string `toml:"sslmode" env:"LATCH_DATABASE_SSLMODE"`
	// DataDir holds the SQLite database used when no database is
	// configured at all (default "data"; the container image uses
	// /var/lib/latchkey, which should be a volume).
	DataDir string `toml:"data_dir" env:"LATCH_DATA_DIR"`
}

// Security settings.
type Security struct {
	MasterKeyFile string `toml:"master_key_file" env:"LATCH_SECURITY_MASTER_KEY_FILE"`
}

// Features toggles optional subsystems; disabled ones start no listener.
type Features struct {
	LDAP            bool `toml:"ldap" env:"LATCH_FEATURES_LDAP"`
	SAML            bool `toml:"saml" env:"LATCH_FEATURES_SAML"`
	SCIM            bool `toml:"scim" env:"LATCH_FEATURES_SCIM"`
	DockerDiscovery bool `toml:"docker_discovery" env:"LATCH_FEATURES_DOCKER_DISCOVERY"`
}

// Log settings.
type Log struct {
	Level  string `toml:"level" env:"LATCH_LOG_LEVEL"`   // debug | info | warn | error
	Format string `toml:"format" env:"LATCH_LOG_FORMAT"` // json | text
}

// Bootstrap settings, used on first start only.
type Bootstrap struct {
	AdminUsername     string `toml:"admin_username" env:"LATCH_BOOTSTRAP_ADMIN_USERNAME"`
	AdminEmail        string `toml:"admin_email" env:"LATCH_BOOTSTRAP_ADMIN_EMAIL"`
	AdminPasswordFile string `toml:"admin_password_file" env:"LATCH_BOOTSTRAP_ADMIN_PASSWORD_FILE"`
	GitOpsFile        string `toml:"gitops_file" env:"LATCH_BOOTSTRAP_GITOPS_FILE"`
	GitOpsMode        string `toml:"gitops_mode" env:"LATCH_BOOTSTRAP_GITOPS_MODE"` // apply | plan-only | off
}

// Defaults returns the built-in configuration. The trusted proxy ranges are
// the private ranges Docker networks use (same as Authentik's setting in
// server-configs).
func Defaults() Config {
	return Config{
		Server: Server{
			HTTPListen:     ":9000",
			TrustedProxies: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		},
		Database:  Database{Port: 5432, SSLMode: "disable", DataDir: "data"},
		Log:       Log{Level: "info", Format: "json"},
		Bootstrap: Bootstrap{GitOpsMode: "apply"},
	}
}

// Load reads defaults, then the TOML file (if path is non-empty), then
// LATCH_* environment variables, and validates the result.
func Load(path string, getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	c := Defaults()
	if path != "" {
		md, err := toml.DecodeFile(path, &c)
		if err != nil {
			return c, fmt.Errorf("config %s: %w", path, err)
		}
		if und := md.Undecoded(); len(und) > 0 {
			return c, fmt.Errorf("config %s: unknown keys %v", path, und)
		}
	}
	if err := applyEnv(reflect.ValueOf(&c).Elem(), getenv); err != nil {
		return c, err
	}
	return c, c.Validate()
}

func applyEnv(v reflect.Value, getenv func(string) string) error {
	t := v.Type()
	for i := range t.NumField() {
		f, fv := t.Field(i), v.Field(i)
		if f.Type.Kind() == reflect.Struct {
			if err := applyEnv(fv, getenv); err != nil {
				return err
			}
			continue
		}
		name := f.Tag.Get("env")
		if name == "" {
			continue
		}
		raw, ok := lookup(getenv, name)
		if !ok {
			continue
		}
		switch fv.Kind() {
		case reflect.String:
			fv.SetString(raw)
		case reflect.Bool:
			b, err := strconv.ParseBool(raw)
			if err != nil {
				return fmt.Errorf("%s: expected true/false, got %q", name, raw)
			}
			fv.SetBool(b)
		case reflect.Int:
			n, err := strconv.Atoi(raw)
			if err != nil {
				return fmt.Errorf("%s: expected a number, got %q", name, raw)
			}
			fv.SetInt(int64(n))
		case reflect.Slice: // []string: comma- or space-separated
			parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' })
			fv.Set(reflect.ValueOf(parts))
		}
	}
	return nil
}

// lookup treats an empty value as unset, so an empty line in a shared
// env file does not wipe a default.
func lookup(getenv func(string) string, name string) (string, bool) {
	v := strings.TrimSpace(getenv(name))
	return v, v != ""
}

// Validate checks the configuration for mistakes that would otherwise show
// up later as confusing runtime errors.
func (c Config) Validate() error {
	var errs []error
	if c.Server.ExternalURL != "" {
		u, err := url.Parse(c.Server.ExternalURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			errs = append(errs, fmt.Errorf("server.external_url must be an absolute URL, got %q", c.Server.ExternalURL))
		}
	}
	if _, _, err := net.SplitHostPort(c.Server.HTTPListen); err != nil {
		errs = append(errs, fmt.Errorf("server.http_listen: %w", err))
	}
	for _, p := range c.Server.TrustedProxies {
		if _, err := netip.ParsePrefix(p); err != nil {
			errs = append(errs, fmt.Errorf("server.trusted_proxies: %q is not a CIDR", p))
		}
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("log.level must be debug, info, warn or error, got %q", c.Log.Level))
	}
	switch c.Log.Format {
	case "json", "text":
	default:
		errs = append(errs, fmt.Errorf("log.format must be json or text, got %q", c.Log.Format))
	}
	switch c.Bootstrap.GitOpsMode {
	case "apply", "plan-only", "off":
	default:
		errs = append(errs, fmt.Errorf("bootstrap.gitops_mode must be apply, plan-only or off, got %q", c.Bootstrap.GitOpsMode))
	}
	d := c.Database
	if (d.DSN != "" || d.DSNFile != "") && (d.Host != "" || d.Name != "") {
		errs = append(errs, errors.New("database: set either dsn/dsn_file or host/name/user, not both"))
	}
	if d.Password != "" && d.PasswordFile != "" {
		errs = append(errs, errors.New("database: set either password or password_file, not both"))
	}
	return errors.Join(errs...)
}

// IsFallback reports whether no database is configured, so the built-in
// SQLite database in DataDir is used.
func (d Database) IsFallback() bool {
	return d.DSN == "" && d.DSNFile == "" && d.Host == "" && d.Name == ""
}

// ConnString returns the connection string, reading secret files as needed.
func (d Database) ConnString(readFile func(string) ([]byte, error)) (string, error) {
	if readFile == nil {
		readFile = os.ReadFile
	}
	switch {
	case d.DSN != "":
		return d.DSN, nil
	case d.DSNFile != "":
		b, err := readFile(d.DSNFile)
		if err != nil {
			return "", fmt.Errorf("database.dsn_file: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	case d.IsFallback():
		return "sqlite://" + filepath.Join(d.DataDir, "latchkey.db"), nil
	}
	if d.Host == "" || d.Name == "" || d.User == "" {
		return "", errors.New("database: host, name and user are all required")
	}
	pw := d.Password
	if d.PasswordFile != "" {
		b, err := readFile(d.PasswordFile)
		if err != nil {
			return "", fmt.Errorf("database.password_file: %w", err)
		}
		pw = strings.TrimRight(string(b), "\r\n")
	}
	u := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(d.User, pw),
		Host:     net.JoinHostPort(d.Host, strconv.Itoa(d.Port)),
		Path:     "/" + d.Name,
		RawQuery: url.Values{"sslmode": {d.SSLMode}}.Encode(),
	}
	return u.String(), nil
}

// MinMasterKeyLen is the minimum length of the master key file content.
const MinMasterKeyLen = 32

// MasterKey reads the master key file and derives a 32-byte key from it.
// Any random string of at least 32 characters is accepted (server-configs'
// `make secrets` generates such strings), so the file needs no special
// format. Sub-keys are derived from this with HKDF elsewhere.
func (s Security) MasterKey(readFile func(string) ([]byte, error)) ([]byte, error) {
	if readFile == nil {
		readFile = os.ReadFile
	}
	if s.MasterKeyFile == "" {
		return nil, errors.New("security.master_key_file is not set (LATCH_SECURITY_MASTER_KEY_FILE)")
	}
	b, err := readFile(s.MasterKeyFile)
	if err != nil {
		return nil, fmt.Errorf("security.master_key_file: %w", err)
	}
	raw := strings.TrimRight(string(b), "\r\n")
	if len(raw) < MinMasterKeyLen {
		return nil, fmt.Errorf("security.master_key_file: key is %d characters; at least %d are required", len(raw), MinMasterKeyLen)
	}
	sum := sha256.Sum256([]byte("latchkey master key v1\x00" + raw))
	return sum[:], nil
}
