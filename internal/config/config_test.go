package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func files(m map[string]string) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		if v, ok := m[p]; ok {
			return []byte(v), nil
		}
		return nil, os.ErrNotExist
	}
}

// The exact shape server-configs produces: name/user from services.env,
// password from a Docker secret, host on the db_net network.
func TestServerConfigsStyleDatabase(t *testing.T) {
	c, err := Load("", env(map[string]string{
		"LATCH_DATABASE_HOST":          "postgres",
		"LATCH_DATABASE_NAME":          "latchkey_db",
		"LATCH_DATABASE_USER":          "latchkey_user",
		"LATCH_DATABASE_PASSWORD_FILE": "/run/secrets/latchkey_db_password",
		"PUID":                         "1000", // unrelated shared env is ignored
	}))
	if err != nil {
		t.Fatal(err)
	}
	dsn, err := c.Database.ConnString(files(map[string]string{"/run/secrets/latchkey_db_password": "a+b/c=d@e:f\n"}))
	if err != nil {
		t.Fatal(err)
	}
	want := "postgres://latchkey_user:a+b%2Fc=d%40e%3Af@postgres:5432/latchkey_db?sslmode=disable"
	if dsn != want {
		t.Fatalf("dsn\n got %s\nwant %s", dsn, want)
	}
}

func TestDSNVariants(t *testing.T) {
	c, _ := Load("", env(map[string]string{"LATCH_DATABASE_DSN": "sqlite:///data/lk.db"}))
	if d, _ := c.Database.ConnString(nil); d != "sqlite:///data/lk.db" {
		t.Fatal(d)
	}
	c, _ = Load("", env(map[string]string{"LATCH_DATABASE_DSN_FILE": "/s/dsn"}))
	if d, _ := c.Database.ConnString(files(map[string]string{"/s/dsn": "postgres://x\n"})); d != "postgres://x" {
		t.Fatal(d)
	}
	// Nothing configured: fall back to SQLite in the data directory.
	c, _ = Load("", env(nil))
	if d, _ := c.Database.ConnString(nil); d != "sqlite://data/latchkey.db" || !c.Database.IsFallback() {
		t.Fatal(d)
	}
	c, _ = Load("", env(map[string]string{"LATCH_DATA_DIR": "/var/lib/latchkey"}))
	if d, _ := c.Database.ConnString(nil); d != "sqlite:///var/lib/latchkey/latchkey.db" {
		t.Fatal(d)
	}
	if _, err := Load("", env(map[string]string{"LATCH_DATABASE_DSN": "x", "LATCH_DATABASE_HOST": "y"})); err == nil {
		t.Fatal("dsn and host together should be rejected")
	}
}

func TestFileThenEnvAndValidation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "latchkey.toml")
	_ = os.WriteFile(p, []byte(`
[server]
external_url = "https://auth.home.example"
cookie_domain = "home.example"
[features]
ldap = true
[log]
level = "debug"
`), 0o600)
	c, err := Load(p, env(map[string]string{"LATCH_LOG_LEVEL": "warn", "LATCH_SERVER_TRUSTED_PROXIES": "172.18.0.0/16, 10.0.0.0/8"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Log.Level != "warn" || !c.Features.LDAP || len(c.Server.TrustedProxies) != 2 || c.Server.HTTPListen != ":9000" {
		t.Fatalf("%+v", c)
	}
	_ = os.WriteFile(p, []byte("[server]\nexternal_ulr = \"typo\"\n"), 0o600)
	if _, err := Load(p, env(nil)); err == nil || !strings.Contains(err.Error(), "unknown keys") {
		t.Fatalf("typo in key must be reported: %v", err)
	}
	for k, v := range map[string]string{
		"LATCH_SERVER_EXTERNAL_URL": "auth.home.example", "LATCH_LOG_LEVEL": "loud",
		"LATCH_SERVER_TRUSTED_PROXIES": "docker", "LATCH_FEATURES_LDAP": "yes please",
	} {
		if _, err := Load("", env(map[string]string{k: v})); err == nil {
			t.Errorf("%s=%q should be rejected", k, v)
		}
	}
}

func TestMasterKey(t *testing.T) {
	s := Security{MasterKeyFile: "/run/secrets/latchkey_master_key"}
	k1, err := s.MasterKey(files(map[string]string{s.MasterKeyFile: "0rH56jEjhGOfHim0uedykIdC6t59xETGWm0D6uXPR0o=\n"}))
	if err != nil || len(k1) != 32 {
		t.Fatal(err)
	}
	k2, _ := s.MasterKey(files(map[string]string{s.MasterKeyFile: "0rH56jEjhGOfHim0uedykIdC6t59xETGWm0D6uXPR0o="}))
	if string(k1) != string(k2) {
		t.Fatal("trailing newline must not change the key")
	}
	if _, err := s.MasterKey(files(map[string]string{s.MasterKeyFile: "short"})); err == nil {
		t.Fatal("short key must be rejected")
	}
}
