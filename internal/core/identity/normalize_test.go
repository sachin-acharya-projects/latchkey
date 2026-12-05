package identity

import (
	"errors"
	"testing"
)

func TestUsernameKey(t *testing.T) {
	same := []string{"Alice", "ALICE", " alice ", "ａｌｉｃｅ"}
	for _, s := range same {
		k, err := UsernameKey(s)
		if err != nil || k != "alice" {
			t.Errorf("UsernameKey(%q) = %q, %v; want alice", s, k, err)
		}
	}
	if k, _ := UsernameKey("Straße"); k != "strasse" {
		t.Errorf("case folding: got %q", k)
	}
	for _, s := range []string{"ab", "-alice", "al ice", "al@ice", "alice!", "\u0301abc", string(make([]rune, 65))} {
		if _, err := UsernameKey(s); !errors.Is(err, ErrInvalidUsername) {
			t.Errorf("UsernameKey(%q) should fail", s)
		}
	}
	for _, s := range []string{"sachin-acharya", "j.doe", "user_01", "दिनेश", "सचिन"} {
		if _, err := UsernameKey(s); err != nil {
			t.Errorf("UsernameKey(%q): %v", s, err)
		}
	}
}

func TestEmailKey(t *testing.T) {
	if k, err := EmailKey(" Alice@Example.COM "); err != nil || k != "alice@example.com" {
		t.Fatalf("%q %v", k, err)
	}
	for _, s := range []string{"nope", "a@b", "@x.com", "a b@x.com", "a@@x.com"} {
		if _, err := EmailKey(s); err == nil {
			t.Errorf("EmailKey(%q) should fail", s)
		}
	}
}
