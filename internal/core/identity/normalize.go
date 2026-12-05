// Package identity holds rules for usernames and emails. The full
// confusable-skeleton and reservation rules for per-app identities arrive in
// phase P2 (docs/05-identity-and-per-app-identity.md); this file provides the
// normalization every username already goes through.
package identity

import (
	"errors"
	"fmt"
	"strings"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// Username rules (docs/05): 3–64 characters after normalization; letters,
// digits, '.', '-' and '_'; must start with a letter or digit.
const (
	MinUsernameLen = 3
	MaxUsernameLen = 64
)

// ErrInvalidUsername wraps every username validation failure.
var ErrInvalidUsername = errors.New("invalid username")

var folder = cases.Fold()

// UsernameKey returns the normalized form used for uniqueness: Unicode NFKC,
// then case folding. "Alice", "ALICE" and "ａｌｉｃｅ" (full-width) share a key.
func UsernameKey(username string) (string, error) {
	key := norm.NFKC.String(folder.String(norm.NFKC.String(strings.TrimSpace(username))))
	n := len([]rune(key))
	if n < MinUsernameLen || n > MaxUsernameLen {
		return "", fmt.Errorf("%w: must be %d–%d characters", ErrInvalidUsername, MinUsernameLen, MaxUsernameLen)
	}
	for i, r := range key {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r):
		case unicode.IsMark(r) && i > 0: // combining marks, e.g. Devanagari vowel signs
		case (r == '.' || r == '-' || r == '_') && i > 0:
		default:
			return "", fmt.Errorf("%w: %q is not allowed here (letters, digits, . - _ only; start with a letter or digit)", ErrInvalidUsername, r)
		}
	}
	return key, nil
}

// EmailKey returns the lower-cased, trimmed email used for uniqueness, or an
// error when the value is clearly not an email address.
func EmailKey(email string) (string, error) {
	e := strings.ToLower(strings.TrimSpace(email))
	local, domain, ok := strings.Cut(e, "@")
	if !ok || local == "" || !strings.Contains(domain, ".") || strings.ContainsAny(e, " \t\r\n") || strings.Count(e, "@") != 1 {
		return "", fmt.Errorf("invalid email address %q", email)
	}
	return e, nil
}
