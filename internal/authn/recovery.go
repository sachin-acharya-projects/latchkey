package authn

import (
	"crypto/rand"
	"crypto/sha256"
	"strings"
)

// Recovery codes: 10 single-use codes like "k7mq-3xwd-9fpa" (60 bits each),
// from an alphabet without look-alike characters.
const (
	RecoveryCodeCount = 10
	recoveryAlphabet  = "23456789abcdefghjkmnpqrstuvwxyz" // no 0/o, 1/l/i
)

// NewRecoveryCodes returns fresh codes (show once) and their hashes (store).
func NewRecoveryCodes() (codes []string, hashes [][]byte) {
	for range RecoveryCodeCount {
		b := make([]byte, 12)
		if _, err := rand.Read(b); err != nil {
			panic(err)
		}
		var sb strings.Builder
		for i, x := range b {
			if i > 0 && i%4 == 0 {
				sb.WriteByte('-')
			}
			sb.WriteByte(recoveryAlphabet[int(x)%len(recoveryAlphabet)])
		}
		c := sb.String()
		codes = append(codes, c)
		hashes = append(hashes, HashRecoveryCode(c))
	}
	return codes, hashes
}

// HashRecoveryCode normalizes (case, spaces, dashes) and hashes a code.
func HashRecoveryCode(code string) []byte {
	c := strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
	h := sha256.Sum256([]byte("latchkey recovery v1\x00" + c))
	return h[:]
}
