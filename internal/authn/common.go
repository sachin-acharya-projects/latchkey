package authn

import "strings"

// A short built-in list of the most common passwords that pass the length
// rule. TODO(P1): embed a larger breached-password list (top ~100k, ~1 MB)
// as planned in docs/06-authentication.md.
var commonPasswords = map[string]bool{}

func init() {
	for _, p := range strings.Fields(`1234567890 12345678910 123456789a qwertyuiop 1q2w3e4r5t
		password12 password123 password1234 passw0rd123 qwerty1234 qwerty12345 1qaz2wsx3edc
		iloveyou123 abcdefghij abc1234567 letmein123 welcome123 admin12345 administrator
		football123 baseball123 monkey1234 dragon1234 sunshine123 princess123 trustno1234
		0987654321 1111111111 0000000000 aaaaaaaaaa 1234512345 asdfghjkl1 zxcvbnm123`) {
		commonPasswords[p] = true
	}
}

func isCommon(pw string) bool { return commonPasswords[strings.ToLower(pw)] }
