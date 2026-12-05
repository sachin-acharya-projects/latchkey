package authz

// globMatch reports whether s matches pattern. '*' matches any sequence of
// characters (including '/' and ':'), '?' matches exactly one character.
// Matching is case-sensitive, like AWS IAM action/resource matching.
func globMatch(pattern, s string) bool {
	px, sx := 0, 0
	starPx, starSx := -1, 0
	for sx < len(s) {
		switch {
		case px < len(pattern) && (pattern[px] == '?' || pattern[px] == s[sx]):
			px++
			sx++
		case px < len(pattern) && pattern[px] == '*':
			starPx, starSx = px, sx
			px++
		case starPx >= 0:
			px = starPx + 1
			starSx++
			sx = starSx
		default:
			return false
		}
	}
	for px < len(pattern) && pattern[px] == '*' {
		px++
	}
	return px == len(pattern)
}

func anyGlob(patterns []string, s string) bool {
	for _, p := range patterns {
		if globMatch(p, s) {
			return true
		}
	}
	return false
}

// Match reports whether s matches the glob pattern ('*' any run, '?' one
// character), using the same rules as policy actions and resources.
func Match(pattern, s string) bool { return globMatch(pattern, s) }
