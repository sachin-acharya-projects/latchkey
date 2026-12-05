// Package version holds build metadata set with -ldflags.
package version

// Build metadata, overridden at link time.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// String renders the version for humans.
func String() string { return Version + " (" + Commit + ", " + Date + ")" }
