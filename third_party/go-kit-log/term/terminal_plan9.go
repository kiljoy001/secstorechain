//go:build plan9
// +build plan9

package term

import "io"

// IsTerminal always returns false on Plan 9 in this build.
func IsTerminal(w io.Writer) bool { return false }
