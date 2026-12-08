//go:build !windows

package browser

// tieToParent is only needed on Windows; see proc_windows.go.
func tieToParent(int) func() { return func() {} }
