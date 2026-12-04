// Package browser drives an installed Chrome, Chromium or Edge over the
// Chrome DevTools Protocol for the preview, crawl and stream modes.
// STG never bundles or downloads a browser.
package browser

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// ErrNotFound means no supported browser is installed.
var ErrNotFound = errors.New("no Chrome, Chromium or Edge found; set the browser path in Settings (hit mode still works)")

func candidates() []string {
	switch runtime.GOOS {
	case "windows":
		var out []string
		for _, base := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LocalAppData")} {
			if base == "" {
				continue
			}
			out = append(out,
				filepath.Join(base, "Google", "Chrome", "Application", "chrome.exe"),
				filepath.Join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
				filepath.Join(base, "Chromium", "Application", "chrome.exe"))
		}
		return out
	case "darwin":
		home, _ := os.UserHomeDir()
		apps := []string{
			"Google Chrome.app/Contents/MacOS/Google Chrome",
			"Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"Chromium.app/Contents/MacOS/Chromium",
		}
		var out []string
		for _, a := range apps {
			out = append(out, filepath.Join("/Applications", a))
		}
		for _, a := range apps {
			out = append(out, filepath.Join(home, "Applications", a))
		}
		return out
	}
	return []string{
		"/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/opt/google/chrome/chrome",
		"/usr/bin/chromium", "/usr/bin/chromium-browser", "/snap/bin/chromium",
		"/usr/bin/microsoft-edge", "/usr/bin/microsoft-edge-stable", "/opt/microsoft/msedge/msedge",
		"/var/lib/flatpak/exports/bin/org.chromium.Chromium", "/var/lib/flatpak/exports/bin/com.google.Chrome",
	}
}

var pathNames = []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "msedge", "chrome"}

func usable(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// Detect returns the browser to use: override if set (and present),
// otherwise the first known install location, otherwise a PATH search.
func Detect(override string) (string, error) {
	if override != "" {
		if usable(override) {
			return override, nil
		}
		return "", errors.New("configured browser path does not exist: " + override)
	}
	for _, p := range candidates() {
		if usable(p) {
			return p, nil
		}
	}
	for _, n := range pathNames {
		if p, err := exec.LookPath(n); err == nil {
			return p, nil
		}
	}
	return "", ErrNotFound
}

// SnapName returns the snap package name if bin is a snap-packaged browser
// (e.g. /snap/bin/chromium), else "".
func SnapName(bin string) string {
	if runtime.GOOS != "linux" {
		return ""
	}
	if filepath.Dir(bin) == "/snap/bin" {
		return filepath.Base(bin)
	}
	if target, err := os.Readlink(bin); err == nil && filepath.Base(target) == "snap" {
		return filepath.Base(bin)
	}
	return ""
}

// ProfileDir returns the user data dir to launch bin with.
//
// A snap-confined browser cannot write to the system temp dir, nor to
// hidden directories in the user's home such as ~/.cache: the snap "home"
// interface excludes dot-directories. The one place it can always write is
// its own ~/snap/<name>/common, so snap browsers get a profile there.
// Other browsers use the configured directory.
func ProfileDir(bin, configured string) string {
	name := SnapName(bin)
	if name == "" {
		return configured
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return configured
	}
	snapHome := filepath.Join(home, "snap", name)
	if rel, err := filepath.Rel(snapHome, configured); err == nil && rel != ".." && !filepath.IsAbs(rel) && len(rel) > 0 && rel[0] != '.' {
		return configured // the user already pointed it inside the snap's area
	}
	return filepath.Join(snapHome, "common", "stg-profile")
}
