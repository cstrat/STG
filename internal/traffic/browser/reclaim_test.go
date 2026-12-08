package browser

import (
	"os"
	"path/filepath"
	"testing"
)

// A browser left running on the profile (as when STG is killed mid-run) must
// not stop the next campaign from starting.
func TestStartReclaimsProfile(t *testing.T) {
	if testing.Short() {
		t.Skip("browser tests skipped in -short mode")
	}
	path, err := Detect(os.Getenv("STG_TEST_BROWSER"))
	if err != nil {
		t.Skip("no browser installed: ", err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip(err)
	}
	base := ProfileDir(path, filepath.Join(home, "stg-test-cache", "profile"))
	if err := os.MkdirAll(filepath.Dir(base), 0o700); err != nil {
		t.Skip(err)
	}
	profile, err := os.MkdirTemp(filepath.Dir(base), "stg-test-reclaim-")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.RemoveAll(profile) })

	opts := Options{Path: path, UserDataDir: profile, Headless: true}
	orphan, err := Start(opts)
	if err != nil {
		t.Fatal("first start: ", err)
	}
	defer orphan.Close()

	next, err := Start(opts) // the first is still running on the profile
	if err != nil {
		t.Fatal("start with the profile still held: ", err)
	}
	defer next.Close()
	if next.Reclaimed == "" {
		t.Error("expected the second start to have had to reclaim the profile")
	}
	t.Logf("recovered from: %s", next.Reclaimed)
	if _, err := next.Tabs(1); err != nil {
		t.Error(err)
	}
}
