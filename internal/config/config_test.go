package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"stg/internal/config"
	"stg/internal/model"
)

func TestDefaultsAndRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stg", "config.yaml")
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.UI.Theme != "clean" || c.Limits.MaxConcurrency != 8 || c.Limits.MaxTotalBytes != 2<<30 {
		t.Errorf("defaults: %+v", c)
	}
	c.UI.Theme = "retro"
	c.Verdict.CustomToken = "tok"
	c.Verdict.BlockPortalIPs = []string{"192.0.2.1"}
	c.Limits.MaxTotalBytes = 500 << 20
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.UI.Theme != "retro" || got.Verdict.CustomToken != "tok" || got.Limits.MaxTotalBytes != 500<<20 ||
		len(got.Verdict.BlockPortalIPs) != 1 {
		t.Errorf("round trip: %+v", got)
	}
}

func TestRejectsBadConfig(t *testing.T) {
	dir := t.TempDir()
	for name, src := range map[string]string{
		"theme":   "ui: { theme: neon }",
		"unknown": "ui: { themee: clean }",
		"conc":    "limits: { max_concurrency: 500 }",
	} {
		p := filepath.Join(dir, name+".yaml")
		os.WriteFile(p, []byte(src), 0o600)
		if _, err := config.Load(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A snap-confined Chromium cannot use the system temp dir.
func TestBrowserProfileIsUnderHome(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip(err)
	}
	dir := config.Default().Browser.UserDataDir
	if !strings.HasPrefix(dir, home) || strings.HasPrefix(dir, os.TempDir()+string(os.PathSeparator)) {
		t.Errorf("profile dir %q must be under %q and not in the temp dir", dir, home)
	}
}

func TestDurationAndByteSize(t *testing.T) {
	var v struct {
		D model.Duration
		B model.ByteSize
	}
	for src, want := range map[string][2]int64{
		"{d: 500ms, b: 2GB}":  {int64(500 * time.Millisecond), 2 << 30},
		"{d: 15s, b: 500MB}":  {int64(15 * time.Second), 500 << 20},
		"{d: 3, b: 1024}":     {int64(3 * time.Second), 1024},
		"{d: 1m30s, b: 64kb}": {int64(90 * time.Second), 64 << 10},
	} {
		if err := yaml.Unmarshal([]byte(src), &v); err != nil {
			t.Errorf("%s: %v", src, err)
			continue
		}
		if int64(v.D) != want[0] || int64(v.B) != want[1] {
			t.Errorf("%s: got %v / %d", src, v.D.D(), v.B)
		}
	}
	for _, src := range []string{"{d: soon}", "{d: -5s}", "{b: lots}", "{b: -1MB}"} {
		if err := yaml.Unmarshal([]byte(src), &v); err == nil {
			t.Errorf("%s: accepted", src)
		}
	}
}
