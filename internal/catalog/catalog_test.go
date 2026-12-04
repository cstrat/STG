package catalog_test

import (
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"stg/internal/catalog"
)

func TestDefaultCatalog(t *testing.T) {
	c := catalog.Default()
	if len(c.Categories) != 10 {
		t.Fatalf("default catalog has %d bundles, want exactly 10", len(c.Categories))
	}
	au := 0
	total := 0
	for _, cat := range c.Categories {
		if n := len(cat.URLs); n < 10 || n > 20 {
			t.Errorf("%s has %d URLs, want 10 to 20", cat.ID, n)
		}
		if len(cat.FortiGuard) == 0 {
			t.Errorf("%s lists no FortiGuard categories", cat.ID)
		}
		seen := map[string]bool{}
		for _, raw := range cat.URLs {
			if seen[raw] {
				t.Errorf("%s: duplicate URL %s", cat.ID, raw)
			}
			seen[raw] = true
			u, _ := url.Parse(raw)
			total++
			if strings.HasSuffix(u.Hostname(), ".au") {
				au++
			}
		}
	}
	if au*5 < total {
		t.Errorf("only %d of %d URLs are Australian", au, total)
	}
}

// The Security Risk bundle may only contain vendor-published test URLs.
func TestSecurityRiskBundleIsTestURLsOnly(t *testing.T) {
	allowed := []string{
		"fortiguard.com", "paloaltonetworks.com", "examplemalwaredomain.com", "internetbadguys.com",
		"examplebotnetdomain.com", "testsafebrowsing.appspot.com", "smartscreen.msft.net", "amtso.org", "eicar.org",
	}
	cat, ok := catalog.Default().Get("security-risk")
	if !ok {
		t.Fatal("no security-risk bundle")
	}
	for _, raw := range cat.URLs {
		u, _ := url.Parse(raw)
		host := u.Hostname()
		ok := false
		for _, a := range allowed {
			if host == a || strings.HasSuffix(host, "."+a) {
				ok = true
			}
		}
		if !ok {
			t.Errorf("%s is not on the list of vendor test hosts", raw)
		}
	}
}

func TestValidateAndRoundTrip(t *testing.T) {
	for name, src := range map[string]string{
		"bad id":       "categories:\n  - id: Has Space\n    urls: [https://a.example/]",
		"duplicate id": "categories:\n  - id: a\n  - id: a",
		"bad scheme":   "categories:\n  - id: a\n    urls: [ftp://a.example/]",
		"file url":     "categories:\n  - id: a\n    urls: [file:///etc/passwd]",
		"no host":      "categories:\n  - id: a\n    urls: [\"https://\"]",
	} {
		if _, err := catalog.Parse([]byte(src)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	path := filepath.Join(t.TempDir(), "sub", "categories.yaml")
	c := catalog.Default()
	c.Categories = append(c.Categories, catalog.Category{ID: "custom", Name: "Custom", URLs: []string{"https://example.com/"}})
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := catalog.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Categories) != 11 {
		t.Errorf("round trip lost categories: %d", len(got.Categories))
	}
	if cat, ok := got.Get("custom"); !ok || cat.URLs[0] != "https://example.com/" {
		t.Error("custom category not preserved")
	}
	if def, err := catalog.Load(filepath.Join(t.TempDir(), "missing.yaml")); err != nil || len(def.Categories) != 10 {
		t.Errorf("missing override should yield the default: %v", err)
	}
}
