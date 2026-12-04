package campaign_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"stg/internal/campaign"
	"stg/internal/catalog"
	"stg/internal/config"
	"stg/internal/model"
	"stg/internal/testserver"
	"stg/internal/traffic/browser"
)

// browserFixture prepares a runner that can use the installed browser, or
// skips the test when there is none.
func browserFixture(t *testing.T) *fixture {
	t.Helper()
	if testing.Short() {
		t.Skip("browser tests skipped in -short mode")
	}
	path, err := browser.Detect(os.Getenv("STG_TEST_BROWSER"))
	if err != nil {
		t.Skip("no browser installed: ", err)
	}
	// A throwaway profile beside the real one (which, for a snap browser,
	// lives inside the snap's own writable area; never a temp dir).
	base := browser.ProfileDir(path, filepath.Join(config.CacheDir(), "profile"))
	if err := os.MkdirAll(filepath.Dir(base), 0o700); err != nil {
		t.Skip(err)
	}
	profile, err := os.MkdirTemp(filepath.Dir(base), "stg-test-profile-")
	if err != nil {
		t.Skip("cannot create a test profile dir: ", err)
	}
	t.Cleanup(func() { os.RemoveAll(profile) })

	f := setup(t, nil)
	f.runner.BrowserPath = path
	f.runner.ScreenshotDir = t.TempDir()
	f.runner.Config.Browser.UserDataDir = profile // inside the snap area, so ProfileDir keeps it
	return f
}

func runBrowser(t *testing.T, f *fixture, mutate func(*campaign.Campaign)) []model.Result {
	t.Helper()
	camp := campaign.Defaults()
	camp.Mode = model.ModeCrawl
	camp.Hit.Pace = 0
	camp.Crawl = campaign.CrawlOptions{Depth: 1, Dwell: model.Duration(200 * time.Millisecond), LoadTimeout: model.Duration(8 * time.Second)}
	for _, c := range f.runner.Catalog.Categories {
		camp.Categories = append(camp.Categories, campaign.Selection{ID: c.ID})
	}
	if mutate != nil {
		mutate(camp)
	}
	if err := camp.Validate(f.runner.Catalog); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	run, err := f.runner.Run(ctx, camp)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "completed" {
		t.Fatalf("run %s: %s", run.Status, run.Note)
	}
	results, err := f.st.Results(run.ID)
	if err != nil {
		t.Fatal(err)
	}
	return results
}

func TestBrowserCrawlAndVerdicts(t *testing.T) {
	f := browserFixture(t)
	s := f.srv
	f.runner.Catalog.Categories = []catalog.Category{{ID: "b", Name: "Browser", URLs: []string{
		s.URL(testserver.Links), s.URL(testserver.Blocked), s.URL(testserver.Warned), s.DNSBlock.URL + "/", testserver.DNSFailURL,
	}}}
	frames := 0
	f.runner.Emit = func(e campaign.Event) {
		if e.Type == "frame" && e.Frame != "" {
			frames++
		}
	}
	results := runBrowser(t, f, nil)

	by := map[string]model.Result{}
	for _, r := range results {
		by[r.URL] = r
		if r.Mode != model.ModeCrawl {
			t.Errorf("%s: mode %q", r.URL, r.Mode)
		}
	}
	// The links page has one same-site link (/allowed) and one off-site
	// link; the crawl must follow the same-site one as a child result.
	seed, hop := by[s.URL(testserver.Links)], by[s.URL(testserver.Allowed)]
	if seed.Verdict != model.Allowed || seed.Status != 200 || seed.ParentID != 0 {
		t.Errorf("seed: %+v", seed)
	}
	if hop.Verdict != model.Allowed || hop.ParentID != seed.ID || hop.ID == 0 {
		t.Errorf("hop should be an allowed child of the seed (%d): %+v", seed.ID, hop)
	}
	if len(results) != 6 {
		t.Errorf("got %d results, want 5 sites + 1 hop", len(results))
	}

	blocked := by[s.URL(testserver.Blocked)]
	if blocked.Verdict != model.Blocked || blocked.BlockMethod != model.MethodWebFilter || blocked.Status != 403 ||
		blocked.VendorCategory != "News and Media" || blocked.Screenshot == "" {
		t.Errorf("blocked: %+v", blocked)
	}
	warned := by[s.URL(testserver.Warned)]
	if warned.Verdict != model.Warned || warned.Proceeded || warned.Screenshot == "" || warned.VendorCategory != "Social Networking" {
		t.Errorf("warned (stop): %+v", warned)
	}
	// Certificate error in the browser: classified by the Go-side probe,
	// and still photographed.
	dns := by[s.DNSBlock.URL+"/"]
	if dns.Verdict != model.Blocked || dns.BlockMethod != model.MethodDNSFilter || !dns.Probed || dns.Screenshot == "" {
		t.Errorf("dns block: %+v", dns)
	}
	if r := by[testserver.DNSFailURL]; r.Verdict != model.Failed || r.FailReason != model.FailDNS {
		t.Errorf("dns failure: %+v", r)
	}
	for _, r := range []model.Result{blocked, warned, dns} {
		if st, err := os.Stat(filepath.Join(f.runner.ScreenshotDir, r.Screenshot)); err != nil || st.Size() < 1000 {
			t.Errorf("screenshot for %s missing or empty: %v", r.URL, err)
		}
	}
	if frames == 0 {
		t.Error("no live thumbnail frames were emitted")
	}
}

// Photographing a block portal behind an untrusted certificate must not
// weaken certificate checking: the same host has to fail verification again
// on the next visit (and so be classified by the probe again), and another
// untrusted site must still fail outright.
func TestBrowserCertCheckingRestored(t *testing.T) {
	f := browserFixture(t)
	s := f.srv
	f.runner.Catalog.Categories = []catalog.Category{{ID: "b", Name: "Browser", URLs: []string{
		s.DNSBlock.URL + "/", s.BadTLS.URL + "/", s.DNSBlock.URL + "/again",
	}}}
	results := runBrowser(t, f, func(c *campaign.Campaign) { c.Mode = model.ModePreview; c.Preview.Dwell = 0 })
	if len(results) != 3 {
		t.Fatalf("%d results", len(results))
	}
	if r := results[1]; r.Verdict != model.Failed || r.FailReason != model.FailTLS || r.Screenshot != "" || !strings.Contains(r.Error, "ERR_CERT") {
		t.Errorf("untrusted ordinary site after a block-portal screenshot must still fail TLS: %+v", r)
	}
	if r := results[2]; r.Verdict != model.Blocked || !r.Probed {
		t.Errorf("second block portal visit: %+v", r)
	}
}

func TestBrowserWarningProceed(t *testing.T) {
	f := browserFixture(t)
	s := f.srv
	f.runner.Catalog.Categories = []catalog.Category{{ID: "b", Name: "Browser", URLs: []string{s.URL(testserver.Warned)}}}
	results := runBrowser(t, f, func(c *campaign.Campaign) { c.WarningAction = "proceed" })
	if len(results) != 2 {
		t.Fatalf("got %d results, want the warned page and one hop from the real page: %+v", len(results), results)
	}
	w := results[0]
	if w.Verdict != model.Warned || !w.Proceeded || !strings.HasSuffix(w.FinalURL, testserver.Proceeded) || w.Screenshot == "" {
		t.Errorf("warned+proceed: %+v", w)
	}
	// The crawl continues from the real page.
	if hop := results[1]; hop.ParentID != w.ID || hop.Verdict != model.Allowed || !strings.HasSuffix(hop.URL, testserver.Allowed) {
		t.Errorf("hop after proceeding: %+v", hop)
	}
}
