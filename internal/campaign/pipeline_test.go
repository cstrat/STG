package campaign_test

import (
	"bytes"
	"context"
	"encoding/csv"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"stg/internal/app"
	"stg/internal/campaign"
	"stg/internal/catalog"
	"stg/internal/config"
	"stg/internal/model"
	"stg/internal/report"
	"stg/internal/store"
	"stg/internal/testserver"
)

type fixture struct {
	srv    *testserver.Server
	st     *store.Store
	runner *campaign.Runner
	events []campaign.Event
}

func setup(t *testing.T, cats []catalog.Category) *fixture {
	t.Helper()
	srv, err := testserver.New(testserver.FixtureDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	st, err := store.Open(filepath.Join(t.TempDir(), "stg.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg := config.Default()
	cfg.EgressIPURL = "" // no external lookups from tests
	cfg.TunnelCheck.URL = ""
	cfg.Limits.MaxRequestsPerMinute = 0
	eng, err := app.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{srv: srv, st: st}
	f.runner = &campaign.Runner{
		Config: cfg, Catalog: &catalog.Catalog{Categories: cats}, Engine: eng, Store: st,
		Emit: func(e campaign.Event) { f.events = append(f.events, e) },
	}
	return f
}

func TestPipelineEndToEnd(t *testing.T) {
	f := setup(t, nil)
	s := f.srv
	f.runner.Catalog.Categories = []catalog.Category{
		{ID: "open", Name: "Open", FortiGuard: []string{"Business"}, URLs: []string{s.URL(testserver.Allowed), s.URL(testserver.Links)}},
		{ID: "filtered", Name: "Filtered", URLs: []string{
			s.URL(testserver.Blocked), s.URL(testserver.Warned), s.URL(testserver.RedirectToWarn), s.URL(testserver.Antivirus),
		}},
		{ID: "dns", Name: "DNS filtered", URLs: []string{s.DNSBlock.URL + "/"}},
		{ID: "broken", Name: "Broken", URLs: []string{
			s.URL(testserver.Error500), s.URL(testserver.Reset), s.URL(testserver.Timeout), testserver.DNSFailURL, s.BadTLS.URL + "/",
		}},
	}
	camp := campaign.Defaults()
	camp.Name = "pipeline"
	camp.Hit.Concurrency = 4
	camp.Hit.Pace = 0
	camp.Hit.Timeout = model.Duration(1500 * time.Millisecond)
	camp.Categories = []campaign.Selection{
		{ID: "open", Expect: model.Allowed},
		{ID: "filtered", Expect: model.Blocked},
		{ID: "dns", Expect: model.Blocked},
		{ID: "broken"},
	}
	if err := camp.Validate(f.runner.Catalog); err != nil {
		t.Fatal(err)
	}

	run, err := f.runner.Run(context.Background(), camp)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "completed" {
		t.Fatalf("status = %s (%s)", run.Status, run.Note)
	}
	results, err := f.st.Results(run.ID)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]model.Result{}
	for _, r := range results {
		by[r.URL] = r
	}
	if len(by) != 12 {
		t.Fatalf("got %d results, want 12", len(by))
	}

	want := []struct {
		url, verdict, method, reason string
	}{
		{s.URL(testserver.Allowed), model.Allowed, "", ""},
		{s.URL(testserver.Links), model.Allowed, "", ""},
		{s.URL(testserver.Blocked), model.Blocked, model.MethodWebFilter, ""},
		{s.URL(testserver.Warned), model.Warned, model.MethodWebFilter, ""},
		{s.URL(testserver.RedirectToWarn), model.Warned, model.MethodWebFilter, ""},
		{s.URL(testserver.Antivirus), model.Blocked, "antivirus", ""},
		{s.DNSBlock.URL + "/", model.Blocked, model.MethodDNSFilter, ""},
		{s.URL(testserver.Error500), model.Failed, "", model.FailHTTP},
		{s.URL(testserver.Reset), model.Failed, "", model.FailReset},
		{s.URL(testserver.Timeout), model.Failed, "", model.FailTimeout},
		{testserver.DNSFailURL, model.Failed, "", model.FailDNS},
		{s.BadTLS.URL + "/", model.Failed, "", model.FailTLS},
	}
	for _, w := range want {
		r, ok := by[w.url]
		if !ok {
			t.Errorf("%s: no result", w.url)
			continue
		}
		if r.Verdict != w.verdict || r.BlockMethod != w.method || r.FailReason != w.reason {
			t.Errorf("%s: got %s/%s/%s (rule %q, err %q), want %s/%s/%s",
				w.url, r.Verdict, r.BlockMethod, r.FailReason, r.Rule, r.Error, w.verdict, w.method, w.reason)
		}
	}

	// Details recorded on individual results.
	if r := by[s.URL(testserver.Blocked)]; r.Status != 403 || r.VendorCategory != "News and Media" ||
		r.VendorUser != "user@example.com" || r.Confidence != "high" || r.Bytes == 0 || r.Timing.Total <= 0 ||
		len(r.ResolvedIPs) == 0 || r.Headers["Content-Type"] == nil {
		t.Errorf("blocked result incomplete: %+v", r)
	}
	if r := by[s.URL(testserver.RedirectToWarn)]; !strings.HasSuffix(r.FinalURL, testserver.Warned) {
		t.Errorf("final URL after redirect = %q", r.FinalURL)
	}
	// The DNS block sits behind an untrusted certificate: it must have been
	// classified by the probe, not left as failed/tls.
	if r := by[s.DNSBlock.URL+"/"]; !r.Probed || r.Status != 403 || r.TLSIssuer == "" || r.Rule != "forti-dnsfilter-block" {
		t.Errorf("dns block result: %+v", r)
	}
	// An untrusted certificate with no block signature stays failed/tls.
	if r := by[s.BadTLS.URL+"/"]; r.Probed || r.Status != 0 {
		t.Errorf("bad TLS result should be unprobed with no status: %+v", r)
	}

	// Events: start, one per result, end.
	if n := len(f.events); n != 14 || f.events[0].Type != "run_start" || f.events[n-1].Type != "run_end" || f.events[n-2].Done != 12 {
		t.Errorf("unexpected event stream (%d events)", n)
	}

	// Report aggregation.
	rep := report.Build(run, results, f.runner.Catalog)
	if tl := rep.Totals; tl.Total != 12 || tl.Allowed != 2 || tl.Blocked != 3 || tl.Warned != 2 || tl.Failed != 5 ||
		tl.WebFilter != 3 || tl.DNSFilter != 1 || tl.OtherMeth != 1 {
		t.Errorf("totals: %+v", rep.Totals)
	}
	// filtered expects blocked: 2 blocked pass, 2 warned fail. open 2 pass, dns 1 pass.
	if rep.Pass != 5 || rep.Fail != 2 {
		t.Errorf("assertions: %d pass, %d fail", rep.Pass, rep.Fail)
	}
	if len(rep.Categories) != 4 || rep.Categories[0].FortiGuard[0] != "Business" {
		t.Errorf("categories: %+v", rep.Categories)
	}
	for _, c := range rep.Categories {
		if c.ID == "broken" && (c.FailReasons[model.FailDNS] != 1 || c.FailReasons[model.FailTimeout] != 1) {
			t.Errorf("fail reasons: %v", c.FailReasons)
		}
		if c.ID == "open" && (c.Latency.Count != 2 || c.Latency.Median <= 0) {
			t.Errorf("latency: %+v", c.Latency)
		}
	}

	// Exports.
	for _, theme := range []string{"clean", "retro"} {
		var html bytes.Buffer
		if err := report.WriteHTML(&html, rep, report.HTMLOptions{Theme: theme}); err != nil {
			t.Fatal(err)
		}
		out := html.String()
		for _, must := range []string{`data-theme="` + theme + `"`, "SASE Traffic Generator", "News and Media", "Blocked", "Warned", "dnsfilter", "pipeline"} {
			if !strings.Contains(out, must) {
				t.Errorf("%s report lacks %q", theme, must)
			}
		}
		for _, never := range []string{"<script", "http://fonts", "https://fonts", "<link"} {
			if strings.Contains(out, never) {
				t.Errorf("%s report must be self-contained but contains %q", theme, never)
			}
		}
	}
	var csvBuf bytes.Buffer
	if err := report.WriteCSV(&csvBuf, rep); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&csvBuf).ReadAll()
	if err != nil || len(rows) != 13 {
		t.Errorf("csv: %d rows, err %v", len(rows), err)
	}
	var js bytes.Buffer
	if err := report.WriteJSON(&js, rep); err != nil || !strings.Contains(js.String(), `"vendor_category": "Social Networking"`) {
		t.Errorf("json export: err %v", err)
	}

	// History.
	runs, err := f.st.Runs()
	if err != nil || len(runs) != 1 || runs[0].Status != "completed" || runs[0].Ended.IsZero() || runs[0].Campaign == "" {
		t.Errorf("runs: %+v, err %v", runs, err)
	}
}

func TestStopMidRun(t *testing.T) {
	f := setup(t, nil)
	f.runner.Catalog.Categories = []catalog.Category{{ID: "slow", Name: "Slow", URLs: []string{f.srv.URL(testserver.Allowed)}}}
	camp := campaign.Defaults()
	camp.Hit.Concurrency = 1
	camp.Hit.Pace = model.Duration(200 * time.Millisecond)
	camp.Categories = []campaign.Selection{{ID: "slow", Count: 100}}

	ctx, cancel := context.WithCancel(context.Background())
	f.runner.Emit = func(e campaign.Event) {
		if e.Type == "result" && e.Done == 2 {
			cancel()
		}
	}
	start := time.Now()
	run, err := f.runner.Run(ctx, camp)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "stopped" {
		t.Errorf("status = %s, want stopped", run.Status)
	}
	if time.Since(start) > 5*time.Second {
		t.Error("stop was not prompt")
	}
	results, _ := f.st.Results(run.ID)
	if len(results) < 2 || len(results) > 4 {
		t.Errorf("%d results recorded after stop", len(results))
	}
	for _, r := range results {
		if r.Verdict != model.Allowed {
			t.Errorf("interrupted request recorded as %s", r.Verdict)
		}
	}
}

func TestBandwidthCap(t *testing.T) {
	f := setup(t, nil)
	f.runner.Config.Limits.MaxTotalBytes = 60 << 10 // two ~30KB block pages
	f.runner.Catalog.Categories = []catalog.Category{{ID: "big", Name: "Big", URLs: []string{f.srv.URL(testserver.Blocked)}}}
	camp := campaign.Defaults()
	camp.Hit.Concurrency = 1
	camp.Hit.Pace = 0
	camp.Categories = []campaign.Selection{{ID: "big", Count: 50}}
	run, err := f.runner.Run(context.Background(), camp)
	if err != nil {
		t.Fatal(err)
	}
	results, _ := f.st.Results(run.ID)
	if run.Status != "stopped" || !strings.Contains(run.Note, "bandwidth cap") || len(results) > 5 {
		t.Errorf("status %s, note %q, %d results", run.Status, run.Note, len(results))
	}
}

func TestPlanCountsAndValidation(t *testing.T) {
	cat := catalog.Default()
	if _, err := campaign.Parse([]byte("categories:\n  - id: nope\n"), cat); err == nil {
		t.Error("unknown category accepted")
	}
	if _, err := campaign.Parse([]byte("mode: teleport\ncategories:\n  - id: generative-ai\n"), cat); err == nil {
		t.Error("unknown mode accepted")
	}
	if _, err := campaign.Parse([]byte("categories:\n  - id: generative-ai\n    expect: maybe\n"), cat); err == nil {
		t.Error("invalid expect accepted")
	}
	if _, err := campaign.Parse([]byte("name: x\n"), cat); err == nil {
		t.Error("empty campaign accepted")
	}
	c, err := campaign.Parse([]byte("categories:\n  - id: generative-ai\n    count: 3\n    expect: blocked\nhit: { pace: 2s, timeout: 5s }\n"), cat)
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != model.ModeHit || c.WarningAction != "stop" || c.Hit.Pace.D() != 2*time.Second || c.Crawl.Depth != 2 ||
		c.Crawl.Dwell.D() != 3*time.Second || c.Crawl.LoadTimeout.D() != 15*time.Second {
		t.Errorf("defaults not applied: %+v", c)
	}
	// Round trip through YAML.
	if _, err := campaign.Parse(c.Marshal(), cat); err != nil {
		t.Errorf("marshalled campaign does not re-parse: %v", err)
	}
}
