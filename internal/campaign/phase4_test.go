package campaign_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"stg/internal/campaign"
	"stg/internal/catalog"
	"stg/internal/model"
	"stg/internal/sim"
	"stg/internal/testserver"
)

func TestContinuousRunsUntilDuration(t *testing.T) {
	f := setup(t, nil)
	f.runner.Catalog.Categories = []catalog.Category{{ID: "loop", Name: "Loop", URLs: []string{f.srv.URL(testserver.Allowed), f.srv.URL(testserver.Blocked)}}}
	camp := campaign.Defaults()
	camp.Hit.Pace = model.Duration(40 * time.Millisecond)
	camp.Continuous, camp.Duration = true, model.Duration(900*time.Millisecond)
	camp.Categories = []campaign.Selection{{ID: "loop"}}
	if err := camp.Validate(f.runner.Catalog); err != nil {
		t.Fatal(err)
	}
	run, err := f.runner.Run(context.Background(), camp)
	if err != nil {
		t.Fatal(err)
	}
	laps := 0
	for _, e := range f.events {
		if e.Type == "lap" {
			laps++
		}
	}
	results, _ := f.st.Results(run.ID)
	if run.Status != "completed" || laps < 2 || len(results) < 6 || !strings.Contains(run.Note, "continuous") {
		t.Errorf("status %s, %d laps, %d results, note %q", run.Status, laps, len(results), run.Note)
	}

	// Without a duration it runs until stopped.
	camp.Duration = 0
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	run, err = f.runner.Run(ctx, camp)
	if err != nil || run.Status != "stopped" {
		t.Errorf("status %v, err %v", run, err)
	}
}

func TestSecuritySimulations(t *testing.T) {
	f := setup(t, nil)
	var uploads atomic.Int32
	var lastUpload atomic.Value
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/eicar":
			// Assembled here so the whole string is never in the source.
			fmt.Fprint(w, `X5O!P%@AP[4\PZX54(P^)7CC)7}$`+"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
		default:
			if r.Method == http.MethodPost {
				b := make([]byte, 1<<16)
				n, _ := r.Body.Read(b)
				lastUpload.Store(string(b[:n]))
				uploads.Add(1)
			}
			w.Write([]byte("ok"))
		}
	}))
	defer sink.Close()
	open, _ := net.Listen("tcp", "127.0.0.1:0")
	defer open.Close()
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	openPort := open.Addr().(*net.TCPAddr).Port

	f.runner.Config.Security.SinkURL = sink.URL + "/sink"
	f.runner.Config.Security.PortScan.RatePerSec = 100
	f.runner.Lookup = func(_ context.Context, host string) ([]string, error) {
		if !strings.HasSuffix(host, ".tunnel.example") || len(host) < 40 {
			t.Errorf("unexpected lookup %q", host)
		}
		return []string{"208.91.112.55"}, nil // the FortiGuard block portal
	}
	camp := campaign.Defaults()
	camp.SecurityTests = []campaign.SecTest{
		{Type: sim.DLP, Methods: []string{"file", "json"}, Count: 4, Expect: model.Blocked},
		{Type: sim.DLP, Targets: []string{f.srv.URL(testserver.Blocked)}, Count: 1, Expect: model.Blocked},
		{Type: sim.EICAR, Targets: []string{sink.URL + "/eicar", f.srv.URL(testserver.Antivirus), f.srv.URL(testserver.Allowed)}},
		{Type: sim.PortScan, Targets: []string{"127.0.0.1"}, Ports: strconv.Itoa(openPort) + "," + strconv.Itoa(closedPort)},
		{Type: sim.Beacon, Count: 2, Interval: model.Duration(500 * time.Millisecond)},
		{Type: sim.DNS, Targets: []string{"tunnel.example"}, Count: 3},
	}
	if err := camp.Validate(f.runner.Catalog); err != nil {
		t.Fatal(err)
	}

	// A port scan never starts without this run's confirmation.
	if _, err := f.runner.Run(context.Background(), camp); !errors.Is(err, campaign.ErrPortScanNotConfirmed) {
		t.Fatalf("unconfirmed port scan: err = %v", err)
	}
	f.runner.ConfirmPortScan = true
	run, err := f.runner.Run(context.Background(), camp)
	if err != nil {
		t.Fatal(err)
	}
	results, _ := f.st.Results(run.ID)
	by := map[string][]model.Result{}
	for _, r := range results {
		if r.Kind != "sim" {
			t.Errorf("%s: kind %q", r.URL, r.Kind)
		}
		by[r.Category] = append(by[r.Category], r)
	}
	verdicts := func(cat string) string {
		var v []string
		for _, r := range by[cat] {
			v = append(v, r.Verdict)
		}
		return strings.Join(v, ",")
	}
	if got := verdicts("sim-dlp"); got != "allowed,allowed,allowed,allowed,blocked" {
		t.Errorf("dlp verdicts: %s (%s)", got, by["sim-dlp"][len(by["sim-dlp"])-1].Error)
	}
	if uploads.Load() != 4 || !strings.Contains(lastUpload.Load().(string), `"Tax File Number (TFN)": "`) {
		t.Errorf("sink saw %d uploads", uploads.Load())
	}
	// What each upload contained is kept, and can be read back.
	first := by["sim-dlp"][0]
	if sent, err := f.st.Sent(first.ID); err != nil || sent == nil || !first.HasSent ||
		!strings.Contains(sent.Body, "Credit Card Number: ") || len(sent.Data) != 1 || sent.Data[0] != "card" {
		t.Errorf("stored upload for the first DLP result: %+v, %v (has_sent %v)", sent, err, first.HasSent)
	}
	if sent, _ := f.st.Sent(by["sim-eicar"][0].ID); sent != nil {
		t.Error("a download should have no stored upload")
	}
	if p := by["sim-dlp"][0].Pass; p == nil || *p {
		t.Error("an upload that got through should fail an expectation of blocked")
	}
	if got := verdicts("sim-eicar"); got != "allowed,blocked,failed" {
		t.Errorf("eicar verdicts: %s (%s)", got, by["sim-eicar"][2].Detail)
	}
	if len(by["sim-portscan"]) != 2 {
		t.Fatalf("port scan: %d results", len(by["sim-portscan"]))
	}
	for _, r := range by["sim-portscan"] { // ports are tried in numeric order
		isOpen := strings.HasSuffix(r.URL, ":"+strconv.Itoa(openPort))
		if isOpen && r.Verdict != model.Allowed || !isOpen && (r.Verdict != model.Failed || !strings.Contains(r.Detail, "refused")) {
			t.Errorf("port scan %s: %s (%s)", r.URL, r.Verdict, r.Detail)
		}
	}
	if got := verdicts("sim-beacon"); got != "allowed,allowed" || !strings.Contains(by["sim-beacon"][1].URL, "seq=2") {
		t.Errorf("beacon verdicts: %s", got)
	}
	if got := verdicts("sim-dns"); got != "blocked,blocked,blocked" || by["sim-dns"][0].BlockMethod != model.MethodDNSFilter {
		t.Errorf("dns verdicts: %s", got)
	}
	if run.Status != "completed" {
		t.Errorf("status %s (%s)", run.Status, run.Note)
	}
}

// silentWAV is n seconds of silence: 8 kHz, mono, 8-bit PCM.
func silentWAV(seconds int) []byte {
	n := 8000 * seconds
	le := func(v, size int) []byte {
		b := make([]byte, size)
		for i := range b {
			b[i] = byte(v >> (8 * i))
		}
		return b
	}
	var b []byte
	b = append(b, "RIFF"...)
	b = append(b, le(36+n, 4)...)
	b = append(b, "WAVEfmt "...)
	b = append(b, le(16, 4)...)
	b = append(b, le(1, 2)...)
	b = append(b, le(1, 2)...)
	b = append(b, le(8000, 4)...)
	b = append(b, le(8000, 4)...)
	b = append(b, le(1, 2)...)
	b = append(b, le(8, 2)...)
	b = append(b, "data"...)
	b = append(b, le(n, 4)...)
	for i := 0; i < n; i++ {
		b = append(b, 128)
	}
	return b
}

func TestBrowserStreamAndTabs(t *testing.T) {
	f := browserFixture(t)
	media := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a.wav":
			w.Header().Set("Content-Type", "audio/wav")
			w.Write(silentWAV(20))
		case "/player":
			fmt.Fprint(w, `<!DOCTYPE html><title>Player</title><audio src="/a.wav" controls></audio>`)
		default:
			fmt.Fprint(w, `<!DOCTYPE html><title>Nothing to play</title><p>text only</p>`)
		}
	}))
	defer media.Close()
	s := f.srv
	f.runner.Catalog.Categories = []catalog.Category{
		{ID: "video", Name: "Video", URLs: []string{media.URL + "/text"}, StreamURLs: []string{media.URL + "/player", media.URL + "/text", s.URL(testserver.Blocked)}},
		{ID: "pages", Name: "Pages", URLs: []string{s.URL(testserver.Allowed), s.URL(testserver.Blocked), s.URL(testserver.Warned), s.URL(testserver.Links), s.URL(testserver.Allowed) + "?2", s.URL(testserver.Allowed) + "?3"}},
	}
	tabs := map[int]bool{}
	f.runner.Emit = func(e campaign.Event) {
		if e.Type == "frame" {
			tabs[e.Tab] = true
		}
	}
	results := runBrowser(t, f, func(c *campaign.Campaign) {
		c.Mode = model.ModePreview
		c.Tabs = 3
		c.Preview.Dwell = model.Duration(300 * time.Millisecond)
		c.Stream = campaign.StreamOptions{Hold: model.Duration(2 * time.Second), Display: "screencast"}
		c.Categories[0].Mode = model.ModeStream
	})
	var stream, pages []model.Result
	for _, r := range results {
		if r.Category == "video" {
			stream = append(stream, r)
		} else {
			pages = append(pages, r)
		}
	}
	if len(stream) != 3 {
		t.Fatalf("%d stream results", len(stream))
	}
	if r := stream[0]; r.Media != "playing" || r.Verdict != model.Allowed || r.Bytes < 10000 || r.Mode != model.ModeStream {
		t.Errorf("player: media %q, verdict %s, %d bytes, %q", r.Media, r.Verdict, r.Bytes, r.Detail)
	}
	if r := stream[1]; r.Media != "none" || r.Verdict != model.Allowed {
		t.Errorf("text page: media %q, verdict %s", r.Media, r.Verdict)
	}
	if r := stream[2]; r.Media != "" || r.Verdict != model.Blocked {
		t.Errorf("blocked page: media %q, verdict %s", r.Media, r.Verdict)
	}
	want := map[string]int{model.Allowed: 4, model.Blocked: 1, model.Warned: 1}
	got := map[string]int{}
	for _, r := range pages {
		got[r.Verdict]++
	}
	for v, n := range want {
		if got[v] != n {
			t.Errorf("pages on 3 tabs: %d %s, want %d (all: %v)", got[v], v, n, got)
		}
	}
	if len(tabs) < 2 {
		t.Errorf("thumbnails came from %d tab(s), want several", len(tabs))
	}
}

// A site that refuses the first visit with 403 is tried again; one that
// always refuses is recorded as failed after the configured tries.
func TestRetryHTTPErrors(t *testing.T) {
	var flaky, always atomic.Int32
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/flaky":
			if flaky.Add(1) == 1 {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			fmt.Fprint(w, "<html><body>welcome</body></html>")
		default:
			always.Add(1)
			http.Error(w, "forbidden", http.StatusForbidden)
		}
	}))
	defer web.Close()

	f := setup(t, []catalog.Category{{ID: "r", Name: "Retry", URLs: []string{web.URL + "/flaky", web.URL + "/always"}}})
	camp := campaign.Defaults()
	camp.Hit.Pace, camp.Hit.Concurrency = 0, 1
	camp.Retry = campaign.RetryOptions{Count: 2, Delay: model.Duration(10 * time.Millisecond)}
	camp.Categories = []campaign.Selection{{ID: "r"}}
	if err := camp.Validate(f.runner.Catalog); err != nil {
		t.Fatal(err)
	}
	run, err := f.runner.Run(context.Background(), camp)
	if err != nil {
		t.Fatal(err)
	}
	results, _ := f.st.Results(run.ID)
	if len(results) != 2 {
		t.Fatalf("%d results, want 2 (retries are not separate results)", len(results))
	}
	if r := results[0]; r.Verdict != model.Allowed || !strings.Contains(r.Detail, "try 2, after HTTP 403") {
		t.Errorf("flaky: %s %q", r.Verdict, r.Detail)
	}
	if r := results[1]; r.Verdict != model.Failed || always.Load() != 3 || !strings.Contains(r.Detail, "all 3 tries") {
		t.Errorf("always: %s %q after %d requests", r.Verdict, r.Detail, always.Load())
	}

	// With retries off, one request each.
	flaky.Store(0)
	always.Store(0)
	camp.Retry.Count = 0
	if _, err := f.runner.Run(context.Background(), camp); err != nil {
		t.Fatal(err)
	}
	if flaky.Load() != 1 || always.Load() != 1 {
		t.Errorf("retries off: %d and %d requests", flaky.Load(), always.Load())
	}
}
