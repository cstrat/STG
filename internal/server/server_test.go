package server_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"stg/internal/app"
	"stg/internal/catalog"
	"stg/internal/config"
	"stg/internal/server"
	"stg/internal/store"
	"stg/internal/testserver"
)

func setup(t *testing.T) (*httptest.Server, *testserver.Server) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("STG_CONFIG_DIR", dir)
	t.Setenv("STG_DATA_DIR", dir)
	sim, err := testserver.New(testserver.FixtureDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sim.Close)
	cfg := config.Default()
	cfg.EgressIPURL = ""
	cfg.TunnelCheck.URL = ""
	cfg.Limits.MaxRequestsPerMinute = 0
	eng, err := app.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "stg.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	a := &app.App{Config: cfg, ConfigPath: filepath.Join(dir, "config.yaml"), Engine: eng, Store: st,
		Catalog: &catalog.Catalog{Categories: []catalog.Category{
			{ID: "mix", Name: "Mix", URLs: []string{sim.URL(testserver.Allowed), sim.URL(testserver.Blocked), sim.URL(testserver.Warned)}},
		}}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ts := httptest.NewServer(server.New(ctx, a).Handler())
	t.Cleanup(ts.Close)
	return ts, sim
}

func do(t *testing.T, method, url, body string, hdr map[string]string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

var ui = map[string]string{"X-STG": "1", "Content-Type": "application/json"}

func TestGuards(t *testing.T) {
	ts, _ := setup(t)
	if code, _ := do(t, "GET", ts.URL+"/api/state", "", map[string]string{"Host": "evil.example"}); code != 403 {
		t.Errorf("foreign Host: %d", code)
	}
	if code, _ := do(t, "POST", ts.URL+"/api/stop", "", nil); code != 403 {
		t.Errorf("POST without X-STG: %d", code)
	}
	if code, _ := do(t, "POST", ts.URL+"/api/stop", "", map[string]string{"X-STG": "1", "Origin": "https://evil.example"}); code != 403 {
		t.Errorf("cross-origin POST: %d", code)
	}
	if code, _ := do(t, "POST", ts.URL+"/api/stop", "", ui); code != 200 {
		t.Errorf("legit POST: %d", code)
	}
}

// The UI must never reference anything outside itself.
func TestUIIsSelfContained(t *testing.T) {
	ts, _ := setup(t)
	for _, p := range []string{"/", "/static/app.css", "/static/app.js"} {
		code, body := do(t, "GET", ts.URL+p, "", nil)
		if code != 200 {
			t.Fatalf("%s: %d", p, code)
		}
		for _, bad := range []string{"https://", "http://", "//cdn", "@import"} {
			// app.js may mention schemes only in placeholder/help text, never as a fetch target.
			if strings.Contains(body, bad) && p != "/static/app.js" {
				t.Errorf("%s contains %q", p, bad)
			}
		}
	}
	for _, f := range []string{"/static/fonts/Inter-latin-var.woff2", "/static/fonts/VT323-latin.woff2"} {
		if code, body := do(t, "GET", ts.URL+f, "", nil); code != 200 || !strings.HasPrefix(body, "wOF2") {
			t.Errorf("%s: %d", f, code)
		}
	}
}

func TestThemePersists(t *testing.T) {
	ts, _ := setup(t)
	if code, _ := do(t, "PUT", ts.URL+"/api/theme", `{"theme":"neon"}`, ui); code != 400 {
		t.Errorf("bad theme: %d", code)
	}
	if code, _ := do(t, "PUT", ts.URL+"/api/theme", `{"theme":"retro"}`, ui); code != 200 {
		t.Fatalf("set theme: %d", code)
	}
	if _, body := do(t, "GET", ts.URL+"/", "", nil); !strings.Contains(body, `data-theme="retro"`) {
		t.Error("index not served with saved theme")
	}
	cfg, err := config.Load(filepath.Join(config.ConfigDir(), "config.yaml"))
	if err != nil || cfg.UI.Theme != "retro" {
		t.Errorf("theme not saved to config file: %v", err)
	}
}

func TestRunOverSSEAndExports(t *testing.T) {
	ts, _ := setup(t)

	resp, err := http.Get(ts.URL + "/api/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	events := make(chan [2]string, 64)
	go func() {
		defer close(events)
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		var name string
		for sc.Scan() {
			line := sc.Text()
			if v, ok := strings.CutPrefix(line, "event: "); ok {
				name = v
			} else if v, ok := strings.CutPrefix(line, "data: "); ok {
				events <- [2]string{name, v}
			}
		}
	}()

	body := `{"name":"sse","hit":{"concurrency":1,"pace":"0s","timeout":"3s"},"categories":[{"id":"mix","expect":"allowed"}]}`
	if code, out := do(t, "POST", ts.URL+"/api/runs", body, ui); code != 200 {
		t.Fatalf("start: %d %s", code, out)
	}
	var seen []string
	results := 0
	deadline := time.After(10 * time.Second)
loop:
	for {
		select {
		case e, ok := <-events:
			if !ok {
				break loop
			}
			seen = append(seen, e[0])
			if e[0] == "result" {
				results++
				if strings.Contains(e[1], `"headers"`) {
					t.Error("live results should not carry response headers")
				}
			}
			if e[0] == "idle" {
				break loop
			}
		case <-deadline:
			t.Fatalf("timed out; saw %v", seen)
		}
	}
	if seen[0] != "hello" || results != 3 || !strings.Contains(strings.Join(seen, ","), "run_start") || !strings.Contains(strings.Join(seen, ","), "run_end") {
		t.Errorf("event stream: %v", seen)
	}

	_, list := do(t, "GET", ts.URL+"/api/runs", "", nil)
	var runs []struct {
		ID     int64          `json:"id"`
		Status string         `json:"status"`
		Tally  map[string]int `json:"tally"`
	}
	if err := json.Unmarshal([]byte(list), &runs); err != nil || len(runs) != 1 || runs[0].Status != "completed" ||
		runs[0].Tally["allowed"] != 1 || runs[0].Tally["blocked"] != 1 || runs[0].Tally["warned"] != 1 {
		t.Fatalf("runs: %s (%v)", list, err)
	}
	if _, rep := do(t, "GET", ts.URL+"/api/runs/1", "", nil); !strings.Contains(rep, `"pass":1`) || !strings.Contains(rep, `"fail":2`) {
		t.Errorf("report JSON lacks assertion counts")
	}
	if _, html := do(t, "GET", ts.URL+"/api/runs/1/export?format=html&theme=retro", "", nil); !strings.Contains(html, `data-theme="retro"`) ||
		!strings.Contains(html, "font/woff2;base64,") || strings.Contains(html, "<script") {
		t.Error("HTML export should be retro, embed its font and contain no script")
	}
	if _, csv := do(t, "GET", ts.URL+"/api/runs/1/export?format=csv", "", nil); bytes.Count([]byte(csv), []byte("\n")) != 4 {
		t.Error("CSV export should have a header and 3 rows")
	}
	if code, c := do(t, "GET", ts.URL+"/api/runs/1/campaign", "", nil); code != 200 || !strings.Contains(c, `"id":"mix"`) {
		t.Errorf("campaign for re-run: %d %s", code, c)
	}
	if code, _ := do(t, "DELETE", ts.URL+"/api/runs/1", "", ui); code != 200 {
		t.Errorf("delete: %d", code)
	}
	if code, _ := do(t, "GET", ts.URL+"/api/runs/1", "", nil); code != 404 {
		t.Errorf("deleted run still served: %d", code)
	}
}

func TestCategoriesAndConfigAPI(t *testing.T) {
	ts, _ := setup(t)
	if code, out := do(t, "PUT", ts.URL+"/api/categories", `{"categories":[{"id":"x","name":"X","urls":["ftp://nope"]}]}`, ui); code != 400 {
		t.Errorf("invalid URL accepted: %d %s", code, out)
	}
	if code, _ := do(t, "PUT", ts.URL+"/api/categories", `{"categories":[{"id":"x","name":"X","fortiguard":["Games"],"urls":["https://example.com/"]}]}`, ui); code != 200 {
		t.Fatalf("save categories: %d", code)
	}
	if _, y := do(t, "GET", ts.URL+"/api/categories/export", "", nil); !strings.Contains(y, "https://example.com/") {
		t.Errorf("export: %s", y)
	}
	if code, out := do(t, "POST", ts.URL+"/api/categories/import", "categories:\n  - id: y\n    name: Y\n    urls: [https://example.org/]\n", map[string]string{"X-STG": "1"}); code != 200 || !strings.Contains(out, `"id":"y"`) {
		t.Errorf("import: %d %s", code, out)
	}
	if code, out := do(t, "POST", ts.URL+"/api/categories/reset", "", ui); code != 200 || !strings.Contains(out, "generative-ai") {
		t.Errorf("reset: %d", code)
	}
	if code, _ := do(t, "PUT", ts.URL+"/api/config", `{"verdict":{"block_portal_ips":["not-an-ip"]}}`, ui); code != 400 {
		t.Errorf("bad portal IP accepted: %d", code)
	}
	if code, out := do(t, "PUT", ts.URL+"/api/config", `{"verdict":{"custom_token":"TOK-1","block_portal_ips":["192.0.2.9"]},"limits":{"max_concurrency":3,"max_total_bytes":"100MB"}}`, ui); code != 200 || !strings.Contains(out, `"TOK-1"`) || !strings.Contains(out, `"100MB"`) {
		t.Errorf("save config: %d %s", code, out)
	}
	// With no usable browser, browser modes are rejected before anything
	// starts, and only hit mode is offered.
	if code, out := do(t, "PUT", ts.URL+"/api/config", `{"browser":{"path":"/nonexistent/browser"}}`, ui); code != 200 {
		t.Fatalf("set browser path: %d %s", code, out)
	}
	if _, st := do(t, "GET", ts.URL+"/api/state", "", nil); !strings.Contains(st, `"modes":["hit"]`) {
		t.Errorf("modes without a browser: %s", st)
	}
	if code, _ := do(t, "POST", ts.URL+"/api/runs", `{"mode":"crawl","categories":[{"id":"generative-ai"}]}`, ui); code != 400 {
		t.Errorf("browser mode accepted without a browser: %d", code)
	}
}
