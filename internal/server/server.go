// Package server is the loopback-only HTTP API and UI host.
package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"stg/internal/app"
	"stg/internal/campaign"
	"stg/internal/catalog"
	"stg/internal/config"
	"stg/internal/model"
	"stg/internal/report"
	"stg/internal/sim"
	"stg/internal/tunnel"
	"stg/internal/ui"
)

const logKeep = 400 // results kept in memory for clients that connect mid-run

// catLive is the live tally for one category.
type catLive struct {
	campaign.PlanItem
	Done    int `json:"done"`
	Allowed int `json:"allowed"`
	Blocked int `json:"blocked"`
	Warned  int `json:"warned"`
	Failed  int `json:"failed"`
}

// snapshot is the state a newly connected client needs.
type snapshot struct {
	Running bool           `json:"running"`
	Run     *model.Run     `json:"run"`
	Done    int            `json:"done"`
	Total   int            `json:"total"`
	Cats    []*catLive     `json:"cats"`
	Log     []model.Result `json:"log"`
	Message string         `json:"message,omitempty"`
	Lap     int            `json:"lap,omitempty"`    // continuous campaigns: current pass
	Frames  []string       `json:"frames,omitempty"` // latest thumbnail of each browser tab (base64 JPEG)
}

// Server hosts the UI and API.
type Server struct {
	app  *app.App
	base context.Context

	mu     sync.Mutex // guards everything below and app.Config/Catalog/Engine
	live   snapshot
	cancel context.CancelFunc
	done   chan struct{} // closed when the current run goroutine exits
	subs   map[chan []byte]struct{}

	tunnel tunnel.Status

	addr string
	// PortNote is set by Listen when the requested port was unavailable.
	PortNote string
}

// New creates a server. ctx cancellation stops any running campaign.
func New(ctx context.Context, a *app.App) *Server {
	return &Server{app: a, base: ctx, subs: map[chan []byte]struct{}{}}
}

// Listen binds to loopback only. A negative port means "use the configured
// port" (where 0 = random).
func (s *Server) Listen(port int) (net.Listener, error) {
	if port < 0 {
		port = s.app.Config.UI.Port
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil && port != 0 {
		// The usual port is taken (another STG?): fall back to a random one.
		s.PortNote = fmt.Sprintf("Port %d is in use (is another STG running?), so a free port was chosen instead.", port)
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		return nil, err
	}
	s.addr = ln.Addr().String()
	return ln, nil
}

// URL is the friendly address of the UI. Browsers resolve every *.localhost
// name to the loopback address themselves, so no hosts entry is needed.
func (s *Server) URL() string {
	_, port, _ := net.SplitHostPort(s.addr)
	return "http://stg.localhost:" + port + "/"
}

// FallbackURL is the same UI by IP address.
func (s *Server) FallbackURL() string { return "http://" + s.addr + "/" }

// Serve runs until ctx is cancelled, then stops any campaign and shuts down.
func (s *Server) Serve(ln net.Listener) error {
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go s.watchTunnel()
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-s.base.Done():
	}
	s.Stop()
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
	return nil
}

// Handler returns the HTTP handler (exposed for tests).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static := http.FileServerFS(ui.Static())
	mux.HandleFunc("GET /{$}", s.index)
	mux.Handle("GET /static/", http.StripPrefix("/static/", static))

	mux.HandleFunc("GET /api/state", s.getState)
	mux.HandleFunc("GET /api/events", s.events)
	mux.HandleFunc("PUT /api/theme", s.putTheme)
	mux.HandleFunc("GET /api/config", s.getConfig)
	mux.HandleFunc("PUT /api/config", s.putConfig)
	mux.HandleFunc("GET /api/categories", s.getCategories)
	mux.HandleFunc("PUT /api/categories", s.putCategories)
	mux.HandleFunc("GET /api/categories/export", s.exportCategories)
	mux.HandleFunc("POST /api/categories/import", s.importCategories)
	mux.HandleFunc("POST /api/categories/reset", s.resetCategories)
	mux.HandleFunc("POST /api/campaign/parse", s.parseCampaign)
	mux.HandleFunc("POST /api/campaign/yaml", s.campaignYAML)
	mux.HandleFunc("POST /api/runs", s.startRun)
	mux.HandleFunc("POST /api/stop", func(w http.ResponseWriter, _ *http.Request) { s.Stop(); writeJSON(w, map[string]bool{"ok": true}) })
	mux.HandleFunc("GET /api/runs", s.listRuns)
	mux.HandleFunc("GET /api/runs/{id}", s.getRun)
	mux.HandleFunc("GET /api/runs/{id}/campaign", s.getRunCampaign)
	mux.HandleFunc("GET /api/runs/{id}/export", s.exportRun)
	mux.HandleFunc("GET /api/results/{id}/sent", s.getSent)
	mux.HandleFunc("GET /api/sim/dlp/preview", s.previewDLP)
	mux.HandleFunc("DELETE /api/runs/{id}", s.deleteRun)
	mux.HandleFunc("GET /api/compare", s.compareRuns)
	mux.HandleFunc("GET /api/screenshots/{name}", s.screenshot)
	mux.HandleFunc("POST /api/tunnel/check", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, s.checkTunnel()) })
	return s.guard(mux)
}

// guard rejects requests that did not come from the UI itself. The UI is
// loopback-only, but pages loaded during a campaign must not be able to
// drive it (DNS rebinding, cross-site form posts).
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != "127.0.0.1" && host != "localhost" && host != "stg.localhost" {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != "http://"+r.Host {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-STG") != "1" {
			http.Error(w, "missing X-STG header", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		// Belt and braces for "no external requests from the UI".
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; img-src 'self' data: blob:; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

func readBody(r *http.Request, v any) error {
	b, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func (s *Server) index(w http.ResponseWriter, _ *http.Request) {
	b, err := fs.ReadFile(ui.Static(), "index.html")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.mu.Lock()
	theme := s.app.Config.UI.Theme
	s.mu.Unlock()
	// Set the saved theme before first paint.
	b = bytes.Replace(b, []byte(`data-theme="clean"`), []byte(`data-theme="`+theme+`"`), 1)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b)
}

func (s *Server) getState(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	writeJSON(w, map[string]any{
		"version":  app.Version,
		"theme":    s.app.Config.UI.Theme,
		"modes":    s.app.Modes(), // modes this machine can run
		"max_tabs": s.app.Config.Limits.MaxBrowserTabs,
		"browser":  map[string]string{"path": s.app.BrowserPath, "error": s.app.BrowserErr},
		"defaults": campaign.Defaults(),
		"live":     s.live,
		"tunnel":   s.tunnel,
		"paths": map[string]string{
			"config": s.app.ConfigPath, "categories": config.CategoriesPath(), "database": config.DBPath(),
		},
	})
}

// ---- config and theme ----

func (s *Server) putTheme(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Theme string `json:"theme"`
	}
	if err := readBody(r, &body); err != nil || (body.Theme != "clean" && body.Theme != "retro") {
		fail(w, 400, errors.New("theme must be clean or retro"))
		return
	}
	s.mu.Lock()
	s.app.Config.UI.Theme = body.Theme
	err := s.app.Config.Save(s.app.ConfigPath)
	s.mu.Unlock()
	if err != nil {
		fail(w, 500, err)
		return
	}
	writeJSON(w, body)
}

func (s *Server) getConfig(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	writeJSON(w, s.app.Config)
}

func (s *Server) putConfig(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := *s.app.Config // start from current so omitted sections survive
	if err := readBody(r, &next); err != nil {
		fail(w, 400, err)
		return
	}
	if err := next.Validate(); err != nil {
		fail(w, 400, err)
		return
	}
	eng, err := app.NewEngine(&next)
	if err != nil {
		fail(w, 400, err)
		return
	}
	if err := next.Save(s.app.ConfigPath); err != nil {
		fail(w, 500, err)
		return
	}
	s.app.Config, s.app.Engine = &next, eng
	s.app.DetectBrowser()
	go s.checkTunnel()
	writeJSON(w, &next)
}

// ---- categories ----

func (s *Server) getCategories(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	writeJSON(w, s.app.Catalog)
}

func (s *Server) saveCatalog(w http.ResponseWriter, c *catalog.Catalog) {
	if err := c.Save(config.CategoriesPath()); err != nil {
		fail(w, 400, err)
		return
	}
	s.mu.Lock()
	s.app.Catalog = c
	s.mu.Unlock()
	writeJSON(w, c)
}

func (s *Server) putCategories(w http.ResponseWriter, r *http.Request) {
	var c catalog.Catalog
	if err := readBody(r, &c); err != nil {
		fail(w, 400, err)
		return
	}
	s.saveCatalog(w, &c)
}

func (s *Server) importCategories(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		fail(w, 400, err)
		return
	}
	c, err := catalog.Parse(b)
	if err != nil {
		fail(w, 400, err)
		return
	}
	s.saveCatalog(w, c)
}

func (s *Server) resetCategories(w http.ResponseWriter, _ *http.Request) {
	s.saveCatalog(w, catalog.Default())
}

func (s *Server) exportCategories(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	b, err := s.app.Catalog.Marshal()
	s.mu.Unlock()
	if err != nil {
		fail(w, 500, err)
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("Content-Disposition", `attachment; filename="stg-categories.yaml"`)
	w.Write(b)
}

// ---- campaigns ----

func (s *Server) decodeCampaign(r *http.Request) (*campaign.Campaign, error) {
	c := campaign.Defaults()
	if err := readBody(r, c); err != nil {
		return nil, err
	}
	s.mu.Lock()
	cat := s.app.Catalog
	s.mu.Unlock()
	if err := c.Validate(cat); err != nil {
		return nil, err
	}
	return c, nil
}

// parseCampaign turns uploaded campaign YAML into JSON for the builder.
func (s *Server) parseCampaign(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		fail(w, 400, err)
		return
	}
	s.mu.Lock()
	cat := s.app.Catalog
	s.mu.Unlock()
	c, err := campaign.Parse(b, cat)
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSON(w, c)
}

// campaignYAML renders the builder's campaign as YAML for "stg run".
func (s *Server) campaignYAML(w http.ResponseWriter, r *http.Request) {
	c, err := s.decodeCampaign(r)
	if err != nil {
		fail(w, 400, err)
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.Write(c.Marshal())
}

func (s *Server) startRun(w http.ResponseWriter, r *http.Request) {
	c, err := s.decodeCampaign(r)
	if err != nil {
		fail(w, 400, err)
		return
	}
	s.mu.Lock()
	if s.live.Running {
		s.mu.Unlock()
		fail(w, http.StatusConflict, errors.New("a campaign is already running"))
		return
	}
	runner := s.app.Runner(s.onEvent)
	// A port scan needs a fresh yes for every run; the UI asks and then
	// repeats the request with this flag.
	runner.ConfirmPortScan = r.URL.Query().Get("confirm_portscan") == "1"
	if err := runner.Check(c); err != nil {
		s.mu.Unlock()
		if errors.Is(err, campaign.ErrPortScanNotConfirmed) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusPreconditionRequired)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error(), "confirm": "portscan", "targets": sim.PortScanSummary(c.SecurityTests)})
			return
		}
		fail(w, 400, err)
		return
	}
	ctx, cancel := context.WithCancel(s.base)
	done := make(chan struct{})
	s.cancel, s.done = cancel, done
	s.live = snapshot{Running: true}
	s.mu.Unlock()

	go func() {
		defer close(done)
		defer cancel()
		_, err := runner.Run(ctx, c)
		s.mu.Lock()
		s.live.Running = false
		s.live.Frames = nil
		if err != nil {
			s.live.Message = err.Error()
		}
		s.cancel = nil
		s.mu.Unlock()
		if err != nil {
			s.broadcast("log", campaign.Event{Type: "log", Message: "error: " + err.Error()})
		}
		s.broadcast("idle", map[string]bool{"running": false})
	}()
	writeJSON(w, map[string]bool{"started": true})
}

// Stop cancels the running campaign, if any.
func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
}

// slim drops bulky fields before a result goes to the live view.
func slim(r model.Result) model.Result {
	r.Headers = nil
	return r
}

// onEvent is called by the runner (from one goroutine).
func (s *Server) onEvent(e campaign.Event) {
	s.mu.Lock()
	switch e.Type {
	case "run_start":
		s.live.Run, s.live.Total, s.live.Done, s.live.Lap = e.Run, e.Total, 0, e.Lap
		s.live.Cats = nil
		for _, p := range e.Plan {
			s.live.Cats = append(s.live.Cats, &catLive{PlanItem: p})
		}
	case "result":
		r := slim(*e.Result)
		e.Result = &r
		s.live.Done = e.Done
		for _, c := range s.live.Cats {
			if c.ID != r.Category {
				continue
			}
			if r.ParentID == 0 {
				c.Done++ // crawl hops add to the tally, not to sites done
			}
			switch r.Verdict {
			case model.Allowed:
				c.Allowed++
			case model.Blocked:
				c.Blocked++
			case model.Warned:
				c.Warned++
			default:
				c.Failed++
			}
		}
		s.live.Log = append(s.live.Log, r)
		if len(s.live.Log) > logKeep {
			s.live.Log = append(s.live.Log[:0], s.live.Log[len(s.live.Log)-logKeep:]...)
		}
	case "lap":
		s.live.Lap, s.live.Total, s.live.Done = e.Lap, e.Total, 0
		for _, c := range s.live.Cats {
			c.Done = 0 // tallies keep adding up; progress starts again
		}
	case "frame":
		if e.Tab >= 0 && e.Tab < campaign.MaxTabs {
			for len(s.live.Frames) <= e.Tab {
				s.live.Frames = append(s.live.Frames, "")
			}
			s.live.Frames[e.Tab] = e.Frame
		}
	case "log":
		s.live.Message = e.Message
	case "run_end":
		s.live.Run = e.Run
	}
	s.mu.Unlock()
	s.broadcast(e.Type, e)
}

// ---- SSE ----

func sseFrame(event string, v any) []byte {
	b, _ := json.Marshal(v)
	return []byte("event: " + event + "\ndata: " + string(b) + "\n\n")
}

func (s *Server) broadcast(event string, v any) {
	frame := sseFrame(event, v)
	s.mu.Lock()
	for ch := range s.subs {
		select {
		case ch <- frame:
		default: // slow client: drop; it resyncs from /api/state on reconnect
		}
	}
	s.mu.Unlock()
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", 500)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	ch := make(chan []byte, 256)
	s.mu.Lock()
	hello := append(sseFrame("hello", s.live), sseFrame("tunnel", s.tunnel)...)
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}()
	w.Write(hello)
	fl.Flush()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.base.Done():
			return
		case <-ping.C:
			w.Write([]byte(": ping\n\n"))
		case frame := <-ch:
			w.Write(frame)
		}
		fl.Flush()
	}
}

// ---- history and reports ----

type runSummary struct {
	*model.Run
	Campaign string         `json:"campaign_yaml,omitempty"` // omitted from the list
	Tally    map[string]int `json:"tally"`
}

func (s *Server) listRuns(w http.ResponseWriter, _ *http.Request) {
	runs, err := s.app.Store.Runs()
	if err != nil {
		fail(w, 500, err)
		return
	}
	tallies, err := s.app.Store.Tallies()
	if err != nil {
		fail(w, 500, err)
		return
	}
	out := make([]runSummary, 0, len(runs))
	for _, r := range runs {
		t := tallies[r.ID]
		if t == nil {
			t = map[string]int{}
		}
		r.Campaign = ""
		out = append(out, runSummary{Run: r, Tally: t})
	}
	writeJSON(w, out)
}

func (s *Server) loadReport(w http.ResponseWriter, r *http.Request) *report.Report {
	return s.reportFor(w, r.PathValue("id"))
}

// reportFor builds the report for a run id, or writes the error and
// returns nil.
func (s *Server) reportFor(w http.ResponseWriter, idText string) *report.Report {
	id, err := strconv.ParseInt(idText, 10, 64)
	if err != nil {
		fail(w, 400, errors.New("invalid run id"))
		return nil
	}
	run, err := s.app.Store.Run(id)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, fmt.Errorf("no run #%d", id))
		return nil
	}
	if err != nil {
		fail(w, 500, err)
		return nil
	}
	results, err := s.app.Store.Results(id)
	if err != nil {
		fail(w, 500, err)
		return nil
	}
	s.mu.Lock()
	cat := s.app.Catalog
	s.mu.Unlock()
	return report.Build(run, results, cat)
}

// compareRuns sets run a (the baseline) beside run b.
func (s *Server) compareRuns(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	a := s.reportFor(w, q.Get("a"))
	if a == nil {
		return
	}
	b := s.reportFor(w, q.Get("b"))
	if b == nil {
		return
	}
	a.Run.Campaign, b.Run.Campaign = "", ""
	c := report.Compare(a, b)
	name := fmt.Sprintf("stg-compare-%d-%d", a.Run.ID, b.Run.ID)
	switch q.Get("format") {
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.csv"`)
		report.WriteCompareCSV(w, c)
	case "json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.json"`)
		report.WriteCompareJSON(w, c)
	default:
		writeJSON(w, c)
	}
}

func (s *Server) getRun(w http.ResponseWriter, r *http.Request) {
	rep := s.loadReport(w, r)
	if rep == nil {
		return
	}
	for i := range rep.Results {
		rep.Results[i].Headers = nil // available in the JSON export
	}
	rep.Run.Campaign = ""
	writeJSON(w, rep)
}

// getSent returns what a simulated upload contained.
func (s *Server) getSent(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	sent, err := s.app.Store.Sent(id)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if sent == nil {
		fail(w, http.StatusNotFound, errors.New("nothing was kept for this result"))
		return
	}
	writeJSON(w, sent)
}

// previewDLP returns an example of each upload a DLP test would make.
func (s *Server) previewDLP(w http.ResponseWriter, r *http.Request) {
	list := func(name string) []string {
		if v := r.URL.Query().Get(name); v != "" {
			return strings.Split(v, ",")
		}
		return nil
	}
	samples, err := sim.DLPPreview(list("data"), list("methods"))
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, samples)
}

func (s *Server) getRunCampaign(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	run, err := s.app.Store.Run(id)
	if err != nil {
		fail(w, 404, errors.New("no such run"))
		return
	}
	c := campaign.Defaults()
	if err := yaml.Unmarshal([]byte(run.Campaign), c); err != nil {
		fail(w, 500, err)
		return
	}
	writeJSON(w, c)
}

func (s *Server) exportRun(w http.ResponseWriter, r *http.Request) {
	rep := s.loadReport(w, r)
	if rep == nil {
		return
	}
	name := fmt.Sprintf("stg-run-%d", rep.Run.ID)
	switch r.URL.Query().Get("format") {
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.csv"`)
		report.WriteCSV(w, rep)
	case "json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.json"`)
		report.WriteJSON(w, rep)
	default:
		theme := r.URL.Query().Get("theme")
		if theme != "retro" {
			theme = "clean"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.html"`)
		report.WriteHTML(w, rep, report.HTMLOptions{Theme: theme, ScreenshotDir: config.ScreenshotDir(), FontCSS: ui.FontFaceCSS(theme)})
	}
}

func (s *Server) deleteRun(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		fail(w, 400, errors.New("invalid run id"))
		return
	}
	s.mu.Lock()
	busy := s.live.Running && s.live.Run != nil && s.live.Run.ID == id
	s.mu.Unlock()
	if busy {
		fail(w, http.StatusConflict, errors.New("that run is in progress"))
		return
	}
	if err := s.app.Store.DeleteRun(id); err != nil {
		fail(w, 500, err)
		return
	}
	if shots, err := filepath.Glob(filepath.Join(config.ScreenshotDir(), fmt.Sprintf("run%d-*.jpg", id))); err == nil {
		for _, f := range shots {
			os.Remove(f)
		}
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// screenshot serves one block/warning page capture.
func (s *Server) screenshot(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.PathValue("name")) // never outside the screenshot dir
	if !strings.HasSuffix(name, ".jpg") {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "private, max-age=3600")
	http.ServeFile(w, r, filepath.Join(config.ScreenshotDir(), name))
}

// checkTunnel runs the SASE tunnel check now and tells every client.
func (s *Server) checkTunnel() tunnel.Status {
	s.mu.Lock()
	cfg := s.app.Config.TunnelCheck
	s.mu.Unlock()
	st := tunnel.Check(s.base, cfg)
	s.mu.Lock()
	s.tunnel = st
	s.mu.Unlock()
	s.broadcast("tunnel", st)
	return st
}

// watchTunnel re-checks in the background so the header shield stays
// current. One tiny request per interval; set the interval to 0 to disable.
func (s *Server) watchTunnel() {
	for {
		s.checkTunnel()
		s.mu.Lock()
		every := s.app.Config.TunnelCheck.IntervalSeconds
		s.mu.Unlock()
		if every <= 0 {
			every = 3600 // disabled: wake rarely just to notice a config change
		}
		select {
		case <-s.base.Done():
			return
		case <-time.After(time.Duration(every) * time.Second):
		}
	}
}
