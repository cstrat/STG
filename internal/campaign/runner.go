package campaign

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"stg/internal/catalog"
	"stg/internal/config"
	"stg/internal/model"
	"stg/internal/sim"
	"stg/internal/traffic/browser"
	"stg/internal/traffic/hit"
	"stg/internal/traffic/links"
	"stg/internal/tunnel"
	"stg/internal/verdict"
)

// Event is a live update from a running campaign.
type Event struct {
	Type    string        `json:"type"` // run_start | result | frame | log | lap | run_end
	Run     *model.Run    `json:"run,omitempty"`
	Plan    []PlanItem    `json:"plan,omitempty"` // on run_start: requests planned per category
	Result  *model.Result `json:"result,omitempty"`
	Done    int           `json:"done"`
	Total   int           `json:"total"`
	Lap     int           `json:"lap,omitempty"` // continuous campaigns: which pass over the list this is
	Message string        `json:"message,omitempty"`
	Frame   string        `json:"frame,omitempty"` // base64 JPEG thumbnail of a browser tab
	Tab     int           `json:"tab"`             // which tab the frame shows
}

// PlanItem is the number of requests planned for one category.
type PlanItem struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Count  int    `json:"count"`
	Expect string `json:"expect,omitempty"`
}

// Store is what the runner needs from storage.
type Store interface {
	CreateRun(*model.Run) error
	SaveResult(*model.Result) error
	FinishRun(*model.Run) error
}

// ErrPortScanNotConfirmed is returned when a campaign contains a port scan
// that has not been confirmed for this run.
var ErrPortScanNotConfirmed = errors.New("port scan not confirmed for this run")

// Runner executes campaigns.
type Runner struct {
	Config  *config.Config
	Catalog *catalog.Catalog
	Engine  *verdict.Engine
	Store   Store
	Emit    func(Event) // may be nil; calls are serialised
	// BrowserPath is the detected browser; empty disables browser modes.
	BrowserPath   string
	ScreenshotDir string
	// ConfirmPortScan must be set, for each run, before a campaign that
	// contains a port scan will start. It is never read from a file.
	ConfirmPortScan bool
	// Lookup overrides DNS resolution for the DNS simulation (tests).
	Lookup func(ctx context.Context, host string) ([]string, error)

	emitMu sync.Mutex
}

const modeSim = "sim"

type job struct {
	cat    *catalog.Category
	url    string
	mode   string // hit | preview | crawl | stream | sim
	expect string
	crawl  CrawlOptions
	step   *sim.Step // sim jobs
}

func (r *Runner) emit(e Event) {
	if r.Emit != nil {
		r.emitMu.Lock()
		r.Emit(e)
		r.emitMu.Unlock()
	}
}

func (r *Runner) simEnv(c *Campaign) sim.Env {
	sec := r.Config.Security
	return sim.Env{
		Engine: r.Engine, UserAgent: r.Config.Hit.UserAgent, Timeout: c.Hit.Timeout.D(),
		SinkURL: sec.SinkURL, DNSDomain: sec.DNSDomain, PortRate: sec.PortScan.RatePerSec, MaxPorts: sec.PortScan.MaxPorts,
		Lookup: r.Lookup,
	}
}

// plan expands the campaign into an ordered job list for one pass. In a
// continuous campaign a port scan runs on the first pass only.
func (r *Runner) plan(c *Campaign, lap int) ([]job, error) {
	var jobs []job
	for _, s := range c.Categories {
		cat, ok := r.Catalog.Get(s.ID)
		if !ok {
			return nil, fmt.Errorf("unknown category %q", s.ID)
		}
		mode := s.Mode
		if mode == "" {
			mode = c.Mode
		}
		urls := append([]string(nil), cat.URLs...)
		if mode == model.ModeStream && len(cat.StreamURLs) > 0 {
			urls = append([]string(nil), cat.StreamURLs...)
		}
		if len(urls) == 0 {
			continue
		}
		if c.Random {
			rand.Shuffle(len(urls), func(i, j int) { urls[i], urls[j] = urls[j], urls[i] })
		}
		n := s.Count
		if n == 0 {
			n = len(urls)
		}
		for i := 0; i < n; i++ {
			j := job{cat: cat, url: urls[i%len(urls)], mode: mode, expect: s.Expect, crawl: c.Crawl}
			if s.Crawl != nil {
				j.crawl = *s.Crawl
				if j.crawl.LoadTimeout <= 0 {
					j.crawl.LoadTimeout = c.Crawl.LoadTimeout
				}
			}
			jobs = append(jobs, j)
		}
	}
	env := r.simEnv(c)
	for _, t := range c.SecurityTests {
		steps, err := sim.Plan(t, env)
		if err != nil {
			return nil, err
		}
		if t.Type == sim.PortScan && lap > 1 {
			continue
		}
		cat := &catalog.Category{ID: sim.CategoryID(t.Type), Name: sim.Name(t.Type)}
		for i := range steps {
			jobs = append(jobs, job{cat: cat, mode: modeSim, expect: t.Expect, step: &steps[i]})
		}
	}
	return jobs, nil
}

// pacer enforces a minimum gap between request starts across all workers.
type pacer struct {
	mu   sync.Mutex
	gap  time.Duration
	next time.Time
}

func (p *pacer) wait(ctx context.Context) error {
	if p.gap <= 0 {
		return ctx.Err()
	}
	p.mu.Lock()
	now := time.Now()
	at := p.next
	if at.Before(now) {
		at = now
	}
	p.next = at.Add(p.gap)
	p.mu.Unlock()
	if d := time.Until(at); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return ctx.Err()
}

// prepare plans the campaign and rejects what this machine cannot run.
func (r *Runner) prepare(c *Campaign) ([]job, error) {
	jobs, err := r.plan(c, 1)
	if err != nil {
		return nil, err
	}
	for _, j := range jobs {
		switch j.mode {
		case model.ModeHit, modeSim:
		case model.ModePreview, model.ModeCrawl, model.ModeStream:
			if r.BrowserPath == "" {
				return nil, fmt.Errorf("mode %q needs a browser: %w", j.mode, browser.ErrNotFound)
			}
		default:
			return nil, fmt.Errorf("unknown mode %q", j.mode)
		}
	}
	if len(jobs) == 0 {
		return nil, errors.New("campaign selects no URLs")
	}
	if what := sim.PortScanSummary(c.SecurityTests); what != "" && !r.ConfirmPortScan {
		return nil, fmt.Errorf("%w: it would connect to %s", ErrPortScanNotConfirmed, what)
	}
	return jobs, nil
}

// Check reports whether the campaign can be run, without running it.
func (r *Runner) Check(c *Campaign) error {
	_, err := r.prepare(c)
	return err
}

// state is one campaign execution.
type state struct {
	r      *Runner
	c      *Campaign
	run    *model.Run
	ctx    context.Context
	cancel context.CancelFunc
	pace   *pacer
	total  int // jobs in the current pass
	lap    int

	headless, autoplay bool

	mu      sync.Mutex // serialises recording
	done    int        // sites finished in this pass (crawl hops do not count)
	sites   int        // sites finished in the whole run
	bytes   int64
	shots   int
	saveErr error

	sess *browser.Session
}

// record stores one result and tells listeners. It returns the result id.
func (st *state) record(res *model.Result, j job) int64 {
	st.mu.Lock()
	defer st.mu.Unlock()
	res.RunID = st.run.ID
	res.Category, res.CategoryName = j.cat.ID, j.cat.Name
	res.Expected = j.expect
	if j.expect != "" {
		pass := res.Verdict == j.expect
		res.Pass = &pass
	}
	if err := st.r.Store.SaveResult(res); err != nil && st.saveErr == nil {
		st.saveErr = err
		st.cancel()
	}
	if res.ParentID == 0 {
		st.done++
		st.sites++
	}
	st.r.emit(Event{Type: "result", Result: res, Done: st.done, Total: st.total, Lap: st.lap})
	st.bytes += res.Bytes
	if limit := int64(st.r.Config.Limits.MaxTotalBytes); limit > 0 && st.bytes >= limit && st.run.Note == "" {
		st.run.Note = fmt.Sprintf("stopped: bandwidth cap of %s reached", st.r.Config.Limits.MaxTotalBytes)
		st.r.emit(Event{Type: "log", Message: st.run.Note, Done: st.done, Total: st.total, Lap: st.lap})
		st.cancel()
	}
	return res.ID
}

func (st *state) log(msg string) {
	st.mu.Lock()
	done := st.done
	st.mu.Unlock()
	st.r.emit(Event{Type: "log", Message: msg, Done: done, Total: st.total, Lap: st.lap})
}

func (st *state) shotName() string {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.shots++
	return fmt.Sprintf("run%d-%d.jpg", st.run.ID, st.shots)
}

// kind groups modes that share a way of running.
func kind(mode string) string {
	switch mode {
	case model.ModeHit, modeSim, model.ModeStream:
		return mode
	}
	return "browse"
}

// Run executes the campaign until it completes or ctx is cancelled. A
// continuous campaign repeats until it is stopped or its duration passes.
// The returned run is always populated once it has been created in the store.
func (r *Runner) Run(ctx context.Context, c *Campaign) (*model.Run, error) {
	jobs, err := r.prepare(c)
	if err != nil {
		return nil, err
	}
	var plan []PlanItem
	for _, j := range jobs {
		if n := len(plan); n > 0 && plan[n-1].ID == j.cat.ID {
			plan[n-1].Count++
			continue
		}
		plan = append(plan, PlanItem{ID: j.cat.ID, Name: j.cat.Name, Count: 1, Expect: j.expect})
	}

	run := &model.Run{Name: c.Name, Started: time.Now(), Status: "running", Campaign: string(c.Marshal())}
	tun := tunnel.Check(ctx, r.Config.TunnelCheck)
	run.Tunnel, run.TunnelPoP = tun.State, tun.PoP
	// The tunnel check already reports our public IP; only ask the separate
	// lookup service when it could not.
	if run.EgressIP = tun.IP; run.EgressIP == "" {
		run.EgressIP = EgressIP(ctx, r.Config.EgressIPURL)
	}
	if err := r.Store.CreateRun(run); err != nil {
		return nil, err
	}
	lap := 0
	if c.Continuous {
		lap = 1
	}
	r.emit(Event{Type: "run_start", Run: run, Plan: plan, Total: len(jobs), Lap: lap})
	switch tun.State {
	case tunnel.Down:
		r.emit(Event{Type: "log", Message: "SASE tunnel is DOWN: this run measures unprotected traffic.", Total: len(jobs), Lap: lap})
	case tunnel.Unknown:
		r.emit(Event{Type: "log", Message: "SASE tunnel state unknown (" + tun.Error + ").", Total: len(jobs), Lap: lap})
	}

	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timedOut := func() bool { return false }
	if c.Continuous && c.Duration > 0 {
		deadline := time.Now().Add(c.Duration.D())
		var stop context.CancelFunc
		ctx, stop = context.WithDeadline(ctx, deadline)
		defer stop()
		timedOut = func() bool { return parent.Err() == nil && !time.Now().Before(deadline) }
	}
	gap := c.Hit.Pace.D()
	if rpm := r.Config.Limits.MaxRequestsPerMinute; rpm > 0 {
		gap = max(gap, time.Minute/time.Duration(rpm))
	}
	st := &state{r: r, c: c, run: run, ctx: ctx, cancel: cancel, pace: &pacer{gap: gap}, total: len(jobs), lap: lap, headless: true}
	for _, j := range jobs {
		switch kind(j.mode) {
		case "browse":
			st.headless = st.headless && c.Preview.Display != "window"
		case model.ModeStream:
			st.headless = st.headless && c.Stream.Display != "window"
			st.autoplay = true
		}
	}
	// The browser is launched on demand and always closed when the campaign
	// ends, however it ends.
	defer func() {
		if st.sess != nil {
			st.sess.Close()
		}
	}()

	for {
		// Consecutive jobs of the same kind run together: hits share the
		// worker pool, page visits share the browser tabs.
		for i := 0; i < len(jobs) && ctx.Err() == nil; {
			k := i
			for k < len(jobs) && kind(jobs[k].mode) == kind(jobs[i].mode) {
				k++
			}
			var err error
			switch kind(jobs[i].mode) {
			case model.ModeHit:
				st.runHits(jobs[i:k])
			case modeSim:
				st.runSims(jobs[i:k])
			case model.ModeStream:
				err = st.runStream(jobs[i:k])
			default:
				err = st.runBrowser(jobs[i:k])
			}
			if err != nil {
				run.Note = err.Error()
				st.log("browser: " + err.Error())
				cancel()
			}
			i = k
		}
		if !c.Continuous || ctx.Err() != nil {
			break
		}
		// Next pass: plan again so a random order is reshuffled.
		if jobs, err = r.plan(c, st.lap+1); err != nil || len(jobs) == 0 {
			break
		}
		st.mu.Lock()
		st.lap++
		st.done, st.total = 0, len(jobs)
		st.mu.Unlock()
		r.emit(Event{Type: "lap", Lap: st.lap, Total: st.total})
	}

	run.Ended = time.Now()
	switch {
	case st.saveErr != nil:
		run.Status, run.Note = "error", st.saveErr.Error()
	case c.Continuous && timedOut():
		run.Status = "completed"
	case c.Continuous || st.done < st.total:
		run.Status = "stopped"
	default:
		run.Status = "completed"
	}
	if c.Continuous && st.saveErr == nil {
		note := fmt.Sprintf("continuous: %d sites over %d passes", st.sites, st.lap)
		if run.Note != "" {
			note = run.Note + "; " + note
		}
		run.Note = note
	}
	if err := r.Store.FinishRun(run); err != nil && st.saveErr == nil {
		st.saveErr = err
	}
	r.emit(Event{Type: "run_end", Run: run, Done: st.done, Total: st.total, Lap: st.lap})
	return run, st.saveErr
}

func (st *state) runHits(jobs []job) {
	r, c, ctx := st.r, st.c, st.ctx
	workers := min(c.Hit.Concurrency, r.Config.Limits.MaxConcurrency, len(jobs))
	client := &hit.Client{Engine: r.Engine, UserAgent: r.Config.Hit.UserAgent, Timeout: c.Hit.Timeout.D()}
	defer client.Close()
	st.pool(workers, jobs, func(_ int, j job) {
		if st.pace.wait(ctx) != nil {
			return
		}
		res := st.retry(client.Do(ctx, j.url), func() model.Result { return client.Do(ctx, j.url) })
		if ctx.Err() != nil && res.Verdict == model.Failed {
			return // interrupted by stop, not a real failure
		}
		st.record(&res, j)
	})
}

// retry repeats a request that came back as an HTTP error, after a pause,
// up to the campaign's retry count. Sites often refuse a first visit with
// 403 or 429 and accept the next. Blocks, warnings and other failures are
// never retried: they are answers, not hiccups.
func (st *state) retry(res model.Result, again func() model.Result) model.Result {
	httpError := func(r *model.Result) bool { return r.Verdict == model.Failed && r.FailReason == model.FailHTTP }
	first := res.Status
	tries := 1
	for ; tries <= st.c.Retry.Count && httpError(&res) && st.ctx.Err() == nil; tries++ {
		browser.Dwell(st.ctx, st.c.Retry.Delay.D())
		if st.pace.wait(st.ctx) != nil {
			break
		}
		res = again()
	}
	if tries > 1 {
		note := fmt.Sprintf("try %d, after HTTP %d", tries, first)
		if httpError(&res) {
			note = fmt.Sprintf("HTTP error on all %d tries", tries)
		}
		if res.Detail != "" {
			note += "; " + res.Detail
		}
		res.Detail = note
	}
	return res
}

// pool runs jobs on n workers and returns when all are done or the
// campaign is cancelled.
func (st *state) pool(n int, jobs []job, do func(worker int, j job)) {
	jobCh := make(chan job)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobCh {
				if st.ctx.Err() == nil {
					do(i, j)
				}
			}
		}()
	}
	for _, j := range jobs {
		select {
		case jobCh <- j:
			continue
		case <-st.ctx.Done():
		}
		break
	}
	close(jobCh)
	wg.Wait()
}

// runSims runs security simulation steps one at a time, each after its own
// pause (which is what rate-limits the port scan and spaces the beacons).
func (st *state) runSims(jobs []job) {
	for _, j := range jobs {
		browser.Dwell(st.ctx, j.step.Wait)
		if st.ctx.Err() != nil {
			return
		}
		res := j.step.Run(st.ctx)
		if st.ctx.Err() != nil && res.Verdict == model.Failed {
			return // interrupted by stop
		}
		st.record(&res, j)
	}
}

// session returns the campaign's browser, launching it on first use.
func (st *state) session() (*browser.Session, error) {
	if st.sess != nil {
		return st.sess, nil
	}
	r := st.r
	sess, err := browser.Start(browser.Options{
		Path: r.BrowserPath, UserDataDir: r.Config.Browser.UserDataDir,
		Headless: st.headless, Autoplay: st.autoplay,
		WindowSize: r.Config.Browser.WindowSize, WindowPosition: r.Config.Browser.WindowPosition,
		Engine: r.Engine, UserAgent: r.Config.Hit.UserAgent, ScreenshotDir: r.ScreenshotDir,
		OnFrame: func(tab int, b64 string) { r.emit(Event{Type: "frame", Frame: b64, Tab: tab}) },
	})
	if err != nil {
		return nil, err
	}
	st.sess = sess
	return sess, nil
}

// runBrowser visits pages in preview and crawl modes, on as many tabs of
// the one browser window as the campaign asks for.
func (st *state) runBrowser(jobs []job) error {
	r, c, ctx := st.r, st.c, st.ctx
	sess, err := st.session()
	if err != nil {
		return err
	}
	tabs, err := sess.Tabs(max(1, min(c.Tabs, r.Config.Limits.MaxBrowserTabs, len(jobs))))
	if err != nil {
		return err
	}
	if c.TabSplit != SplitCategory || len(tabs) == 1 {
		st.pool(len(tabs), jobs, func(w int, j job) { st.visit(tabs[w], j) })
		return nil
	}
	// A category per tab.
	q := newCatQueues(jobs)
	var wg sync.WaitGroup
	for _, tab := range tabs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cur := -1
			for ctx.Err() == nil {
				j, ok := q.next(&cur)
				if !ok {
					return
				}
				st.visit(tab, j)
			}
		}()
	}
	wg.Wait()
	return nil
}

// catQueues hands out browser jobs a category at a time: a tab keeps taking
// from the category it holds until that is empty, then claims the next
// category nobody is working on. When every remaining category has a tab, a
// free tab helps with the one that has the most left, so no tab sits idle.
type catQueues struct {
	mu     sync.Mutex
	queues [][]job
	owners []int
}

func newCatQueues(jobs []job) *catQueues {
	q := &catQueues{}
	for i, j := range jobs {
		if i == 0 || jobs[i-1].cat.ID != j.cat.ID {
			q.queues = append(q.queues, nil)
		}
		q.queues[len(q.queues)-1] = append(q.queues[len(q.queues)-1], j)
	}
	q.owners = make([]int, len(q.queues))
	return q
}

// next returns the caller's next job. cur is the queue the caller holds
// (-1 before its first call) and is updated when it moves on.
func (q *catQueues) next(cur *int) (job, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if *cur < 0 || len(q.queues[*cur]) == 0 {
		if *cur >= 0 {
			q.owners[*cur]--
		}
		pick := -1
		for i, jobs := range q.queues {
			if len(jobs) > 0 && q.owners[i] == 0 {
				pick = i
				break
			}
		}
		if pick < 0 {
			for i, jobs := range q.queues {
				if len(jobs) > 0 && (pick < 0 || len(jobs) > len(q.queues[pick])) {
					pick = i
				}
			}
		}
		if *cur = pick; pick < 0 {
			return job{}, false
		}
		q.owners[pick]++
	}
	j := q.queues[*cur][0]
	q.queues[*cur] = q.queues[*cur][1:]
	return j, true
}

// visit loads one page on a tab and, in crawl mode, follows links from it.
func (st *state) visit(tab *browser.Tab, j job) {
	c, ctx := st.c, st.ctx
	if st.pace.wait(ctx) != nil {
		return
	}
	vo := browser.VisitOptions{LoadTimeout: j.crawl.LoadTimeout.D(), WarningAction: c.WarningAction, ShotName: st.shotName}
	res, usable := tab.Visit(ctx, j.url, vo)
	res = st.retry(res, func() (r model.Result) {
		r, usable = tab.Visit(ctx, j.url, vo) // a fresh load, like pressing refresh
		return r
	})
	if ctx.Err() != nil {
		return // interrupted by stop
	}
	res.Mode = j.mode
	parent := st.record(&res, j)

	dwell := c.Preview.Dwell.D()
	depth := 0
	if j.mode == model.ModeCrawl {
		dwell, depth = j.crawl.Dwell.D(), j.crawl.Depth
	}
	visited := map[string]bool{links.Key(j.url): true, links.Key(res.FinalURL): true}
	for hop := 0; usable; hop++ {
		browser.Dwell(ctx, dwell)
		if hop >= depth || ctx.Err() != nil {
			break
		}
		var ok bool
		var next model.Result
		next, usable, ok = tab.FollowLink(ctx, visited, vo)
		if !ok || ctx.Err() != nil {
			break
		}
		next.Mode, next.ParentID = j.mode, parent
		visited[links.Key(next.URL)], visited[links.Key(next.FinalURL)] = true, true
		parent = st.record(&next, j) // each hop links to the one before it
	}
}

// runStream plays media: load the page, start its video or audio, confirm
// the playback clock really advances, hold, and record the bytes pulled.
// It uses one tab, because a browser only plays the tab in front.
func (st *state) runStream(jobs []job) error {
	c, ctx := st.c, st.ctx
	sess, err := st.session()
	if err != nil {
		return err
	}
	tabs, err := sess.Tabs(1)
	if err != nil {
		return err
	}
	tab := tabs[0]
	defer tab.Blank()
	for _, j := range jobs {
		if st.pace.wait(ctx) != nil {
			return nil
		}
		vo := browser.VisitOptions{LoadTimeout: j.crawl.LoadTimeout.D(), WarningAction: c.WarningAction, ShotName: st.shotName}
		res, usable := tab.Visit(ctx, j.url, vo)
		res.Mode = model.ModeStream
		if usable && ctx.Err() == nil {
			m, playing := tab.Play(ctx, 15*time.Second)
			switch {
			case !m.Found:
				res.Media, res.Detail = "none", "no video or audio element on the page"
			case !playing:
				res.Media, res.Detail = "stalled", "media found but playback did not start"
			default:
				began := time.Now()
				browser.Dwell(ctx, c.Stream.Hold.D())
				end := tab.Media(context.WithoutCancel(ctx))
				res.Media = "playing"
				res.Detail = fmt.Sprintf("%s playing: held %s, playback position %.0fs", m.Tag, time.Since(began).Round(time.Second), max(end.CurrentTime, m.CurrentTime))
			}
			res.Bytes = tab.Bytes()
		}
		if ctx.Err() != nil && res.Media != "playing" {
			return nil // interrupted by stop before anything was learned
		}
		st.record(&res, j)
	}
	return nil
}

// EgressIP asks the configured service for the public IP. It returns ""
// when the lookup fails or the answer is not an IP address.
func EgressIP(ctx context.Context, serviceURL string) string {
	if serviceURL == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, serviceURL, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "stg")
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
	ip, err := netip.ParseAddr(strings.TrimSpace(string(b)))
	if err != nil {
		return ""
	}
	return ip.String()
}
