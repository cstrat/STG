package browser

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
	"github.com/ysmood/gson"

	"stg/internal/model"
	"stg/internal/traffic/links"
	"stg/internal/verdict"
	"stg/internal/verdict/probe"
)

// Options configure a browser session.
type Options struct {
	Path           string // browser binary
	UserDataDir    string // must be under the user's home (snap confinement)
	Headless       bool   // false = visible window
	WindowSize     string // "1280,800"
	WindowPosition string // "x,y" for a visible window
	Autoplay       bool   // permit media autoplay (stream mode)
	Engine         *verdict.Engine
	UserAgent      string // for the Go-side TLS probe only
	ScreenshotDir  string
	OnFrame        func(tab int, jpegBase64 string) // live thumbnail frames; may be nil
}

// VisitOptions apply to one navigation.
type VisitOptions struct {
	LoadTimeout   time.Duration
	WarningAction string        // stop | proceed
	ShotName      func() string // returns a fresh screenshot file name
}

// Session is one running browser. It starts with one tab; Tabs opens more
// in the same window when a campaign asks for parallel browsing. Pages can
// never add tabs of their own: anything they open is closed at once.
type Session struct {
	opts    Options
	l       *launcher.Launcher
	release func() // lets go of the OS hold that ties the browser's life to STG's
	// Reclaimed is the launch error that was recovered from by closing a
	// leftover browser that still held the profile; empty normally.
	Reclaimed string
	browser   *rod.Browser
	cancel    context.CancelFunc

	mu    sync.Mutex // guards tabs and owned; held while a tab is being created
	tabs  []*Tab
	owned map[proto.TargetTargetID]bool
}

// Tab is one browser tab driven by STG.
type Tab struct {
	sess  *Session
	Index int
	page  *rod.Page
	rec   recorder
}

// recorder captures the network facts of the current main-frame navigation.
type recorder struct {
	mu        sync.Mutex
	frame     proto.PageFrameID
	docReq    proto.NetworkRequestID
	resp      *proto.NetworkResponse
	failed    string
	redirects []string
	bytes     float64                            // finished requests
	inflight  map[proto.NetworkRequestID]float64 // bytes so far of requests still loading (media streams)
}

func (r *recorder) reset() {
	r.mu.Lock()
	r.docReq, r.resp, r.failed, r.redirects, r.bytes, r.inflight = "", nil, "", nil, 0, nil
	r.mu.Unlock()
}

type navState struct {
	started   bool
	resp      *proto.NetworkResponse
	failed    string
	redirects []string
	bytes     int64
}

func (r *recorder) snapshot() navState {
	r.mu.Lock()
	defer r.mu.Unlock()
	total := r.bytes
	for _, n := range r.inflight {
		total += n
	}
	return navState{started: r.docReq != "", resp: r.resp, failed: r.failed, redirects: append([]string(nil), r.redirects...), bytes: int64(total)}
}

// Start launches the browser and adopts its first tab.
func Start(opts Options) (*Session, error) {
	opts.UserDataDir = ProfileDir(opts.Path, opts.UserDataDir)
	if err := os.MkdirAll(opts.UserDataDir, 0o700); err != nil {
		return nil, err
	}
	size := opts.WindowSize
	if size == "" {
		size = "1280,800"
	}
	l, wsURL, err := launch(opts, size)
	reclaimed := ""
	if err != nil && reclaim(opts.UserDataDir) {
		// A browser left over from an earlier run was holding the profile.
		reclaimed = err.Error()
		l, wsURL, err = launch(opts, size)
	}
	if err != nil {
		msg := err.Error()
		switch {
		case strings.Contains(msg, "SingletonLock") || strings.Contains(msg, "ProcessSingleton"):
			return nil, errors.New("the STG browser profile is already in use: is another STG campaign running a browser? Stop it, or wait for it to finish")
		case strings.Contains(msg, "Failed to get the debug url"):
			return nil, fmt.Errorf("the browser started and then closed straight away. Another copy of it is probably still using STG's profile folder (%s): end any leftover browser processes for that folder, or choose a different folder or browser in Settings. If this computer is managed, a policy may also forbid remote debugging (%s)", opts.UserDataDir, strings.TrimSpace(msg))
		}
		return nil, fmt.Errorf("launch browser: %w", err)
	}
	release := tieToParent(l.PID())
	// The browser object deliberately does not use the campaign context, so
	// it can still be closed cleanly after the campaign is cancelled.
	ctx, cancel := context.WithCancel(context.Background())
	b := rod.New().ControlURL(wsURL).Context(ctx)
	if err := b.Connect(); err != nil {
		cancel()
		l.Kill()
		release()
		return nil, fmt.Errorf("connect to browser: %w", err)
	}
	s := &Session{opts: opts, l: l, browser: b, cancel: cancel, release: release, Reclaimed: reclaimed, owned: map[proto.TargetTargetID]bool{}}
	fail := func(err error) (*Session, error) {
		s.Close()
		return nil, err
	}

	// Reuse the tab the browser opened.
	pages, err := b.Pages()
	if err != nil {
		return fail(err)
	}
	var first *rod.Page
	if len(pages) > 0 {
		first = pages[0]
		for _, extra := range pages[1:] {
			extra.Close()
		}
	} else if first, err = b.Page(proto.TargetCreateTarget{URL: "about:blank"}); err != nil {
		return fail(err)
	}
	_ = proto.BrowserSetDownloadBehavior{Behavior: proto.BrowserSetDownloadBehaviorBehaviorDeny}.Call(b)
	s.mu.Lock()
	_, err = s.adopt(first)
	s.mu.Unlock()
	if err != nil {
		return fail(err)
	}

	// Only STG opens tabs: close anything a page opens. Taking the lock makes
	// this wait while Tabs is part-way through creating one of ours.
	go b.EachEvent(func(e *proto.TargetTargetCreated) {
		if e.TargetInfo.Type != proto.TargetTargetInfoTypePage {
			return
		}
		s.mu.Lock()
		mine := s.owned[e.TargetInfo.TargetID]
		s.mu.Unlock()
		if !mine {
			_, _ = proto.TargetCloseTarget{TargetID: e.TargetInfo.TargetID}.Call(b)
		}
	})()
	return s, nil
}

// Tabs returns n tabs, opening more in the same window as needed.
func (s *Session) Tabs(n int) ([]*Tab, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.tabs) < n {
		// A visible browser gets real tabs in its one window. A hidden one
		// gives each page its own (invisible) window instead, because a
		// background tab is not painted and so would have no live thumbnail.
		p, err := s.browser.Page(proto.TargetCreateTarget{URL: "about:blank", NewWindow: s.opts.Headless})
		if err != nil {
			return nil, fmt.Errorf("open tab: %w", err)
		}
		if _, err := s.adopt(p); err != nil {
			return nil, err
		}
	}
	return s.tabs[:n], nil
}

// adopt wires a page up as an STG tab. The caller holds s.mu.
func (s *Session) adopt(p *rod.Page) (*Tab, error) {
	t := &Tab{sess: s, Index: len(s.tabs), page: p}
	t.rec.frame = p.FrameID
	s.owned[p.TargetID] = true
	s.tabs = append(s.tabs, t)
	if err := (proto.NetworkEnable{}).Call(p); err != nil {
		return nil, err
	}
	_ = proto.PageEnable{}.Call(p)

	rec := &t.rec
	go p.EachEvent(
		func(e *proto.NetworkRequestWillBeSent) {
			if e.Type != proto.NetworkResourceTypeDocument || e.FrameID != rec.frame {
				return
			}
			rec.mu.Lock()
			rec.docReq = e.RequestID
			if e.RedirectResponse != nil {
				if u, err := url.Parse(e.Request.URL); err == nil {
					rec.redirects = append(rec.redirects, u.Hostname())
				}
			}
			rec.resp, rec.failed = nil, ""
			rec.mu.Unlock()
		},
		func(e *proto.NetworkResponseReceived) {
			rec.mu.Lock()
			if e.RequestID == rec.docReq {
				rec.resp = e.Response
			}
			rec.mu.Unlock()
		},
		func(e *proto.NetworkDataReceived) {
			rec.mu.Lock()
			if rec.inflight == nil {
				rec.inflight = map[proto.NetworkRequestID]float64{}
			}
			rec.inflight[e.RequestID] += float64(e.EncodedDataLength)
			rec.mu.Unlock()
		},
		func(e *proto.NetworkLoadingFinished) {
			rec.mu.Lock()
			rec.bytes += e.EncodedDataLength
			delete(rec.inflight, e.RequestID)
			rec.mu.Unlock()
		},
		func(e *proto.NetworkLoadingFailed) {
			rec.mu.Lock()
			if e.RequestID == rec.docReq {
				rec.failed = e.ErrorText
			}
			rec.bytes += rec.inflight[e.RequestID]
			delete(rec.inflight, e.RequestID)
			rec.mu.Unlock()
		},
		func(e *proto.PageJavascriptDialogOpening) {
			_ = proto.PageHandleJavaScriptDialog{Accept: false}.Call(p)
		},
		t.frameHandler(),
	)()

	if s.opts.OnFrame != nil {
		_ = proto.PageStartScreencast{
			Format: proto.PageStartScreencastFormatJpeg, Quality: gson.Int(55),
			MaxWidth: gson.Int(800), MaxHeight: gson.Int(500), EveryNthFrame: gson.Int(2),
		}.Call(p)
	}
	return t, nil
}

// frameHandler acknowledges screencast frames and forwards at most ~4/s.
func (s *Tab) frameHandler() func(e *proto.PageScreencastFrame) {
	var last time.Time
	return func(e *proto.PageScreencastFrame) {
		_ = proto.PageScreencastFrameAck{SessionID: e.SessionID}.Call(s.page)
		if s.sess.opts.OnFrame == nil || time.Since(last) < 250*time.Millisecond {
			return
		}
		last = time.Now()
		s.sess.opts.OnFrame(s.Index, base64.StdEncoding.EncodeToString(e.Data))
	}
}

// Close shuts the browser down and makes sure its process is gone.
func (s *Session) Close() {
	done := make(chan struct{})
	go func() {
		_ = s.browser.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	s.cancel()
	s.l.Kill()
	s.release()
	// A clean exit removes this file itself; after a forced one it would
	// point the next start at a browser that is no longer there.
	os.Remove(filepath.Join(s.opts.UserDataDir, portFile))
}

// Blank empties the tab (stops any media).
func (s *Tab) Blank() {
	_ = s.page.Timeout(5 * time.Second).Navigate("about:blank")
}

// Dwell waits on the current page.
func Dwell(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// Visit navigates to rawURL and classifies what came back. usable reports
// whether the tab now shows the real page (so a crawl can continue).
func (s *Tab) Visit(ctx context.Context, rawURL string, vo VisitOptions) (res model.Result, usable bool) {
	res = model.Result{Kind: "web", URL: rawURL, Time: time.Now()}
	s.rec.reset()
	start := time.Now()
	p := s.page.Context(ctx).Timeout(vo.loadTimeout())
	err := p.Navigate(rawURL)
	if err == nil {
		err = p.WaitLoad()
	}
	usable = s.finish(ctx, &res, err, start, vo)
	return res, usable
}

// FollowLink clicks a random visible same-site link on the current page.
// ok is false when the page has no link worth following.
func (s *Tab) FollowLink(ctx context.Context, visited map[string]bool, vo VisitOptions) (res model.Result, usable, ok bool) {
	var found struct {
		Page  string `json:"page"`
		Links []struct {
			I    int    `json:"i"`
			Href string `json:"href"`
		} `json:"links"`
	}
	if err := s.evalJSON(ctx, jsCollectLinks, &found); err != nil {
		return res, false, false
	}
	cur, err := url.Parse(found.Page)
	if err != nil {
		return res, false, false
	}
	hrefs := make([]string, len(found.Links))
	for i, l := range found.Links {
		hrefs[i] = l.Href
	}
	idx, picked := links.Pick(cur, hrefs, visited, nil)
	if !picked {
		return res, false, false
	}
	target := hrefs[idx]
	res = model.Result{Kind: "web", URL: target, Time: time.Now()}

	s.rec.reset()
	start := time.Now()
	p := s.page.Context(ctx).Timeout(vo.loadTimeout())
	_, _ = p.Eval(jsClickLink, found.Links[idx].I)
	// A real navigation shows up as a new document request. Single-page
	// apps may only rewrite the URL; in that case load the target directly
	// so there is a genuine request to classify.
	if !s.waitFor(ctx, 3*time.Second, func(n navState) bool { return n.started }) {
		s.rec.reset()
		err = p.Navigate(target)
	} else {
		s.waitFor(ctx, vo.loadTimeout(), func(n navState) bool { return n.resp != nil || n.failed != "" })
	}
	if err == nil {
		err = p.WaitLoad()
	}
	usable = s.finish(ctx, &res, err, start, vo)
	return res, usable, true
}

func (vo VisitOptions) loadTimeout() time.Duration {
	if vo.LoadTimeout <= 0 {
		return 15 * time.Second
	}
	return vo.LoadTimeout
}

func (s *Tab) waitFor(ctx context.Context, d time.Duration, cond func(navState) bool) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		if cond(s.rec.snapshot()) {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return cond(s.rec.snapshot())
}

type domInfo struct {
	URL   string `json:"url"`
	Title string `json:"title"`
	HTML  string `json:"html"`
}

// finish turns the state of the tab after a navigation into a result.
func (s *Tab) finish(ctx context.Context, res *model.Result, navErr error, start time.Time, vo VisitOptions) (usable bool) {
	nav := s.rec.snapshot()
	res.Timing.Total = float64(time.Since(start).Microseconds()) / 1000
	res.Bytes = nav.bytes

	reason := nav.failed
	var ne *rod.NavigationError
	if errors.As(navErr, &ne) {
		reason = ne.Reason
	}

	// Certificate failure: classify with the Go-side probe. The browser's
	// own certificate checking is never relaxed.
	if strings.Contains(reason, "ERR_CERT_") || strings.Contains(reason, "ERR_SSL_") && nav.resp == nil {
		res.Error = reason
		d := verdict.Decision{Verdict: model.Failed, FailReason: model.FailTLS}
		var page []byte
		for _, pev := range probe.Run(ctx, res.URL, s.sess.opts.UserAgent, vo.loadTimeout()) {
			if pd, ok := s.sess.opts.Engine.Match(pev); ok {
				d = pd
				res.Probed = true
				res.Status = pev.Status
				res.Headers = flatten(pev.Headers)
				res.ResolvedIPs = pev.ResolvedIPs
				res.TLSIssuer, res.TLSSubject = pev.TLSIssuer, pev.TLSSubject
				page = pev.Body
				break
			}
		}
		verdict.Apply(res, d)
		if res.Verdict == model.Blocked || res.Verdict == model.Warned {
			res.Screenshot = s.shotOfProbedPage(ctx, page, vo)
		}
		return false
	}

	if nav.resp == nil {
		// Nothing came back at all.
		res.Error = reason
		if res.Error == "" && navErr != nil {
			res.Error = navErr.Error()
		}
		verdict.Apply(res, verdict.Decision{Verdict: model.Failed, FailReason: netErrorReason(reason, navErr)})
		return false
	}

	// A response arrived (a slow or never-finishing load is still a page).
	s.fillFromResponse(ctx, res, nav)
	var dom domInfo
	if err := s.evalJSON(ctx, jsDOM, &dom); err != nil && ctx.Err() == nil {
		time.Sleep(300 * time.Millisecond) // mid-navigation; one retry
		_ = s.evalJSON(ctx, jsDOM, &dom)
	}
	res.FinalURL = dom.URL
	if res.FinalURL == "" {
		res.FinalURL = nav.resp.URL
	}
	ev := &verdict.Evidence{
		Status: res.Status, Headers: http.Header(res.Headers), RedirectHosts: nav.redirects,
		TLSIssuer: res.TLSIssuer, TLSSubject: res.TLSSubject, Title: dom.Title, Body: []byte(dom.HTML), ResolvedIPs: res.ResolvedIPs,
	}
	d := s.sess.opts.Engine.Classify(ev, nil)
	verdict.Apply(res, d)
	if res.Headers != nil {
		delete(res.Headers, "Set-Cookie")
	}

	switch res.Verdict {
	case model.Allowed:
		return true
	case model.Blocked:
		res.Screenshot = s.shot(ctx, vo)
		return false
	case model.Warned:
		res.Screenshot = s.shot(ctx, vo)
		if vo.WarningAction != "proceed" || d.Proceed == nil {
			return false
		}
		return s.proceed(ctx, res, d.Proceed, vo)
	}
	return false
}

// proceed clicks the warning page's Proceed control and waits for the real
// page. The verdict stays "warned"; Proceeded records that we continued.
func (s *Tab) proceed(ctx context.Context, res *model.Result, ctl *verdict.ElementCond, vo VisitOptions) bool {
	s.rec.reset()
	p := s.page.Context(ctx).Timeout(vo.loadTimeout())
	out, err := p.Eval(jsClickControl, ctl.Selector, ctl.Text)
	if err != nil || !out.Value.Bool() {
		res.Detail = joinDetail(res.Detail, "proceed control not found")
		return false
	}
	if !s.waitFor(ctx, vo.loadTimeout(), func(n navState) bool { return n.resp != nil || n.failed != "" }) {
		res.Detail = joinDetail(res.Detail, "no page loaded after proceeding")
		return false
	}
	_ = p.WaitLoad()
	// The service may bounce through its own host before the real page.
	time.Sleep(500 * time.Millisecond)
	_ = p.WaitLoad()
	res.Proceeded = true

	var dom domInfo
	if err := s.evalJSON(ctx, jsDOM, &dom); err != nil {
		return false
	}
	res.FinalURL = dom.URL
	nav := s.rec.snapshot()
	res.Bytes += nav.bytes
	after := &verdict.Evidence{Title: dom.Title, Body: []byte(dom.HTML)}
	if nav.resp != nil {
		after.Status = nav.resp.Status
	}
	if d, ok := s.sess.opts.Engine.Match(after); ok {
		res.Detail = joinDetail(res.Detail, "after proceeding: "+d.Verdict)
		return false
	}
	return true
}

func joinDetail(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

func (s *Tab) fillFromResponse(ctx context.Context, res *model.Result, nav navState) {
	r := nav.resp
	res.Status = r.Status
	res.Protocol = r.Protocol
	res.Headers = map[string][]string{}
	for k, v := range r.Headers {
		// CDP joins repeated headers with newlines.
		res.Headers[http.CanonicalHeaderKey(k)] = strings.Split(v.Str(), "\n")
	}
	if r.RemoteIPAddress != "" {
		res.ResolvedIPs = []string{strings.Trim(r.RemoteIPAddress, "[]")}
	}
	if t := r.Timing; t != nil {
		span := func(a, b float64) float64 {
			if a < 0 || b < a {
				return 0
			}
			return b - a
		}
		res.Timing.DNS = span(t.DNSStart, t.DNSEnd)
		res.Timing.TLS = span(t.SslStart, t.SslEnd)
		res.Timing.Connect = max(0, span(t.ConnectStart, t.ConnectEnd)-res.Timing.TLS)
		if t.ReceiveHeadersEnd > 0 {
			res.Timing.TTFB = t.ReceiveHeadersEnd
		}
	}
	if r.SecurityDetails == nil {
		return
	}
	res.TLSIssuer, res.TLSSubject = r.SecurityDetails.Issuer, r.SecurityDetails.SubjectName
	// CDP gives only the issuer's common name; fetch the certificate for
	// the full distinguished name so inspection CAs can be recognised.
	if u, err := url.Parse(r.URL); err == nil {
		if c, err := (proto.NetworkGetCertificate{Origin: u.Scheme + "://" + u.Host}).Call(s.page.Context(ctx).Timeout(3 * time.Second)); err == nil && len(c.TableNames) > 0 {
			if der, err := base64.StdEncoding.DecodeString(c.TableNames[0]); err == nil {
				if cert, err := x509.ParseCertificate(der); err == nil {
					res.TLSIssuer, res.TLSSubject = cert.Issuer.String(), cert.Subject.String()
				}
			}
		}
	}
	res.Inspected = s.sess.opts.Engine.Inspected(res.TLSIssuer)
}

func flatten(h http.Header) map[string][]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, v := range h {
		if k != "Set-Cookie" {
			out[k] = v
		}
	}
	return out
}

// netErrorReason maps a Chromium net error to a failure sub-reason.
func netErrorReason(reason string, err error) string {
	switch {
	case strings.Contains(reason, "ERR_NAME_NOT_RESOLVED"), strings.Contains(reason, "ERR_DNS_"), strings.Contains(reason, "ERR_NAME_RESOLUTION"):
		return model.FailDNS
	case strings.Contains(reason, "ERR_CONNECTION_RESET"), strings.Contains(reason, "ERR_CONNECTION_CLOSED"),
		strings.Contains(reason, "ERR_EMPTY_RESPONSE"), strings.Contains(reason, "ERR_CONNECTION_ABORTED"),
		strings.Contains(reason, "ERR_HTTP2_PROTOCOL_ERROR"), strings.Contains(reason, "ERR_QUIC_PROTOCOL_ERROR"):
		return model.FailReset
	case strings.Contains(reason, "ERR_CERT_"), strings.Contains(reason, "ERR_SSL_"), strings.Contains(reason, "ERR_BAD_SSL"):
		return model.FailTLS
	case strings.Contains(reason, "TIMED_OUT"):
		return model.FailTimeout
	}
	if reason == "" && err != nil && (errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "deadline exceeded")) {
		return model.FailTimeout
	}
	return model.FailOther
}

func (s *Tab) evalJSON(ctx context.Context, js string, v any) error {
	out, err := s.page.Context(ctx).Timeout(5 * time.Second).Eval(js)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(out.Value.Str()), v)
}

// shot captures the visible page to the screenshot dir; "" on failure.
func (s *Tab) shot(ctx context.Context, vo VisitOptions) string {
	return s.shotPage(ctx, s.page, vo)
}

func (s *Tab) shotPage(ctx context.Context, page *rod.Page, vo VisitOptions) string {
	if s.sess.opts.ScreenshotDir == "" || vo.ShotName == nil {
		return ""
	}
	data, err := page.Context(ctx).Timeout(8*time.Second).Screenshot(false, &proto.PageCaptureScreenshot{
		Format: proto.PageCaptureScreenshotFormatJpeg, Quality: gson.Int(70),
	})
	if err != nil {
		return ""
	}
	if err := os.MkdirAll(s.sess.opts.ScreenshotDir, 0o755); err != nil {
		return ""
	}
	name := vo.ShotName()
	if err := os.WriteFile(filepath.Join(s.sess.opts.ScreenshotDir, name), data, 0o644); err != nil {
		return ""
	}
	return name
}

// shotOfProbedPage photographs a block page that sits behind an untrusted
// certificate (a DNS filter block portal) without ever relaxing certificate
// checking in the browser.
//
// The Go-side classification probe has already fetched the page's HTML. That
// HTML is rendered into the tab from memory, with scripting switched off, and
// captured. No request is made, so there is no certificate decision to
// override.
//
// Why not reload with certificate errors ignored and then switch checking
// back on: Chromium remembers the bypass for that host for the life of the
// browser process, in every tab and private context, so strict checking
// cannot actually be restored that way (TestBrowserCertCheckingRestored).
func (s *Tab) shotOfProbedPage(ctx context.Context, html []byte, vo VisitOptions) string {
	if s.sess.opts.ScreenshotDir == "" || vo.ShotName == nil || len(html) == 0 {
		return ""
	}
	_ = proto.EmulationSetScriptExecutionDisabled{Value: true}.Call(s.page)
	defer func() {
		_ = proto.EmulationSetScriptExecutionDisabled{Value: false}.Call(s.page)
		_ = s.page.Timeout(5 * time.Second).Navigate("about:blank")
	}()
	p := s.page.Context(ctx).Timeout(8 * time.Second)
	if err := p.Navigate("about:blank"); err != nil {
		return ""
	}
	if err := p.SetDocumentContent(string(html)); err != nil {
		return ""
	}
	time.Sleep(250 * time.Millisecond) // let it paint
	return s.shot(ctx, vo)
}

// MediaState is what stream mode reads from the page's media element.
type MediaState struct {
	Found       bool    `json:"found"`
	CurrentTime float64 `json:"t"`
	Paused      bool    `json:"paused"`
	Tag         string  `json:"tag"`
}

// Media reads the page's main media element, starting it if it is paused.
func (s *Tab) Media(ctx context.Context) MediaState {
	var m MediaState
	_ = s.evalJSON(ctx, jsMedia, &m)
	return m
}

// Play starts the page's main media element and waits up to wait for its
// clock to advance. playing is true only when currentTime really moved.
func (s *Tab) Play(ctx context.Context, wait time.Duration) (m MediaState, playing bool) {
	deadline := time.Now().Add(wait)
	first := true
	var prev float64
	for ctx.Err() == nil {
		m = s.Media(ctx)
		if m.Found {
			if !first && m.CurrentTime > prev+0.2 {
				return m, true
			}
			prev, first = m.CurrentTime, false
		}
		if time.Now().After(deadline) {
			break
		}
		Dwell(ctx, 700*time.Millisecond)
	}
	return m, false
}

// Bytes returns the bytes received since the current navigation began,
// including requests still in flight (a media stream never "finishes").
func (s *Tab) Bytes() int64 { return s.rec.snapshot().bytes }

// jsMedia picks the largest <video> (else the first <audio>) and makes sure
// it is playing. If the browser refuses sound, it retries muted.
const jsMedia = `() => {
	let best = null, area = -1;
	for (const v of document.querySelectorAll('video')) {
		const r = v.getBoundingClientRect(), a = r.width * r.height;
		if (a > area) { best = v; area = a; }
	}
	if (!best) best = document.querySelector('audio');
	if (!best) return JSON.stringify({ found: false });
	if (best.paused) {
		const p = best.play();
		if (p && p.catch) p.catch(() => { best.muted = true; const q = best.play(); if (q && q.catch) q.catch(() => {}); });
	}
	return JSON.stringify({ found: true, t: best.currentTime || 0, paused: best.paused, tag: best.tagName.toLowerCase() });
}`

const jsDOM = `() => JSON.stringify({
	url: location.href,
	title: document.title || '',
	html: (document.documentElement ? document.documentElement.outerHTML : '').slice(0, 400000)
})`

const jsCollectLinks = `() => {
	const out = [];
	const all = document.querySelectorAll('a[href]');
	for (let i = 0; i < all.length && out.length < 400; i++) {
		const a = all[i], r = a.getBoundingClientRect(), st = getComputedStyle(a);
		if (r.width > 1 && r.height > 1 && st.visibility !== 'hidden' && st.display !== 'none' && +st.opacity > 0.05)
			out.push({ i, href: a.href });
	}
	return JSON.stringify({ page: location.href, links: out });
}`

const jsClickLink = `(i) => {
	const a = document.querySelectorAll('a[href]')[i];
	if (!a) return false;
	a.target = '_self'; // one tab only
	a.scrollIntoView({ block: 'center' });
	a.click();
	return true;
}`

const jsClickControl = `(selector, text) => {
	const want = (text || '').toLowerCase();
	for (const el of document.querySelectorAll(selector)) {
		const label = ((el.tagName === 'INPUT' ? el.value : el.textContent) || '').toLowerCase();
		if (!want || label.includes(want)) { el.click(); return true; }
	}
	return false;
}`

// launch starts the browser and returns its DevTools address.
func launch(opts Options, size string) (*launcher.Launcher, string, error) {
	l := launcher.New().Bin(opts.Path).UserDataDir(opts.UserDataDir).
		Leakless(false). // no helper binary dropped on disk; Close kills the process
		Headless(opts.Headless).
		Set("window-size", size).
		Set("no-first-run").Set("no-default-browser-check").
		Set("disable-session-crashed-bubble").Set("hide-crash-restore-bubble")
	if !opts.Headless {
		if opts.WindowPosition != "" {
			l = l.Set("window-position", opts.WindowPosition)
		}
		// Background tabs must keep loading and running timers at full speed
		// when several tabs are in use.
		l = l.Set("disable-background-timer-throttling").Set("disable-renderer-backgrounding").
			Set("disable-backgrounding-occluded-windows")
	}
	if opts.Autoplay {
		l = l.Set("autoplay-policy", "no-user-gesture-required")
	} else {
		l = l.Set("mute-audio")
	}
	// Certificate checking stays strict: no --ignore-certificate-errors.
	wsURL, err := l.Launch()
	return l, wsURL, err
}

// portFile is written into the profile folder by a browser started with
// remote debugging: the port on the first line, the DevTools path on the
// second.
const portFile = "DevToolsActivePort"

// reclaim closes a browser that is still running on the profile from an
// earlier STG run, for example one orphaned when STG was killed. A second
// browser cannot use the same profile: on Windows it hands over to the first
// and exits without a word. It reports whether a browser was closed.
func reclaim(profile string) bool {
	file := filepath.Join(profile, portFile)
	data, err := os.ReadFile(file)
	if err != nil {
		return false
	}
	defer os.Remove(file)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 2 {
		return false
	}
	port, path := strings.TrimSpace(lines[0]), strings.TrimSpace(lines[1])
	if _, err := strconv.Atoi(port); err != nil || !strings.HasPrefix(path, "/devtools/browser/") {
		return false
	}
	addr := net.JoinHostPort("127.0.0.1", port)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	old := rod.New().ControlURL("ws://" + addr + path).Context(ctx)
	if err := old.Connect(); err != nil {
		return false // nothing is listening: the file was stale
	}
	_ = proto.BrowserClose{}.Call(old)
	// Wait for it to let go of the profile.
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err != nil {
			time.Sleep(500 * time.Millisecond) // the lock goes a moment after the port
			return true
		}
		c.Close()
	}
	return true
}
