// Package hit implements hit mode: a plain HTTP GET per URL using net/http
// and the OS trust store, so an installed SASE inspection CA is honoured.
package hit

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptrace"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"stg/internal/model"
	"stg/internal/verdict"
	"stg/internal/verdict/probe"
)

// DefaultUserAgent is a current desktop Chrome User-Agent.
const DefaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"

const (
	matchBody = 256 << 10 // body kept for signature matching
	maxBody   = 8 << 20   // body read (and counted) before giving up on a response
)

// Client performs hit-mode requests. It is safe for concurrent use.
type Client struct {
	Engine    *verdict.Engine
	UserAgent string
	Timeout   time.Duration

	once sync.Once
	tr   *http.Transport
}

type ctxKey struct{}

// countingConn adds every byte read from the wire to a per-request counter.
type countingConn struct {
	net.Conn
	n *atomic.Int64
}

func (c countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.n.Add(int64(n))
	return n, err
}

func (c *Client) transport() *http.Transport {
	c.once.Do(func() {
		dialer := &net.Dialer{Timeout: 30 * time.Second}
		c.tr = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			// One connection per request keeps timings comparable and
			// idle memory flat. Certificate verification uses the OS trust
			// store (TLSClientConfig.RootCAs left nil) and is never disabled.
			DisableKeepAlives:   true,
			ForceAttemptHTTP2:   true,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 15 * time.Second,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := dialer.DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				if n, ok := ctx.Value(ctxKey{}).(*atomic.Int64); ok {
					return countingConn{conn, n}, nil
				}
				return conn, nil
			},
		}
	})
	return c.tr
}

// Close releases idle connections.
func (c *Client) Close() {
	if c.tr != nil {
		c.tr.CloseIdleConnections()
	}
}

type trace struct {
	mu                        sync.Mutex
	start                     time.Time
	dnsStart, connStart, tlsS time.Time
	dns, conn, tls, ttfb      time.Duration
	ips                       map[string]bool
}

func (t *trace) hooks() *httptrace.ClientTrace {
	lock := func(f func()) { t.mu.Lock(); f(); t.mu.Unlock() }
	return &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) {
			lock(func() {
				if t.dnsStart.IsZero() {
					t.dnsStart = time.Now()
				}
			})
		},
		DNSDone: func(i httptrace.DNSDoneInfo) {
			lock(func() {
				if t.dns == 0 && !t.dnsStart.IsZero() {
					t.dns = time.Since(t.dnsStart)
				}
				for _, a := range i.Addrs {
					t.ips[a.IP.String()] = true
				}
			})
		},
		ConnectStart: func(string, string) {
			lock(func() {
				if t.connStart.IsZero() {
					t.connStart = time.Now()
				}
			})
		},
		ConnectDone: func(_, addr string, err error) {
			lock(func() {
				if err != nil {
					return
				}
				if t.conn == 0 && !t.connStart.IsZero() {
					t.conn = time.Since(t.connStart)
				}
				if h, _, e := net.SplitHostPort(addr); e == nil {
					t.ips[h] = true
				}
			})
		},
		TLSHandshakeStart: func() {
			lock(func() {
				if t.tlsS.IsZero() {
					t.tlsS = time.Now()
				}
			})
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			lock(func() {
				if err == nil && t.tls == 0 && !t.tlsS.IsZero() {
					t.tls = time.Since(t.tlsS)
				}
			})
		},
		GotFirstResponseByte: func() {
			lock(func() { t.ttfb = time.Since(t.start) }) // last hop wins
		},
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// Do requests rawURL and returns a classified result. Campaign fields
// (run, category, expectation) are left for the caller to fill in.
func (c *Client) Do(ctx context.Context, rawURL string) model.Result {
	res := model.Result{Kind: "web", Mode: model.ModeHit, URL: rawURL, Time: time.Now()}
	ua := c.UserAgent
	if ua == "" {
		ua = DefaultUserAgent
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var wire atomic.Int64
	tr := &trace{start: time.Now(), ips: map[string]bool{}}
	ctx = context.WithValue(ctx, ctxKey{}, &wire)
	ctx = httptrace.WithClientTrace(ctx, tr.hooks())

	ev := &verdict.Evidence{}
	jar, _ := cookiejar.New(nil) // per request: cookies live only across its redirects
	client := &http.Client{
		Transport: c.transport(),
		Jar:       jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			ev.RedirectHosts = append(ev.RedirectHosts, req.URL.Hostname())
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	var err error
	var resp *http.Response
	req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if rerr != nil {
		err = rerr
	} else {
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-AU,en;q=0.9")
		resp, err = client.Do(req)
	}
	if resp != nil {
		defer resp.Body.Close()
		res.Status = resp.StatusCode
		res.Protocol = resp.Proto
		res.FinalURL = resp.Request.URL.String()
		res.Headers = recordHeaders(resp.Header)
		ev.Status, ev.Headers = resp.StatusCode, resp.Header
		if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
			res.TLSIssuer = resp.TLS.PeerCertificates[0].Issuer.String()
			res.TLSSubject = resp.TLS.PeerCertificates[0].Subject.String()
			ev.TLSIssuer, ev.TLSSubject = res.TLSIssuer, res.TLSSubject
			res.Inspected = c.Engine.Inspected(res.TLSIssuer)
		}
		// Keep the head of the body for matching, drain (bounded) the rest
		// so the byte count reflects a full page fetch.
		ev.Body, _ = io.ReadAll(io.LimitReader(resp.Body, matchBody))
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody-matchBody))
	}

	tr.mu.Lock()
	res.Timing = model.Timing{DNS: ms(tr.dns), Connect: ms(tr.conn), TLS: ms(tr.tls), TTFB: ms(tr.ttfb), Total: ms(time.Since(tr.start))}
	for ip := range tr.ips {
		res.ResolvedIPs = append(res.ResolvedIPs, ip)
	}
	tr.mu.Unlock()
	sort.Strings(res.ResolvedIPs)
	ev.ResolvedIPs = res.ResolvedIPs
	res.Bytes = wire.Load()

	if err != nil {
		res.Error = err.Error()
		if resp != nil {
			err = nil // got a response; a late body error does not make it a failure
		}
	}
	d := c.Engine.Classify(ev, err)

	if err != nil && verdict.IsCertError(err) && ctx.Err() == nil {
		// Do not stop at "failed/tls": the certificate failure may be the
		// DNS filter's block portal. Probe to find out.
		for _, pev := range probe.Run(ctx, rawURL, ua, timeout) {
			pev.ResolvedIPs = append(pev.ResolvedIPs, res.ResolvedIPs...)
			if pd, ok := c.Engine.Match(pev); ok {
				d = pd
				res.Probed = true
				res.Status = pev.Status
				res.Headers = recordHeaders(pev.Headers)
				if pev.TLSIssuer != "" {
					res.TLSIssuer, res.TLSSubject = pev.TLSIssuer, pev.TLSSubject
				}
				break
			}
		}
	}
	verdict.Apply(&res, d)
	return res
}

// recordHeaders copies response headers for storage, redacting cookies.
func recordHeaders(h http.Header) map[string][]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, v := range h {
		if k == "Set-Cookie" {
			out[k] = []string{"[redacted]"}
			continue
		}
		out[k] = append([]string(nil), v...)
	}
	return out
}
