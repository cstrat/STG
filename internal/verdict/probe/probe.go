// Package probe implements the TLS classification probe.
//
// When a request fails certificate verification, the failure may itself be
// the SASE service's doing (a DNS filter answering with a block portal IP,
// which then presents its own certificate). The probe re-requests the same
// host with verification disabled, and over plain http://, purely to read
// the page for signature matching.
//
// This is the only place in STG where certificate verification is disabled.
// Each probe uses its own throwaway transport: GET only, no cookies, no
// credentials, no redirects followed, body capped at 64KB.
package probe

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"stg/internal/verdict"
)

// MaxBody is the cap on the body read by a probe.
const MaxBody = 64 << 10

// Run probes rawURL and returns the evidence gathered (zero, one or two
// items: the unverified https response, then the plain http response).
func Run(ctx context.Context, rawURL, userAgent string, timeout time.Duration) []*verdict.Evidence {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	u.User = nil // never send credentials
	u.Fragment = ""
	if timeout <= 0 || timeout > 10*time.Second {
		timeout = 10 * time.Second
	}
	var out []*verdict.Evidence

	if u.Scheme == "https" {
		if ev := get(ctx, u.String(), userAgent, timeout, true); ev != nil {
			out = append(out, ev)
		}
	}
	plain := *u
	plain.Scheme = "http"
	plain.Host = u.Hostname() // default port 80
	if ev := get(ctx, plain.String(), userAgent, timeout, false); ev != nil {
		out = append(out, ev)
	}
	return out
}

func get(ctx context.Context, target, userAgent string, timeout time.Duration, insecure bool) *verdict.Evidence {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var remote string
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dialer.DialContext(ctx, network, addr)
			if err == nil {
				if h, _, e := net.SplitHostPort(c.RemoteAddr().String()); e == nil {
					remote = h
				}
			}
			return c, err
		},
	}
	if insecure {
		// Scoped to this single throwaway transport. See package comment.
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil
	}
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	req.Header.Set("Accept", "text/html,*/*;q=0.8")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxBody))

	ev := &verdict.Evidence{Status: resp.StatusCode, Headers: resp.Header, Body: body}
	if loc := resp.Header.Get("Location"); loc != "" {
		if lu, err := resp.Request.URL.Parse(loc); err == nil && lu.Hostname() != "" {
			ev.RedirectHosts = []string{lu.Hostname()}
		}
	}
	if remote != "" {
		ev.ResolvedIPs = []string{remote}
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		ev.TLSIssuer = resp.TLS.PeerCertificates[0].Issuer.String()
		ev.TLSSubject = resp.TLS.PeerCertificates[0].Subject.String()
	}
	return ev
}
