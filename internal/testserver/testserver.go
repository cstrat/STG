// Package testserver simulates a SASE service locally so the whole pipeline
// can be exercised without one: allowed pages, web filter block and warning
// pages, an antivirus block, a DNS filter block portal (behind an untrusted
// certificate), and several kinds of failure.
//
// The block pages are the real captures in testdata/fortisase/.
package testserver

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Paths served by the plain HTTP server.
const (
	Allowed        = "/allowed"
	Blocked        = "/blocked"
	Warned         = "/warned"
	Antivirus      = "/antivirus"
	Error500       = "/error500"
	Reset          = "/reset"
	Timeout        = "/timeout"
	RedirectToWarn = "/redirect-to-warned"
	Links          = "/links"
	Proceeded      = "/proceeded" // where the warning page's Proceed button leads
)

// DNSFailURL is a name that never resolves (RFC 6761 reserved TLD).
const DNSFailURL = "http://stg-test-nonexistent.invalid/"

// Server is a running simulator.
type Server struct {
	HTTP     *httptest.Server // plain http: everything in the path constants
	DNSBlock *httptest.Server // https with an untrusted cert, serving the DNS filter block page
	BadTLS   *httptest.Server // https with an untrusted cert, serving an ordinary page
}

// FixtureDir locates testdata/fortisase relative to this source file.
func FixtureDir() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "testdata", "fortisase")
}

var proceedTarget = regexp.MustCompile(`document\.location\.href='[^']*'`)

// fixture is a captured page plus its recorded status and headers.
type fixture struct {
	status int
	header http.Header
	body   []byte
}

func loadFixture(dir, name string) (*fixture, error) {
	body, err := os.ReadFile(filepath.Join(dir, name+".html"))
	if err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(dir, name+".headers"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fx := &fixture{status: 200, header: http.Header{}, body: body}
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if first {
			first = false
			// "HTTP/2 403" or "HTTP/1.1 403 Forbidden"
			if parts := strings.Fields(line); len(parts) >= 2 {
				if code, err := strconv.Atoi(parts[1]); err == nil {
					fx.status = code
				}
			}
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(k) {
		case "content-length", "connection", "date", "transfer-encoding":
			continue // set by the server itself
		}
		fx.header.Add(k, strings.TrimSpace(v))
	}
	return fx, sc.Err()
}

func (fx *fixture) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	for k, v := range fx.header {
		w.Header()[http.CanonicalHeaderKey(k)] = v
	}
	w.WriteHeader(fx.status)
	w.Write(fx.body)
}

// New starts the simulator using the captures in fixtureDir.
func New(fixtureDir string) (*Server, error) {
	load := func(name string) (*fixture, error) {
		fx, err := loadFixture(fixtureDir, name)
		if err != nil {
			return nil, fmt.Errorf("testserver: %w", err)
		}
		return fx, nil
	}
	block, err := load("webfilter_block")
	if err != nil {
		return nil, err
	}
	warn, err := load("webfilter_warn")
	if err != nil {
		return nil, err
	}
	// The capture's Proceed button points at the real service; aim it at
	// this server instead. Nothing else in the page is touched.
	warn.body = proceedTarget.ReplaceAll(warn.body, []byte("document.location.href='"+Proceeded+"'"))
	av, err := load("antivirus_block")
	if err != nil {
		return nil, err
	}
	dns, err := load("dnsfilter_block")
	if err != nil {
		return nil, err
	}

	page := func(title, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, "<!DOCTYPE html><html><head><title>%s</title></head><body>%s</body></html>", title, body)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc(Allowed, page("Example site", "<h1>Welcome</h1><p>An ordinary page.</p>"))
	mux.Handle(Blocked, block)
	mux.Handle(Warned, warn)
	mux.Handle(Antivirus, av)
	mux.HandleFunc(Error500, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "internal error", http.StatusInternalServerError)
	})
	mux.HandleFunc(Reset, func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			tc.SetLinger(0) // close with RST
		}
		conn.Close()
	})
	mux.HandleFunc(Timeout, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(30 * time.Second):
		}
	})
	mux.HandleFunc(RedirectToWarn, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, Warned, http.StatusFound)
	})
	mux.HandleFunc(Proceeded, page("Real page", `<h1>The real page</h1><a href="/allowed">next</a>`))
	mux.HandleFunc(Links, page("Links", `<a href="/allowed">same site</a> <a href="https://other.example/">off site</a>`))

	return &Server{
		HTTP:     httptest.NewServer(readUpload(mux)),
		DNSBlock: httptest.NewTLSServer(dns),
		BadTLS:   httptest.NewTLSServer(page("Untrusted", "<p>An ordinary page behind an untrusted certificate.</p>")),
	}, nil
}

// URL returns the full URL for one of the path constants.
func (s *Server) URL(path string) string { return s.HTTP.URL + path }

// Close shuts every listener down.
func (s *Server) Close() {
	s.HTTP.CloseClientConnections()
	s.HTTP.Close()
	s.DNSBlock.Close()
	s.BadTLS.Close()
}

// readUpload reads the request body before the page is served, as an
// inspecting proxy does before it answers an upload. Without it the server
// closes on unread data, which on Windows resets the connection and loses the
// reply.
func readUpload(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
		}
		next.ServeHTTP(w, r)
	})
}
