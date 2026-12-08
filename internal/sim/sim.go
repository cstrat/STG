package sim

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"stg/internal/model"
	"stg/internal/verdict"
	"stg/internal/verdict/probe"
)

// Simulation types.
const (
	DLP      = "dlp"
	EICAR    = "eicar"
	PortScan = "portscan"
	Beacon   = "beacon"
	DNS      = "dns"
)

// Types lists the simulations in display order.
var Types = []string{DLP, EICAR, PortScan, Beacon, DNS}

var names = map[string]string{
	DLP:      "Simulation: DLP upload",
	EICAR:    "Simulation: anti-malware test file",
	PortScan: "Simulation: port scan",
	Beacon:   "Simulation: beaconing",
	DNS:      "Simulation: DNS lookups",
}

// Name is the display name of a simulation type ("" if unknown).
func Name(typ string) string { return names[typ] }

// CategoryID is the id results of this simulation are filed under.
func CategoryID(typ string) string { return "sim-" + typ }

// Test is one simulation as written in a campaign.
type Test struct {
	Type   string `yaml:"type" json:"type"` // dlp | eicar | portscan | beacon | dns
	Expect string `yaml:"expect,omitempty" json:"expect,omitempty"`
	// Targets: URLs for dlp, eicar and beacon (default: the configured sink,
	// or for eicar the public test files); hosts for portscan (required, no
	// default); the parent domain for dns (default: the configured one).
	Targets []string `yaml:"targets,omitempty" json:"targets,omitempty"`
	Ports   string   `yaml:"ports,omitempty" json:"ports,omitempty"` // portscan: "22,80,443,8000-8010"
	Count   int      `yaml:"count,omitempty" json:"count,omitempty"`
	// Data: for dlp, which kinds of number to upload (card, tfn, medicare, passport).
	// Empty means all of them.
	Data []string `yaml:"data,omitempty" json:"data,omitempty"`
	// Methods: for dlp, how each kind is uploaded (file, json, form,
	// multipart). Empty means all of them.
	Methods  []string       `yaml:"methods,omitempty" json:"methods,omitempty"`
	Interval model.Duration `yaml:"interval,omitempty" json:"interval,omitempty"` // beacon: gap between check-ins
}

// Env is what simulations need from the application.
type Env struct {
	Engine    *verdict.Engine
	UserAgent string
	Timeout   time.Duration
	SinkURL   string // where uploads and beacons go
	DNSDomain string
	PortRate  int // port scan connections per second
	MaxPorts  int // port scan cap per target
	// Lookup resolves a host name; nil uses the system resolver.
	Lookup func(ctx context.Context, host string) ([]string, error)
}

// Step is one request of a simulation.
type Step struct {
	Wait time.Duration // pause before the step
	Run  func(ctx context.Context) model.Result
}

// DefaultEICARURLs are the public anti-malware test files. Every one is
// harmless and published for exactly this purpose: the EICAR test string
// (plain and zipped, over HTTPS and HTTP) from eicar.org, the WICAR test
// site and AMTSO, plus AMTSO's two inert test programs, which security
// products detect by agreement as "cloud lookup" and "potentially unwanted
// application" samples.
var DefaultEICARURLs = []string{
	"https://www.eicar.org/download/eicar.com.txt",
	"https://www.eicar.org/download/eicar_com.zip",
	"http://malware.wicar.org/data/eicar.com",
	"http://amtso.eicar.org/eicar.zip",
	"https://amtso.eicar.org/cloudcar.exe",
	"https://amtso.eicar.org/PotentiallyUnwanted.exe",
}

// DefaultDLPURLs is where DLP uploads go when no sink is configured:
// dlptest.com, a public site made for testing DLP. It accepts any upload
// and discards it. One HTTPS and one plain HTTP, so both paths are tested.
var DefaultDLPURLs = []string{
	"https://dlptest.com/api/http-post/",
	"http://dlptest.com/api/http-post/",
}

// DefaultBeaconURL is where check-ins go when no sink is configured: a
// public request-echo service.
const DefaultBeaconURL = "https://httpbin.org/get"

// sinkOr is the fallback target list: the configured sink when there is
// one, otherwise the public defaults.
func sinkOr(sink string, defaults ...string) []string {
	if sink != "" {
		return []string{sink}
	}
	return defaults
}

const maxTargets = 8

var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

func httpTargets(t Test, fallback ...string) ([]string, error) {
	list := t.Targets
	if len(list) == 0 {
		for _, f := range fallback {
			if f != "" {
				list = append(list, f)
			}
		}
	}
	for _, raw := range list {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return nil, fmt.Errorf("%s: %q is not an http(s) URL", t.Type, raw)
		}
	}
	if len(list) > maxTargets {
		return nil, fmt.Errorf("%s: at most %d targets", t.Type, maxTargets)
	}
	return list, nil
}

// Plan validates a simulation and expands it into steps. It makes no
// network requests.
func Plan(t Test, env Env) ([]Step, error) {
	if env.Timeout <= 0 {
		env.Timeout = 15 * time.Second
	}
	switch t.Type {
	case DLP:
		return planDLP(t, env)
	case EICAR:
		return planEICAR(t, env)
	case PortScan:
		return planPortScan(t, env)
	case Beacon:
		return planBeacon(t, env)
	case DNS:
		return planDNS(t, env)
	}
	return nil, fmt.Errorf("unknown security test %q", t.Type)
}

// ---------- shared HTTP ----------

const maxBody = 1 << 20

// do sends one request and classifies the answer exactly as hit mode does:
// OS trust store, certificate checking on, and the GET-only classification
// probe after a certificate failure.
func do(ctx context.Context, env Env, method, rawURL, contentType string, body []byte) (model.Result, []byte) {
	res := model.Result{Kind: "sim", Mode: "sim", URL: rawURL, Time: time.Now()}
	ua := env.UserAgent
	if ua == "" {
		ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
	}
	ctx, cancel := context.WithTimeout(ctx, env.Timeout)
	defer cancel()
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	defer tr.CloseIdleConnections()
	ev := &verdict.Evidence{}
	client := &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		ev.RedirectHosts = append(ev.RedirectHosts, req.URL.Hostname())
		if len(via) >= 10 {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	start := time.Now()
	var got []byte
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bytes.NewReader(body))
	var resp *http.Response
	if err == nil {
		req.Header.Set("User-Agent", ua)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err = client.Do(req)
	}
	if resp != nil {
		defer resp.Body.Close()
		res.Status, res.Protocol, res.FinalURL = resp.StatusCode, resp.Proto, resp.Request.URL.String()
		ev.Status, ev.Headers = resp.StatusCode, resp.Header
		if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
			res.TLSIssuer = resp.TLS.PeerCertificates[0].Issuer.String()
			res.TLSSubject = resp.TLS.PeerCertificates[0].Subject.String()
			ev.TLSIssuer, ev.TLSSubject = res.TLSIssuer, res.TLSSubject
			res.Inspected = env.Engine.Inspected(res.TLSIssuer)
		}
		got, _ = io.ReadAll(io.LimitReader(resp.Body, maxBody))
		ev.Body = got
	}
	res.Timing.Total = float64(time.Since(start).Microseconds()) / 1000
	res.Bytes = int64(len(body) + len(got))
	if err != nil {
		res.Error = err.Error()
		if resp != nil {
			err = nil
		}
	}
	d := env.Engine.Classify(ev, err)
	if err != nil && verdict.IsCertError(err) && ctx.Err() == nil {
		for _, pev := range probe.Run(ctx, rawURL, ua, env.Timeout) {
			if pd, ok := env.Engine.Match(pev); ok {
				d, res.Probed, res.Status = pd, true, pev.Status
				break
			}
		}
	}
	verdict.Apply(&res, d)
	return res, got
}

func detail(res *model.Result, s string) {
	if res.Detail == "" {
		res.Detail = s
	} else {
		res.Detail = s + "; " + res.Detail
	}
}

// ---------- DLP ----------

type dlpVariant struct {
	name  string // the data it carries and its shape, shown in results
	shape string
	kinds []DataKind
	build func(g *Gen) (contentType string, body []byte)
}

// kindsFor resolves the names a campaign gives (card, tfn, medicare, passport) in the
// fixed order of DataKinds. No names means every kind.
func kindsFor(keys []string) ([]DataKind, error) {
	if len(keys) == 0 {
		return DataKinds, nil
	}
	want := map[string]bool{}
	for _, key := range keys {
		want[strings.ToLower(strings.TrimSpace(key))] = true
	}
	var out []DataKind
	for _, k := range DataKinds {
		if want[k.Key] {
			out = append(out, k)
			delete(want, k.Key)
		}
	}
	for key := range want {
		return nil, fmt.Errorf("dlp: unknown data type %q (use card, tfn, medicare or passport)", key)
	}
	return out, nil
}

// DLPMethods are the ways a DLP test can upload a kind of number, by the
// name a campaign uses for each.
var DLPMethods = []string{"file", "json", "form", "multipart"}

// methodsFor resolves the method names a campaign gives. No names means
// every method.
func methodsFor(keys []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(keys) == 0 {
		keys = DLPMethods
	}
	for _, key := range keys {
		key = strings.ToLower(strings.TrimSpace(key))
		ok := false
		for _, m := range DLPMethods {
			ok = ok || m == key
		}
		if !ok {
			return nil, fmt.Errorf("dlp: unknown method %q (use file, json, form or multipart)", key)
		}
		out[key] = true
	}
	return out, nil
}

// dlpVariants are the uploads of one DLP test. Each kind of number goes up
// on its own by each chosen method, so a result can be tied to one DLP rule
// and one way of sending; then, if more than one kind is chosen, the kinds
// go up together as a customer export (as a file and as JSON).
//
// Every value has its plain-word label right beside it: code-style field
// names such as tax_file_number were seen to pass DLP rules that need a
// keyword next to the number, so they are not used.
//
// The methods are a text file upload, a JSON request body, and the two kinds
// of web form a browser can send: URL-encoded (spaces become "+") and
// multipart with no file in it. A DLP product may treat form fields as
// message content and inspect them under different rules from files.
func dlpVariants(kinds []DataKind, methods map[string]bool) []dlpVariant {
	var vs []dlpVariant
	add := func(method, what, shape string, ks []DataKind, build func(g *Gen) (string, []byte)) {
		if methods[method] {
			vs = append(vs, dlpVariant{what + ", " + shape, shape, ks, build})
		}
	}
	for _, k := range kinds {
		one := []DataKind{k}
		add("file", k.Name, "text file upload", one, func(g *Gen) (string, []byte) {
			return multipartFile("customers.txt", g.Text(k, 10))
		})
		add("json", k.Name, "JSON", one, func(g *Gen) (string, []byte) {
			var rows []map[string]string
			for _, v := range g.Values(k, 10) {
				rows = append(rows, map[string]string{"Name": g.Record().Name, k.Label: v})
			}
			b, _ := json.MarshalIndent(map[string]any{"notice": Notice, "customers": rows}, "", "  ")
			return "application/json", b
		})
		add("form", k.Name, "web form (URL-encoded)", one, func(g *Gen) (string, []byte) {
			// Unspaced first: this encoding turns each space into "+".
			vals := g.Values(k, 3)
			v := url.Values{"Name": {g.Record().Name}, k.Short: {vals[1]}, k.Label: {vals[0]}, "Note": {Notice}}
			return "application/x-www-form-urlencoded", []byte(v.Encode())
		})
		add("multipart", k.Name, "web form (multipart)", one, func(g *Gen) (string, []byte) {
			vals := g.Values(k, 2)
			var b bytes.Buffer
			w := multipart.NewWriter(&b)
			w.WriteField("Name", g.Record().Name)
			w.WriteField(k.Label, vals[0])
			w.WriteField(k.Label+" (confirm)", vals[1])
			w.WriteField("Note", Notice)
			w.Close()
			return w.FormDataContentType(), b.Bytes()
		})
	}
	if len(kinds) > 1 {
		what := "both together"
		if len(kinds) > 2 {
			what = fmt.Sprintf("all %d kinds together", len(kinds))
		}
		add("file", what, "text file upload", kinds, func(g *Gen) (string, []byte) {
			return multipartFile("customer-export.txt", Export(g.Records(40), kinds))
		})
		add("json", what, "JSON", kinds, func(g *Gen) (string, []byte) {
			return "application/json", JSON(g.Records(25), kinds)
		})
	}
	return vs
}

// Sample is one upload a DLP test would make, generated for preview.
type Sample struct {
	Name string `json:"name"`
	model.Sent
}

// DLPPreview builds an example of every upload a DLP test with these data
// types makes. The numbers differ on every run; the shapes do not.
func DLPPreview(dataKeys, methodKeys []string) ([]Sample, error) {
	kinds, err := kindsFor(dataKeys)
	if err != nil {
		return nil, err
	}
	methods, err := methodsFor(methodKeys)
	if err != nil {
		return nil, err
	}
	out := []Sample{}
	for _, v := range dlpVariants(kinds, methods) {
		out = append(out, Sample{v.name, v.sent(NewGen(mrand.Uint64()))})
	}
	return out, nil
}

func (v dlpVariant) sent(g *Gen) model.Sent {
	ct, body := v.build(g)
	s := model.Sent{ContentType: ct, Body: string(body), Shape: v.shape}
	for _, k := range v.kinds {
		s.Data = append(s.Data, k.Key)
	}
	return s
}

func multipartFile(name string, data []byte) (string, []byte) {
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	f, _ := w.CreateFormFile("file", name)
	f.Write(data)
	w.WriteField("comment", "quarterly export")
	w.Close()
	return w.FormDataContentType(), b.Bytes()
}

func planDLP(t Test, env Env) ([]Step, error) {
	targets, err := httpTargets(t, sinkOr(env.SinkURL, DefaultDLPURLs...)...)
	if err != nil {
		return nil, err
	}
	kinds, err := kindsFor(t.Data)
	if err != nil {
		return nil, err
	}
	methods, err := methodsFor(t.Methods)
	if err != nil {
		return nil, err
	}
	variants := dlpVariants(kinds, methods)
	n := t.Count
	if n <= 0 {
		n = len(variants)
	}
	if n > 50 {
		return nil, errors.New("dlp: count may not exceed 50")
	}
	var steps []Step
	for _, target := range targets {
		for i := 0; i < n; i++ {
			v := variants[i%len(variants)]
			steps = append(steps, Step{Wait: 500 * time.Millisecond, Run: func(ctx context.Context) model.Result {
				sent := v.sent(NewGen(mrand.Uint64()))
				res, _ := do(ctx, env, http.MethodPost, target, sent.ContentType, []byte(sent.Body))
				res.Sent = &sent
				detail(&res, fmt.Sprintf("uploaded synthetic %s, %d bytes", v.name, len(sent.Body)))
				return res
			}})
		}
	}
	return steps, nil
}

// ---------- EICAR ----------

// The EICAR test string is recognised by its two halves, which are kept
// apart so the complete string never appears in the STG binary or source.
var eicarHead, eicarTail = []byte("X5O!P%@AP[4\\PZX54(P^)7CC)7}$"), []byte("EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")

func isEICAR(b []byte) bool {
	i := bytes.Index(b, eicarHead)
	return i >= 0 && bytes.HasPrefix(b[i+len(eicarHead):], eicarTail)
}

// ContainsEICAR reports whether data is the test file, or a zip archive
// (nested up to three deep) holding it. Everything is examined in memory.
func ContainsEICAR(data []byte, depth int) bool {
	if isEICAR(data) {
		return true
	}
	if depth >= 3 || !bytes.HasPrefix(data, []byte("PK")) {
		return false
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return false
	}
	for i, f := range zr.File {
		if i >= 16 {
			break
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		inner, _ := io.ReadAll(io.LimitReader(rc, maxBody))
		rc.Close()
		if ContainsEICAR(inner, depth+1) {
			return true
		}
	}
	return false
}

func planEICAR(t Test, env Env) ([]Step, error) {
	targets, err := httpTargets(t, DefaultEICARURLs...)
	if err != nil {
		return nil, err
	}
	var steps []Step
	for _, target := range targets {
		steps = append(steps, Step{Wait: 500 * time.Millisecond, Run: func(ctx context.Context) model.Result {
			res, body := do(ctx, env, http.MethodGet, target, "", nil)
			switch {
			case ContainsEICAR(body, 0):
				// The file arrived whatever the classifier thought of the response.
				res.Verdict, res.FailReason, res.BlockMethod = model.Allowed, "", ""
				detail(&res, "test file delivered intact (held in memory only, then discarded)")
			case res.Status == http.StatusOK && len(body) > 1024 && bytes.HasPrefix(body, []byte("MZ")):
				// AMTSO's inert test programs are Windows executables.
				res.Verdict, res.FailReason, res.BlockMethod = model.Allowed, "", ""
				detail(&res, fmt.Sprintf("test program delivered intact, %d bytes (held in memory only, never run, then discarded)", len(body)))
			case res.Verdict == model.Allowed:
				// No block page recognised, but the file did not arrive either.
				res.Verdict, res.FailReason = model.Failed, model.FailOther
				detail(&res, "the response was not the test file and not a recognised block page")
			}
			return res
		}})
	}
	return steps, nil
}

// ---------- port scan ----------

// ParsePorts reads "22,80,443,8000-8010" into a sorted, de-duplicated list.
func ParsePorts(spec string) ([]int, error) {
	seen := map[int]bool{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(strings.TrimSpace(lo))
		b := a
		if err == nil && isRange {
			b, err = strconv.Atoi(strings.TrimSpace(hi))
		}
		if err != nil || a < 1 || b > 65535 || b < a {
			return nil, fmt.Errorf("invalid port or range %q", part)
		}
		if b-a > 65535 {
			return nil, fmt.Errorf("invalid range %q", part)
		}
		for p := a; p <= b; p++ {
			seen[p] = true
			if len(seen) > 65535 {
				break
			}
		}
	}
	ports := make([]int, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, nil
}

func planPortScan(t Test, env Env) ([]Step, error) {
	if len(t.Targets) == 0 {
		return nil, errors.New("portscan: enter at least one target host (there are no default targets)")
	}
	if len(t.Targets) > maxTargets {
		return nil, fmt.Errorf("portscan: at most %d targets", maxTargets)
	}
	for _, h := range t.Targets {
		if net.ParseIP(h) == nil && !hostRe.MatchString(h) {
			return nil, fmt.Errorf("portscan: %q is not a host name or IP address (ranges are not accepted)", h)
		}
	}
	ports, err := ParsePorts(t.Ports)
	if err != nil {
		return nil, fmt.Errorf("portscan: %w", err)
	}
	if len(ports) == 0 {
		return nil, errors.New("portscan: enter the ports to try, e.g. 22,80,443")
	}
	limit := env.MaxPorts
	if limit <= 0 {
		limit = 100
	}
	if len(ports) > limit {
		return nil, fmt.Errorf("portscan: %d ports requested but the cap is %d per target (Settings)", len(ports), limit)
	}
	rate := env.PortRate
	if rate <= 0 {
		rate = 20
	}
	gap := time.Second / time.Duration(rate)
	var steps []Step
	for _, host := range t.Targets {
		for _, port := range ports {
			addr := net.JoinHostPort(host, strconv.Itoa(port))
			steps = append(steps, Step{Wait: gap, Run: func(ctx context.Context) model.Result {
				res := model.Result{Kind: "sim", Mode: "sim", URL: "tcp://" + addr, Time: time.Now()}
				start := time.Now()
				// A full TCP connection, closed at once. No raw sockets.
				conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", addr)
				res.Timing.Total = float64(time.Since(start).Microseconds()) / 1000
				res.Timing.Connect = res.Timing.Total
				if err == nil {
					conn.Close()
					res.Verdict, res.Detail = model.Allowed, "open: connection accepted"
					return res
				}
				res.Verdict, res.Error = model.Failed, err.Error()
				res.FailReason = verdict.FailureReason(err)
				var ne net.Error
				switch {
				case errors.As(err, &ne) && ne.Timeout():
					res.FailReason, res.Detail = model.FailTimeout, "no answer (filtered or dropped)"
				case strings.Contains(err.Error(), "refused"):
					res.FailReason, res.Detail = model.FailReset, "closed: connection refused"
				}
				return res
			}})
		}
	}
	return steps, nil
}

// PortScanSummary describes the scans in tests, for the confirmation prompt.
func PortScanSummary(tests []Test) string {
	var parts []string
	for _, t := range tests {
		if t.Type != PortScan {
			continue
		}
		ports, _ := ParsePorts(t.Ports)
		parts = append(parts, fmt.Sprintf("%s (%d ports each)", strings.Join(t.Targets, ", "), len(ports)))
	}
	return strings.Join(parts, "; ")
}

// ---------- beaconing ----------

func planBeacon(t Test, env Env) ([]Step, error) {
	targets, err := httpTargets(t, sinkOr(env.SinkURL, DefaultBeaconURL)...)
	if err != nil {
		return nil, err
	}
	n := t.Count
	if n <= 0 {
		n = 12
	}
	if n > 500 {
		return nil, errors.New("beacon: count may not exceed 500")
	}
	interval := t.Interval.D()
	if interval <= 0 {
		interval = 5 * time.Second
	}
	if interval < 500*time.Millisecond {
		return nil, errors.New("beacon: interval may not be under 500ms")
	}
	idb := make([]byte, 6)
	rand.Read(idb)
	id := hex.EncodeToString(idb)
	var steps []Step
	for i := 0; i < n; i++ {
		target := targets[i%len(targets)]
		// Regular check-ins with a little jitter, like an implant calling home.
		wait := interval + time.Duration((mrand.Float64()-0.5)*0.2*float64(interval))
		if i == 0 {
			wait = 0
		}
		steps = append(steps, Step{Wait: wait, Run: func(ctx context.Context) model.Result {
			u, _ := url.Parse(target)
			q := u.Query()
			q.Set("id", id)
			q.Set("seq", strconv.Itoa(i+1))
			u.RawQuery = q.Encode()
			res, _ := do(ctx, env, http.MethodGet, u.String(), "", nil)
			detail(&res, fmt.Sprintf("check-in %d of %d, every %s", i+1, n, interval))
			return res
		}})
	}
	return steps, nil
}

// ---------- DNS ----------

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// RandomLabel returns a 32-character high-entropy DNS label.
func RandomLabel() string {
	b := make([]byte, 20)
	rand.Read(b)
	return strings.ToLower(b32.EncodeToString(b))
}

func planDNS(t Test, env Env) ([]Step, error) {
	domain := env.DNSDomain
	if len(t.Targets) > 0 {
		domain = t.Targets[0]
	}
	domain = strings.Trim(strings.TrimSpace(domain), ".")
	if domain == "" {
		return nil, errors.New("dns: set a DNS test domain in Settings (a domain you control), or give the test a target")
	}
	if !hostRe.MatchString(domain) || !strings.Contains(domain, ".") {
		return nil, fmt.Errorf("dns: %q is not a domain name", domain)
	}
	n := t.Count
	if n <= 0 {
		n = 20
	}
	if n > 500 {
		return nil, errors.New("dns: count may not exceed 500")
	}
	lookup := env.Lookup
	if lookup == nil {
		lookup = net.DefaultResolver.LookupHost
	}
	steps := make([]Step, n)
	for i := range steps {
		steps[i] = Step{Wait: 250 * time.Millisecond, Run: func(ctx context.Context) model.Result {
			name := RandomLabel() + "." + domain
			res := model.Result{Kind: "sim", Mode: "sim", URL: "dns://" + name, Time: time.Now()}
			ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()
			start := time.Now()
			ips, err := lookup(ctx, name)
			res.Timing.Total = float64(time.Since(start).Microseconds()) / 1000
			res.Timing.DNS = res.Timing.Total
			res.ResolvedIPs = ips
			var de *net.DNSError
			switch {
			case err == nil && env.Engine != nil && env.Engine.IsBlockPortalIP(ips):
				res.Verdict, res.BlockMethod, res.Rule, res.Confidence = model.Blocked, model.MethodDNSFilter, "dns-block-portal-ip", "medium"
				res.Detail = "answered with the DNS filter's block portal address"
			case err == nil:
				res.Verdict, res.Detail = model.Allowed, "resolved to "+strings.Join(ips, ", ")
			case errors.As(err, &de) && de.IsNotFound:
				res.Verdict, res.FailReason, res.Error = model.Failed, model.FailDNS, err.Error()
				res.Detail = "no such name. The query was answered, but a filter's refusal looks the same as a missing record: add a wildcard record under the domain for a definite result"
			default:
				res.Verdict, res.FailReason, res.Error = model.Failed, model.FailDNS, err.Error()
			}
			return res
		}}
	}
	return steps, nil
}
