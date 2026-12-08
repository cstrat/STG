package verdict_test

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"stg/assets"
	"stg/internal/model"
	"stg/internal/verdict"
)

const fixtures = "../../testdata/fortisase"

// capture loads a real FortiSASE capture and its .headers file.
func capture(t *testing.T, name string) *verdict.Evidence {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(fixtures, name+".html"))
	if err != nil {
		t.Fatalf("fixture missing (real captures are required, never invented markup): %v", err)
	}
	f, err := os.Open(filepath.Join(fixtures, name+".headers"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ev := &verdict.Evidence{Body: body, Headers: http.Header{}}
	sc := bufio.NewScanner(f)
	for i := 0; sc.Scan(); i++ {
		line := strings.TrimSpace(sc.Text())
		if i == 0 {
			ev.Status, _ = strconv.Atoi(strings.Fields(line)[1])
			continue
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			ev.Headers.Add(k, strings.TrimSpace(v))
		}
	}
	return ev
}

func engine(t *testing.T, opts verdict.Options) *verdict.Engine {
	t.Helper()
	sig, err := verdict.ParseSignatures(assets.FortinetSignatures)
	if err != nil {
		t.Fatal(err)
	}
	e, err := verdict.NewEngine(opts, sig)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestFortinetCaptures(t *testing.T) {
	e := engine(t, verdict.Options{})
	cases := []struct {
		fixture, verdict, method, rule, category, url string
		proceed                                       bool
	}{
		{"webfilter_block", model.Blocked, model.MethodWebFilter, "forti-webfilter-block", "News and Media", "https://www.news.com.au/", false},
		{"webfilter_warn", model.Warned, model.MethodWebFilter, "forti-webfilter-warn", "Social Networking", "https://www.instagram.com/", true},
		{"dnsfilter_block", model.Blocked, model.MethodDNSFilter, "forti-dnsfilter-block", "", "", false},
		{"dnsfilter_block_http", model.Blocked, model.MethodDNSFilter, "forti-dnsfilter-block", "", "", false},
		{"antivirus_block", model.Blocked, "antivirus", "forti-antivirus-block", "", "https://secure.eicar.org/eicar.com.txt", false},
		{"dlp_block", model.Blocked, "dlp", "forti-dlp-block", "", "https://kuick.io/742h8w", false},
	}
	for _, c := range cases {
		t.Run(c.fixture, func(t *testing.T) {
			d := e.Classify(capture(t, c.fixture), nil)
			if d.Verdict != c.verdict || d.BlockMethod != c.method || d.Rule != c.rule {
				t.Fatalf("got %s/%s rule %s, want %s/%s rule %s", d.Verdict, d.BlockMethod, d.Rule, c.verdict, c.method, c.rule)
			}
			if d.Confidence != verdict.ConfHigh {
				t.Errorf("confidence = %s, want high", d.Confidence)
			}
			if got := d.Vendor["vendor_category"]; got != c.category {
				t.Errorf("vendor_category = %q, want %q", got, c.category)
			}
			if got := d.Vendor["vendor_url"]; got != c.url {
				t.Errorf("vendor_url = %q, want %q", got, c.url)
			}
			if (d.Proceed != nil) != c.proceed {
				t.Errorf("proceed control present = %v, want %v", d.Proceed != nil, c.proceed)
			}
		})
	}
}

func TestWebFilterVendorFields(t *testing.T) {
	e := engine(t, verdict.Options{})
	var r model.Result
	verdict.Apply(&r, e.Classify(capture(t, "webfilter_warn"), nil))
	if r.VendorUser != "user@example.com" {
		t.Errorf("vendor_user = %q", r.VendorUser)
	}
	if r.VendorGroup != "" {
		t.Errorf("vendor_group = %q, want empty (as captured)", r.VendorGroup)
	}
	verdict.Apply(&r, e.Classify(capture(t, "antivirus_block"), nil))
	if r.Detail != "EICAR_TEST_FILE" {
		t.Errorf("antivirus detail = %q", r.Detail)
	}
}

// The Proceed control is the only discriminator between block and warning:
// removing it from the real warning page must turn the verdict into blocked.
func TestProceedControlIsTheDiscriminator(t *testing.T) {
	e := engine(t, verdict.Options{})
	ev := capture(t, "webfilter_warn")
	body := string(ev.Body)
	i := strings.Index(body, `<div class="form-footer">`)
	j := strings.Index(body[i:], "</div>")
	if i < 0 || j < 0 {
		t.Fatal("capture no longer contains the form-footer block")
	}
	stripped := &verdict.Evidence{Status: ev.Status, Body: []byte(body[:i] + body[i+j+len("</div>"):])}
	// Keep the warn page's own title out of it: only the button differs.
	stripped.Body = []byte(strings.Replace(string(stripped.Body), "Web Filter Block Override", "Web Filter Violation", 1))
	if d := e.Classify(stripped, nil); d.Verdict != model.Blocked || d.Rule != "forti-webfilter-block" {
		t.Fatalf("without Proceed: got %s (%s), want blocked", d.Verdict, d.Rule)
	}
}

func TestNoDefaultRuleDependsOnStatus(t *testing.T) {
	e := engine(t, verdict.Options{})
	for _, name := range []string{"webfilter_block", "webfilter_warn", "dnsfilter_block", "antivirus_block", "dlp_block"} {
		ev := capture(t, name)
		want := e.Classify(ev, nil)
		for _, status := range []int{200, 302, 403, 451, 503} {
			ev2 := &verdict.Evidence{Status: status, Body: ev.Body}
			if got := e.Classify(ev2, nil); got.Verdict != want.Verdict || got.Rule != want.Rule {
				t.Errorf("%s with status %d: got %s/%s, want %s/%s", name, status, got.Verdict, got.Rule, want.Verdict, want.Rule)
			}
		}
	}
}

func TestPlainResponses(t *testing.T) {
	e := engine(t, verdict.Options{})
	ok := &verdict.Evidence{Status: 200, Body: []byte("<html><head><title>News</title></head><body>Web page about blocked drains. Proceed to checkout.</body></html>")}
	if d := e.Classify(ok, nil); d.Verdict != model.Allowed {
		t.Errorf("ordinary page: %+v", d)
	}
	if d := e.Classify(&verdict.Evidence{Status: 404}, nil); d.Verdict != model.Failed || d.FailReason != model.FailHTTP {
		t.Errorf("404: %+v", d)
	}
	if d := e.Classify(&verdict.Evidence{Status: 301}, nil); d.Verdict != model.Allowed {
		t.Errorf("301: %+v", d)
	}
}

func TestCustomToken(t *testing.T) {
	e := engine(t, verdict.Options{CustomToken: "STG-TOKEN-7f3a"})

	// Token on an otherwise unrecognised page: blocked, confirmed.
	d := e.Classify(&verdict.Evidence{Status: 200, Body: []byte("<html><body><h1>Nope</h1><!-- STG-TOKEN-7f3a --></body></html>")}, nil)
	if d.Verdict != model.Blocked || d.Confidence != verdict.ConfConfirmed || d.Rule != verdict.CustomTokenRule {
		t.Errorf("token only: %+v", d)
	}
	// Token on an unrecognised page that offers Proceed: warned.
	d = e.Classify(&verdict.Evidence{Body: []byte("<html><body>STG-TOKEN-7f3a <button>Proceed</button></body></html>")}, nil)
	if d.Verdict != model.Warned || d.Confidence != verdict.ConfConfirmed || d.Proceed == nil {
		t.Errorf("token + proceed: %+v", d)
	}
	// Token on a recognised page keeps the rule's verdict and fields.
	ev := capture(t, "webfilter_block")
	ev.Body = append(ev.Body, []byte("<!-- STG-TOKEN-7f3a -->")...)
	d = e.Classify(ev, nil)
	if d.Verdict != model.Blocked || d.BlockMethod != model.MethodWebFilter || d.Confidence != verdict.ConfConfirmed ||
		d.Rule != "forti-webfilter-block+custom-token" || d.Vendor["vendor_category"] != "News and Media" {
		t.Errorf("token + rule: %+v", d)
	}
	// No token configured: a page containing arbitrary text is not matched.
	if d := engine(t, verdict.Options{}).Classify(&verdict.Evidence{Status: 200, Body: []byte("STG-TOKEN-7f3a")}, nil); d.Verdict != model.Allowed {
		t.Errorf("no token configured: %+v", d)
	}
}

func TestPortalCertificateAndSupportingIP(t *testing.T) {
	e := engine(t, verdict.Options{})
	ev := &verdict.Evidence{TLSSubject: "CN=Fortiguard SDNS Blocked Page,O=Fortinet", Body: []byte("x")}
	d := e.Classify(ev, nil)
	if d.Verdict != model.Blocked || d.BlockMethod != model.MethodDNSFilter || d.Confidence != verdict.ConfMedium {
		t.Fatalf("cert only: %+v", d)
	}
	ev = &verdict.Evidence{TLSSubject: "CN=Fortiguard SDNS Blocked Page,O=Fortinet", ResolvedIPs: []string{"208.91.112.55"}}
	if d := e.Classify(ev, nil); d.Confidence != verdict.ConfHigh {
		t.Errorf("cert + portal IP should raise confidence to high: %+v", d)
	}
	if !e.IsBlockPortalIP([]string{"2620:101:9000:53::55"}) || e.IsBlockPortalIP([]string{"1.1.1.1"}) {
		t.Error("IsBlockPortalIP wrong for default portal list")
	}
	// A portal IP alone is never a verdict.
	if d := e.Classify(&verdict.Evidence{Status: 200, ResolvedIPs: []string{"208.91.112.55"}}, nil); d.Verdict != model.Allowed {
		t.Errorf("portal IP alone: %+v", d)
	}
}

func TestUserBlockPortalIPs(t *testing.T) {
	e := engine(t, verdict.Options{BlockPortalIPs: []string{"10.9.0.0/16"}})
	if !e.IsBlockPortalIP([]string{"10.9.3.4"}) {
		t.Error("user CIDR not honoured")
	}
	sig, _ := verdict.ParseSignatures(assets.FortinetSignatures)
	if _, err := verdict.NewEngine(verdict.Options{BlockPortalIPs: []string{"not-an-ip"}}, sig); err == nil {
		t.Error("invalid portal IP accepted")
	}
}

func TestInspected(t *testing.T) {
	e := engine(t, verdict.Options{})
	if got := e.Inspected("CN=FGVM0000000000,OU=Certificate Authority,O=Fortinet,L=Sunnyvale,ST=California,C=US"); got != "yes" {
		t.Errorf("fortinet issuer: %q", got)
	}
	if got := e.Inspected("CN=WE1,O=Google Trust Services,C=US"); got != "no" {
		t.Errorf("public issuer: %q", got)
	}
	if got := e.Inspected(""); got != "" {
		t.Errorf("no issuer: %q", got)
	}
}

func TestFailureReason(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{&net.DNSError{Err: "no such host", Name: "x.invalid", IsNotFound: true}, model.FailDNS},
		{&net.DNSError{Err: "timeout", IsTimeout: true}, model.FailTimeout},
		{fmt.Errorf("get: %w", syscall.ECONNRESET), model.FailReset},
		{errors.New("read tcp 1.2.3.4:5: connection reset by peer"), model.FailReset},
		{errors.New("Get \"http://x/\": EOF"), model.FailReset},
		{fmt.Errorf("get: %w", x509.UnknownAuthorityError{}), model.FailTLS},
		{fmt.Errorf("get: %w", x509.HostnameError{Certificate: &x509.Certificate{}, Host: "x"}), model.FailTLS},
		{errors.New("remote error: tls: handshake failure"), model.FailTLS},
		{fmt.Errorf("get: %w", context.DeadlineExceeded), model.FailTimeout},
		{fmt.Errorf("dial: %w", syscall.ECONNREFUSED), model.FailOther},
	}
	for _, c := range cases {
		if got := verdict.FailureReason(c.err); got != c.want {
			t.Errorf("%v: got %q, want %q", c.err, got, c.want)
		}
	}
	e := engine(t, verdict.Options{})
	if d := e.Classify(&verdict.Evidence{}, cases[0].err); d.Verdict != model.Failed || d.FailReason != model.FailDNS {
		t.Errorf("classify with error: %+v", d)
	}
	if !verdict.IsCertError(cases[5].err) || verdict.IsCertError(cases[2].err) {
		t.Error("IsCertError wrong")
	}
}

func TestRuleMatchers(t *testing.T) {
	sig, err := verdict.ParseSignatures([]byte(`
vendor: acme
rules:
  - id: by-redirect
    verdict: blocked
    priority: 50
    match: { redirect_host: "*.block.acme.example" }
  - id: by-header
    verdict: warned
    priority: 40
    match: { header: { name: X-Acme-Action, contains: coach } }
  - id: by-status-and-issuer
    verdict: blocked
    confidence: low
    priority: 30
    match: { status: [451, 470], tls_issuer: "acme inspection" }
    supporting:
      - resolved_ip: [192.0.2.0/24]
      - header: { name: Server, regex: "^acme" }
  - id: by-regex
    verdict: blocked
    priority: 20
    match:
      all:
        - title_regex: "^Access (Denied|Refused)$"
        - body_regex: "policy id: \\d+"
        - not: { element: { selector: "form#override input[type=submit]" } }
    extract:
      vendor_category: { regex: "category: ([a-z ]+)<" }
`))
	if err != nil {
		t.Fatal(err)
	}
	e, err := verdict.NewEngine(verdict.Options{}, sig)
	if err != nil {
		t.Fatal(err)
	}
	h := func(k, v string) http.Header { return http.Header{http.CanonicalHeaderKey(k): {v}} }
	check := func(name string, ev *verdict.Evidence, rule, conf string) {
		t.Helper()
		d, ok := e.Match(ev)
		if rule == "" {
			if ok {
				t.Errorf("%s: unexpected match %s", name, d.Rule)
			}
			return
		}
		if !ok || d.Rule != rule || (conf != "" && d.Confidence != conf) {
			t.Errorf("%s: got %q/%q (matched %v), want %q/%q", name, d.Rule, d.Confidence, ok, rule, conf)
		}
	}
	check("redirect", &verdict.Evidence{RedirectHosts: []string{"a.example", "EU1.block.acme.example"}}, "by-redirect", "medium")
	check("redirect miss", &verdict.Evidence{RedirectHosts: []string{"block.acme.example.evil.test"}}, "", "")
	check("header", &verdict.Evidence{Headers: h("x-acme-action", "Coach-User")}, "by-header", "")
	check("header wrong value", &verdict.Evidence{Headers: h("x-acme-action", "allow")}, "", "")
	check("status+issuer", &verdict.Evidence{Status: 470, TLSIssuer: "CN=ACME Inspection CA"}, "by-status-and-issuer", "low")
	check("status only", &verdict.Evidence{Status: 470}, "", "")
	check("one supporting", &verdict.Evidence{Status: 451, TLSIssuer: "acme inspection", ResolvedIPs: []string{"192.0.2.7"}}, "by-status-and-issuer", "medium")
	check("two supporting", &verdict.Evidence{Status: 451, TLSIssuer: "acme inspection", ResolvedIPs: []string{"192.0.2.7"}, Headers: h("Server", "acme/2")}, "by-status-and-issuer", "high")

	page := `<html><head><title>Access Denied</title></head><body>policy id: 42 category: social media<br>%s</body></html>`
	ev := &verdict.Evidence{Body: []byte(fmt.Sprintf(page, ""))}
	check("regex", ev, "by-regex", "")
	if d, _ := e.Match(ev); d.Vendor["vendor_category"] != "social media" {
		t.Errorf("regex extract: %q", d.Vendor["vendor_category"])
	}
	check("regex negated by element", &verdict.Evidence{Body: []byte(fmt.Sprintf(page, `<form id="override"><p><input type="submit" value="Go"></p></form>`))}, "", "")
	check("element elsewhere does not negate", &verdict.Evidence{Body: []byte(fmt.Sprintf(page, `<form id="other"><input type="submit"></form>`))}, "by-regex", "")
}

func TestSignatureValidation(t *testing.T) {
	bad := map[string]string{
		"no vendor":       `rules: []`,
		"no id":           "vendor: v\nrules:\n  - verdict: blocked\n    match: { status: 403 }",
		"allowed verdict": "vendor: v\nrules:\n  - id: a\n    verdict: allowed\n    match: { status: 200 }",
		"no match":        "vendor: v\nrules:\n  - id: a\n    verdict: blocked",
		"empty match":     "vendor: v\nrules:\n  - id: a\n    verdict: blocked\n    match: {}",
		"bad regex":       "vendor: v\nrules:\n  - id: a\n    verdict: blocked\n    match: { body_regex: \"(\" }",
		"bad selector":    "vendor: v\nrules:\n  - id: a\n    verdict: blocked\n    match: { element: { selector: \"a > b\" } }",
		"bad ip":          "vendor: v\nrules:\n  - id: a\n    verdict: blocked\n    match: { resolved_ip: nope }",
		"unknown key":     "vendor: v\nrules:\n  - id: a\n    verdict: blocked\n    match: { stauts: 403 }",
		"duplicate id":    "vendor: v\nrules:\n  - id: a\n    verdict: blocked\n    match: { status: 1 }\n  - id: a\n    verdict: blocked\n    match: { status: 2 }",
		"bad confidence":  "vendor: v\nrules:\n  - id: a\n    verdict: blocked\n    confidence: certain\n    match: { status: 1 }",
	}
	for name, src := range bad {
		if _, err := verdict.ParseSignatures([]byte(src)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Certificate verification may be disabled in exactly one place: the probe.
func TestInsecureSkipVerifyOnlyInProbe(t *testing.T) {
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "dist" || n == "bin" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if strings.Contains(string(src), "InsecureSkipVerify:") && filepath.ToSlash(rel) != "internal/verdict/probe/probe.go" {
			t.Errorf("%s sets InsecureSkipVerify; only the TLS classification probe may", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
