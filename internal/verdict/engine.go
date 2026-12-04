// Package verdict classifies what the SASE service did to a request, using
// rules loaded from YAML signature files.
package verdict

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strings"
	"syscall"

	"golang.org/x/net/html"

	"stg/internal/model"
)

// Confidence levels.
const (
	ConfConfirmed = "confirmed" // custom token seen
	ConfHigh      = "high"
	ConfMedium    = "medium"
	ConfLow       = "low"
)

// CustomTokenRule is the rule id recorded when only the custom token matched.
const CustomTokenRule = "custom-token"

// Evidence is everything observed about one response.
type Evidence struct {
	Status        int
	Headers       http.Header
	RedirectHosts []string // hosts of every redirect target, in order
	TLSIssuer     string
	TLSSubject    string
	Title         string // optional; derived from Body when empty
	Body          []byte // possibly truncated
	ResolvedIPs   []string

	doc       *html.Node
	docParsed bool
}

// Doc returns the parsed body, or nil if there is none.
func (e *Evidence) Doc() *html.Node {
	if !e.docParsed {
		e.docParsed = true
		if len(bytes.TrimSpace(e.Body)) > 0 {
			e.doc, _ = html.Parse(bytes.NewReader(e.Body))
		}
	}
	return e.doc
}

func (e *Evidence) title() string {
	if e.Title == "" {
		e.Title = docTitle(e.Doc())
	}
	return e.Title
}

// Decision is the engine's output for one piece of evidence.
type Decision struct {
	Verdict     string
	FailReason  string
	BlockMethod string
	Rule        string
	Confidence  string
	Vendor      map[string]string // extracted vendor_* fields
	Proceed     *ElementCond      // how to continue past a warning, if known
}

// Options are the user-configured inputs to the engine.
type Options struct {
	CustomToken    string
	BlockPortalIPs []string
}

// Engine evaluates evidence against the loaded rules.
type Engine struct {
	rules      []*Rule
	token      []byte
	portals    []netip.Prefix
	inspection []string
}

// NewEngine builds an engine from one or more signature files. Later files
// may add rules; rule ids must be unique across files.
func NewEngine(opts Options, files ...*SignatureFile) (*Engine, error) {
	e := &Engine{token: []byte(strings.TrimSpace(opts.CustomToken))}
	ips := append([]string{}, opts.BlockPortalIPs...)
	seen := map[string]bool{}
	for _, f := range files {
		for _, r := range f.Rules {
			if seen[r.ID] {
				return nil, errors.New("signatures: duplicate rule id " + r.ID)
			}
			seen[r.ID] = true
			e.rules = append(e.rules, r)
		}
		ips = append(ips, f.BlockPortalIPs...)
		for _, s := range f.InspectionIssuers {
			if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
				e.inspection = append(e.inspection, s)
			}
		}
	}
	p, err := ParsePrefixes(ips)
	if err != nil {
		return nil, errors.New("block_portal_ips: " + err.Error())
	}
	e.portals = p
	sortRules(e.rules)
	return e, nil
}

// Rules returns the loaded rules in evaluation order.
func (e *Engine) Rules() []*Rule { return e.rules }

// Inspected reports "yes"/"no" for whether issuer is a known inspection CA,
// or "" when there is no issuer.
func (e *Engine) Inspected(issuer string) string {
	if issuer == "" {
		return ""
	}
	l := strings.ToLower(issuer)
	for _, s := range e.inspection {
		if strings.Contains(l, s) {
			return "yes"
		}
	}
	return "no"
}

// IsBlockPortalIP reports whether any of ips is a configured block portal.
func (e *Engine) IsBlockPortalIP(ips []string) bool {
	return ipIn(ips, e.portals)
}

// Match evaluates the rules only. ok is false when nothing matched.
func (e *Engine) Match(ev *Evidence) (Decision, bool) {
	var d Decision
	var hit *Rule
	for _, r := range e.rules {
		if e.eval(r.Match, ev) {
			hit = r
			break
		}
	}
	tokenHit := len(e.token) > 0 && bytes.Contains(ev.Body, e.token)
	if hit == nil && !tokenHit {
		return d, false
	}
	if hit != nil {
		d.Verdict, d.BlockMethod, d.Rule, d.Confidence = hit.Verdict, hit.BlockMethod, hit.ID, hit.Confidence
		d.Proceed = hit.Proceed
		for _, s := range hit.Supporting {
			if e.eval(s, ev) {
				d.Confidence = raise(d.Confidence)
			}
		}
		d.Vendor = extract(hit, ev)
	} else {
		// Token only: the page is certainly the admin's replacement message,
		// but no rule says which kind. A page offering a known "proceed"
		// control is a warning; anything else is a block.
		d.Verdict, d.BlockMethod, d.Rule = model.Blocked, model.MethodOther, CustomTokenRule
		for _, r := range e.rules {
			if r.Proceed != nil && findElement(ev.Doc(), r.Proceed) != nil {
				d.Verdict, d.Proceed = model.Warned, r.Proceed
				break
			}
		}
	}
	if tokenHit {
		d.Confidence = ConfConfirmed
		if hit != nil {
			d.Rule = hit.ID + "+" + CustomTokenRule
		}
	}
	return d, true
}

// Classify gives the final decision for a completed HTTP exchange (err nil)
// or a transport failure (err non-nil; ev may still carry partial evidence).
func (e *Engine) Classify(ev *Evidence, err error) Decision {
	if ev != nil {
		if d, ok := e.Match(ev); ok {
			return d
		}
	}
	if err != nil {
		return Decision{Verdict: model.Failed, FailReason: FailureReason(err)}
	}
	if ev != nil && ev.Status >= 400 {
		return Decision{Verdict: model.Failed, FailReason: model.FailHTTP}
	}
	return Decision{Verdict: model.Allowed}
}

func raise(c string) string {
	switch c {
	case ConfLow:
		return ConfMedium
	case ConfMedium:
		return ConfHigh
	}
	return c
}

func extract(r *Rule, ev *Evidence) map[string]string {
	if len(r.Extract) == 0 {
		return nil
	}
	out := map[string]string{}
	for k, x := range r.Extract {
		if x.TableLabel != "" {
			if v, ok := tableValue(ev.Doc(), x.TableLabel); ok {
				out[k] = v
				continue
			}
		}
		if x.re != nil {
			if m := x.re.FindSubmatch(ev.Body); len(m) > 1 {
				out[k] = strings.TrimSpace(string(m[1]))
			}
		}
	}
	return out
}

func (e *Engine) eval(c *Cond, ev *Evidence) bool {
	if c == nil {
		return false
	}
	for _, s := range c.All {
		if !e.eval(s, ev) {
			return false
		}
	}
	if len(c.Any) > 0 {
		ok := false
		for _, s := range c.Any {
			if e.eval(s, ev) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if c.Not != nil && e.eval(c.Not, ev) {
		return false
	}
	if len(c.Status) > 0 {
		ok := false
		for _, s := range c.Status {
			if s == ev.Status {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if c.RedirectHost != "" {
		ok := false
		for _, h := range ev.RedirectHosts {
			if m, _ := path.Match(strings.ToLower(c.RedirectHost), strings.ToLower(h)); m {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if c.TLSIssuer != "" && !containsFold(ev.TLSIssuer, c.TLSIssuer) {
		return false
	}
	if c.TLSSubject != "" && !containsFold(ev.TLSSubject, c.TLSSubject) {
		return false
	}
	if h := c.Header; h != nil {
		vals := ev.Headers.Values(h.Name)
		if len(vals) == 0 {
			return false
		}
		if h.Contains != "" || h.re != nil {
			ok := false
			for _, v := range vals {
				if (h.Contains == "" || containsFold(v, h.Contains)) && (h.re == nil || h.re.MatchString(v)) {
					ok = true
				}
			}
			if !ok {
				return false
			}
		}
	}
	if c.Title != "" && !containsFold(ev.title(), c.Title) {
		return false
	}
	if c.titleRe != nil && !c.titleRe.MatchString(ev.title()) {
		return false
	}
	if c.BodyContains != "" && !bytes.Contains(ev.Body, []byte(c.BodyContains)) {
		return false
	}
	if c.bodyRe != nil && !c.bodyRe.Match(ev.Body) {
		return false
	}
	if c.Element != nil && findElement(ev.Doc(), c.Element) == nil {
		return false
	}
	if len(c.prefixes) > 0 && !ipIn(ev.ResolvedIPs, c.prefixes) {
		return false
	}
	if c.ResolvedIPIn != "" && !ipIn(ev.ResolvedIPs, e.portals) {
		return false
	}
	return true
}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

func ipIn(ips []string, prefixes []netip.Prefix) bool {
	for _, s := range ips {
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		a = a.Unmap()
		for _, p := range prefixes {
			if p.Contains(a) {
				return true
			}
		}
	}
	return false
}

// IsCertError reports whether err is a TLS certificate verification failure,
// the trigger for the classification probe.
func IsCertError(err error) bool {
	if err == nil {
		return false
	}
	var cve *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var hn x509.HostnameError
	if errors.As(err, &cve) || errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &hn) {
		return true
	}
	return strings.Contains(err.Error(), "x509:")
}

// FailureReason maps a transport error to a failure sub-reason.
func FailureReason(err error) string {
	if err == nil {
		return ""
	}
	if IsCertError(err) {
		return model.FailTLS
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		if dns.IsTimeout {
			return model.FailTimeout
		}
		return model.FailDNS
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return model.FailTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return model.FailTimeout
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return model.FailReset
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "connection reset"), strings.Contains(msg, "forcibly closed"),
		strings.Contains(msg, "unexpected eof"), strings.HasSuffix(msg, ": eof"),
		strings.Contains(msg, "server closed idle connection"):
		return model.FailReset
	}
	var rh tls.RecordHeaderError
	var ae tls.AlertError
	if errors.As(err, &rh) || errors.As(err, &ae) || strings.Contains(msg, "tls:") {
		return model.FailTLS
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue.Timeout() {
		return model.FailTimeout
	}
	return model.FailOther
}

// Apply copies a decision onto a result.
func Apply(r *model.Result, d Decision) {
	r.Verdict, r.FailReason, r.BlockMethod = d.Verdict, d.FailReason, d.BlockMethod
	r.Rule, r.Confidence = d.Rule, d.Confidence
	r.VendorCategory = d.Vendor["vendor_category"]
	r.VendorURL = d.Vendor["vendor_url"]
	r.VendorUser = d.Vendor["vendor_user"]
	r.VendorGroup = d.Vendor["vendor_group"]
	if v := d.Vendor["detail"]; v != "" {
		r.Detail = v
	}
}
