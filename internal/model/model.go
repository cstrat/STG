// Package model holds the data types shared by every other package.
package model

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Verdicts.
const (
	Allowed = "allowed"
	Blocked = "blocked"
	Warned  = "warned"
	Failed  = "failed"
)

// Verdicts lists all verdicts in display order.
var Verdicts = []string{Allowed, Blocked, Warned, Failed}

// Failure sub-reasons.
const (
	FailDNS     = "dns"
	FailReset   = "connection reset"
	FailTLS     = "tls"
	FailTimeout = "timeout"
	FailHTTP    = "http error"
	FailOther   = "other"
)

// Block methods.
const (
	MethodWebFilter = "webfilter"
	MethodDNSFilter = "dnsfilter"
	MethodOther     = "other"
)

// Traffic modes.
const (
	ModeHit     = "hit"
	ModePreview = "preview"
	ModeCrawl   = "crawl"
	ModeStream  = "stream"
)

// Timing holds latency phases in milliseconds. Zero means not measured.
type Timing struct {
	DNS     float64 `json:"dns_ms"`
	Connect float64 `json:"connect_ms"`
	TLS     float64 `json:"tls_ms"`
	TTFB    float64 `json:"ttfb_ms"`
	Total   float64 `json:"total_ms"`
}

// Result is the record of one request (or one security simulation step).
type Result struct {
	ID       int64     `json:"id"`
	RunID    int64     `json:"run_id"`
	ParentID int64     `json:"parent_id,omitempty"`
	Time     time.Time `json:"time"`

	Kind         string `json:"kind"` // "web" or "sim"
	Category     string `json:"category"`
	CategoryName string `json:"category_name"`
	URL          string `json:"url"`
	FinalURL     string `json:"final_url,omitempty"`
	Mode         string `json:"mode"`

	Status      int                 `json:"status"`
	Protocol    string              `json:"protocol,omitempty"` // e.g. HTTP/1.1, h2, h3
	Headers     map[string][]string `json:"headers,omitempty"`
	ResolvedIPs []string            `json:"resolved_ips,omitempty"`
	Timing      Timing              `json:"timing"`
	Bytes       int64               `json:"bytes"`
	TLSIssuer   string              `json:"tls_issuer,omitempty"`
	TLSSubject  string              `json:"tls_subject,omitempty"`
	// Inspected is "yes" when the TLS issuer is a known inspection CA,
	// "no" when it is not, and "" when no certificate was seen.
	Inspected string `json:"inspected,omitempty"`

	Verdict     string `json:"verdict"`
	FailReason  string `json:"fail_reason,omitempty"`
	BlockMethod string `json:"block_method,omitempty"`
	Rule        string `json:"rule,omitempty"`
	Confidence  string `json:"confidence,omitempty"`
	Probed      bool   `json:"probed,omitempty"` // verdict came from the TLS classification probe
	Proceeded   bool   `json:"proceeded,omitempty"`
	// Media is set in stream mode: playing, stalled (found but its clock
	// did not advance) or none (no media element on the page).
	Media string `json:"media,omitempty"`

	VendorCategory string `json:"vendor_category,omitempty"`
	VendorURL      string `json:"vendor_url,omitempty"`
	VendorUser     string `json:"vendor_user,omitempty"`
	VendorGroup    string `json:"vendor_group,omitempty"`

	Screenshot string `json:"screenshot,omitempty"` // file name under the screenshots dir
	Error      string `json:"error,omitempty"`
	Detail     string `json:"detail,omitempty"`

	Expected string `json:"expected,omitempty"`
	Pass     *bool  `json:"pass,omitempty"`

	// Sent is what a simulation uploaded. It is stored beside the result, not
	// in it, so the live feed and the exports stay small; HasSent says it can
	// be fetched.
	Sent    *Sent `json:"-"`
	HasSent bool  `json:"has_sent,omitempty"`
}

// Sent is the body of a simulated upload, kept so the user can see exactly
// what was submitted. It only ever holds data STG invented.
type Sent struct {
	ContentType string   `json:"content_type"`
	Body        string   `json:"body"`
	Shape       string   `json:"shape"` // e.g. "JSON with plain-word field names"
	Data        []string `json:"data"`  // which kinds of number it carries: card, tfn, medicare
}

// Run is one execution of a campaign.
type Run struct {
	ID       int64     `json:"id"`
	Name     string    `json:"name"`
	Started  time.Time `json:"started"`
	Ended    time.Time `json:"ended"`
	Status   string    `json:"status"` // running, completed, stopped, error
	EgressIP string    `json:"egress_ip,omitempty"`
	// Tunnel is whether traffic went through the SASE tunnel when the run
	// started: up, down, unknown, or "" if the check is disabled.
	Tunnel    string `json:"tunnel,omitempty"`
	TunnelPoP string `json:"tunnel_pop,omitempty"`
	Campaign  string `json:"campaign_yaml,omitempty"`
	Note      string `json:"note,omitempty"`
}

// ValidVerdict reports whether v is one of the four verdicts.
func ValidVerdict(v string) bool {
	switch v {
	case Allowed, Blocked, Warned, Failed:
		return true
	}
	return false
}

// Duration is a time.Duration that reads "500ms", "15s" etc. from YAML and JSON.
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	return d.parse(n.Value)
}
func (d Duration) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }
func (d *Duration) UnmarshalJSON(b []byte) error {
	return d.parse(strings.Trim(string(b), `"`))
}
func (d Duration) MarshalJSON() ([]byte, error) {
	return []byte(strconv.Quote(time.Duration(d).String())), nil
}
func (d *Duration) parse(s string) error {
	if s == "" || s == "0" {
		*d = 0
		return nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		// bare number = seconds
		f, ferr := strconv.ParseFloat(s, 64)
		if ferr != nil {
			return fmt.Errorf("invalid duration %q", s)
		}
		v = time.Duration(f * float64(time.Second))
	}
	if v < 0 {
		return fmt.Errorf("negative duration %q", s)
	}
	*d = Duration(v)
	return nil
}

// ByteSize reads "500MB", "2GB", or a plain byte count.
type ByteSize int64

func (b *ByteSize) UnmarshalYAML(n *yaml.Node) error { return b.parse(n.Value) }
func (b ByteSize) MarshalYAML() (any, error)         { return b.String(), nil }
func (b *ByteSize) UnmarshalJSON(p []byte) error     { return b.parse(strings.Trim(string(p), `"`)) }
func (b ByteSize) MarshalJSON() ([]byte, error)      { return []byte(strconv.Quote(b.String())), nil }

func (b *ByteSize) parse(s string) error {
	s = strings.ToUpper(strings.TrimSpace(s))
	if s == "" {
		*b = 0
		return nil
	}
	mult := int64(1)
	for _, u := range []struct {
		suf string
		m   int64
	}{{"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10}, {"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(s, u.suf) {
			mult = u.m
			s = strings.TrimSpace(strings.TrimSuffix(s, u.suf))
			break
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f < 0 {
		return fmt.Errorf("invalid size %q", s)
	}
	*b = ByteSize(f * float64(mult))
	return nil
}

func (b ByteSize) String() string {
	switch {
	case b >= 1<<30 && b%(1<<30) == 0:
		return fmt.Sprintf("%dGB", b>>30)
	case b >= 1<<20 && b%(1<<20) == 0:
		return fmt.Sprintf("%dMB", b>>20)
	case b >= 1<<10 && b%(1<<10) == 0:
		return fmt.Sprintf("%dKB", b>>10)
	}
	return strconv.FormatInt(int64(b), 10)
}
