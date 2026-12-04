package verdict

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"stg/internal/model"
)

// SignatureFile is one vendor's rule set, as written in YAML.
type SignatureFile struct {
	Vendor  string `yaml:"vendor"`
	Version int    `yaml:"version"`
	// InspectionIssuers are substrings of a TLS issuer DN that mean the
	// certificate was minted by the vendor's inspection CA.
	InspectionIssuers []string `yaml:"inspection_issuers"`
	// BlockPortalIPs are vendor defaults, merged with the user's list.
	BlockPortalIPs []string `yaml:"block_portal_ips"`
	Rules          []*Rule  `yaml:"rules"`
}

// Rule maps a matched response to a verdict.
type Rule struct {
	ID          string `yaml:"id"`
	Description string `yaml:"description,omitempty"`
	Verdict     string `yaml:"verdict"`      // blocked | warned
	BlockMethod string `yaml:"block_method"` // webfilter | dnsfilter | other
	Confidence  string `yaml:"confidence"`   // high | medium | low
	Priority    int    `yaml:"priority"`     // higher wins
	Match       *Cond  `yaml:"match"`
	// Supporting conditions never match alone; each one that holds raises
	// the confidence one level.
	Supporting []*Cond `yaml:"supporting,omitempty"`
	// Extract pulls vendor fields out of the page. Known keys:
	// vendor_category, vendor_url, vendor_user, vendor_group.
	Extract map[string]*Extractor `yaml:"extract,omitempty"`
	// Proceed locates the control that continues past a warning page.
	Proceed *ElementCond `yaml:"proceed,omitempty"`

	vendor string
}

// Cond is a match condition. All keys set on one node must hold (AND).
type Cond struct {
	All []*Cond `yaml:"all,omitempty"`
	Any []*Cond `yaml:"any,omitempty"`
	Not *Cond   `yaml:"not,omitempty"`

	Status       IntList      `yaml:"status,omitempty"`        // any of these codes
	RedirectHost string       `yaml:"redirect_host,omitempty"` // glob (*.example.com) on any redirect target host
	TLSIssuer    string       `yaml:"tls_issuer,omitempty"`    // substring, case-insensitive
	TLSSubject   string       `yaml:"tls_subject,omitempty"`   // substring, case-insensitive
	Header       *HeaderCond  `yaml:"header,omitempty"`
	Title        string       `yaml:"title,omitempty"` // substring, case-insensitive
	TitleRegex   string       `yaml:"title_regex,omitempty"`
	BodyContains string       `yaml:"body_contains,omitempty"` // exact substring
	BodyRegex    string       `yaml:"body_regex,omitempty"`
	Element      *ElementCond `yaml:"element,omitempty"`
	ResolvedIP   StringList   `yaml:"resolved_ip,omitempty"`    // IPs or CIDRs
	ResolvedIPIn string       `yaml:"resolved_ip_in,omitempty"` // "block_portal_ips"

	titleRe, bodyRe *regexp.Regexp
	prefixes        []netip.Prefix
}

// HeaderCond matches a response header. With neither Contains nor Regex set
// it tests for presence.
type HeaderCond struct {
	Name     string `yaml:"name"`
	Contains string `yaml:"contains,omitempty"`
	Regex    string `yaml:"regex,omitempty"`
	re       *regexp.Regexp
}

// ElementCond matches a DOM element. Selector supports tag, #id, .class,
// [attr], [attr=value], descendant combinators and comma lists. Text, when
// set, must appear (case-insensitive) in the element's text or value.
type ElementCond struct {
	Selector string `yaml:"selector"`
	Text     string `yaml:"text,omitempty"`
	sel      selectorList
}

// Extractor pulls one value from the page.
type Extractor struct {
	// TableLabel finds a table cell with exactly this text and returns the
	// text of the next cell in the row.
	TableLabel string `yaml:"table_label,omitempty"`
	// Regex returns capture group 1 from the body.
	Regex string `yaml:"regex,omitempty"`
	re    *regexp.Regexp
}

// IntList accepts a scalar or a list in YAML.
type IntList []int

func (l *IntList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		var v int
		if err := n.Decode(&v); err != nil {
			return err
		}
		*l = IntList{v}
		return nil
	}
	var v []int
	if err := n.Decode(&v); err != nil {
		return err
	}
	*l = v
	return nil
}

// StringList accepts a scalar or a list in YAML.
type StringList []string

func (l *StringList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*l = StringList{n.Value}
		return nil
	}
	var v []string
	if err := n.Decode(&v); err != nil {
		return err
	}
	*l = v
	return nil
}

// ParseSignatures parses and validates one signature file.
func ParseSignatures(data []byte) (*SignatureFile, error) {
	var f SignatureFile
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("signatures: %w", err)
	}
	if f.Vendor == "" {
		return nil, fmt.Errorf("signatures: vendor is required")
	}
	seen := map[string]bool{}
	for i, r := range f.Rules {
		if r.ID == "" {
			return nil, fmt.Errorf("signatures: rule %d has no id", i+1)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("signatures: duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
		r.vendor = f.Vendor
		if r.Verdict != model.Blocked && r.Verdict != model.Warned {
			return nil, fmt.Errorf("rule %s: verdict must be blocked or warned", r.ID)
		}
		if r.BlockMethod == "" {
			r.BlockMethod = model.MethodOther
		}
		switch r.Confidence {
		case "":
			r.Confidence = ConfMedium
		case ConfHigh, ConfMedium, ConfLow:
		default:
			return nil, fmt.Errorf("rule %s: confidence must be high, medium or low", r.ID)
		}
		if r.Match == nil {
			return nil, fmt.Errorf("rule %s: match is required", r.ID)
		}
		if err := r.Match.compile(); err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		if r.Match.empty() {
			return nil, fmt.Errorf("rule %s: match has no conditions", r.ID)
		}
		for _, s := range r.Supporting {
			if err := s.compile(); err != nil {
				return nil, fmt.Errorf("rule %s: supporting: %w", r.ID, err)
			}
		}
		for k, x := range r.Extract {
			if x == nil || (x.TableLabel == "" && x.Regex == "") {
				return nil, fmt.Errorf("rule %s: extract %s needs table_label or regex", r.ID, k)
			}
			if x.Regex != "" {
				re, err := regexp.Compile(x.Regex)
				if err != nil {
					return nil, fmt.Errorf("rule %s: extract %s: %w", r.ID, k, err)
				}
				x.re = re
			}
		}
		if r.Proceed != nil {
			if err := r.Proceed.compile(); err != nil {
				return nil, fmt.Errorf("rule %s: proceed: %w", r.ID, err)
			}
		}
	}
	return &f, nil
}

func (e *ElementCond) compile() error {
	sel, err := parseSelector(e.Selector)
	if err != nil {
		return err
	}
	e.sel = sel
	return nil
}

func (c *Cond) empty() bool {
	return len(c.All) == 0 && len(c.Any) == 0 && c.Not == nil && len(c.Status) == 0 &&
		c.RedirectHost == "" && c.TLSIssuer == "" && c.TLSSubject == "" && c.Header == nil &&
		c.Title == "" && c.TitleRegex == "" && c.BodyContains == "" && c.BodyRegex == "" &&
		c.Element == nil && len(c.ResolvedIP) == 0 && c.ResolvedIPIn == ""
}

func (c *Cond) compile() error {
	if c == nil {
		return fmt.Errorf("empty condition")
	}
	for _, s := range c.All {
		if err := s.compile(); err != nil {
			return err
		}
	}
	for _, s := range c.Any {
		if err := s.compile(); err != nil {
			return err
		}
	}
	if c.Not != nil {
		if err := c.Not.compile(); err != nil {
			return err
		}
	}
	var err error
	if c.TitleRegex != "" {
		if c.titleRe, err = regexp.Compile(c.TitleRegex); err != nil {
			return fmt.Errorf("title_regex: %w", err)
		}
	}
	if c.BodyRegex != "" {
		if c.bodyRe, err = regexp.Compile(c.BodyRegex); err != nil {
			return fmt.Errorf("body_regex: %w", err)
		}
	}
	if c.Header != nil {
		if c.Header.Name == "" {
			return fmt.Errorf("header: name is required")
		}
		if c.Header.Regex != "" {
			if c.Header.re, err = regexp.Compile(c.Header.Regex); err != nil {
				return fmt.Errorf("header regex: %w", err)
			}
		}
	}
	if c.Element != nil {
		if err := c.Element.compile(); err != nil {
			return fmt.Errorf("element: %w", err)
		}
	}
	if c.prefixes, err = ParsePrefixes(c.ResolvedIP); err != nil {
		return fmt.Errorf("resolved_ip: %w", err)
	}
	if c.ResolvedIPIn != "" && c.ResolvedIPIn != "block_portal_ips" {
		return fmt.Errorf("resolved_ip_in: only block_portal_ips is supported")
	}
	return nil
}

// ParsePrefixes parses IPs and CIDRs.
func ParsePrefixes(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, err
			}
			out = append(out, p)
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, err
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}

func sortRules(rules []*Rule) {
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].Priority > rules[j].Priority })
}
