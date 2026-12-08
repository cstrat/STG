// Package report aggregates a run's results and exports them.
package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"stg/internal/catalog"
	"stg/internal/model"
)

// Tally counts verdicts.
type Tally struct {
	Total     int `json:"total"`
	Allowed   int `json:"allowed"`
	Blocked   int `json:"blocked"`
	Warned    int `json:"warned"`
	Failed    int `json:"failed"`
	WebFilter int `json:"webfilter"`   // blocked or warned by the web filter
	DNSFilter int `json:"dnsfilter"`   // blocked by the DNS filter
	OtherMeth int `json:"other_block"` // blocked by anything else (antivirus, custom)
}

func (t *Tally) add(r *model.Result) {
	t.Total++
	switch r.Verdict {
	case model.Allowed:
		t.Allowed++
	case model.Blocked:
		t.Blocked++
	case model.Warned:
		t.Warned++
	default:
		t.Failed++
	}
	if r.Verdict == model.Blocked || r.Verdict == model.Warned {
		switch r.BlockMethod {
		case model.MethodWebFilter:
			t.WebFilter++
		case model.MethodDNSFilter:
			t.DNSFilter++
		default:
			t.OtherMeth++
		}
	}
}

// Count returns the count for a verdict name.
func (t Tally) Count(v string) int {
	switch v {
	case model.Allowed:
		return t.Allowed
	case model.Blocked:
		return t.Blocked
	case model.Warned:
		return t.Warned
	case model.Failed:
		return t.Failed
	}
	return 0
}

// Pct returns the percentage of the total for a verdict name.
func (t Tally) Pct(v string) float64 {
	if t.Total == 0 {
		return 0
	}
	return 100 * float64(t.Count(v)) / float64(t.Total)
}

// Latency summarises total request time in milliseconds.
type Latency struct {
	Count  int     `json:"count"`
	Min    float64 `json:"min_ms"`
	Median float64 `json:"median_ms"`
	P95    float64 `json:"p95_ms"`
	Avg    float64 `json:"avg_ms"`
	Max    float64 `json:"max_ms"`
	TTFB   float64 `json:"median_ttfb_ms"`
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(math.Ceil(p*float64(len(sorted)))) - 1
	return sorted[max(0, min(i, len(sorted)-1))]
}

func summarise(total, ttfb []float64) Latency {
	var l Latency
	if len(total) == 0 {
		return l
	}
	sort.Float64s(total)
	sort.Float64s(ttfb)
	var sum float64
	for _, v := range total {
		sum += v
	}
	l.Count = len(total)
	l.Min, l.Max = total[0], total[len(total)-1]
	l.Median, l.P95 = percentile(total, 0.5), percentile(total, 0.95)
	l.Avg = sum / float64(len(total))
	l.TTFB = percentile(ttfb, 0.5)
	return l
}

// Category is the per-bundle section of a report.
type Category struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	FortiGuard  []string       `json:"fortiguard,omitempty"`
	Tally       Tally          `json:"tally"`
	FailReasons map[string]int `json:"fail_reasons,omitempty"`
	VendorCats  []string       `json:"vendor_categories,omitempty"`
	Expected    string         `json:"expected,omitempty"`
	Pass        int            `json:"pass"`
	Fail        int            `json:"fail"`
	Latency     Latency        `json:"latency"`
	Inspected   int            `json:"inspected"`
	NotInsp     int            `json:"not_inspected"`
}

// Report is everything an export needs.
type Report struct {
	Run        *model.Run     `json:"run"`
	Generated  time.Time      `json:"generated"`
	Totals     Tally          `json:"totals"`
	Pass       int            `json:"pass"`
	Fail       int            `json:"fail"`
	Latency    Latency        `json:"latency"`
	Categories []*Category    `json:"categories"`
	Results    []model.Result `json:"results"`
}

// Build aggregates results. cat may be nil; it only supplies the FortiGuard
// category names for each bundle.
func Build(run *model.Run, results []model.Result, cat *catalog.Catalog) *Report {
	results = GroupHops(results)
	rep := &Report{Run: run, Generated: time.Now(), Results: results}
	byID := map[string]*Category{}
	lat := map[string]*[2][]float64{}
	var allTotal, allTTFB []float64
	vend := map[string]map[string]bool{}
	for i := range results {
		r := &results[i]
		c := byID[r.Category]
		if c == nil {
			c = &Category{ID: r.Category, Name: r.CategoryName, FailReasons: map[string]int{}}
			if cat != nil {
				if b, ok := cat.Get(r.Category); ok {
					c.FortiGuard = b.FortiGuard
				}
			}
			byID[r.Category] = c
			lat[r.Category] = &[2][]float64{}
			vend[r.Category] = map[string]bool{}
			rep.Categories = append(rep.Categories, c)
		}
		c.Tally.add(r)
		rep.Totals.add(r)
		if r.Verdict == model.Failed {
			c.FailReasons[r.FailReason]++
		}
		if r.VendorCategory != "" && !vend[r.Category][r.VendorCategory] {
			vend[r.Category][r.VendorCategory] = true
			c.VendorCats = append(c.VendorCats, r.VendorCategory)
		}
		if r.Expected != "" {
			c.Expected = r.Expected
		}
		if r.Pass != nil {
			if *r.Pass {
				c.Pass++
				rep.Pass++
			} else {
				c.Fail++
				rep.Fail++
			}
		}
		switch r.Inspected {
		case "yes":
			c.Inspected++
		case "no":
			c.NotInsp++
		}
		// Latency covers requests that received a response.
		if r.Status > 0 && !r.Probed && r.Timing.Total > 0 {
			l := lat[r.Category]
			l[0] = append(l[0], r.Timing.Total)
			allTotal = append(allTotal, r.Timing.Total)
			if r.Timing.TTFB > 0 {
				l[1] = append(l[1], r.Timing.TTFB)
				allTTFB = append(allTTFB, r.Timing.TTFB)
			}
		}
	}
	for id, c := range byID {
		c.Latency = summarise(lat[id][0], lat[id][1])
		sort.Strings(c.VendorCats)
	}
	rep.Latency = summarise(allTotal, allTTFB)
	// Results arrive in the order requests finished, which varies from run to
	// run when several go at once. List categories in catalog order so every
	// report of the same campaign reads the same; anything not in the catalog
	// (the simulations) follows, in the order it ran.
	if cat != nil {
		pos := map[string]int{}
		for i, c := range cat.Categories {
			pos[c.ID] = i
		}
		rank := func(c *Category) int {
			if i, ok := pos[c.ID]; ok {
				return i
			}
			return len(pos)
		}
		sort.SliceStable(rep.Categories, func(i, j int) bool { return rank(rep.Categories[i]) < rank(rep.Categories[j]) })
	}
	return rep
}

// GroupHops reorders results so the pages a crawl followed sit directly
// under the site they started from, instead of being interleaved with what
// other tabs were doing at the time. Sites keep their original order.
func GroupHops(results []model.Result) []model.Result {
	root := make(map[int64]int64, len(results)) // result id -> id of the site it belongs to
	hops := map[int64][]int{}
	grouped := false
	for i := range results {
		r := &results[i]
		if r.ParentID == 0 {
			root[r.ID] = r.ID
			continue
		}
		top, ok := root[r.ParentID]
		if !ok {
			root[r.ID] = r.ID // parent missing: treat as its own site
			continue
		}
		root[r.ID] = top
		hops[top] = append(hops[top], i)
		grouped = true
	}
	if !grouped {
		return results
	}
	out := make([]model.Result, 0, len(results))
	for i := range results {
		if r := &results[i]; root[r.ID] == r.ID {
			out = append(out, *r)
			for _, k := range hops[r.ID] {
				out = append(out, results[k])
			}
		}
	}
	return out
}

// WriteJSON exports the full report.
func WriteJSON(w io.Writer, rep *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// WriteCSV exports one row per result.
func WriteCSV(w io.Writer, rep *Report) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "parent_id", "time", "category", "url", "final_url", "mode", "verdict", "fail_reason",
		"block_method", "rule", "confidence", "probed", "proceeded", "status", "vendor_category", "vendor_user",
		"vendor_group", "inspected", "protocol", "tls_issuer", "resolved_ips", "dns_ms", "connect_ms", "tls_ms", "ttfb_ms",
		"total_ms", "bytes", "expected", "pass", "detail", "error"})
	f := func(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) }
	for i := range rep.Results {
		r := &rep.Results[i]
		pass := ""
		if r.Pass != nil {
			pass = strconv.FormatBool(*r.Pass)
		}
		_ = cw.Write([]string{strconv.FormatInt(r.ID, 10), strconv.FormatInt(r.ParentID, 10), r.Time.Format(time.RFC3339),
			r.CategoryName, r.URL, r.FinalURL, r.Mode, r.Verdict, r.FailReason, r.BlockMethod, r.Rule, r.Confidence,
			strconv.FormatBool(r.Probed), strconv.FormatBool(r.Proceeded), strconv.Itoa(r.Status), r.VendorCategory,
			r.VendorUser, r.VendorGroup, r.Inspected, r.Protocol, r.TLSIssuer, strings.Join(r.ResolvedIPs, " "), f(r.Timing.DNS),
			f(r.Timing.Connect), f(r.Timing.TLS), f(r.Timing.TTFB), f(r.Timing.Total), strconv.FormatInt(r.Bytes, 10),
			r.Expected, pass, csvSafe(r.Detail), csvSafe(r.Error)})
	}
	cw.Flush()
	return cw.Error()
}

// csvSafe stops a spreadsheet treating a cell as a formula.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@", rune(s[0])) {
		return "'" + s
	}
	return s
}

// TunnelLabel describes the SASE tunnel state when the run started.
func (r *Report) TunnelLabel() string {
	switch r.Run.Tunnel {
	case "up":
		if r.Run.TunnelPoP != "" {
			return "Up (" + r.Run.TunnelPoP + ")"
		}
		return "Up"
	case "down":
		return "Down (traffic was not protected)"
	case "unknown":
		return "Unknown"
	}
	return ""
}

// Duration formats the run's wall time.
func (r *Report) Duration() string {
	if r.Run.Ended.IsZero() {
		return "-"
	}
	return r.Run.Ended.Sub(r.Run.Started).Round(100 * time.Millisecond).String()
}

func fmtMS(v float64) string {
	switch {
	case v <= 0:
		return "-"
	case v >= 10000:
		return fmt.Sprintf("%.1f s", v/1000)
	case v >= 100:
		return fmt.Sprintf("%.0f ms", v)
	}
	return fmt.Sprintf("%.1f ms", v)
}
