package report

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"strconv"

	"stg/internal/model"
)

// Change is one site whose outcome differs between two runs.
type Change struct {
	Category     string `json:"category"`
	CategoryName string `json:"category_name"`
	URL          string `json:"url"`
	Before       string `json:"before"` // verdict in run A; "" if not tested there
	After        string `json:"after"`  // verdict in run B; "" if not tested there
	BeforeHow    string `json:"before_how,omitempty"`
	AfterHow     string `json:"after_how,omitempty"`
}

// CompareCategory is one category's tallies in both runs.
type CompareCategory struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	A       Tally   `json:"a"`
	B       Tally   `json:"b"`
	MedianA float64 `json:"median_ms_a"`
	MedianB float64 `json:"median_ms_b"`
	Changed int     `json:"changed"`
}

// Comparison sets two runs side by side. A is the baseline.
type Comparison struct {
	A          *model.Run        `json:"a"`
	B          *model.Run        `json:"b"`
	TotalsA    Tally             `json:"totals_a"`
	TotalsB    Tally             `json:"totals_b"`
	MedianA    float64           `json:"median_ms_a"`
	MedianB    float64           `json:"median_ms_b"`
	PassA      int               `json:"pass_a"`
	FailA      int               `json:"fail_a"`
	PassB      int               `json:"pass_b"`
	FailB      int               `json:"fail_b"`
	Categories []CompareCategory `json:"categories"`
	// Sites are matched by category and URL. Pages a crawl happened to
	// follow are left out, because they differ from run to run by design.
	Both    int      `json:"both"`    // sites tested in both runs
	Same    int      `json:"same"`    // ... with the same verdict
	Changes []Change `json:"changes"` // ... with a different verdict
	OnlyA   []Change `json:"only_a"`  // tested in A only
	OnlyB   []Change `json:"only_b"`  // tested in B only
}

func how(r *model.Result) string {
	if r.Verdict == model.Failed {
		return r.FailReason
	}
	return r.BlockMethod
}

// Compare builds the comparison of two reports. When a run tested the same
// site more than once (a continuous campaign), its last result counts.
func Compare(a, b *Report) *Comparison {
	c := &Comparison{A: a.Run, B: b.Run, TotalsA: a.Totals, TotalsB: b.Totals,
		MedianA: a.Latency.Median, MedianB: b.Latency.Median,
		PassA: a.Pass, FailA: a.Fail, PassB: b.Pass, FailB: b.Fail,
		// Empty, not null, in the JSON.
		Categories: []CompareCategory{}, Changes: []Change{}, OnlyA: []Change{}, OnlyB: []Change{}}

	idx := map[string]int{}
	cat := func(id, name string) *CompareCategory {
		i, ok := idx[id]
		if !ok {
			i = len(c.Categories)
			idx[id] = i
			c.Categories = append(c.Categories, CompareCategory{ID: id, Name: name})
		}
		return &c.Categories[i]
	}
	for _, x := range a.Categories {
		cc := cat(x.ID, x.Name)
		cc.A, cc.MedianA = x.Tally, x.Latency.Median
	}
	for _, x := range b.Categories {
		cc := cat(x.ID, x.Name)
		cc.B, cc.MedianB = x.Tally, x.Latency.Median
	}

	type key struct{ cat, url string }
	last := func(rep *Report) (map[key]*model.Result, []key) {
		m := map[key]*model.Result{}
		var order []key
		for i := range rep.Results {
			r := &rep.Results[i]
			if r.ParentID != 0 {
				continue
			}
			k := key{r.Category, r.URL}
			if _, seen := m[k]; !seen {
				order = append(order, k)
			}
			m[k] = r
		}
		return m, order
	}
	inA, orderA := last(a)
	inB, orderB := last(b)
	for _, k := range orderA {
		ra := inA[k]
		rb, ok := inB[k]
		if !ok {
			c.OnlyA = append(c.OnlyA, Change{Category: ra.Category, CategoryName: ra.CategoryName, URL: ra.URL, Before: ra.Verdict, BeforeHow: how(ra)})
			continue
		}
		c.Both++
		if ra.Verdict == rb.Verdict {
			c.Same++
			continue
		}
		c.Changes = append(c.Changes, Change{Category: ra.Category, CategoryName: ra.CategoryName, URL: ra.URL,
			Before: ra.Verdict, After: rb.Verdict, BeforeHow: how(ra), AfterHow: how(rb)})
		cat(ra.Category, ra.CategoryName).Changed++
	}
	for _, k := range orderB {
		if _, ok := inA[k]; !ok {
			rb := inB[k]
			c.OnlyB = append(c.OnlyB, Change{Category: rb.Category, CategoryName: rb.CategoryName, URL: rb.URL, After: rb.Verdict, AfterHow: how(rb)})
		}
	}
	return c
}

// WriteCompareJSON exports the comparison.
func WriteCompareJSON(w io.Writer, c *Comparison) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(c)
}

// WriteCompareCSV exports one row per site that changed or was tested in
// only one of the runs.
func WriteCompareCSV(w io.Writer, c *Comparison) error {
	cw := csv.NewWriter(w)
	a, b := "run_"+strconv.FormatInt(c.A.ID, 10), "run_"+strconv.FormatInt(c.B.ID, 10)
	_ = cw.Write([]string{"difference", "category", "url", a + "_verdict", a + "_how", b + "_verdict", b + "_how"})
	row := func(kind string, list []Change) {
		for _, x := range list {
			_ = cw.Write([]string{kind, x.CategoryName, csvSafe(x.URL), x.Before, x.BeforeHow, x.After, x.AfterHow})
		}
	}
	row("changed", c.Changes)
	row("only in "+a, c.OnlyA)
	row("only in "+b, c.OnlyB)
	cw.Flush()
	return cw.Error()
}
