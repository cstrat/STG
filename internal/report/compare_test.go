package report

import (
	"bytes"
	"strings"
	"testing"

	"stg/internal/model"
)

func res(id, parent int64, cat, url, verdict string) model.Result {
	return model.Result{ID: id, ParentID: parent, Category: cat, CategoryName: strings.ToUpper(cat), URL: url, Verdict: verdict, BlockMethod: map[string]string{"blocked": "webfilter"}[verdict]}
}

func TestGroupHops(t *testing.T) {
	// Two tabs crawling at once: hops arrive interleaved.
	in := []model.Result{
		res(1, 0, "a", "a.test", "allowed"),
		res(2, 0, "b", "b.test", "allowed"),
		res(3, 1, "a", "a.test/1", "allowed"),
		res(4, 2, "b", "b.test/1", "allowed"),
		res(5, 3, "a", "a.test/2", "allowed"),
		res(6, 0, "a", "c.test", "blocked"),
	}
	var got []string
	for _, r := range GroupHops(in) {
		got = append(got, r.URL)
	}
	want := "a.test a.test/1 a.test/2 b.test b.test/1 c.test"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %v, want %s", got, want)
	}
}

func TestCompare(t *testing.T) {
	a := Build(&model.Run{ID: 1}, []model.Result{
		res(1, 0, "news", "n1", "allowed"),
		res(2, 0, "news", "n2", "allowed"),
		res(3, 0, "risk", "r1", "allowed"),
		res(4, 3, "risk", "r1/hop", "allowed"),
		res(5, 0, "risk", "gone", "allowed"),
	}, nil)
	b := Build(&model.Run{ID: 2}, []model.Result{
		res(1, 0, "news", "n1", "allowed"),
		res(2, 0, "news", "n2", "warned"),
		res(3, 0, "risk", "r1", "allowed"),
		res(4, 0, "risk", "r1", "blocked"), // second pass: the last result counts
		res(5, 0, "ai", "new", "blocked"),
	}, nil)
	c := Compare(a, b)
	if c.Both != 3 || c.Same != 1 || len(c.Changes) != 2 || len(c.OnlyA) != 1 || len(c.OnlyB) != 1 {
		t.Fatalf("both=%d same=%d changes=%d onlyA=%d onlyB=%d", c.Both, c.Same, len(c.Changes), len(c.OnlyA), len(c.OnlyB))
	}
	if ch := c.Changes[1]; ch.URL != "r1" || ch.Before != "allowed" || ch.After != "blocked" || ch.AfterHow != "webfilter" {
		t.Fatalf("change = %+v", ch)
	}
	if len(c.Categories) != 3 || c.Categories[1].ID != "risk" || c.Categories[1].Changed != 1 || c.Categories[2].A.Total != 0 {
		t.Fatalf("categories = %+v", c.Categories)
	}
	var buf bytes.Buffer
	if err := WriteCompareCSV(&buf, c); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(buf.String(), "\n"); n != 5 {
		t.Fatalf("csv rows = %d\n%s", n, buf.String())
	}
}
