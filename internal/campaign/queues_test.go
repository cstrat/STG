package campaign

import (
	"fmt"
	"testing"

	"stg/internal/catalog"
)

// A category per tab: each tab works through its own category, and a tab
// with nothing left to claim helps with the biggest remaining one.
func TestCatQueues(t *testing.T) {
	mk := func(id string, n int) []job {
		c := &catalog.Category{ID: id}
		out := make([]job, n)
		for i := range out {
			out[i] = job{cat: c, url: fmt.Sprintf("%s-%d", id, i)}
		}
		return out
	}
	q := newCatQueues(append(append(mk("a", 3), mk("b", 4)...), mk("c", 1)...))
	if len(q.queues) != 3 {
		t.Fatalf("queues = %d, want 3", len(q.queues))
	}
	t1, t2 := -1, -1
	take := func(cur *int) string {
		j, ok := q.next(cur)
		if !ok {
			return ""
		}
		return j.url
	}
	// Two tabs start on different categories and stay on them.
	got := []string{take(&t1), take(&t2), take(&t1), take(&t2), take(&t1)}
	want := []string{"a-0", "b-0", "a-1", "b-1", "a-2"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	// Tab 1 finished "a": it claims the unclaimed "c", then helps with "b".
	got = []string{take(&t1), take(&t1), take(&t2), take(&t1), take(&t2)}
	want = []string{"c-0", "b-2", "b-3", "", ""}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
