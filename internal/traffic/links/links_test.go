package links

import (
	"math/rand/v2"
	"net/url"
	"testing"
)

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

func TestRegistrable(t *testing.T) {
	for host, want := range map[string]string{
		"www.news.com.au":     "news.com.au",
		"news.com.au":         "news.com.au",
		"iview.abc.net.au":    "abc.net.au",
		"WWW.Example.COM.":    "example.com",
		"a.b.c.example.co.uk": "example.co.uk",
		"127.0.0.1":           "127.0.0.1",
		"localhost":           "localhost",
		"user.github.io":      "user.github.io",
	} {
		if got := Registrable(host); got != want {
			t.Errorf("Registrable(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestEligible(t *testing.T) {
	page := mustURL("https://www.abc.net.au/news")
	for href, want := range map[string]bool{
		"https://www.abc.net.au/news/world":       true,
		"https://iview.abc.net.au/show/x":         true,  // same registrable domain
		"http://abc.net.au/":                      true,  // scheme may differ
		"https://www.abc.net.au/news":             false, // same document
		"https://www.abc.net.au/news#top":         false, // fragment only
		"https://www.sbs.com.au/news":             false, // other site
		"https://abc.net.au.evil.example/":        false, // lookalike
		"https://notabc.net.au/":                  false,
		"mailto:news@abc.net.au":                  false,
		"javascript:void(0)":                      false,
		"tel:+61123456789":                        false,
		"https://www.abc.net.au/report.PDF":       false,
		"https://www.abc.net.au/app.zip":          false,
		"https://www.abc.net.au/account/logout":   false,
		"https://www.abc.net.au/Sign-Out?x=1":     false,
		"https://user:pw@www.abc.net.au/private":  false,
		"":                                        false,
		"https://www.abc.net.au/news/2026/story1": true,
	} {
		if got := Eligible(page, href); got != want {
			t.Errorf("Eligible(%q) = %v, want %v", href, got, want)
		}
	}
	ip := mustURL("http://127.0.0.1:8080/links")
	if !Eligible(ip, "http://127.0.0.1:8080/allowed") || Eligible(ip, "http://127.0.0.2:8080/allowed") {
		t.Error("IP hosts must match exactly")
	}
}

func TestPick(t *testing.T) {
	page := mustURL("https://example.com/")
	hrefs := []string{
		"https://other.example/",    // 0 off-site
		"https://example.com/a",     // 1
		"https://example.com/a#x",   // 2 duplicate of 1
		"https://example.com/b",     // 3
		"https://example.com/c.pdf", // 4 download
		"https://example.com/",      // 5 self
	}
	rng := rand.New(rand.NewPCG(1, 2))
	counts := map[int]int{}
	for i := 0; i < 400; i++ {
		idx, ok := Pick(page, hrefs, nil, rng)
		if !ok {
			t.Fatal("no pick")
		}
		counts[idx]++
	}
	if len(counts) != 2 || counts[1] == 0 || counts[3] == 0 {
		t.Fatalf("picked indexes %v, want only 1 and 3", counts)
	}
	if counts[1] < 120 || counts[3] < 120 {
		t.Errorf("choice is not roughly uniform: %v", counts)
	}

	// Unvisited links are preferred; visited ones are a fallback.
	visited := map[string]bool{Key("https://example.com/a"): true}
	for i := 0; i < 50; i++ {
		if idx, _ := Pick(page, hrefs, visited, rng); idx != 3 {
			t.Fatalf("picked %d, want the unvisited link 3", idx)
		}
	}
	visited[Key("https://example.com/b")] = true
	if idx, ok := Pick(page, hrefs, visited, rng); !ok || (idx != 1 && idx != 3) {
		t.Errorf("fallback to visited links failed: %d %v", idx, ok)
	}
	if _, ok := Pick(page, []string{"https://other.example/", "mailto:x@example.com"}, nil, rng); ok {
		t.Error("picked from a page with no eligible links")
	}
	if _, ok := Pick(page, nil, nil, nil); ok {
		t.Error("picked from no links")
	}
}
