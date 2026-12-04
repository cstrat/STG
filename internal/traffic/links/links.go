// Package links chooses which link a crawl follows next.
package links

import (
	"math/rand/v2"
	"net"
	"net/url"
	"path"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Registrable returns the registrable domain (eTLD+1) of host, e.g.
// "news.com.au" for "www.news.com.au". IP addresses and single-label hosts
// are returned unchanged.
func Registrable(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return host
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host
	}
	return d
}

// SameSite reports whether two URLs share a registrable domain.
func SameSite(a, b *url.URL) bool {
	return Registrable(a.Hostname()) == Registrable(b.Hostname())
}

// Extensions that are downloads or media rather than pages.
var skipExt = map[string]bool{
	".pdf": true, ".zip": true, ".gz": true, ".tar": true, ".7z": true, ".rar": true, ".exe": true, ".msi": true,
	".dmg": true, ".pkg": true, ".deb": true, ".rpm": true, ".apk": true, ".iso": true, ".jpg": true, ".jpeg": true,
	".png": true, ".gif": true, ".webp": true, ".svg": true, ".ico": true, ".mp3": true, ".mp4": true, ".m4a": true,
	".mov": true, ".avi": true, ".webm": true, ".wav": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true,
	".ppt": true, ".pptx": true, ".csv": true, ".xml": true, ".rss": true, ".ics": true, ".json": true,
}

// Path fragments a crawl should not click: they end sessions or change state.
var skipWords = []string{"logout", "log-out", "signout", "sign-out", "logoff", "delete", "unsubscribe"}

func key(u *url.URL) string {
	c := *u
	c.Fragment = ""
	c.Host = strings.ToLower(c.Host)
	if c.Path == "" {
		c.Path = "/"
	}
	return c.String()
}

// Eligible reports whether href is a link a crawl of page may follow:
// http(s), same registrable domain, a different document, not a download,
// and not a session-ending action.
func Eligible(page *url.URL, href string) bool {
	u, err := url.Parse(strings.TrimSpace(href))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return false
	}
	if u.User != nil || !SameSite(page, u) || key(u) == key(page) {
		return false
	}
	if skipExt[strings.ToLower(path.Ext(u.Path))] {
		return false
	}
	lp := strings.ToLower(u.Path)
	for _, w := range skipWords {
		if strings.Contains(lp, w) {
			return false
		}
	}
	return true
}

// Pick chooses a random eligible link and returns its index in hrefs.
// Links not yet in visited are preferred; ok is false if nothing is eligible.
func Pick(page *url.URL, hrefs []string, visited map[string]bool, rng *rand.Rand) (int, bool) {
	var fresh, seen []int
	dedupe := map[string]bool{}
	for i, h := range hrefs {
		if !Eligible(page, h) {
			continue
		}
		u, _ := url.Parse(strings.TrimSpace(h))
		k := key(u)
		if dedupe[k] {
			continue // the same target many times (nav + footer) counts once
		}
		dedupe[k] = true
		if visited[k] {
			seen = append(seen, i)
		} else {
			fresh = append(fresh, i)
		}
	}
	pool := fresh
	if len(pool) == 0 {
		pool = seen
	}
	if len(pool) == 0 {
		return 0, false
	}
	n := len(pool)
	if rng != nil {
		return pool[rng.IntN(n)], true
	}
	return pool[rand.IntN(n)], true
}

// Key normalises a URL for the visited set; "" if it does not parse.
func Key(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return key(u)
}
