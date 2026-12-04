package verdict

import (
	"fmt"
	"strings"

	"golang.org/x/net/html"
)

// A deliberately small CSS selector subset, enough to describe block-page
// controls and usable against both static HTML (hit mode, TLS probe) and a
// DOM snapshot from the browser:
//
//	tag  #id  .class  [attr]  [attr=value]  "a b" (descendant)  "a, b" (list)

type attrSel struct {
	name, value string
	hasValue    bool
}

type compound struct {
	tag     string
	id      string
	classes []string
	attrs   []attrSel
}

type selectorList [][]compound // alternatives; each is a descendant chain

func parseSelector(s string) (selectorList, error) {
	var out selectorList
	for _, alt := range splitTop(s, ',') {
		alt = strings.TrimSpace(alt)
		if alt == "" {
			return nil, fmt.Errorf("empty selector in %q", s)
		}
		var chain []compound
		for _, part := range strings.Fields(alt) {
			c, err := parseCompound(part)
			if err != nil {
				return nil, fmt.Errorf("selector %q: %w", s, err)
			}
			chain = append(chain, c)
		}
		out = append(out, chain)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("selector is required")
	}
	return out, nil
}

// splitTop splits on sep outside [...] brackets.
func splitTop(s string, sep byte) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '[':
			depth++
		case ']':
			if depth > 0 {
				depth--
			}
		case sep:
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

func isIdent(b byte) bool {
	return b == '-' || b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func parseCompound(s string) (compound, error) {
	var c compound
	i := 0
	ident := func() string {
		st := i
		for i < len(s) && isIdent(s[i]) {
			i++
		}
		return s[st:i]
	}
	if i < len(s) && s[i] == '*' {
		i++
	} else {
		c.tag = strings.ToLower(ident())
	}
	for i < len(s) {
		switch s[i] {
		case '#':
			i++
			if c.id = ident(); c.id == "" {
				return c, fmt.Errorf("empty id in %q", s)
			}
		case '.':
			i++
			cl := ident()
			if cl == "" {
				return c, fmt.Errorf("empty class in %q", s)
			}
			c.classes = append(c.classes, cl)
		case '[':
			end := strings.IndexByte(s[i:], ']')
			if end < 0 {
				return c, fmt.Errorf("unclosed [ in %q", s)
			}
			body := s[i+1 : i+end]
			i += end + 1
			var a attrSel
			if eq := strings.IndexByte(body, '='); eq >= 0 {
				a.name = strings.ToLower(strings.TrimSpace(body[:eq]))
				a.value = strings.Trim(strings.TrimSpace(body[eq+1:]), `"'`)
				a.hasValue = true
			} else {
				a.name = strings.ToLower(strings.TrimSpace(body))
			}
			if a.name == "" {
				return c, fmt.Errorf("empty attribute in %q", s)
			}
			c.attrs = append(c.attrs, a)
		default:
			return c, fmt.Errorf("unsupported selector syntax at %q", s[i:])
		}
	}
	return c, nil
}

func attr(n *html.Node, name string) (string, bool) {
	for _, a := range n.Attr {
		if a.Key == name {
			return a.Val, true
		}
	}
	return "", false
}

func (c compound) matches(n *html.Node) bool {
	if n.Type != html.ElementNode {
		return false
	}
	if c.tag != "" && n.Data != c.tag {
		return false
	}
	if c.id != "" {
		if v, _ := attr(n, "id"); v != c.id {
			return false
		}
	}
	if len(c.classes) > 0 {
		v, _ := attr(n, "class")
		have := strings.Fields(v)
		for _, want := range c.classes {
			found := false
			for _, h := range have {
				if h == want {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}
	for _, a := range c.attrs {
		v, ok := attr(n, a.name)
		if !ok || (a.hasValue && v != a.value) {
			return false
		}
	}
	return true
}

func chainMatches(chain []compound, n *html.Node) bool {
	if !chain[len(chain)-1].matches(n) {
		return false
	}
	i := len(chain) - 2
	for p := n.Parent; p != nil && i >= 0; p = p.Parent {
		if chain[i].matches(p) {
			i--
		}
	}
	return i < 0
}

func (l selectorList) matches(n *html.Node) bool {
	for _, chain := range l {
		if chainMatches(chain, n) {
			return true
		}
	}
	return false
}

// nodeText returns the visible-ish text of a node: its text content, or for
// inputs their value attribute. Script and style content is skipped.
func nodeText(n *html.Node) string {
	if n.Type == html.ElementNode && n.Data == "input" {
		v, _ := attr(n, "value")
		return strings.TrimSpace(v)
	}
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if x.Type == html.TextNode {
			b.WriteString(x.Data)
			return
		}
		if x.Type == html.ElementNode && (x.Data == "script" || x.Data == "style") {
			return
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return strings.Join(strings.Fields(b.String()), " ")
}

// findElement returns the first element matching the condition, or nil.
func findElement(doc *html.Node, e *ElementCond) *html.Node {
	if doc == nil || e == nil {
		return nil
	}
	want := strings.ToLower(e.Text)
	var found *html.Node
	var walk func(*html.Node) bool
	walk = func(n *html.Node) bool {
		if e.sel.matches(n) {
			if want == "" || strings.Contains(strings.ToLower(nodeText(n)), want) {
				found = n
				return true
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			if walk(c) {
				return true
			}
		}
		return false
	}
	walk(doc)
	return found
}

// tableValue finds a td/th whose text equals label and returns the text of
// the next cell in the same row.
func tableValue(doc *html.Node, label string) (string, bool) {
	if doc == nil {
		return "", false
	}
	var val string
	var ok bool
	var walk func(*html.Node) bool
	walk = func(n *html.Node) bool {
		if n.Type == html.ElementNode && (n.Data == "td" || n.Data == "th") &&
			strings.EqualFold(strings.TrimSuffix(nodeText(n), ":"), label) {
			for s := n.NextSibling; s != nil; s = s.NextSibling {
				if s.Type == html.ElementNode && (s.Data == "td" || s.Data == "th") {
					val, ok = nodeText(s), true
					return true
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			if walk(c) {
				return true
			}
		}
		return false
	}
	walk(doc)
	return val, ok
}

func docTitle(doc *html.Node) string {
	if doc == nil {
		return ""
	}
	var t string
	var walk func(*html.Node) bool
	walk = func(n *html.Node) bool {
		if n.Type == html.ElementNode && n.Data == "title" {
			t = nodeText(n)
			return true
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			if walk(c) {
				return true
			}
		}
		return false
	}
	walk(doc)
	return t
}
