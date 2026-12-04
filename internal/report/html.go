package report

import (
	_ "embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"strings"

	"stg/internal/model"
)

//go:embed report.tmpl.html
var tmplSrc string

//go:embed report.css
var cssSrc string

// HTMLOptions control the HTML export.
type HTMLOptions struct {
	Theme         string // clean (default) or retro
	ScreenshotDir string // where result screenshots are read from
	FontCSS       string // optional @font-face rules with embedded data URIs
}

type verdictInfo struct{ Label, Icon string }

var verdictMeta = map[string]verdictInfo{
	model.Allowed: {"Allowed", "✓"},
	model.Blocked: {"Blocked", "✕"},
	model.Warned:  {"Warned", "!"},
	model.Failed:  {"Failed", "?"},
}

var tmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"ms":       fmtMS,
	"verdicts": func() []string { return model.Verdicts },
	"label":    func(v string) string { return verdictMeta[v].Label },
	"icon":     func(v string) string { return verdictMeta[v].Icon },
	"pct":      func(f float64) string { return fmt.Sprintf("%.0f%%", f) },
	"join":     strings.Join,
	"bytes": func(n int64) string {
		switch {
		case n >= 1<<20:
			return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
		case n >= 1<<10:
			return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
		}
		return fmt.Sprintf("%d B", n)
	},
	"method": func(r model.Result) string {
		if r.Verdict == model.Failed {
			return r.FailReason
		}
		return r.BlockMethod
	},
	"deref": func(b *bool) bool { return b != nil && *b },
}).Parse(tmplSrc))

type shot struct {
	Result model.Result
	Src    template.URL
}

type htmlData struct {
	*Report
	Theme string
	CSS   template.CSS
	Shots []shot
}

// WriteHTML renders the report as one self-contained HTML file.
func WriteHTML(w io.Writer, rep *Report, opts HTMLOptions) error {
	theme := opts.Theme
	if theme != "retro" {
		theme = "clean"
	}
	d := htmlData{Report: rep, Theme: theme, CSS: template.CSS(opts.FontCSS + cssSrc)}
	if opts.ScreenshotDir != "" {
		for _, r := range rep.Results {
			if r.Screenshot == "" {
				continue
			}
			// Base(): never read outside the screenshot directory.
			b, err := os.ReadFile(filepath.Join(opts.ScreenshotDir, filepath.Base(r.Screenshot)))
			if err != nil {
				continue
			}
			mime := "image/png"
			if ext := strings.ToLower(filepath.Ext(r.Screenshot)); ext == ".jpg" || ext == ".jpeg" {
				mime = "image/jpeg"
			}
			d.Shots = append(d.Shots, shot{r, template.URL("data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(b))})
		}
	}
	return tmpl.Execute(w, d)
}
