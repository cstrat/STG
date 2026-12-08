// Command shot is a development helper: it screenshots UI pages with the
// installed browser. Usage: shot <out-dir> <width> <name=url[@theme]>...
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"

	"stg/internal/config"
	"stg/internal/traffic/browser"
)

func main() {
	out := os.Args[1]
	width, _ := strconv.Atoi(os.Args[2])
	bin, err := browser.Detect("")
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	profile := browser.ProfileDir(bin, filepath.Join(config.CacheDir(), "profile")) + "-shot"
	u := launcher.New().Bin(bin).Headless(true).Leakless(false).UserDataDir(profile).MustLaunch()
	b := rod.New().ControlURL(u).MustConnect()
	defer b.MustClose()
	for _, arg := range os.Args[3:] {
		name, url, _ := strings.Cut(arg, "=")
		theme := ""
		if i := strings.LastIndex(url, "@"); i > 0 {
			url, theme = url[:i], url[i+1:]
		}
		p := b.MustPage("")
		p.MustSetViewport(width, 900, 1, false)
		p.MustNavigate(url)
		time.Sleep(1500 * time.Millisecond)
		if theme != "" {
			p.MustEval(`t => { document.documentElement.dataset.theme = t }`, theme)
			time.Sleep(400 * time.Millisecond)
		}
		// SHOT_JS runs in the page first, e.g. to open a dialog.
		if js := os.Getenv("SHOT_JS"); js != "" {
			p.MustEval(js)
			time.Sleep(1200 * time.Millisecond)
		}
		data, err := p.Screenshot(true, &proto.PageCaptureScreenshot{Format: proto.PageCaptureScreenshotFormatPng})
		if err != nil {
			fmt.Println(name, err)
			continue
		}
		os.WriteFile(filepath.Join(out, name+".png"), data, 0o644)
		fmt.Println("wrote", name)
		p.MustClose()
	}
}
