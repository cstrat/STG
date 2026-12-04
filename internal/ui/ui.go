// Package ui embeds the web UI: plain HTML, CSS and JavaScript plus fonts.
// Nothing in it is fetched from the network at runtime.
package ui

import (
	"embed"
	"encoding/base64"
	"io/fs"
)

//go:embed static
var files embed.FS

// Static is the UI's file tree (index.html at the root).
func Static() fs.FS {
	sub, err := fs.Sub(files, "static")
	if err != nil {
		panic(err)
	}
	return sub
}

// FontFaceCSS returns an @font-face rule with the theme's font inlined as a
// data URI, for self-contained report exports.
func FontFaceCSS(theme string) string {
	name, file, weight := "Inter", "static/fonts/Inter-latin-var.woff2", "100 900"
	if theme == "retro" {
		name, file, weight = "VT323", "static/fonts/VT323-latin.woff2", "400"
	}
	b, err := files.ReadFile(file)
	if err != nil {
		return ""
	}
	return "@font-face{font-family:\"" + name + "\";font-style:normal;font-weight:" + weight +
		";font-display:swap;src:url(data:font/woff2;base64," + base64.StdEncoding.EncodeToString(b) + ") format(\"woff2\")}\n"
}
