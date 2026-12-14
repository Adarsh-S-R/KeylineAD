package ui

import (
	"bytes"
	"embed"
	"io/fs"
	"text/template"
)

// Assets holds the embedded KeylineAD offline web UI, CSS/JS modules, and HTML partials.
//
//go:embed all:assets
var Assets embed.FS

// RenderIndex compiles assets/index.html with all assets/partials/*.html sections.
func RenderIndex() ([]byte, error) {
	sub, err := fs.Sub(Assets, "assets")
	if err != nil {
		return nil, err
	}
	tmpl, err := template.ParseFS(sub, "index.html", "partials/*.html")
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "index.html", nil); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
