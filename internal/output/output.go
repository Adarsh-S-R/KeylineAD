package output

import (
	"encoding/json"
	"os"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/term"
)

// CreatePrivate creates or truncates path so that only its owner can read it: every export
// describes how to attack the domain. A file that already exists keeps its permissions.
func CreatePrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
}

// WriteJSON serialises the scan result to path as JSON.
func WriteJSON(sr *model.ScanResult, path string) error {
	f, err := CreatePrivate(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(sr); err != nil {
		return err
	}
	term.Printf("[+] JSON written to %s\n", path)
	return nil
}

// WriteHTML renders a self-contained HTML report to path. g is the scan's graph (nil rebuilds
// it from data).
func WriteHTML(sr *model.ScanResult, data *model.ScanData, g *graph.Graph, path string) error {
	f, err := CreatePrivate(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := WriteHTMLToWriter(sr, data, g, f); err != nil {
		return err
	}
	term.Printf("[+] Report written to %s\n", path)
	return nil
}

// WritePDF renders the HTML report to PDF via headless Chrome and saves it to path.
func WritePDF(sr *model.ScanResult, data *model.ScanData, g *graph.Graph, path string) error {
	f, err := CreatePrivate(path)
	if err != nil {
		return err
	}
	if err := WritePDFToWriter(sr, data, g, f); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	term.Printf("[+] PDF report written to %s\n", path)
	return nil
}

// ReRenderHTML reads a JSON scan and renders HTML.
func ReRenderHTML(jsonPath, htmlPath string) error {
	b, err := os.ReadFile(jsonPath)
	if err != nil {
		return err
	}
	var sr model.ScanResult
	if err := json.Unmarshal(b, &sr); err != nil {
		return err
	}
	return WriteHTML(&sr, sr.ScanData, nil, htmlPath)
}
