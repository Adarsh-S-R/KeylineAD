package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/term"
)

// WriteJSON serialises the scan result to path as JSON.
func WriteJSON(sr *model.ScanResult, path string) error {
	if err := WriteFile(path, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(sr)
	}); err != nil {
		return err
	}
	term.Printf("[+] JSON written to %s\n", path)
	return nil
}

// WriteHTML renders a self-contained HTML report to path. g is the scan's graph (nil rebuilds
// it from data).
func WriteHTML(sr *model.ScanResult, data *model.ScanData, g *graph.Graph, path string) error {
	if err := WriteFile(path, func(w io.Writer) error { return WriteHTMLToWriter(sr, data, g, w) }); err != nil {
		return err
	}
	term.Printf("[+] Report written to %s\n", path)
	return nil
}

// printPDF is WritePDFToWriter, a variable so tests need no browser.
var printPDF = WritePDFToWriter

// WritePDF renders the HTML report to PDF via headless Chrome and saves it to path.
func WritePDF(sr *model.ScanResult, data *model.ScanData, g *graph.Graph, path string) error {
	if err := WriteFile(path, func(w io.Writer) error { return printPDF(sr, data, g, w) }); err != nil {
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
		return fmt.Errorf("%s is not a saved kad scan: %w", jsonPath, err)
	}
	if len(sr.Checks) == 0 {
		return fmt.Errorf("%s is not a saved kad scan: it holds no checks. kad report reads what -f json wrote; use kad analyze for raw ScanData and kad import for BloodHound data", jsonPath)
	}
	return WriteHTML(&sr, sr.ScanData, nil, htmlPath)
}
