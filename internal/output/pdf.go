package output

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// WritePDFToWriter renders the same report as WriteHTMLToWriter, then drives a headless Chrome
// (or Chromium) instance to print it to PDF using the template's own @page / @media print rules
// (the dedicated A4 cover page, unclipped tables, etc.), and streams the PDF bytes to w.
// Requires a Chrome, Chromium, or (on Windows) Microsoft Edge binary discoverable on PATH or at a
// well-known install location; returns an error naming the requirement if none can be found or
// launched.
func WritePDFToWriter(sr *model.ScanResult, data *model.ScanData, g *graph.Graph, w io.Writer) error {
	var htmlBuf bytes.Buffer
	if err := WriteHTMLToWriter(sr, data, g, &htmlBuf); err != nil {
		return fmt.Errorf("render html: %w", err)
	}

	tmp, err := os.CreateTemp("", "kad-report-*.html")
	if err != nil {
		return fmt.Errorf("create temp html: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(htmlBuf.Bytes()); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp html: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp html: %w", err)
	}

	allocCtx, cancelAlloc := chromedp.NewExecAllocator(context.Background(), chromedp.DefaultExecAllocatorOptions[:]...)
	defer cancelAlloc()
	ctx, cancelCtx := chromedp.NewContext(allocCtx)
	defer cancelCtx()
	ctx, cancelTimeout := context.WithTimeout(ctx, 30*time.Second)
	defer cancelTimeout()

	if err := chromedp.Do(ctx,
		chromedp.Navigate("file://"+tmp.Name()),
		chromedp.WaitReady("body"),
	); err != nil {
		return fmt.Errorf("render pdf (requires a Chrome/Chromium install on PATH): %w", err)
	}

	yes, zero := true, 0.0
	res, err := chromedp.Call(ctx, page.PrintToPDF, page.PrintToPDFParams{
		PrintBackground:   &yes,
		PreferCSSPageSize: &yes,
		// Keep CDP's overlay header/footer disabled so CSS @page margin boxes (@top-left,
		// @bottom-right) render headers/footers cleanly on pages 2..N while @page :first
		// stays full-bleed on the cover page. Zero CDP margins so @page rules govern all pages.
		MarginTop:    &zero,
		MarginBottom: &zero,
		MarginLeft:   &zero,
		MarginRight:  &zero,
		PaperWidth:   8.27,
		PaperHeight:  11.69,
	})
	if err != nil {
		return fmt.Errorf("render pdf (requires a Chrome/Chromium install on PATH): %w", err)
	}

	_, err = w.Write(res.Data)
	return err
}
