package output

import (
	_ "embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"unicode/utf8"
)

// The PDF cover: a blue-to-amber gradient with a mosaic edge, and a route climbing from a user to
// a group to a server. The gradient is a picture; the route, tiles and text are drawn on top in
// report_pdf.tmpl so they stay sharp. The route is artwork, not a route from the scan.
var (
	//go:embed cover/art.jpg
	coverArtJPG []byte
	//go:embed cover/icon.svg
	coverIconSVG []byte
	//go:embed cover/wordmark.png
	coverWordmarkPNG []byte
)

type reportCover struct {
	Art, Icon, Wordmark template.URL
	TitleSize           template.CSS // the domain's font size, so long names stay on the page
}

func newReportCover(domain string) reportCover {
	uri := func(mime string, b []byte) template.URL {
		return template.URL("data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(b)) //nolint:gosec // embedded files only
	}
	return reportCover{
		Art:       uri("image/jpeg", coverArtJPG),
		Icon:      uri("image/svg+xml", coverIconSVG),
		Wordmark:  uri("image/png", coverWordmarkPNG),
		TitleSize: template.CSS(fmt.Sprintf("%.1fpt", coverTitleSize(domain))),
	}
}

// coverTitleSize fits the domain name to the 503pt between the cover margins. Below 26pt the name
// wraps instead of shrinking further.
func coverTitleSize(domain string) float64 {
	n := utf8.RuneCountInString(domain)
	if n == 0 {
		n = 1
	}
	return max(26, min(61, 503/(0.62*float64(n))))
}
