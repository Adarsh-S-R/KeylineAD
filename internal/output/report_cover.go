package output

import (
	"fmt"
	"html/template"
	"math"
	"strings"
)

// buildAttackGraphMotifSVG builds a pure-vector upper cover banner for the PDF cover page:
// a sweeping dot-matrix arc, outlined hexagons, and an ascending attack-graph keyline toward
// a Tier-0 amber node. Using flat hex fills/strokes without SVG gradients or opacity masks keeps
// PDF exports 100% vector with zero raster bitmaps or scroll lag.
func buildAttackGraphMotifSVG() template.HTML {
	type node struct {
		x, y, r float64
		col     string
		ring    string
	}
	// Ascending constellation confined to the upper cover band (viewBox 1000x430).
	nodes := []node{
		{90, 290, 4.5, "#93c5fd", ""},
		{175, 235, 5.5, "#60a5fa", ""},
		{210, 325, 4.0, "#bfdbfe", ""},
		{285, 265, 7.5, "#0684c4", "#e0f2fe"},
		{265, 165, 4.5, "#93c5fd", ""},
		{385, 225, 8.0, "#1d4ed8", "#dbeafe"},
		{445, 130, 5.0, "#60a5fa", ""},
		{515, 195, 6.5, "#0684c4", ""},
		{560, 95, 5.0, "#93c5fd", ""},
		{620, 165, 7.5, "#1d4ed8", "#dbeafe"},
		{685, 82, 5.5, "#60a5fa", ""},
		{755, 138, 8.5, "#0684c4", "#e0f2fe"},
		{845, 92, 10.5, "#d97706", "#fef3c7"}, // Tier-0 focal crown node
		{525, 305, 4.5, "#bfdbfe", ""},
		{630, 275, 5.5, "#93c5fd", ""},
		{740, 240, 5.0, "#60a5fa", ""},
		{915, 155, 5.0, "#93c5fd", ""},
	}
	edges := [][2]int{
		{0, 1}, {1, 2}, {1, 3}, {2, 3}, {3, 4}, {3, 5}, {4, 5}, {5, 6}, {5, 7},
		{5, 13}, {6, 7}, {7, 8}, {7, 9}, {8, 9}, {9, 10}, {9, 11}, {10, 11},
		{13, 14}, {14, 7}, {14, 15}, {15, 11}, {11, 16},
	}
	// Highlighted escalation spine from standard perimeter node to Tier-0 amber target.
	keylineEdges := [][2]int{
		{3, 5}, {5, 7}, {7, 9}, {9, 11}, {11, 12},
	}
	hexes := []struct {
		cx, cy, r, rot float64
		col            string
	}{
		{140, 120, 68, 0, "#e2e8f0"},
		{460, 290, 58, 15, "#e2e8f0"},
		{690, 185, 84, 8, "#dbeafe"},
		{845, 92, 108, 0, "#fde68a"},
		{930, 270, 64, 22, "#e2e8f0"},
	}

	hexPoints := func(cx, cy, r, rotDeg float64) string {
		var pts strings.Builder
		for i := 0; i < 6; i++ {
			ang := (math.Pi/180)*rotDeg + float64(i)*math.Pi/3
			x := cx + r*math.Cos(ang)
			y := cy + r*math.Sin(ang)
			if i > 0 {
				pts.WriteByte(' ')
			}
			fmt.Fprintf(&pts, "%.1f,%.1f", x, y)
		}
		return pts.String()
	}

	var b strings.Builder
	b.Grow(12000)
	b.WriteString(`<svg class="kad-graph-motif-svg" width="100%" height="100%" viewBox="0 0 1000 430" preserveAspectRatio="xMidYMin slice" aria-hidden="true">`)

	// Sweeping architectural arcs echoing concentric signal curves without blur/gradients.
	b.WriteString(`<path d="M -40 40 C 240 245, 580 355, 1040 165" fill="none" stroke="#dbeafe" stroke-width="26"/>`)
	b.WriteString(`<path d="M 40 -20 C 310 185, 620 275, 1040 115" fill="none" stroke="#eff6ff" stroke-width="18"/>`)
	b.WriteString(`<path d="M -40 120 C 260 320, 600 405, 1040 230" fill="none" stroke="#f1f5f9" stroke-width="12"/>`)

	// Sparse vector dot-matrix wave confined strictly along the upper arc band (< 120 primitives).
	for row := 0; row < 10; row++ {
		y := 24.0 + float64(row)*34.0
		for col := 0; col < 26; col++ {
			x := 22.0 + float64(col)*38.0
			curveY := 55.0 + 185.0*math.Sin(float64(col)*0.088) + 40.0*math.Cos(float64(col)*0.176)
			dist := math.Abs(y - curveY)
			if dist > 86 {
				continue
			}
			r := 1.25
			colHex := "#e2e8f0"
			if dist < 34 {
				r = 1.9
				colHex = "#bfdbfe"
			} else if dist < 60 {
				r = 1.5
				colHex = "#dbeafe"
			}
			if (row*7+col*13)%3 == 0 {
				continue
			}
			fmt.Fprintf(&b, `<circle cx="%.1f" cy="%.1f" r="%.2f" fill="%s"/>`, x, y, r, colHex)
		}
	}

	// Crisp geometric hex lattice.
	for _, h := range hexes {
		fmt.Fprintf(&b, `<polygon points="%s" fill="none" stroke="%s" stroke-width="1.4"/>`,
			hexPoints(h.cx, h.cy, h.r, h.rot), h.col)
	}

	// Perimeter graph edges.
	for _, e := range edges {
		a, c := nodes[e[0]], nodes[e[1]]
		fmt.Fprintf(&b, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#93c5fd" stroke-width="1.5"/>`,
			a.x, a.y, c.x, c.y)
	}

	// Primary Keyline escalation spine.
	for _, e := range keylineEdges {
		a, c := nodes[e[0]], nodes[e[1]]
		col := "#0684c4"
		if c.col == "#d97706" {
			col = "#d97706"
		}
		fmt.Fprintf(&b, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="2.4"/>`,
			a.x, a.y, c.x, c.y, col)
	}

	// Crisp nodes on top.
	for _, n := range nodes {
		if n.ring != "" {
			fmt.Fprintf(&b, `<circle cx="%.1f" cy="%.1f" r="%.1f" fill="%s"/>`, n.x, n.y, n.r+4.5, n.ring)
		}
		fmt.Fprintf(&b, `<circle cx="%.1f" cy="%.1f" r="%.1f" fill="%s"/>`, n.x, n.y, n.r, n.col)
	}

	b.WriteString(`</svg>`)
	return template.HTML(b.String()) //nolint:gosec // deterministic vector SVG from static coordinates and hex colors
}
