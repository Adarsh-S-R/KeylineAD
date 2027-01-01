package ui

import (
	"math"
	"os"
	"regexp"
	"strconv"
	"testing"
)

type rgb [3]float64

func (c rgb) luminance() float64 {
	for i, v := range c {
		if v /= 255; v <= 0.04045 {
			c[i] = v / 12.92
		} else {
			c[i] = math.Pow((v+0.055)/1.055, 2.4)
		}
	}
	return 0.2126*c[0] + 0.7152*c[1] + 0.0722*c[2]
}

func contrast(a, b rgb) float64 {
	x, y := a.luminance(), b.luminance()
	return (math.Max(x, y) + 0.05) / (math.Min(x, y) + 0.05)
}

// Text needs a contrast of 4.5:1 (WCAG 2.1, 1.4.3) on every surface it stands on, in both themes.
func TestTextTokensAreReadable(t *testing.T) {
	css, err := os.ReadFile("assets/css/tokens.css")
	if err != nil {
		t.Fatal(err)
	}
	hex := regexp.MustCompile(`#[0-9a-f]{6}`)
	parse := func(s string) rgb {
		n, err := strconv.ParseUint(s[1:], 16, 32)
		if err != nil {
			t.Fatal(err)
		}
		return rgb{float64(n >> 16), float64(n >> 8 & 255), float64(n & 255)}
	}
	for _, theme := range []string{"dark", "light"} {
		block := regexp.MustCompile(`(?s)\[data-theme="` + theme + `"\] \{(.*?)\n\}`).FindSubmatch(css)
		if block == nil {
			t.Fatalf("no %s theme", theme)
		}
		token := map[string]string{}
		for _, m := range regexp.MustCompile(`--([\w-]+): ([^;]+);`).FindAllStringSubmatch(string(block[1]), -1) {
			token[m[1]] = m[2]
		}
		var surfaces []rgb
		for _, name := range []string{"bg-deep", "bg-page", "bg-card", "bg-raised", "grad-sidebar", "grad-workspace", "grad-card", "grad-hero"} {
			found := hex.FindAllString(token[name], -1)
			if len(found) == 0 {
				t.Fatalf("%s: no color in --%s", theme, name)
			}
			for _, h := range found {
				surfaces = append(surfaces, parse(h))
			}
		}
		// tint lays a half-transparent token over a surface.
		tint := func(name string, on rgb) rgb {
			var c rgb
			v := regexp.MustCompile(`[\d.]+`).FindAllString(token[name], -1)
			alpha, _ := strconv.ParseFloat(v[3], 64)
			for i := range c {
				n, _ := strconv.ParseFloat(v[i], 64)
				c[i] = alpha*n + (1-alpha)*on[i]
			}
			return c
		}
		check := func(name string, text, on rgb, where string) {
			if r := contrast(text, on); r < 4.5 {
				t.Errorf("%s: --%s on %s %.0f is %.2f:1", theme, name, where, on, r)
			}
		}
		for _, name := range []string{"text-primary", "text-secondary", "text-muted", "accent", "sev-crit", "sev-high", "sev-mod", "sev-low", "tier0-text"} {
			text := parse(token[name])
			for _, s := range surfaces {
				check(name, text, s, "a surface")
				if token[name+"-bg"] != "" {
					check(name, text, tint(name+"-bg", s), "its own tint over a surface")
				}
				// Muted text is never put on the blue tint: design.css makes it secondary there.
				if name == "text-primary" || name == "text-secondary" || name == "accent" {
					check(name, text, tint("accent-soft", s), "the blue tint over a surface")
				}
			}
		}
		for _, h := range hex.FindAllString(token["grad-primary"]+token["btn-primary-bg"], -1) {
			check("btn-primary-fg", parse(token["btn-primary-fg"]), parse(h), "a primary button")
		}
	}
}
