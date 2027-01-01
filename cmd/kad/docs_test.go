package main

import (
	"html"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// The Docs page is written by hand, so a new command or flag is easy to leave out of it.
func TestDocsPageListsEveryCommandAndFlag(t *testing.T) {
	page, err := os.ReadFile("../../internal/ui/assets/partials/docs.html")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(page), `id="doc-cli"`)
	if !ok {
		t.Fatal("docs.html has no doc-cli section")
	}
	section, _, _ = strings.Cut(section, "</article>")

	rowRe := regexp.MustCompile(`(?s)<tr>\s*<td[^>]*>(.*?)</td>\s*<td[^>]*>(.*?)</td>`)
	rows := map[string]string{}
	for _, m := range rowRe.FindAllStringSubmatch(section, -1) {
		name, _, _ := strings.Cut(html.UnescapeString(m[1]), " <")
		rows[name] = html.UnescapeString(m[2])
	}

	hasFlag := func(cell, flag string) bool {
		return regexp.MustCompile(`--` + regexp.QuoteMeta(flag) + `($|[^a-z-])`).MatchString(cell)
	}

	root := rootCmd()
	root.PersistentFlags().VisitAll(func(f *pflag.Flag) {
		if !hasFlag(rows["Every command"], f.Name) {
			t.Errorf("Docs page: --%s is missing from the \"Every command\" row", f.Name)
		}
	})

	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		for _, sub := range c.Commands() {
			walk(sub)
		}
		if !c.Runnable() || c == root || c.HasSubCommands() || c.Name() == "help" || c.Parent().Name() == "completion" {
			return
		}
		cell, ok := rows[c.CommandPath()]
		if !ok {
			t.Errorf("Docs page: %q has no row in the CLI reference", c.CommandPath())
			return
		}
		c.LocalFlags().VisitAll(func(f *pflag.Flag) {
			if f.Name != "help" && !hasFlag(cell, f.Name) {
				t.Errorf("Docs page: --%s is missing from the %q row", f.Name, c.CommandPath())
			}
		})
	}
	walk(root)
}
