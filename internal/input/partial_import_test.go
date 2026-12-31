package input_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/input"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/output"
)

// An export with a file left out says less about the domain, never that more of it is sound: no
// rule may turn Secure, and a rule about a kind of object that is not there is not evaluated.
func TestImportWithAFileMissingGivesNoNewSecure(t *testing.T) {
	raw, err := os.ReadFile("../../examples/corp-local.json")
	if err != nil {
		t.Fatal(err)
	}
	var example model.ScanData
	if err := json.Unmarshal(raw, &example); err != nil {
		t.Fatal(err)
	}
	var full bytes.Buffer
	if err := output.WriteBloodHoundZipToWriter(&example, &full); err != nil {
		t.Fatal(err)
	}
	without := func(drop ...string) []byte {
		src, err := zip.NewReader(bytes.NewReader(full.Bytes()), int64(full.Len()))
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		for _, f := range src.File {
			if slices.Contains(drop, f.Name) {
				continue
			}
			in, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			out, err := w.Create(f.Name)
			if err == nil {
				_, err = io.Copy(out, in)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	run := func(drop ...string) map[string]model.Outcome {
		z := without(drop...)
		data, err := input.ImportBloodHoundZip(bytes.NewReader(z), int64(len(z)))
		if err != nil {
			t.Fatal(drop, err)
		}
		res := map[string]model.Outcome{}
		for _, r := range checks.RunAll(data) {
			res[r.TestID] = r.Outcome
		}
		return res
	}
	base := run()
	secure := func(res map[string]model.Outcome, ids ...string) {
		for _, id := range ids {
			if res[id] == model.OutcomeSecure {
				t.Errorf("%s is Secure", id)
			}
		}
	}
	for _, drop := range [][]string{{"users.json"}, {"groups.json"}, {"computers.json"}, {"gpos.json", "ous.json"},
		{"containers.json"}, {"certtemplates.json", "enterprisecas.json"}, {"users.json", "groups.json", "computers.json"}} {
		res := run(drop...)
		for id, o := range res {
			if o == model.OutcomeSecure && base[id] != model.OutcomeSecure {
				t.Errorf("without %v: %s became Secure (%s in the full import)", drop, id, base[id])
			}
		}
	}
	partial, err := input.ImportBloodHoundZip(bytes.NewReader(without("users.json")), int64(len(without("users.json"))))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(partial.Coverage.Notes, " "), "holds no users") {
		t.Errorf("no note about the missing users: %q", partial.Coverage.Notes)
	}
	// Secure in the full import too, but proven only with the objects they are about.
	secure(run("users.json"), "kad-auth-016", "kad-pam-003", "kad-pam-012", "kad-pam-057")
	secure(run("computers.json"), "kad-dir-034", "kad-pam-057")
	secure(run("groups.json"), "kad-pam-003", "kad-pam-038")
}
