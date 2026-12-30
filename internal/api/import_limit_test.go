package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/store"
)

// spaces is an endless reader of blanks, so a test can send a big body without holding it.
type spaces struct{}

func (spaces) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}

// UI and API uploads of BloodHound data are capped well below the old 256 MB: a real
// 100,000-user SharpHound zip is a few tens of MB, and every MB accepted can cost much more
// memory once decoded.
func TestImportUploadLimit(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	h := NewServer(st).Handler()
	form := "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"bh.zip\"\r\n\r\n"
	for contentType, body := range map[string]io.Reader{
		"application/json":                io.LimitReader(spaces{}, maxImportUpload+1),
		"multipart/form-data; boundary=b": io.MultiReader(strings.NewReader(form), io.LimitReader(spaces{}, maxImportUpload)),
	} {
		req := httptest.NewRequest("POST", "http://127.0.0.1:8080/api/v1/import/bloodhound", body)
		req.Header.Set("Content-Type", contentType)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s upload over the limit: %d %s", contentType, rec.Code, rec.Body)
		}
		// The message says the limit and the way around it.
		for _, want := range []string{"too large", "128 MB", "kad import"} {
			if !strings.Contains(rec.Body.String(), want) {
				t.Errorf("%s upload over the limit: %s, want %q in it", contentType, rec.Body, want)
			}
		}
	}
	if maxImportUpload > 128<<20 {
		t.Fatalf("upload limit %d MiB, want at most 128 MiB", maxImportUpload>>20)
	}
}
