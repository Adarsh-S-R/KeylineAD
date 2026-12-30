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
	body := io.LimitReader(spaces{}, maxImportUpload+1)
	req := httptest.NewRequest("POST", "http://127.0.0.1:8080/api/v1/import/bloodhound", body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "too large") {
		t.Fatalf("upload of %d bytes: %d %s", maxImportUpload+1, rec.Code, rec.Body)
	}
	if maxImportUpload > 128<<20 {
		t.Fatalf("upload limit %d MiB, want at most 128 MiB", maxImportUpload>>20)
	}
}
