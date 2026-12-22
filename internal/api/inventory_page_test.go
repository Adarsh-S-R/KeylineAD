package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/store"
)

func TestInventoryPaging(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "inv.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	d := &model.ScanData{Domain: &model.DomainInfo{FQDN: "corp.local"}}
	for i := 0; i < 250; i++ {
		a := model.Account{SAMAccountName: fmt.Sprintf("user%03d", i), SID: fmt.Sprintf("S-1-5-21-1-2-3-%d", 1000+i), IsEnabled: i%2 == 0, AdminCount: i % 7}
		if i%50 == 0 {
			a.SAMAccountName = fmt.Sprintf("svc-sql%03d", i)
			a.SPNs = []string{fmt.Sprintf("MSSQLSvc/sql%d.corp.local", i)}
		}
		d.Accounts = append(d.Accounts, a)
	}
	d.Accounts[3].MemberOf = []string{"CN=needle-in-memberof,DC=corp,DC=local"}
	sr := &model.ScanResult{ScanID: "INV", Domain: "corp.local", ScannedAt: time.Now().UTC(), ScanData: d}
	if err := st.SaveScan(sr, &graph.Graph{}, "", ""); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(NewServer(st).Handler())
	defer ts.Close()
	get := func(q string) (out struct {
		Items       []model.Account `json:"items"`
		Total       int             `json:"total"`
		Count       int             `json:"count"`
		Page        int             `json:"page"`
		MultiDomain bool            `json:"multiDomain"`
	}) {
		t.Helper()
		resp, err := http.Get(ts.URL + "/api/v1/scans/INV/inventory?" + q)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("%s: status %d", q, resp.StatusCode)
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	p := get("type=accounts&page=2&pageSize=100")
	if p.Total != 250 || p.Count != 250 || p.Page != 2 || len(p.Items) != 100 || p.Items[1].SAMAccountName != "user101" {
		t.Fatalf("page 2: total %d count %d page %d len %d first %q", p.Total, p.Count, p.Page, len(p.Items), p.Items[0].SAMAccountName)
	}
	if p := get("type=accounts&page=9&pageSize=100"); p.Page != 3 || len(p.Items) != 50 {
		t.Fatalf("past the end: page %d len %d", p.Page, len(p.Items))
	}
	if p := get("type=accounts&page=1&pageSize=0"); len(p.Items) != 250 {
		t.Fatalf("pageSize 0: %d rows", len(p.Items))
	}
	if p := get("type=accounts&page=1&q=MSSQLSVC"); p.Total != 5 {
		t.Fatalf("search by SPN: %d", p.Total)
	}
	if p := get("type=accounts&page=1&q=needle-in-memberof"); p.Total != 0 {
		t.Fatalf("MemberOf must not be searched: %d", p.Total)
	}
	// Sort by AdminCount descending, ties by account name; then SPNs: lists by length, blanks last.
	s := get("type=accounts&page=1&pageSize=3&sort=AdminCount&dir=desc&tie=SAMAccountName")
	if s.Items[0].AdminCount != 6 || s.Items[0].SAMAccountName > s.Items[1].SAMAccountName {
		t.Fatalf("sort: %+v", s.Items)
	}
	for _, dir := range []string{"asc", "desc"} {
		s := get("type=accounts&page=1&pageSize=250&sort=SPNs&dir=" + dir)
		if len(s.Items[0].SPNs) == 0 || len(s.Items[249].SPNs) != 0 {
			t.Fatalf("%s: blanks must sort last", dir)
		}
	}
	// Without page the endpoint keeps returning every row.
	if p := get("type=accounts"); len(p.Items) != 250 {
		t.Fatalf("unpaged: %d", len(p.Items))
	}
	resp, _ := http.Get(ts.URL + "/api/v1/scans/INV/inventory?type=nope&page=1")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown type: %d", resp.StatusCode)
	}
}
