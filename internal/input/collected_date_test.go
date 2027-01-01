package input

import (
	"fmt"
	"testing"
	"time"
)

// An old export is judged as of the day it was collected, not today: the DC that answered the
// collector that day is not inactive.
func TestOldExportIsDatedByItsNewestLogon(t *testing.T) {
	day := time.Date(2024, 3, 5, 12, 0, 0, 0, time.UTC)
	raw := fmt.Sprintf(`{"meta":{"type":"computers","version":5,"count":2},"data":[
	 {"ObjectIdentifier":"S-1-5-21-1-2-3-1000","Properties":{"name":"DC1.CORP.LOCAL","domain":"CORP.LOCAL","enabled":true,"lastlogontimestamp":%d,"pwdlastset":%d}},
	 {"ObjectIdentifier":"S-1-5-21-1-2-3-1001","Properties":{"name":"OLD.CORP.LOCAL","domain":"CORP.LOCAL","enabled":true,"lastlogontimestamp":%d,"pwdlastset":%d,"accountexpires":%d}}]}`,
		day.Unix(), day.AddDate(0, 0, -10).Unix(),
		day.AddDate(0, 0, -200).Unix(), day.AddDate(0, 0, -200).Unix(), day.AddDate(9, 0, 0).Unix())
	data, err := ImportBloodHoundJSON([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !data.RunDate.Equal(day) {
		t.Errorf("RunDate = %s, want %s", data.RunDate, day)
	}
	for _, c := range data.Computers {
		if want := c.Name != "DC1" && c.Name != "DC1$"; c.IsStale != want {
			t.Errorf("%s: IsStale = %v", c.Name, c.IsStale)
		}
	}
}

// A logon in the future is a wrong value, and data without a logon is judged as of today.
func TestExportDateIgnoresFutureAndMissingValues(t *testing.T) {
	for _, props := range []string{`"name":"A.CORP.LOCAL","domain":"CORP.LOCAL","pwdlastset":1577836800`, fmt.Sprintf(`"name":"A.CORP.LOCAL","domain":"CORP.LOCAL","lastlogontimestamp":%d`, time.Now().AddDate(5, 0, 0).Unix())} {
		data, err := ImportBloodHoundJSON([]byte(`{"meta":{"type":"computers","version":5,"count":1},"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3-1100","Properties":{` + props + `}}]}`))
		if err != nil {
			t.Fatal(err)
		}
		if d := time.Since(data.RunDate); d < 0 || d > time.Minute {
			t.Errorf("%s: RunDate = %s", props, data.RunDate)
		}
	}
}
