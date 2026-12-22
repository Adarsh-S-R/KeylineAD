package acl

import (
	"strconv"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// An ACE or owner naming a SID that matches no collected object and no well-known SID is an
// orphan reference: intact data pointing at a principal that was never collected. It must be
// counted as coverage so the report can say why a finding shows a raw SID, and the count must
// survive a second resolve unchanged (stored scans are re-resolved every time they load).
func TestResolveScanPrincipalsRecordsUnresolvedSIDs(t *testing.T) {
	const (
		domainSID  = "S-1-5-21-1-2-3"
		knownUser  = domainSID + "-1105"
		orphanACE  = "S-1-5-21-9-9-9-4242"
		orphanOwn  = "S-1-5-21-8-8-8-1000"
		wellKnown  = "S-1-5-32-544"
		domainRID  = domainSID + "-512"
		collected  = "collected-user"
		aceListLen = 3
	)

	data := &model.ScanData{
		Coverage: &model.Coverage{},
		Domain:   &model.DomainInfo{SID: domainSID},
		Accounts: []model.Account{{SID: knownUser, SAMAccountName: collected}},
		ACLs: []model.ObjectACL{{
			ObjectDN: "CN=Thing,DC=corp,DC=local",
			OwnerSID: orphanOwn,
			ACEs: []model.ACE{
				{PrincipalSID: knownUser},
				{PrincipalSID: wellKnown},
				{PrincipalSID: domainRID},
				{PrincipalSID: orphanACE},
				{PrincipalSID: orphanACE}, // same SID twice: counted once
			},
		}},
	}

	ResolveScanPrincipals(data)

	if got, want := data.Coverage.UnresolvedSIDs, 2; got != want {
		t.Fatalf("UnresolvedSIDs = %d, want %d (sample %v)", got, want, data.Coverage.UnresolvedSIDSample)
	}
	// Sorted, so the recorded sample is stable between runs of the same scan.
	sample := data.Coverage.UnresolvedSIDSample
	if len(sample) != 2 || sample[0] != orphanOwn || sample[1] != orphanACE {
		t.Fatalf("UnresolvedSIDSample = %v, want sorted [%s %s]", sample, orphanOwn, orphanACE)
	}
	// A collected account, a well-known SID and a domain-relative well-known RID all resolve,
	// so none of them may be reported as orphans.
	for _, sid := range sample {
		if sid == knownUser || sid == wellKnown || sid == domainRID {
			t.Fatalf("resolvable SID %s reported as unresolved", sid)
		}
	}

	ResolveScanPrincipals(data)
	if got := data.Coverage.UnresolvedSIDs; got != 2 {
		t.Fatalf("re-resolve changed UnresolvedSIDs to %d, want it to stay 2", got)
	}
	if got := len(data.Coverage.UnresolvedSIDSample); got != 2 {
		t.Fatalf("re-resolve grew the sample to %d entries, want 2", got)
	}
}

// The sample is capped so a badly fragmented multi-domain import cannot bloat a stored scan,
// while the full count is still reported.
func TestResolveScanPrincipalsCapsUnresolvedSample(t *testing.T) {
	var aces []model.ACE
	for i := 0; i < unresolvedSIDSampleMax*3; i++ {
		aces = append(aces, model.ACE{PrincipalSID: "S-1-5-21-7-7-7-" + strconv.Itoa(i)})
	}
	data := &model.ScanData{
		Coverage: &model.Coverage{},
		ACLs:     []model.ObjectACL{{ObjectDN: "CN=X", ACEs: aces}},
	}

	ResolveScanPrincipals(data)

	if got, want := data.Coverage.UnresolvedSIDs, len(aces); got != want {
		t.Fatalf("UnresolvedSIDs = %d, want the full count %d", got, want)
	}
	if got := len(data.Coverage.UnresolvedSIDSample); got != unresolvedSIDSampleMax {
		t.Fatalf("sample length = %d, want it capped at %d", got, unresolvedSIDSampleMax)
	}
}
