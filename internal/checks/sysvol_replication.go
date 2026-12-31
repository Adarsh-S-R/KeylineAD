package checks

import (
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func init() {
	Registry["kad-cfg-076"] = checkSysvolFRS
}

// checkSysvolFRS: SYSVOL is replicated by the File Replication Service, or its migration to DFSR was
// begun and not finished, so FRS still runs. The migration state in the directory decides; without
// one, the replica set that is there.
func checkSysvolFRS(data *model.ScanData) model.CheckResult {
	if data.Domain == nil {
		return notEvaluable("domain info not collected")
	}
	if real := model.RealDCs(data.DCs); len(real) > 0 {
		windows := false
		for _, dc := range real {
			windows = windows || !otherOS(dc)
		}
		if !windows {
			return notEvaluable("no Windows DC: only Windows replicates SYSVOL with FRS or DFSR")
		}
	}
	r := data.Domain.SysvolReplication
	if r == nil {
		return notEvaluable("the SYSVOL replication settings under CN=System were not read (needs a live scan or a snapshot with this version)")
	}
	found := func(why string) model.CheckResult {
		o := r1DomainObj(data)
		o.DisplayName += " (" + why + ")"
		return vulnerable(1, o)
	}
	switch {
	case r.MigrationState != nil && *r.MigrationState >= 48:
		return secure()
	case r.MigrationState != nil && !r.FRS && r.DFSR:
		return secure() // the state is left over: there is no FRS replica set any more
	case r.MigrationState != nil && *r.MigrationState >= 32:
		return found("migration to DFSR stopped in state Redirected: FRS still replicates the old copy")
	case r.MigrationState != nil && *r.MigrationState >= 16:
		return found("migration to DFSR stopped in state Prepared: FRS still replicates SYSVOL")
	case r.FRS && (r.MigrationState != nil || !r.DFSR):
		return found("replicated by FRS, migration to DFSR not started")
	case r.DFSR && !r.FRS:
		return secure()
	case r.DFSR:
		return notEvaluable("both an FRS and a DFSR replica set exist for SYSVOL and no migration state is recorded; dfsrmig /getglobalstate on a DC tells which one is in use")
	}
	return notEvaluable("neither an FRS nor a DFSR replica set for SYSVOL was visible under CN=System")
}
