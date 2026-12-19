package collector

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// fpRegReader is the subset of the MS-RRP client the patch-level and Kerberos readers use
// (read-only: open, query, close).
type fpRegReader interface {
	openKey(parent [20]byte, subKey string) ([20]byte, error)
	closeKey(h [20]byte)
	queryValue(h [20]byte, name string) (regType uint32, raw []byte, winErr uint32, err error)
	queryDword(h [20]byte, name string) (uint32, uint32, error)
}

const (
	fpCurrentVersionKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	fpKdcKey            = `SYSTEM\CurrentControlSet\Services\Kdc`
	fpKerbPolicyKey     = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters`
	fpKdcPolicyKey      = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters`
)

// fpReadOSBuild returns "CurrentBuildNumber.UBR" from HKLM\SOFTWARE\Microsoft\Windows NT\
// CurrentVersion. Without UBR it returns the build alone; when nothing can be read it returns
// fallback (e.g. the LDAP operatingSystemVersion build).
func fpReadOSBuild(cli fpRegReader, hklm [20]byte, fallback string) string {
	cvKey, err := cli.openKey(hklm, fpCurrentVersionKey)
	if err != nil {
		return fallback
	}
	defer cli.closeKey(cvKey)
	build := strings.SplitN(strings.TrimSpace(fallback), ".", 2)[0]
	if _, raw, rc, err := cli.queryValue(cvKey, "CurrentBuildNumber"); err == nil && rc == 0 {
		if b := strings.TrimSpace(decodeUTF16SZ(raw)); b != "" {
			build = strings.SplitN(b, ".", 2)[0]
		}
	}
	if build == "" {
		return fallback
	}
	if ubr, rc, err := cli.queryDword(cvKey, "UBR"); err == nil && rc == 0 {
		return fmt.Sprintf("%s.%d", build, ubr)
	}
	if fallback != "" {
		return fallback
	}
	return build
}

// fpQueryOptDword reads a DWORD that may be absent. collected=true when the server answered
// (value present, or ERROR_FILE_NOT_FOUND); v is nil when absent.
func fpQueryOptDword(cli fpRegReader, key [20]byte, name string) (v *uint32, collected bool) {
	val, rc, err := cli.queryDword(key, name)
	if err != nil {
		return nil, false
	}
	switch rc {
	case 0:
		return &val, true
	case errFileFound:
		return nil, true
	}
	return nil, false
}

// fpReadDCKerberos reads the KDC's RC4 defaults (KB5073381) and the Kerberos armoring policy
// from a DC's registry. A key that does not exist counts as "values absent" (collected); a key
// that cannot be opened for another reason leaves the fields unset.
func fpReadDCKerberos(cli fpRegReader, hklm [20]byte, dc *model.DomainController) {
	// open returns the key, whether it exists, and whether the answer is usable.
	open := func(path string) ([20]byte, bool, bool) {
		k, err := cli.openKey(hklm, path)
		if err == nil {
			return k, true, true
		}
		if fpIsNotFound(err) {
			return k, false, true
		}
		return k, false, false
	}

	if k, exists, ok := open(fpKdcKey); ok {
		if exists {
			if v, got := fpQueryOptDword(cli, k, "DefaultDomainSupportedEncTypes"); got {
				dc.KDCEncTypesCollected = true
				if v != nil {
					e := int64(*v)
					dc.KDCEncTypes = &e
				}
			}
			cli.closeKey(k)
		} else {
			dc.KDCEncTypesCollected = true
		}
	}

	if k, exists, ok := open(fpKerbPolicyKey); ok {
		if exists {
			if v, got := fpQueryOptDword(cli, k, "RC4DefaultDisablementPhase"); got {
				dc.RC4PhaseCollected = true
				if v != nil {
					p := int(*v)
					dc.RC4DefaultDisablementPhase = &p
				}
			}
			cli.closeKey(k)
		} else {
			dc.RC4PhaseCollected = true
		}
	}

	if k, exists, ok := open(fpKdcPolicyKey); ok {
		enabled := false
		if exists {
			v, got := fpQueryOptDword(cli, k, "EnableCbacAndArmor")
			if got {
				enabled = v != nil && *v == 1
				if lvl, lgot := fpQueryOptDword(cli, k, "CbacAndArmorLevel"); lgot && lvl != nil {
					l := int(*lvl)
					dc.KDCArmoringLevel = &l
				}
				dc.KDCArmoringEnabled = &enabled
			}
			cli.closeKey(k)
		} else {
			dc.KDCArmoringEnabled = &enabled
		}
	}
}

// fpOpenKeyError is BaseRegOpenKey's Windows error code (e.g. ERROR_FILE_NOT_FOUND when the
// key does not exist, ERROR_ACCESS_DENIED).
type fpOpenKeyError struct {
	key  string
	code uint32
}

func (e *fpOpenKeyError) Error() string {
	return fmt.Sprintf("BaseRegOpenKey(%s) error %d", e.key, e.code)
}

// fpIsNotFound reports whether an openKey error is ERROR_FILE_NOT_FOUND (the key is absent).
func fpIsNotFound(err error) bool {
	var ke *fpOpenKeyError
	return errors.As(err, &ke) && ke.code == errFileFound
}
