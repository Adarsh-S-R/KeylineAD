package graph

import (
	"math"
	"sort"
	"strings"
)

// Edge likelihood is an estimate, between 0 and 1, that an attacker who controls the edge's
// source can actually take the step to its target with ordinary tooling and without extra
// preconditions. It is not a measured probability: it is a ranking aid that lets the solver
// prefer a reliable two-hop route (GenericAll then DCSync) over a fragile one (a session that
// may be gone, a relay that needs coercion and an unsigned listener).
//
// The values below are KeylineAD's own judgement. They were set from how each technique is
// abused in practice: whether it needs a second condition the graph cannot see (a crackable
// password for WriteSPN, physical access for BitLocker keys, a logged-on admin for HasSession),
// whether it is noisy or disruptive (ForceChangePassword locks the real owner out), and whether
// common hardening breaks it. Structural edges (membership, containment, GPO links) are 1.

// defaultLikelihood is the per-kind estimate. Kinds not listed fall back to likelihoodUnknown.
var defaultLikelihood = map[string]float64{
	// Structural: no attacker action is needed to traverse these.
	"MemberOf": 1.0,
	"Contains": 1.0,
	"GPLink":   1.0,
	"DCSync":   1.0,
	// Shadow principal membership works like group membership.
	"HasShadowPrincipal": 1.0,

	// Full or near-full control of an object.
	"GenericAll":                 0.95,
	"AddMember":                  0.95,
	"AddSelf":                    0.95,
	"ReadGMSAPassword":           0.95,
	"ReadLAPSPassword":           0.95,
	"PasswordInFile":             0.85, // kad does not try the password, so it can be out of date
	"DumpSMSAPassword":           0.9,  // needs admin on the host to read LSA secrets
	"AllExtendedRights":          0.9,
	"WriteDacl":                  0.9,
	"Owns":                       0.9,
	"AdminTo":                    0.9,
	"ForceChangePassword":        0.85, // works, but locks the real owner out and is easy to notice
	"WriteOwner":                 0.85,
	"GenericWrite":               0.85,
	"AddKeyCredentialLink":       0.85, // needs PKINIT (a DC with a certificate)
	"AllowedToDelegate":          0.85,
	"AllowedToAct":               0.85,
	"WriteProperty":              0.8,
	"WriteAccountRestrictions":   0.75, // RBCD: needs a machine account or an SPN-bearing account
	"WriteSPN":                   0.65, // targeted Kerberoast: only pays off if the password cracks
	"WriteAltSecurityIdentities": 0.7,
	"OwnsLimitedRights":          0.5,
	"WriteOwnerLimitedRights":    0.5,
	"CreateChild":                0.5,
	"ReadBitLockerRecovery":      0.35, // needs the disk or console access

	// Lateral movement and credential theft.
	"CanPSRemote": 0.7,
	"CanRDP":      0.6,
	"ExecuteDCOM": 0.6,
	"HasSession":  0.55, // the session may be gone and dumping LSASS meets EDR

	// Groups and services with built-in escalation.
	"DnsAdmins":   0.55, // ServerLevelPluginDll; patched or blocked on many builds
	"WriteGPLink": 0.75,
	// A GPO reaching an AdminSDHolder-protected account: user settings wait for its next logon.
	"GPOAppliesTo": 0.8,
	"BadSuccessor": 0.8,

	// AD CS.
	"Enroll":             1.0, // the template edge that follows carries the risk
	"ESC1":               0.95,
	"ESC6":               0.9,
	"ESC2":               0.85,
	"ESC3":               0.85,
	"ESC13":              0.85,
	"ESC4":               0.8,
	"ESC7":               0.75,
	"ManageCA":           0.75,
	"ManageCertificates": 0.7,
	"ESC8":               0.6,
	"ESC11":              0.6,

	// Coerce and relay: needs a coercion primitive, a listener and an unprotected target.
	"CoerceAndRelayNTLMToSMB":     0.55,
	"CoerceAndRelayNTLMToADCS":    0.6,
	"CoerceAndRelayNTLMToADCSRPC": 0.55,
	"CoerceAndRelayNTLMToLDAP":    0.5,
	"CoerceAndRelayNTLMToLDAPS":   0.5,

	// Trusts.
	"SameForestTrust":  0.9, // SID history across a forest's own trusts is not filtered
	"CrossForestTrust": 0.3, // older scans' name for SpoofSIDHistory
	"SpoofSIDHistory":  0.3, // filtering is off, but only SIDs with RID >= 1000 cross a forest trust
	// TGT delegation across a trust: needs a coercible DC and an unconstrained host in the partner.
	"AbuseTGTDelegation": 0.6,

	// Certificate mapping and CA key theft.
	"GoldenCert": 0.9,  // CA host admin exports the CA key
	"ESC9":       0.75, // shadow credentials + UPN swap + enroll
	"ESC10":      0.75,
	"ESC16":      0.75,
}

const likelihoodUnknown = 0.7

// dcSessionProof marks a CanRDP edge to a domain controller. A session there is an ordinary
// user's: reaching the domain takes a local privilege escalation on the DC as well.
const (
	dcSessionProof      = "domain control still needs a local privilege escalation there"
	likelihoodDCSession = 0.3
)

// likelihoodFloor keeps every cost finite: a 0 would make an edge free to remove from a path.
const likelihoodFloor = 0.01

// EdgeLikelihood returns the estimate for an edge. It is always derived from the edge's kind and
// proof, so a stored graph is re-weighted with the current table when it is analyzed again.
func EdgeLikelihood(e Edge) float64 {
	p, ok := defaultLikelihood[e.Kind]
	if !ok {
		p = likelihoodUnknown
	}
	// Edges derived from a GPO setting (local group membership, user rights) only take effect
	// after the next policy refresh and can be shadowed by a later GPO, so they are less certain
	// than the same right granted directly.
	if strings.Contains(e.Proof, "from GPO ") && (e.Kind == "AdminTo" || e.Kind == "CanRDP" || e.Kind == "CanPSRemote" || e.Kind == "ExecuteDCOM") {
		p *= 0.85
	}
	if e.Kind == "PasswordInFile" && strings.Contains(e.Proof, shareReaderProof) {
		p = 0.4 // below LikelyThreshold: an unchecked permission must not lower the score
	}
	if e.Kind == "CanRDP" && strings.Contains(e.Proof, dcSessionProof) {
		p = likelihoodDCSession
	}
	return clampLikelihood(p)
}

func clampLikelihood(p float64) float64 {
	if math.IsNaN(p) || p < likelihoodFloor {
		return likelihoodFloor
	}
	if p > 1 {
		return 1
	}
	return p
}

// edgeCost turns a likelihood into an additive cost, so the cheapest path is the most likely one.
func edgeCost(p float64) float64 {
	return -math.Log(clampLikelihood(p))
}

// costToLikelihood is the inverse of edgeCost.
func costToLikelihood(c float64) float64 {
	return math.Exp(-c)
}

// AssignLikelihoods stamps every edge's Likelihood field. Analyze calls it; it is exported for
// importers and tests.
func AssignLikelihoods(g *Graph) {
	if g == nil {
		return
	}
	for i := range g.Edges {
		g.Edges[i].Likelihood = roundLikelihood(EdgeLikelihood(g.Edges[i]))
	}
}

func roundLikelihood(p float64) float64 {
	return math.Round(p*10000) / 10000
}

// LikelihoodTable returns the per-kind defaults, sorted by kind, for documentation and the API.
func LikelihoodTable() []KindLikelihood {
	out := make([]KindLikelihood, 0, len(defaultLikelihood))
	for k, v := range defaultLikelihood {
		out = append(out, KindLikelihood{Kind: k, Likelihood: v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

// KindLikelihood is one row of LikelihoodTable.
type KindLikelihood struct {
	Kind       string  `json:"kind"`
	Likelihood float64 `json:"likelihood"`
}
