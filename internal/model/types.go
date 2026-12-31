package model

import (
	"strings"
	"time"
)

// Scan config
type ScanConfig struct {
	Domain        string
	Server        string // DC IP or FQDN; auto-discovered if empty
	Username      string
	Password      string
	PasswordSet   bool   // explicit --password (including empty -p '')
	NTHash        string // Pass-the-Hash
	CCachePath    string // Kerberos .ccache
	CertPath      string // PEM client certificate for LDAPS certificate logon
	KeyPath       string // PEM private key; empty when CertPath holds both
	PFXPath       string // PKCS#12 bundle, instead of CertPath/KeyPath
	PFXPassword   string
	BoundAs       string // account the DC mapped the client certificate to; set by Connect
	Profile       Profile
	TLSVerify     bool
	InsecureLDAP  bool   // opt-in: allow a bind credential to cross the network over plaintext LDAP:389 (connect fallback and the --profile full signing probe) when LDAPS is unreachable
	AllACLs       bool   // collect DACLs for all users/groups/computers
	SweepHosts    bool   // opt-in SMB session + local group sweep on reachable computers
	SearchShares  bool   // opt-in search for passwords in files on network shares
	RevealSecrets bool   // store the real plaintext AutoLogon password found by --sweep-hosts instead of a redacted placeholder
	SysvolPath    string // local copy/mount of \\dc\SYSVOL\<domain>; enables GPO file checks
}

type Profile int

const (
	ProfilePassive  Profile = iota // LDAP only, no probes
	ProfileStandard                // + registry + SYSVOL
	ProfileFull                    // + all wire probes
)

// Core AD object types
type Account struct {
	ID                     string
	SAMAccountName         string
	DisplayName            string
	UPN                    string
	Email                  string
	Department             string
	Title                  string
	Manager                string
	DN                     string
	SID                    string
	SIDHistory             []string
	IsEnabled              bool
	IsActive               bool // last logon within 90d
	IsPrivileged           bool
	PasswordNeverExpires   bool
	PasswordNotRequired    bool
	NeverLoggedOn          bool
	IsStaleLogin           bool // last logon > 90d
	IsPasswordStale        bool // pwdLastSet > 365d
	LastLogon              *time.Time
	PasswordLastSet        *time.Time
	WhenCreated            *time.Time
	GroupCount             int
	MemberOf               []string
	SPNs                   []string
	UAC                    int64
	AllowedToDelegateTo    []string
	DelegationType         string // none | unconstrained | constrained | resource-based
	AdminCount             int
	IsProtectedUser        bool
	HasUserPassword        bool // presence flag only
	HasUnixUserPassword    bool
	DescriptionFlagged     bool
	AltSecurityIdentities  []string
	AllowedToActPrincipals []string
	PrimaryGroupID         int
	// SupportedEncTypes is msDS-SupportedEncryptionTypes; EncTypesSet is false when the
	// attribute is absent (the KDC then uses its default, RC4 on pre-2026 defaults).
	SupportedEncTypes int  `json:"supportedEncTypes,omitempty"`
	EncTypesSet       bool `json:"encTypesSet,omitempty"`
	// ScriptPath is the account's logon script (scriptPath); normally a path relative to
	// NETLOGON, a UNC path points the logon at another share.
	ScriptPath string `json:"scriptPath,omitempty"`
	// CredentialRoaming is true when credential roaming data (msPKIAccountCredentials,
	// msPKIDPAPIMasterKeys or msPKIRoamingTimeStamp) was visible on the account.
	CredentialRoaming bool `json:"credentialRoaming,omitempty"`
	// SourceAnchorSet is true when mS-DS-ConsistencyGuid is set: Entra Connect uses it as the
	// source anchor, so the account is synchronized to Entra ID.
	SourceAnchorSet bool `json:"sourceAnchorSet,omitempty"`
	// EntraConnectServer and EntraTenant are read from an Entra Connect connector account's
	// description (MSOL_ accounts only).
	EntraConnectServer string `json:"entraConnectServer,omitempty"`
	EntraTenant        string `json:"entraTenant,omitempty"`
	// SupersededManagedAccountLink is msDS-SupersededManagedAccountLink (Windows Server 2025):
	// the DN of the dMSA that replaced this account in a dMSA migration. With the dMSA's own
	// msDS-ManagedAccountPrecededByLink it forms the two-sided link patched KDCs require.
	SupersededManagedAccountLink string `json:"supersededManagedAccountLink,omitempty"`

	// ManagedType is "gmsa", "smsa" or "dmsa" for a managed service account, "" for a person or
	// an ordinary service account.
	ManagedType string `json:"managedType,omitempty"`
	// InstalledOn lists the DNs of the computers a standalone MSA is installed on
	// (msDS-HostServiceAccountBL). Each keeps the password in its LSA secrets.
	InstalledOn []string `json:"installedOn,omitempty"`
	// AuthNPolicy and AuthNPolicySilo are the DNs of the authentication policy and the silo
	// assigned to the account.
	AuthNPolicy     string `json:"authNPolicy,omitempty"`
	AuthNPolicySilo string `json:"authNPolicySilo,omitempty"`

	// UACHidden is true when the directory did not show userAccountControl to the scan account, so UAC
	// and what comes from it (enabled, password not required, delegation, ...) are not known. Windows
	// guards the attribute together with pwdLastSet, and in a hardened domain ordinary users may read
	// neither.
	UACHidden bool `json:"uacHidden,omitempty"`
	// LogonHoursSet is true when logonHours keeps the account from logging on at some hours.
	LogonHoursSet bool `json:"logonHoursSet,omitempty"`

	// Domain is the FQDN of the domain the account lives in, when the input covers more than one
	// domain (a merged BloodHound forest export). Empty means the scan's primary domain.
	Domain string `json:"domain,omitempty"`
	// ACLProtected is true when the object blocks ACE inheritance (BloodHound isaclprotected),
	// so control of its parent container or OU does not reach it.
	ACLProtected bool `json:"aclProtected,omitempty"`
}

type Computer struct {
	ID                     string
	Name                   string
	DNSHostName            string
	DN                     string
	SID                    string
	OperatingSystem        string
	OperatingSystemVer     string
	IsEnabled              bool
	IsStale                bool
	IsLegacyOS             bool
	PasswordLastSet        *time.Time
	LastLogon              *time.Time
	SPNs                   []string
	UAC                    int64
	UACHidden              bool `json:"uacHidden,omitempty"` // as Account.UACHidden
	MemberOf               []string
	DelegationType         string
	AllowedToDelegateTo    []string
	AllowedToActPrincipals []string
	LAPSExpiry             *time.Time
	HasLAPS                bool
	PrimaryGroupID         int
	LocalAdmins            []string // principal SIDs in local Administrators
	CanRDP                 []string // principal SIDs in Remote Desktop Users
	CanPSRemote            []string // principal SIDs in Remote Management Users
	ExecuteDCOM            []string // principal SIDs in Distributed COM Users
	ActiveSessions         []string // logged-in user SIDs or usernames
	// AutoLogonPassword is set from --sweep-hosts remote-registry probing of HKLM\SOFTWARE\Microsoft\
	// Windows NT\CurrentVersion\Winlogon. nil = not probed or not readable; non-nil = probed (empty
	// string means AutoAdminLogon has no DefaultPassword set).
	AutoLogonUser      string
	AutoLogonPassword  *string
	SMBSigningRequired *bool
	// WebClientRunning: the WebClient (WebDAV) service pipe is open, so the host
	// can be coerced into NTLM over HTTP (relayable to LDAP/LDAPS). nil = not probed.
	WebClientRunning *bool
	// Coercion: which authentication-coercion RPC methods answer (nil = not probed).
	Coercion *CoercionSurface
	// VNCOpen and SNMPPublicCommunity come from --sweep-hosts TCP/UDP probes against this host.
	// nil = not probed; non-nil = probed (false means checked and not found).
	VNCOpen             *bool
	SNMPPublicCommunity *bool
	// FTPAnonymousAccess, TelnetOpen, RedisUnauthAccess, and MongoDBUnauthAccess come from
	// --sweep-hosts unauthenticated protocol probes against this host; nil = not probed.
	FTPAnonymousAccess  *bool
	TelnetOpen          *bool
	RedisUnauthAccess   *bool
	MongoDBUnauthAccess *bool
	// SSHBanner is the raw version-exchange banner read from port 22, if any (e.g.
	// "SSH-2.0-OpenSSH_6.6.1"); empty when not probed or not reachable. SSHOutdatedOrWeak flags a
	// pre-7.4 OpenSSH version or the legacy SSH-1.x protocol; nil = not probed.
	SSHBanner         string
	SSHOutdatedOrWeak *bool
	WhenCreated       *time.Time `json:"whenCreated,omitempty"`
	SupportedEncTypes int        `json:"supportedEncTypes,omitempty"`
	EncTypesSet       bool       `json:"encTypesSet,omitempty"`

	// Domain is the FQDN of the computer's domain in a multi-domain input (empty: primary domain).
	Domain       string   `json:"domain,omitempty"`
	SIDHistory   []string `json:"sidHistory,omitempty"`
	ACLProtected bool     `json:"aclProtected,omitempty"`
}

type DomainController struct {
	ID              string
	Hostname        string
	DN              string
	SID             string
	OperatingSystem string
	IsRODC          bool
	// ReplRead: this DC returned its inbound replication partners (ReplNeighbors).
	ReplRead      bool           `json:"replRead,omitempty"`
	ReplNeighbors []ReplNeighbor `json:"replNeighbors,omitempty"`
	// SysvolVersions is each GPO's GPT.INI version in this DC's own SYSVOL, by policy GUID;
	// -1 = the file is missing there. nil = not read.
	SysvolVersions map[string]int `json:"sysvolVersions,omitempty"`
	ManagedBy      string
	RevealOnDemand []string // msDS-RevealOnDemandGroup (Allowed RODC password replication)
	NeverReveal    []string // msDS-NeverRevealGroup (Denied)
	RevealedList   []string // msDS-RevealedList (accounts whose secrets are cached)
	// RevealedUsers is msDS-RevealedUsers, kept only when the server gave no msDS-RevealedList: the
	// accounts whose secrets the RODC received, including those that have changed since.
	RevealedUsers          []string `json:"revealedUsers,omitempty"`
	IsStale                bool
	LDAPSigningEnforced    *bool // NTLM bind probe (needs --insecure-ldap), else the LDAPServerIntegrity registry value; nil = not read
	LDAPSChannelBinding    *bool
	SupportsSMB1           *bool
	SMBSigningRequired     *bool
	IsCertificateAuthority bool
	AzureADKerberos        bool
	SupportedEncTypes      []string
	LastLogon              *time.Time
	BootTime               *time.Time
	OSBuild                string
	SpoolerRunning         *bool
	WebClientRunning       *bool
	Coercion               *CoercionSurface // nil = not probed
	SysvolReady            *bool
	// SCHANNEL / LSA from registry
	LMCompatibilityLevel *int
	// LMCompatibilityRead is true when the DC answered for LmCompatibilityLevel, so a nil value is
	// not set (the Windows default applies) rather than not read.
	LMCompatibilityRead  bool `json:"lmCompatibilityRead,omitempty"`
	NoLMHash             *bool
	RestrictAnonymous    *int
	RestrictAnonymousSAM *int
	SCHANNELFlags        map[string]interface{}
	// KDCEncTypes is the KDC's DefaultDomainSupportedEncTypes (HKLM\SYSTEM\CurrentControlSet\
	// Services\Kdc), the encryption types assumed for accounts without msDS-SupportedEncryptionTypes.
	// nil = not set or not read; KDCEncTypesCollected says the value was queried (nil then means
	// the KDC uses its build's default: 0x27 with RC4 before the April 2026 updates, 0x18 after).
	KDCEncTypes          *int64
	KDCEncTypesCollected bool `json:"kdcEncTypesCollected,omitempty"`
	// RC4DefaultDisablementPhase (KB5073381, HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\
	// Policies\System\Kerberos\Parameters): 0 no audit, 1 audit, 2 assume RC4 is not enabled by
	// default. nil = not set or not read; RC4PhaseCollected says the value was queried.
	RC4DefaultDisablementPhase *int `json:"rc4DefaultDisablementPhase,omitempty"`
	RC4PhaseCollected          bool `json:"rc4PhaseCollected,omitempty"`
	// KDCArmoringEnabled: "KDC support for claims, compound authentication and Kerberos armoring"
	// is enabled in the DC's applied policy (HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\
	// Policies\System\KDC\Parameters EnableCbacAndArmor = 1). false = absent or 0 (the default,
	// armoring not supported); nil = not read. KDCArmoringLevel is CbacAndArmorLevel when set.
	KDCArmoringEnabled *bool `json:"kdcArmoringEnabled,omitempty"`
	KDCArmoringLevel   *int  `json:"kdcArmoringLevel,omitempty"`
	StrongCertBinding  *int
	CertMappingMethods *int
	// CertMappingRead is true when the DC answered for both values above, so a nil one is the
	// Windows default rather than a value that could not be read.
	CertMappingRead bool `json:"certMappingRead,omitempty"`
	// FullSecureChannelProtection (Netlogon\Parameters): 0 vulnerable to Zerologon (CVE-2020-1472)
	// unless the DC enforces it via the August 2020 patch's enforcement mode regardless of this
	// value; nil means not probed. KB4598838 (Feb 2021) always enforces secure RPC, making this
	// registry value moot on a fully patched DC, but it stays meaningful on anything older.
	ZerologonEnforced *bool
	ACEs              []ACE
	// OwnerSID is the owner of the DC's computer object (empty when not collected).
	OwnerSID string `json:"ownerSID,omitempty"`
	// GuestReadableShares lists non-default SMB shares that a Guest/anonymous session could list and
	// read without credentials. nil = not probed (needs --profile full); empty slice = probed, none found.
	GuestReadableShares *[]string
	// GuestWritableShares lists non-default SMB shares where a Guest/anonymous session could create
	// a file without credentials - worse than read-only exposure since it lets an attacker plant
	// malicious files (e.g. a .lnk/.scf for NetNTLM capture, or a tampered script). nil = not probed;
	// empty slice = probed, none found.
	GuestWritableShares *[]string
	LocalAdmins         []string
	CanRDP              []string
	CanPSRemote         []string
	ExecuteDCOM         []string
	ActiveSessions      []string
	AutoLogonUser       string
	AutoLogonPassword   *string
	SDPropInterval      *int
	LDAPNullBaseAllowed *bool
	NetSessionEnumOpen  *bool
	// SessionsListedByScanner is the DC's answer when --sweep-hosts asked for its sessions as the
	// scan account: true = listed, false = access denied, nil = not asked or no clear answer.
	SessionsListedByScanner *bool `json:"sessionsListedByScanner,omitempty"`
	// LDAPSCertNotAfter is the expiry of the certificate presented on port 636 during --profile
	// full probing. nil = not probed or TLS dial failed.
	LDAPSCertNotAfter *time.Time
	// RDPOpen is whether TCP 3389 answered during --profile full.
	RDPOpen *bool `json:"rdpOpen,omitempty"`
	// VNCOpen and SNMPPublicCommunity come from --sweep-hosts TCP/UDP probes against this DC.
	VNCOpen             *bool
	SNMPPublicCommunity *bool
	// FTPAnonymousAccess, TelnetOpen, RedisUnauthAccess, and MongoDBUnauthAccess come from
	// --sweep-hosts unauthenticated protocol probes against this DC; nil = not probed.
	FTPAnonymousAccess  *bool
	TelnetOpen          *bool
	RedisUnauthAccess   *bool
	MongoDBUnauthAccess *bool
	SSHBanner           string
	SSHOutdatedOrWeak   *bool
	// AllowedToActPrincipals is msDS-AllowedToActOnBehalfOfOtherIdentity on the DC account
	// (an RBCD backdoor on a DC is a domain takeover).
	AllowedToActPrincipals []string `json:"allowedToActPrincipals,omitempty"`
	UAC                    int64    `json:"uac,omitempty"`
	// PasswordLastSet is pwdLastSet of the DC's machine account (nil when not collected).
	PasswordLastSet *time.Time `json:"passwordLastSet,omitempty"`
	PrimaryGroupID  int        `json:"primaryGroupID,omitempty"`
	SPNs            []string   `json:"spns,omitempty"`
	// Domain is the FQDN of the DC's domain in a multi-domain input (empty: primary domain).
	Domain string `json:"domain,omitempty"`
}

// CoercionSurface records which authentication-coercion RPC interfaces a host
// answers on (MS-EFSR, MS-RPRN, MS-DFSNM, MS-FSRVP, MS-EVEN). It is found with
// deliberately malformed requests that the RPC runtime rejects before the
// method runs, so no authentication is ever triggered.
type CoercionSurface struct {
	// Reachable lists "PROTOCOL Method (\\pipe\\name)" entries whose call reached
	// the interface (the server answered RPC_X_BAD_STUB_DATA).
	Reachable []string
	// Protocols lists the protocols with at least one reachable method.
	Protocols []string
	// Blocked lists protocols whose methods were refused (access denied), for
	// example by an RPC filter.
	Blocked []string
}

type Group struct {
	ID             string
	SAMAccountName string
	DN             string
	SID            string
	IsPrivileged   bool
	Members        []string // DNs
	AdminCount     int

	// Domain is the FQDN of the group's domain in a multi-domain input (empty: primary domain).
	Domain       string   `json:"domain,omitempty"`
	SIDHistory   []string `json:"sidHistory,omitempty"`
	ACLProtected bool     `json:"aclProtected,omitempty"`
	// ManagedBy is the DN in the group's managedBy attribute (its owner on paper; empty when not
	// set or not collected).
	ManagedBy string `json:"managedBy,omitempty"`
}

type OU struct {
	// ObjectGUID is the directory objectGUID, upper case without braces (empty when not collected).
	ObjectGUID            string `json:"objectGUID,omitempty"`
	DN                    string
	Name                  string
	ProtectedFromDeletion bool
	BlocksInheritance     bool // gPOptions bit 0
	// LinkedGPOs lists the GUIDs of enabled links only (disabled links never apply).
	LinkedGPOs []string
	// GPLinks keeps every gPLink entry with its options and order; nil for data
	// that predates link-option collection (e.g. older JSON, BloodHound imports).
	GPLinks []GPLink
	ACEs    []ACE
	// InheritableACEs flow to objects inside the OU (delegations such as "reset password on
	// descendant users" are usually inherit-only and so never appear in ACEs).
	InheritableACEs []ACE `json:"inheritableACEs,omitempty"`
	// OwnerSID is the owner of the OU object (empty when not collected).
	OwnerSID string `json:"ownerSID,omitempty"`
}

// GPLink is one entry of a container's gPLink attribute ([LDAP://cn={GUID},...;N]).
type GPLink struct {
	GUID     string // as written in gPLink, braces included
	Disabled bool   // option bit 0: link disabled, the GPO does not apply here
	Enforced bool   // option bit 1: link enforced (No Override), survives Block Inheritance
	Order    int    // link order within the container; 1 = highest precedence

	// Path is the raw LDAP path of the entry ("LDAP://cn={GUID},cn=policies,cn=system,DC=...",
	// possibly with a server name). Empty on data collected before it was kept.
	Path string `json:"path,omitempty"`
}

// SiteGPLinks holds the gPLink entries of one AD site.
type SiteGPLinks struct {
	SiteDN string
	Links  []GPLink
}

type Trust struct {
	PartnerDN       string
	TrustType       int // 1 downlevel (NT4/external by NetBIOS), 2 uplevel (AD), 3 MIT, 4 DCE
	TrustDirection  int // 0 disabled, 1 inbound, 2 outbound, 3 bidirectional
	TrustAttributes int
	// IsActive is TrustDirection != 0 (a trust object with direction 0 is disabled).
	IsActive bool
	// TrustPartner is the partner's DNS (or NetBIOS for downlevel) name; FlatName its NetBIOS
	// name; PartnerSID the partner domain SID (securityIdentifier). Empty on older data.
	TrustPartner string `json:"trustPartner,omitempty"`
	FlatName     string `json:"flatName,omitempty"`
	PartnerSID   string `json:"partnerSID,omitempty"`
	// TGTDelegationUnknown is true when the input does not say whether TrustAttributes has 0x800
	// (TGT delegation across the trust), as older SharpHound data does not.
	TGTDelegationUnknown bool `json:"tgtDelegationUnknown,omitempty"`
	// SourceDomainSID / SourceDomain name the domain that holds this trusted-domain object when
	// the input covers several domains; empty means the primary domain.
	SourceDomainSID string `json:"sourceDomainSID,omitempty"`
	SourceDomain    string `json:"sourceDomain,omitempty"`
}

// ADCS
// CACert is one CA certificate read from the directory: its SHA-1 thumbprint (upper-case hex),
// subject and issuer names, and key identifiers (upper-case hex, empty when the certificate has
// none). Issuer to subject, or authority key ID to subject key ID, links it to the CA that
// signed it.
type CACert struct {
	Thumbprint     string `json:"thumbprint"`
	Subject        string `json:"subject,omitempty"`
	Issuer         string `json:"issuer,omitempty"`
	SubjectKeyID   string `json:"subjectKeyId,omitempty"`
	AuthorityKeyID string `json:"authorityKeyId,omitempty"`
}

type CertificateAuthority struct {
	// ObjectGUID is the directory objectGUID, upper case without braces (empty when not collected).
	ObjectGUID string `json:"objectGUID,omitempty"`
	Name       string
	DN         string
	DNSName    string
	// RootOnly marks a CA known only from CN=Certification Authorities (an offline root).
	RootOnly           bool `json:"rootOnly,omitempty"`
	CAType             int  // 0=Enterprise Root, 1=Enterprise Sub, 3=Standalone Root
	Subject            string
	IssuedCertCount    int
	EditFlags          int64
	InterfaceFlags     int64
	DisabledExtensions []string
	RequestDisposition int
	ACEs               []ACE
	EnabledTemplates   []string
	RegistryCollected  bool // true when any CA policy registry value was read (legacy, see below)
	// EditFlagsCollected / DisableExtCollected / InterfaceFlagsCollected say which CA registry
	// values were actually read; ESC6, ESC16 and ESC11 each need their own value.
	EditFlagsCollected          bool `json:"editFlagsCollected,omitempty"`
	DisableExtCollected         bool `json:"disableExtCollected,omitempty"`
	InterfaceFlagsCollected     bool `json:"interfaceFlagsCollected,omitempty"`
	RequestDispositionCollected bool `json:"requestDispositionCollected,omitempty"`
	// From registry
	SIDSecurityExtensionDisabled bool // ESC16
	ArbitrarySANAllowed          bool // ESC6
	// Probes
	WebEnrollmentNTLMNoBinding   *bool // ESC8
	WebEnrollmentNTLMWithBinding *bool
	RPCInterfaceUnencrypted      *bool // ESC11
	SignatureAlgorithm           string
	PublicKeyAlgorithm           string // "RSA" or "ECDSA"; empty when not collected
	PublicKeyBits                int    // RSA modulus bit length, or ECDSA curve bit size
	// CertThumbprints are the SHA-1 thumbprints (upper-case hex) of the CA's own
	// certificate(s) from its pKIEnrollmentService cACertificate attribute.
	CertThumbprints []string
	// Certs describes the CA's own certificates (the enrollment service's cACertificate, or for a
	// RootOnly CA the one under CN=Certification Authorities), in the same order, so an export
	// can chain an issuing CA to its root. Empty for scans made before it was collected.
	Certs []CACert `json:"certs,omitempty"`
	// CASecurityACEs is the CA's own security descriptor, read over MS-RRP from
	// CertSvc\Configuration\<CA>\Security. Its access mask is CA-specific:
	// 0x1 ManageCA, 0x2 ManageCertificates, 0x100 Read, 0x200 Enroll.
	CASecurityACEs      []ACE
	CASecurityCollected bool
	// OSBuild is the CA server's "CurrentBuildNumber.UBR" (e.g. "17763.9487"), read over MS-RRP
	// with the CA registry in --profile full; "" when not read.
	OSBuild string `json:"osBuild,omitempty"`
	// AuditFilter is CertSvc\Configuration\<CA>\AuditFilter read over MS-RRP (127 = every CA
	// audit category on; an absent value reads as 0). nil = not read.
	AuditFilter *int `json:"auditFilter,omitempty"`
}

type CertTemplate struct {
	// ObjectGUID is the directory objectGUID, upper case without braces (empty when not collected).
	ObjectGUID              string `json:"objectGUID,omitempty"`
	ID                      string
	Name                    string
	DN                      string
	SchemaVersion           int
	OwnerSID                string
	ValidityPeriod          string
	RenewalPeriod           string
	EnrolleeSuppliesSubject bool // ESC1 prerequisite
	RequiresManagerApproval bool
	EKUs                    []string
	ApplicationPolicies     []string
	SubjectAltRequireDNS    bool
	SubjectAltRequireUPN    bool
	EnrollmentFlag          int64
	PrivateKeyFlag          int64
	CertificateNameFlag     int64
	MinKeySize              int // msPKI-Minimal-Key-Size; 0 when unset
	AuthorizedSignatures    int
	IssuanceOIDs            []string
	// RAApplicationPolicies is msPKI-RA-Application-Policies (the EKU an enrollment agent's
	// signing certificate must carry when AuthorizedSignatures > 0; ESC3 target templates).
	RAApplicationPolicies []string `json:"raApplicationPolicies,omitempty"`
	LinkedGroups          []string // DNs from msDS-OIDToGroupLink (ESC13)
	PublishedOnCAs        []string // Enterprise CA names publishing this template
	ACEs                  []ACE
}

// GPO
type GPO struct {
	// ObjectGUID is the directory objectGUID, upper case without braces (empty when not collected). GUID below is the
	// policy GUID (the cn), which is a different value.
	ObjectGUID  string `json:"objectGUID,omitempty"`
	GUID        string
	Name        string
	DN          string
	FileSysPath string
	// Flags is the GPO's flags attribute: bit 0 = user settings disabled,
	// bit 1 = computer settings disabled (3 = whole GPO disabled).
	Flags int
	// OwnerSID is the owner of the GPO object (empty when not collected).
	OwnerSID string `json:"ownerSID,omitempty"`
	ACEs     []ACE
	// GptTmpl.inf parsed fields
	PasswordPolicy   *PasswordPolicy
	LockoutPolicy    *LockoutPolicy
	SecurityOptions  map[string]string
	PrivilegeRights  map[string][]string
	RestrictedGroups map[string][]string
	// Registry.pol
	RegistrySettings map[string]interface{}
	// Findings from SYSVOL
	OrphanedGPPPasswordFiles  []string
	SysvolScriptPasswordFiles []string
	HasCpassword              bool
	// Security-relevant settings parsed from GPO
	LDAPServerIntegrity int // 0=not set, 1=negotiate, 2=require
	SMBSigningRequired  bool
	// GptTmpl [Event Audit] (0=off 1=success 2=failure 3=both) and audit.csv subcategory settings
	AuditPolicy   map[string]int
	AdvancedAudit map[string]int

	// LocalGroups holds the local-group membership this GPO sets on computers, from Restricted
	// Groups (GptTmpl.inf [Group Membership]) and Group Policy Preferences Local Users and Groups
	// (Machine\Preferences\Groups\Groups.xml), for the BUILTIN groups that grant host access.
	// LocalGroupsCollected is true when the GPO's SYSVOL folder was read (LocalGroups may then be
	// empty: the GPO sets none).
	LocalGroups          []GPOLocalGroup `json:"localGroups,omitempty"`
	LocalGroupsCollected bool            `json:"localGroupsCollected,omitempty"`
	// SysvolFolderFound is nil when SYSVOL was not read, else whether the GPO's
	// Policies\{GUID} folder exists in SYSVOL.
	SysvolFolderFound *bool `json:"sysvolFolderFound,omitempty"`
	// WMIFilter is the ID (GUID, lower case, no braces) of the WMI filter linked to the GPO
	// (gPCWQLFilter); empty when none.
	WMIFilter string `json:"wmiFilter,omitempty"`
}

// WMIFilter is an msWMI-Som object (a Group Policy WMI filter).
type WMIFilter struct {
	ID      string   `json:"id"` // msWMI-ID, lower case, no braces
	Name    string   `json:"name,omitempty"`
	DN      string   `json:"dn,omitempty"`
	Queries []string `json:"queries,omitempty"` // WQL queries from msWMI-Parm2; all must match
	// Namespaces are the WMI namespaces of Queries, index for index.
	Namespaces []string `json:"namespaces,omitempty"`
	OwnerSID   string   `json:"ownerSid,omitempty"`
	ACEs       []ACE    `json:"aces,omitempty"`
}

// SysvolACL is the NTFS owner and DACL of one SYSVOL folder or file, read over SMB.
type SysvolACL struct {
	// Path is relative to the domain's SYSVOL folder, with forward slashes ("Policies/{GUID}",
	// "scripts/logon.bat").
	Path  string `json:"path"`
	IsDir bool   `json:"isDir,omitempty"`
	// Kind is domain-root, policies, gpo-folder, gpo-file, gpo-script or netlogon-script
	// (netlogon is the scripts folder itself, also published as the NETLOGON share).
	Kind     string `json:"kind"`
	GPOGUID  string `json:"gpoGuid,omitempty"`
	OwnerSID string `json:"ownerSid,omitempty"`
	ACEs     []ACE  `json:"aces,omitempty"`
}

// SecurityOption returns a security option by its registry path in any case: the security template
// keeps the path as whatever wrote it spelled it, and the registry does not tell cases apart.
func (g GPO) SecurityOption(key string) (string, bool) {
	if v, ok := g.SecurityOptions[key]; ok {
		return v, true
	}
	for k, v := range g.SecurityOptions {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return "", false
}

// GPOLocalGroup is one local-group setting of a GPO.
type GPOLocalGroup struct {
	// GroupSID is the BUILTIN group's SID: S-1-5-32-544 Administrators, -555 Remote Desktop
	// Users, -562 Distributed COM Users, -580 Remote Management Users.
	GroupSID string `json:"groupSid"`
	// Source is "RestrictedGroups" (GptTmpl.inf) or "GPP" (Groups.xml).
	Source string `json:"source"`
	// Replace is true when the setting sets the whole membership (Restricted Groups
	// <group>__Members, or a GPP item with both deleteAllUsers and deleteAllGroups): members
	// added by lower-precedence settings are removed. DeleteAllUsers / DeleteAllGroups record a
	// GPP item that clears only one kind of member before adding its own.
	Replace         bool `json:"replace,omitempty"`
	DeleteAllUsers  bool `json:"deleteAllUsers,omitempty"`
	DeleteAllGroups bool `json:"deleteAllGroups,omitempty"`
	// Filtered is true when a GPP item uses item-level targeting, so it may not apply to every
	// computer the GPO applies to.
	Filtered bool             `json:"filtered,omitempty"`
	Add      []GPOLocalMember `json:"add,omitempty"`
	Remove   []GPOLocalMember `json:"remove,omitempty"`
}

// GPOLocalMember is a member named in a GPO local-group setting: a SID, a DOMAIN\name, or both.
type GPOLocalMember struct {
	SID  string `json:"sid,omitempty"`
	Name string `json:"name,omitempty"`
}

// ReplNeighbor is one inbound replication partner of a DC for one partition.
type ReplNeighbor struct {
	NC          string
	Source      string
	LastSuccess string
	LastResult  uint32
	Failures    int // consecutive failed attempts
}

// ADSite is an AD site object (CN=<site>,CN=Sites,<config NC>) with its DACL and the domain
// controllers whose server objects sit under it.
type ADSite struct {
	DN    string
	Name  string
	ACEs  []ACE
	DCDNs []string // serverReference of each server object in the site (DC computer DNs)
	// NoNTDSSettings are those of DCDNs whose server object has no NTDS Settings object below it. It
	// stays empty when no NTDS Settings object was visible at all.
	NoNTDSSettings []string `json:"noNTDSSettings,omitempty"`
}

type PasswordPolicy struct {
	MinLength            int
	MaxAge               int // days
	MinAge               int
	HistoryCount         int
	ComplexityEnabled    bool
	ReversibleEncryption bool
	// NeverExpires is true when the policy says passwords never expire (maxPwdAge "never",
	// GptTmpl MaximumPasswordAge -1 or 0); MaxAge is then 0.
	NeverExpires bool `json:"neverExpires,omitempty"`
}

type LockoutPolicy struct {
	Threshold         int
	Duration          int // minutes
	ObservationWindow int
	// UntilAdminUnlock is true when locked accounts stay locked until an administrator
	// unlocks them (lockoutDuration "forever", GptTmpl LockoutDuration -1); Duration is then 0.
	UntilAdminUnlock bool `json:"untilAdminUnlock,omitempty"`
}

type FineGrainedPasswordPolicy struct {
	DN         string
	Name       string
	Precedence int
	AppliesTo  []string
	PasswordPolicy
	LockoutPolicy
}

// DNS
type DNSZone struct {
	Name                string
	IsADIntegrated      bool
	AllowsTransfer      bool
	AllowAnyTransfer    bool // allows anonymous AXFR
	AXFRSucceeded       bool
	DN                  string
	ACEs                []ACE // DACL of the zone container object; who can CreateChild (add DNS records)
	AllowUnsecureUpdate *bool // DSPROPERTY_ZONE_ALLOW_UPDATE == ZONE_UPDATE_UNSECURE (1)

	// TransferProbed is true when --profile full sent an unauthenticated AXFR request for this
	// zone to a DC and got an answer; AXFRSucceeded then says whether the DC returned zone data.
	TransferProbed bool `json:"transferProbed,omitempty"`
}

// ACL / ACE
type ACE struct {
	PrincipalSID  string
	PrincipalName string
	PrincipalType string // User | Group | Computer | Unknown
	IsAllow       bool
	AccessType    string // "Allow" | "Deny"
	AccessMask    uint32
	Rights        []string // human-readable: GenericAll, WriteDacl, etc.
	ObjectType    string   // GUID → name (e.g. DS-Replication-Get-Changes)
	InheritedFrom string
	IsInherited   bool
	// InheritOnly is set for an ACE carrying INHERIT_ONLY_ACE (0x08): it grants nothing on the
	// object it sits on and only flows to descendants. Effective-ACE lists drop these; they are
	// kept in ObjectACL/OU InheritableACEs for delegation analysis.
	InheritOnly bool `json:"inheritOnly,omitempty"`
	// Inheritable is set when the ACE flows to child objects (CONTAINER_INHERIT 0x02 or
	// OBJECT_INHERIT 0x01) and NO_PROPAGATE_INHERIT is not limiting it to the object itself.
	Inheritable bool `json:"inheritable,omitempty"`
	// InheritedObjectType names the child object class an inheritable object ACE applies to
	// ("user", "computer", "group", ... or the schema GUID if unknown). Empty = all classes.
	InheritedObjectType string `json:"inheritedObjectType,omitempty"`
}

type ObjectACL struct {
	// ObjectGUID is the directory objectGUID, upper case without braces (empty when not collected).
	ObjectGUID string `json:"objectGUID,omitempty"`
	ObjectDN   string
	ObjectType string // domain | ou | gpo | group | user | computer | ca | template | gmsa | container | kds | dfsr | schema | schemaobject
	OwnerSID   string
	OwnerName  string
	ACEs       []ACE
	// InheritableACEs are the ACEs on this object that flow to descendants (including
	// inherit-only ones that grant nothing on the object itself).
	InheritableACEs []ACE `json:"inheritableACEs,omitempty"`
	// ACESet and InheritableSet stand for the two lists in JSON: a 1-based index into
	// ScanData.ACESets (see scandata_json.go). They are 0 in memory.
	ACESet         int `json:"aceSet,omitempty"`
	InheritableSet int `json:"inheritableSet,omitempty"`
}

// gMSA / MSA
type ManagedServiceAccount struct {
	ID                          string
	SAMAccountName              string
	DN                          string
	IsGMSA                      bool
	PasswordLastSet             *time.Time
	PrincipalsAllowedToRetrieve []string
	SPNs                        []string
	// PasswordIntervalDays is msDS-ManagedPasswordInterval (default 30).
	PasswordIntervalDays int `json:"passwordIntervalDays,omitempty"`
}

// DelegatedMSA is a Windows Server 2025 delegated managed service account (objectClass
// msDS-DelegatedManagedServiceAccount).
type DelegatedMSA struct {
	SAMAccountName string
	DN             string
	SID            string
	// State is msDS-DelegatedMSAState; 2 marks a completed migration (the value BadSuccessor sets).
	State int
	// PrecededBy is msDS-ManagedAccountPrecededByLink: the DN of the account this dMSA
	// supersedes and whose privileges it receives in its Kerberos PAC.
	PrecededBy string `json:"precededBy,omitempty"`
	// PrincipalsAllowedToRetrieve is from msDS-GroupMSAMembership (who may read its password).
	PrincipalsAllowedToRetrieve []string `json:"principalsAllowedToRetrieve,omitempty"`
	OwnerSID                    string   `json:"ownerSID,omitempty"`
	ACEs                        []ACE    `json:"aces,omitempty"`
}

// KDSRootKey is one msKds-ProvRootKey object (CN=Master Root Keys,CN=Group Key Distribution
// Service,CN=Services,<config NC>). Its msKds-RootKeyData lets the holder compute every gMSA
// and dMSA password in the forest offline (Golden gMSA / Golden dMSA). The key data itself is
// never read; only the object's name, creation time and DACL.
type KDSRootKey struct {
	DN         string
	CreateTime *time.Time `json:"createTime,omitempty"`
	OwnerSID   string     `json:"ownerSID,omitempty"`
	ACEs       []ACE      `json:"aces,omitempty"`
}

// ShadowPrincipal is an msDS-ShadowPrincipal object (PAM trust, Windows Server 2016). Its
// members get ShadowSID in their Kerberos tickets without being members of that group.
type ShadowPrincipal struct {
	DN        string
	Name      string
	ShadowSID string
	Members   []string `json:"members,omitempty"` // DNs
	OwnerSID  string   `json:"ownerSID,omitempty"`
	ACEs      []ACE    `json:"aces,omitempty"`
}

// AuthNPolicy is an msDS-AuthNPolicy object (Windows Server 2012 R2).
type AuthNPolicy struct {
	DN       string
	Name     string
	Enforced bool // false = audit only
	// RestrictsUserLogon is true when msDS-UserAllowedToAuthenticateFrom is set, so a user the
	// policy covers can only get a TGT from the devices it allows.
	RestrictsUserLogon bool
}

// AuthNPolicySilo is an msDS-AuthNPolicySilo object. An account belongs to it only when the silo
// lists the account and the account names the silo.
type AuthNPolicySilo struct {
	DN         string
	Name       string
	Enforced   bool
	Members    []string `json:"members,omitempty"` // DNs
	UserPolicy string   `json:"userPolicy,omitempty"`
}

// Domain environment
type DomainInfo struct {
	FQDN                           string
	NetBIOS                        string
	SID                            string
	DomainFunctionalLevel          int
	ForestFunctionalLevel          int
	ForestFunctionalLevelCollected bool // false = the forest-level query failed/wasn't reached (e.g. BloodHound import), not "Windows 2000"
	SchemaVersion                  int
	IsRecycleBinEnabled            bool
	RecycleBinCollected            bool // false = the Partitions msDS-EnabledFeature query failed, not "confirmed disabled"
	EntraIDSyncDetected            bool
	EntraIDSSOAccount              string // AZUREADSSOACC$
	MSOnlineAccount                string // MSOL_* account
	KRBTGTPasswordLastSet          *time.Time
	KRBTGTPasswordAge              int // days
	MachineAccountQuota            int
	PreAuth2kGroup                 string // "Pre-Windows 2000 Compatible Access" members
	Pre2kGroupPermissive           bool
	// Pre2kCollected is true when the Pre-Windows 2000 Compatible Access group (S-1-5-32-554)
	// was read; Pre2kMembers lists its member SIDs/DNs.
	Pre2kCollected    bool     `json:"pre2kCollected,omitempty"`
	Pre2kMembers      []string `json:"pre2kMembers,omitempty"`
	OUCount           int
	PasswordPolicy    *PasswordPolicy // effective domain policy from domain root attrs
	LockoutPolicy     *LockoutPolicy
	TombstoneLifetime int  // days; 60 when the attribute is unset (AD default)
	SitesCollected    bool // SiteCount/SubnetCount are valid
	SiteCount         int
	SubnetCount       int
	WSUSTLSProbed     bool
	WSUSWeakTLS       []string
	// AzureADKerberosDetected is true when the Entra Kerberos server objects (AzureADKerberos$
	// computer or krbtgt_AzureAD account) exist in the domain.
	AzureADKerberosDetected bool `json:"azureADKerberosDetected,omitempty"`

	// SysvolReplication is what the directory says about how SYSVOL is replicated; nil when it was not read.
	SysvolReplication *SysvolReplication `json:"sysvolReplication,omitempty"`
	// ForceLogoffOff is the domain's forceLogoff attribute ("Network security: Force logoff when
	// logon hours expire"): true when sessions may go on after the logon hours of a user end. nil =
	// not read.
	ForceLogoffOff *bool `json:"forceLogoffOff,omitempty"`

	// ForestDomains are the DNS names of all domains of the forest, from their crossRef objects.
	// Trusts show only the domain's direct neighbours.
	ForestDomains []string `json:"forestDomains,omitempty"`

	// GPLinks are the GPOs linked at this domain's root. Only ExtraDomains entries use it: the
	// primary domain's links are ScanData.DomainGPLinks.
	GPLinks []GPLink `json:"gpLinks,omitempty"`
}

// SysvolReplication holds the objects under CN=System that set up SYSVOL replication.
type SysvolReplication struct {
	// MigrationState is msDFSR-Flags of CN=DFSR-GlobalSettings, the state of the migration from FRS
	// to DFSR: 0 start, 16 prepared, 32 redirected, 48 eliminated. nil = not set.
	MigrationState *int `json:"migrationState,omitempty"`
	DFSR           bool `json:"dfsr,omitempty"` // a DFSR replication group for SYSVOL exists
	FRS            bool `json:"frs,omitempty"`  // an FRS replica set for SYSVOL exists
}

// DisplaySpecifier holds the extension entries of one displaySpecifier object.
type DisplaySpecifier struct {
	DN      string
	Entries []string // adminContextMenu / adminPropertyPages / shell* values
}

// ScanData - top-level collection result
type ScanData struct {
	RunDate                     time.Time
	Version                     string
	Domain                      *DomainInfo
	DCs                         []DomainController
	Accounts                    []Account
	Computers                   []Computer
	Groups                      []Group
	OUs                         []OU
	Trusts                      []Trust
	CAs                         []CertificateAuthority
	CertTemplates               []CertTemplate
	OIDLinksCollected           bool
	PublishedTemplatesCollected bool
	// NTAuthThumbprints are the SHA-1 thumbprints of the certificates in
	// CN=NTAuthCertificates. Only CAs in this store can issue certificates that
	// DCs accept for Kerberos PKINIT / Schannel logon.
	NTAuthThumbprints []string
	NTAuthCollected   bool
	GPOs              []GPO
	// DomainGPLinks / SiteGPLinks hold gPLink entries on the domain root and on
	// AD sites. GPLinkScopeCollected is true only when domain, site and OU link
	// options were all read, so checks can tell which GPOs actually apply.
	DomainGPLinks         []GPLink
	SiteGPLinks           []SiteGPLinks
	GPLinkScopeCollected  bool
	FGPPs                 []FineGrainedPasswordPolicy
	FGPPsCollected        bool // false = the LDAP query failed/was skipped, not "no PSOs exist"
	DNSZones              []DNSZone
	ACLs                  []ObjectACL
	GMSAs                 []ManagedServiceAccount
	GMSAsCollected        bool // false = the LDAP query failed/was skipped, not "no gMSAs exist"
	DSHeuristics          string
	DSHeuristicsCollected bool // true when the dSHeuristics read succeeded (an empty value then means "not set")
	DisplaySpecifiers     []DisplaySpecifier
	// BitLockerRecoveryACLs holds the DACL of each msFVE-RecoveryInformation object found
	// under a computer account. nil = not collected; empty = collected, none found.
	BitLockerRecoveryACLs []ObjectACL
	// SchemaAttributeNames maps the schemaIDGUID of attributes whose GUID differs per forest
	// (legacy LAPS ms-Mcs-AdmPwd; also the Windows LAPS attributes) to their lDAPDisplayName, as
	// read from this forest's schema. ACE object types are named from it.
	SchemaAttributeNames map[string]string `json:"schemaAttributeNames,omitempty"`

	// ADSites holds every AD site with its DACL and DCs (who can link GPOs to a site, and which
	// sites hold DCs). ADSitesCollected is false when the site search failed or did not run.
	ADSites          []ADSite `json:"adSites,omitempty"`
	ADSitesCollected bool     `json:"adSitesCollected,omitempty"`
	// DMZSites are the AD sites the person running the scan named as a DMZ (--dmz-sites).
	DMZSites []string `json:"dmzSites,omitempty"`
	// SysvolOrphanFolders lists Policies\{GUID} folders found in SYSVOL with no matching GPO in
	// AD; SysvolListed is true when SYSVOL's Policies folder was listed.
	SysvolOrphanFolders []string `json:"sysvolOrphanFolders,omitempty"`
	SysvolListed        bool     `json:"sysvolListed,omitempty"`
	// NetlogonScanned is true when SYSVOL's scripts folder (the NETLOGON share) was listed and
	// its logon scripts read, none left out (see Coverage.NetlogonCut); NetlogonScripts counts the script
	// files read. LogonScriptCredentials are the lines in those scripts that hold a literal credential.
	NetlogonScanned        bool                    `json:"netlogonScanned,omitempty"`
	NetlogonScripts        int                     `json:"netlogonScripts,omitempty"`
	LogonScriptCredentials []LogonScriptCredential `json:"logonScriptCredentials,omitempty"`
	// ACESets holds the permission lists that several objects share. Only used in JSON.
	ACESets [][]ACE `json:"aceSets,omitempty"`
	// ShareSearch is the result of --search-shares; nil when it did not run.
	ShareSearch *ShareSearch `json:"shareSearch,omitempty"`
	// Coverage records what this scan actually collected, so rules can answer NotEvaluable
	// instead of Secure when their input was never gathered. nil on data that predates it.
	Coverage *Coverage `json:"coverage,omitempty"`
	// DMSAs are the delegated managed service accounts (Windows Server 2025 schema);
	// DMSAsCollected is false when the search failed or was not run.
	DMSAs          []DelegatedMSA `json:"dmsas,omitempty"`
	DMSAsCollected bool           `json:"dmsasCollected,omitempty"`
	// KDSRootKeys are the KDS root keys visible to the scanning account (by default only
	// forest-root Domain Admins, Enterprise Admins and SYSTEM can see them, so an empty list
	// from a non-admin scan does not mean there is no key).
	KDSRootKeys          []KDSRootKey `json:"kdsRootKeys,omitempty"`
	KDSRootKeysCollected bool         `json:"kdsRootKeysCollected,omitempty"`
	// ShadowPrincipals are the forest's PAM shadow principals and ShadowContainerACL the DACL of
	// the container that holds them (nil when there is none or it was not readable).
	ShadowPrincipals          []ShadowPrincipal `json:"shadowPrincipals,omitempty"`
	ShadowContainerACL        *ObjectACL        `json:"shadowContainerACL,omitempty"`
	ShadowPrincipalsCollected bool              `json:"shadowPrincipalsCollected,omitempty"`
	// AuthNPolicies and AuthNSilos are the forest's authentication policies and policy silos.
	AuthNPolicies          []AuthNPolicy     `json:"authNPolicies,omitempty"`
	AuthNSilos             []AuthNPolicySilo `json:"authNSilos,omitempty"`
	AuthNPoliciesCollected bool              `json:"authNPoliciesCollected,omitempty"`
	// DeletedObjectsACL is the DACL of CN=Deleted Objects; nil when it could not be read.
	DeletedObjectsACL *ObjectACL `json:"deletedObjectsACL,omitempty"`

	// ReplMetadata holds msDS-ReplAttributeMetaData (when each attribute last changed at its
	// originating DC) for the domain root, AdminSDHolder and sensitive accounts, computers,
	// groups and GPOs. ReplMetadataCollected is false when the step failed or did not run.
	ReplMetadata          []ReplObjectMeta `json:"replMetadata,omitempty"`
	ReplMetadataCollected bool             `json:"replMetadataCollected,omitempty"`

	// SCCM is what Configuration Manager publishes in AD (System Management container, sites,
	// management points) plus WDS PXE servers. nil = not collected. The container's DACL is in
	// ACLs with ObjectType "sccm".
	SCCM *SCCMInfo `json:"sccm,omitempty"`

	// WMIFilters are the domain's Group Policy WMI filters; WMIFiltersCollected is false when
	// the search failed or did not run.
	WMIFilters          []WMIFilter `json:"wmiFilters,omitempty"`
	WMIFiltersCollected bool        `json:"wmiFiltersCollected,omitempty"`
	// SysvolACLs are NTFS permissions of SYSVOL folders, GPO files and logon scripts, read over
	// SMB with the SYSVOL fetch. SysvolACLsCollected is false for a local --sysvol copy (copies
	// do not keep the DC's permissions) or when the reads failed.
	SysvolACLs          []SysvolACL `json:"sysvolAcls,omitempty"`
	SysvolACLsCollected bool        `json:"sysvolAclsCollected,omitempty"`

	// Events is authentication telemetry read from exported DC event logs (kad --evtx).
	// nil = no logs were given.
	Events *EventTelemetry `json:"events,omitempty"`

	// ExtraDomains are the other domains of a multi-domain input (a merged BloodHound forest
	// export). Rules that judge a domain as a whole run once for each; the attack graph models every
	// domain listed here with its own domain node, Tier-0 groups and GPO links.
	ExtraDomains []DomainInfo `json:"extraDomains,omitempty"`
	// Containers are the AD containers (CN=Users, CN=Computers, CN=System and the like) read from
	// the input. The graph gives each a node and Contains edges to the objects under it.
	Containers []ADContainer `json:"containers,omitempty"`
}

// ADContainer is a non-OU container object.
type ADContainer struct {
	DN           string `json:"dn"`
	Name         string `json:"name,omitempty"`
	ObjectID     string `json:"objectId,omitempty"`
	ACLProtected bool   `json:"aclProtected,omitempty"`
}

// EventTelemetry summarizes DC event logs (.evtx) for the rules that need event data.
type EventTelemetry struct {
	Files  int        `json:"files"`
	Events int        `json:"events"`
	From   *time.Time `json:"from,omitempty"`
	To     *time.Time `json:"to,omitempty"`
	// Channels counts events per log (Security, System, Directory Service, ...), so a rule can
	// tell "this log was not given" from "the log had no such event".
	Channels map[string]int `json:"channels,omitempty"`
	// LogonEvents counts 4624 events; NTLMLogons those that used NTLM.
	LogonEvents int `json:"logonEvents,omitempty"`
	NTLMLogons  int `json:"ntlmLogons,omitempty"`
	// LegacyAuth lists NTLMv1 and LM logons (4624 LmPackageName), grouped by user and source.
	LegacyAuth []AuthUse `json:"legacyAuth,omitempty"`
	// NTLMAudit lists NTLM authentications the DC audited (NTLM/Operational 8004).
	NTLMAudit []AuthUse `json:"ntlmAudit,omitempty"`
	// InsecureLDAPBinds lists clients that bound without signing or with a cleartext simple bind
	// (Directory Service 2889), and LDAPS binds without channel binding (3039).
	InsecureLDAPBinds []AuthUse `json:"insecureLdapBinds,omitempty"`
	// LDAPBindSummary holds the DC's daily 2887 counts: [simple binds without TLS, unsigned SASL].
	UnsignedLDAPSimple int `json:"unsignedLdapSimple,omitempty"`
	UnsignedLDAPSASL   int `json:"unsignedLdapSasl,omitempty"`
	// KerberosRC4 lists KDC events 201-209 (Kerberos-Key-Distribution-Center) about RC4 use or
	// accounts without AES keys.
	KerberosRC4 []AuthUse `json:"kerberosRc4,omitempty"`
	// KDCEvents counts events from the Kerberos Key Distribution Center source (any ID), so the
	// RC4 rule knows the DCs' System log was given.
	KDCEvents int `json:"kdcEvents,omitempty"`
	// SkippedFiles names the .evtx files that could not be read ("file name: reason"); the events
	// of the other files are still used.
	SkippedFiles []string `json:"skippedFiles,omitempty"`
	// SkippedRecords counts the event records of the files read that could not be decoded.
	SkippedRecords int `json:"skippedRecords,omitempty"`
	// Truncated names the lists that hold only part of what the logs had, by JSON list name
	// (legacyAuth, ntlmAudit, insecureLdapBinds, kerberosRc4), with the number of events not
	// listed. A rule must never read a truncated list as clean.
	Truncated map[string]int `json:"truncated,omitempty"`
}

// AuthUse is one grouped authentication observation.
type AuthUse struct {
	EventID  int        `json:"eventId"`
	User     string     `json:"user,omitempty"`
	Source   string     `json:"source,omitempty"` // workstation, client IP or service
	Detail   string     `json:"detail,omitempty"` // package, bind type or event text
	Computer string     `json:"computer,omitempty"`
	Count    int        `json:"count"`
	LastSeen *time.Time `json:"lastSeen,omitempty"`
}

// SCCMInfo is Configuration Manager's footprint in Active Directory.
type SCCMInfo struct {
	ContainerDN      string                `json:"containerDn,omitempty"`
	ContainerExists  bool                  `json:"containerExists"`
	Sites            []SCCMSite            `json:"sites,omitempty"`
	ManagementPoints []SCCMManagementPoint `json:"managementPoints,omitempty"`
	// PXEHosts are computers with an IntelliMirror (WDS PXE) service connection point.
	PXEHosts []string `json:"pxeHosts,omitempty"`
	// PXENotRead is true when the search for them failed.
	PXENotRead bool `json:"pxeNotRead,omitempty"`
}

// SCCMSite is an mSSMSSite object.
type SCCMSite struct {
	Name     string `json:"name"`
	SiteCode string `json:"siteCode,omitempty"`
	DN       string `json:"dn,omitempty"`
}

// SCCMManagementPoint is an mSSMSManagementPoint object.
type SCCMManagementPoint struct {
	Name        string `json:"name"`
	DNSHostName string `json:"dnsHostName,omitempty"`
	SiteCode    string `json:"siteCode,omitempty"`
	Default     bool   `json:"default,omitempty"`
	DN          string `json:"dn,omitempty"`
}

// ReplAttrMeta is one value of msDS-ReplAttributeMetaData (a DS_REPL_ATTR_META_DATA entry).
type ReplAttrMeta struct {
	Attribute             string     `json:"attribute"`
	Version               int        `json:"version,omitempty"`
	LastOriginatingChange *time.Time `json:"lastOriginatingChange,omitempty"`
	// OriginatingDSA is the DN of the NTDS Settings object of the DC where the change was made.
	OriginatingDSA string `json:"originatingDsa,omitempty"`
}

// ReplObjectMeta is the replication metadata of one object.
type ReplObjectMeta struct {
	DN   string `json:"dn"`
	SID  string `json:"sid,omitempty"`
	Kind string `json:"kind"` // domain | adminsdholder | account | computer | group | gpo
	Name string `json:"name,omitempty"`
	// Tier0 is true for objects KeylineAD treats as Tier-0 (privileged accounts and groups,
	// DCs, the domain root, AdminSDHolder, krbtgt and Entra Connect accounts).
	Tier0      bool           `json:"tier0,omitempty"`
	Attributes []ReplAttrMeta `json:"attributes"`
}

// Attr returns the metadata entry for an attribute (case-insensitive), or nil.
func (o ReplObjectMeta) Attr(name string) *ReplAttrMeta {
	for i := range o.Attributes {
		if equalFoldASCII(o.Attributes[i].Attribute, name) {
			return &o.Attributes[i]
		}
	}
	return nil
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// Coverage says which collection steps ran and succeeded. Rules must treat a false field as
// "not collected", never as "collected and nothing found".
type Coverage struct {
	Source          string `json:"source,omitempty"`          // "ldap" | "bloodhound" | "json"
	Sysvol          bool   `json:"sysvol,omitempty"`          // GPO files parsed from SYSVOL
	LogonTimestamps bool   `json:"logonTimestamps,omitempty"` // lastLogonTimestamp/pwdLastSet/whenCreated read
	Trusts          bool   `json:"trusts,omitempty"`
	OUs             bool   `json:"ous,omitempty"`
	AllACLs         bool   `json:"allAcls,omitempty"`  // --all-acls: DACL of every user/group/computer
	DCProbes        bool   `json:"dcProbes,omitempty"` // --profile full DC wire/registry probes ran
	CAProbes        bool   `json:"caProbes,omitempty"`
	HostSweep       bool   `json:"hostSweep,omitempty"` // --sweep-hosts ran
	TemplateACLs    bool   `json:"templateAcls,omitempty"`
	// SysvolPolicyCut and SysvolScriptCut are true when GPO policy files or GPO scripts exist that
	// were not read: the scan account may not open them, the connection broke, or the SYSVOL copy
	// reached its size limit. A rule that finds nothing in the files that were read is then not
	// Secure when a missing one could change that. SysvolCutGPOs names the GPOs ({GUID}) whose
	// policy files are missing, also ones that AD does not show to the scan account; it is empty
	// when they are not known. NetlogonCut is the same for NETLOGON scripts.
	SysvolPolicyCut bool     `json:"sysvolPolicyCut,omitempty"`
	SysvolScriptCut bool     `json:"sysvolScriptCut,omitempty"`
	SysvolCutGPOs   []string `json:"sysvolCutGpos,omitempty"`
	NetlogonCut     bool     `json:"netlogonCut,omitempty"`
	// SysvolListingCut is true when it is not known for every policy folder whether it exists or
	// belongs to a GPO, SysvolACLsCut when some SYSVOL permissions could not be read.
	SysvolListingCut bool `json:"sysvolListingCut,omitempty"`
	SysvolACLsCut    bool `json:"sysvolAclsCut,omitempty"`
	// HiddenGPOs are the linked GPOs ({GUID}) that exist but that the scan account may not read.
	// UncheckedGPOs are those for which it could not be told whether they exist.
	HiddenGPOs    []string `json:"hiddenGpos,omitempty"`
	UncheckedGPOs []string `json:"uncheckedGpos,omitempty"`
	// UnreadACLs lists the kinds of critical objects of which some permissions could not be read:
	// "domain" (its root), "adminsdholder", "ou" (Domain Controllers), "schema", "pki" and "admins"
	// (groups and users with adminCount=1), "containers" (Users and Computers), "kds" (KDS root key
	// containers), "dfsr" (replication settings of SYSVOL) and "schemaobjects" (schema classes). A
	// rule that finds nothing in the rest is not Secure.
	UnreadACLs []string `json:"unreadAcls,omitempty"`
	// DNSZones is true when the AD-integrated DNS zone searches succeeded (zones may be empty).
	DNSZones bool `json:"dnsZones,omitempty"`
	// GroupMembers is false when some large group's member list could not be fully read.
	GroupMembers bool `json:"groupMembers,omitempty"`
	// Notes lists steps that failed, in plain words, for the report's scope section.
	Notes []string `json:"notes,omitempty"`
	// ImportWarnings are the problems an import found in its input files (a file cut off, a
	// record count that does not match meta.count, an empty file). They are also in Notes; this
	// list lets the CLI and UI show them prominently.
	ImportWarnings []string `json:"importWarnings,omitempty"`
	// ScanAccount is the sAMAccountName the scan bound as (used to tell whether attributes that
	// only administrators can read were visible to the scan).
	ScanAccount string `json:"scanAccount,omitempty"`
	// Descriptions is true when a BloodHound import carried user descriptions and the
	// userpassword/unixpassword properties (SharpHound collects them), so the credential-hint
	// rule can run on imported data.
	Descriptions bool `json:"descriptions,omitempty"`
	// UserUACFlags is true when a BloodHound import carried every user's userAccountControl
	// flags (the useraccountcontrol or encryptedtextpwdallowed property newer SharpHound
	// writes), so the reversible-encryption and DES-only rules can run on imported data.
	UserUACFlags bool `json:"userUacFlags,omitempty"`
	// ComputerUAC is true when a BloodHound import carried every computer's userAccountControl
	// (useraccountcontrol or passwordnotreqd), so PASSWD_NOTREQD on computers is known.
	ComputerUAC bool `json:"computerUac,omitempty"`
	// TemplateFlags is true when a BloodHound import carried the certificate templates'
	// enrollment flags (nosecurityextension / enrollmentflag), so ESC9 can run on imported data.
	TemplateFlags bool `json:"templateFlags,omitempty"`
	// LogonScripts is true when scriptPath was read with every account.
	LogonScripts bool `json:"logonScripts,omitempty"`
	// CredentialRoaming is true when the credential roaming attribute search ran.
	CredentialRoaming bool `json:"credentialRoaming,omitempty"`
	// ReplMetadata is true when msDS-ReplAttributeMetaData was read for the sensitive objects, all of
	// them (ScanData.ReplMetadataCollected is true for some, too).
	ReplMetadata bool `json:"replMetadata,omitempty"`
	// SourceFiles records what each collected source file contributed, so the report can show
	// per-file completeness ("ous.json: 12 records") instead of only "the step ran". A file
	// that was present but contributed nothing is the signal a coarse boolean cannot give.
	SourceFiles []SourceFile `json:"sourceFiles,omitempty"`
	// UnresolvedSIDs counts the distinct ACE/owner SIDs that match no object in the dataset and
	// no well-known SID. These are not parse failures: the reference is intact but points at a
	// principal that was never collected (another domain, a host-local group, a deleted object),
	// so any finding naming one shows a raw SID instead of a name.
	UnresolvedSIDs int `json:"unresolvedSids,omitempty"`
	// UnresolvedSIDSample holds a few of those SIDs, sorted, so the gap is actionable.
	UnresolvedSIDSample []string `json:"unresolvedSidSample,omitempty"`
}

// SourceFile records how many records one collected source file contributed.
type SourceFile struct {
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
	// Records is how many records were parsed into the model.
	Records int `json:"records"`
	// Skipped is how many were dropped because they did not match the expected schema.
	Skipped int `json:"skipped,omitempty"`
}

// Check result types
type Outcome string

const (
	OutcomeVulnerable   Outcome = "Vulnerable"
	OutcomeSecure       Outcome = "Secure"
	OutcomeNotEvaluable Outcome = "NotEvaluable"
)

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityModerate Severity = "moderate"
	SeverityLow      Severity = "low"
)

type CheckResult struct {
	TestID             string
	Name               string
	Category           string
	Severity           Severity
	Weight             int // 1–10
	StarRating         int // effort to fix, 1-5
	IsEasyWin          bool
	Outcome            Outcome
	NotEvaluableReason string
	AffectedCount      int
	AffectedObjects    []AffectedObject
	Description        string
	HackerInsight      string
	Remediation        string
	IsCustom           bool
	AnalystNotes       string
}

type AffectedObject struct {
	ID          string
	Type        string // account | computer | group | gpo | template | ca
	DisplayName string
	DN          string
}

type ScanSummary struct {
	Total        int
	Vulnerable   int
	Secure       int
	NotEvaluable int
	Critical     int
	High         int
	Moderate     int
	Low          int
	EasyWins     int
	// NotGradable is true when too little was read for a score (ScanData.Gradable). Findings may
	// still be true.
	NotGradable bool `json:",omitempty"`
}

// HasDirectory reports whether the data holds any user, group, computer or domain controller.
// Every domain has all of them, so data with none comes from a read that was refused.
func (d *ScanData) HasDirectory() bool {
	return len(d.Accounts)+len(d.Groups)+len(d.Computers)+len(d.DCs) > 0
}

// Gradable reports whether enough was read for a score. A read of the directory itself has to
// return users, groups and a DC, because it could see them if it was allowed to. An import may
// cover a part of the domain on purpose: any object is enough.
func (d *ScanData) Gradable() bool {
	if d.Coverage != nil && (d.Coverage.Source == "ldap" || d.Coverage.Source == "adexplorer") {
		return len(d.Accounts) > 0 && len(d.Groups) > 0 && len(d.DCs) > 0
	}
	return d.HasDirectory()
}

type ScanResult struct {
	ScanID    string
	ScannedAt time.Time
	Domain    string
	Score     int
	Summary   ScanSummary
	Checks    []CheckResult
	ScanData  *ScanData
	// ScoreAvailable is false when no rule could be evaluated or too little was read
	// (ScanData.Gradable): Score is then meaningless and is
	// shown as "N/A" (results saved before this field existed: see scoring.Available).
	ScoreAvailable bool `json:"ScoreAvailable,omitempty"`
}

// ShareSearch is what --search-shares covered and found.
type ShareSearch struct {
	Hosts   int `json:"hosts"`   // tried
	Reached int `json:"reached"` // let the scan account list their shares
	Shares  int `json:"shares"`  // non-default shares it could read
	Files   int `json:"files"`   // text files read
	// Denied counts shares, folders and files the scan account was not allowed to open.
	Denied int `json:"denied,omitempty"`
	// Truncated lists hosts that were searched only in part: a size, depth or time limit was reached,
	// or a folder or file failed to open for a reason other than permissions.
	Truncated []string       `json:"truncated,omitempty"`
	Findings  []ShareFinding `json:"findings,omitempty"`
}

// ShareFinding is one credential in a file on a share. Account is the domain
// account it belongs to when the file names one, and Readers the SIDs the file's NTFS
// permissions let read it (the share's own permissions can be narrower).
type ShareFinding struct {
	Host    string   `json:"host"`
	Share   string   `json:"share"`
	Path    string   `json:"path"`
	LineNum int      `json:"lineNum"`
	Reason  string   `json:"reason"`
	Secret  string   `json:"secret,omitempty"` // masked: first character only
	Account string   `json:"account,omitempty"`
	Readers []string `json:"readers,omitempty"`
}

// LogonScriptCredential is one script line in NETLOGON that holds a literal credential. File is
// the path relative to the NETLOGON share with forward slashes. Line holds the masked secret only;
// scans up to v0.4.0 stored the whole line there, with one secret masked.
type LogonScriptCredential struct {
	File    string `json:"file"`
	LineNum int    `json:"lineNum"`
	Reason  string `json:"reason"`
	Line    string `json:"line"`
}
