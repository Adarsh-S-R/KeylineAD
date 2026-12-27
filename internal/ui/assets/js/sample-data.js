export function buildDemoScanData() {
  const now = new Date();
  const daysAgo = (d) => new Date(now.getTime() - d * 86400 * 1000).toISOString();
  return {
    Domain: {
      FQDN: "corp.local",
      NetBIOS: "CORP",
      SID: "S-1-5-21-1000-2000-3000",
      DomainFunctionalLevel: 6,
      ForestFunctionalLevel: 6,
      SchemaVersion: 88,
      IsRecycleBinEnabled: false,
      EntraIDSyncDetected: true,
      EntraIDSSOAccount: "AZUREADSSOACC$",
      MSOnlineAccount: "MSOL_4a8b9c12",
      KRBTGTPasswordLastSet: daysAgo(420),
      KRBTGTPasswordAge: 420,
      MachineAccountQuota: 10,
      PreAuth2kGroup: "Pre-Windows 2000 Compatible Access",
      Pre2kGroupPermissive: true,
      OUCount: 3
    },
    DSHeuristics: "0000002",
    DCs: [
      {
        Hostname: "DC01.corp.local",
        DN: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-1001",
        OperatingSystem: "Windows Server 2022 Standard",
        SupportedEncTypes: ["RC4-HMAC", "AES128-CTS-HMAC-SHA1-96", "AES256-CTS-HMAC-SHA1-96"],
        LastLogon: daysAgo(1),
        LDAPSigningEnforced: false,
        LDAPSChannelBinding: false,
        SupportsSMB1: false,
        SMBSigningRequired: true,
        SpoolerRunning: true,
        WebClientRunning: false
      },
      {
        Hostname: "DC02.corp.local",
        DN: "CN=DC02,OU=Domain Controllers,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-1002",
        OperatingSystem: "Windows Server 2019 Datacenter",
        SupportedEncTypes: ["DES-CBC-MD5", "RC4-HMAC", "AES256-CTS-HMAC-SHA1-96"],
        LastLogon: daysAgo(2),
        LDAPSigningEnforced: false,
        LDAPSChannelBinding: false,
        SupportsSMB1: true,
        SMBSigningRequired: false,
        SpoolerRunning: true,
        WebClientRunning: true
      }
    ],
    Accounts: [
      {
        SAMAccountName: "Administrator",
        DisplayName: "Built-in Administrator",
        UPN: "Administrator@corp.local",
        DN: "CN=Administrator,CN=Users,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-500",
        IsEnabled: true,
        IsActive: true,
        IsPrivileged: true,
        AdminCount: 1,
        UAC: 0x10200,
        PasswordNeverExpires: true,
        LastLogon: daysAgo(5),
        PasswordLastSet: daysAgo(450),
        MemberOf: ["CN=Domain Admins,CN=Users,DC=corp,DC=local"]
      },
      {
        SAMAccountName: "j.doe",
        DisplayName: "John Doe",
        UPN: "j.doe@corp.local",
        DN: "CN=John Doe,OU=Engineering,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-1105",
        IsEnabled: true,
        IsActive: true,
        UAC: 0x410000,
        PasswordNeverExpires: true,
        LastLogon: daysAgo(3),
        PasswordLastSet: daysAgo(210),
        MemberOf: ["CN=Domain Users,CN=Users,DC=corp,DC=local"]
      },
      {
        SAMAccountName: "svc_sql",
        DisplayName: "SQL Service Account",
        UPN: "svc_sql@corp.local",
        DN: "CN=svc_sql,OU=ServiceAccounts,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-1108",
        IsEnabled: true,
        IsActive: true,
        SPNs: ["MSSQLSvc/sql01.corp.local:1433"],
        UAC: 0x80200,
        DelegationType: "unconstrained",
        LastLogon: daysAgo(1),
        PasswordLastSet: daysAgo(620),
        IsPasswordStale: true,
        MemberOf: ["CN=Domain Users,CN=Users,DC=corp,DC=local"]
      },
      {
        SAMAccountName: "it_helpdesk",
        DisplayName: "IT Helpdesk Operator",
        UPN: "it_helpdesk@corp.local",
        DN: "CN=IT Helpdesk,OU=Operations,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-1112",
        IsEnabled: true,
        IsActive: true,
        DescriptionFlagged: true,
        LastLogon: daysAgo(4),
        PasswordLastSet: daysAgo(95),
        MemberOf: ["CN=IT Helpdesk,CN=Users,DC=corp,DC=local"]
      },
      {
        SAMAccountName: "svc_backup",
        DisplayName: "Backup Automation",
        UPN: "svc_backup@corp.local",
        DN: "CN=svc_backup,OU=ServiceAccounts,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-1118",
        IsEnabled: true,
        IsPrivileged: true,
        AdminCount: 1,
        UAC: 0x20,
        PasswordNotRequired: true,
        LastLogon: daysAgo(140),
        IsStaleLogin: true,
        PasswordLastSet: daysAgo(500),
        IsPasswordStale: true,
        MemberOf: ["CN=Backup Operators,CN=Builtin,DC=corp,DC=local"]
      },
      {
        SAMAccountName: "legacy_erp",
        DisplayName: "Legacy ERP Connector",
        UPN: "legacy_erp@corp.local",
        DN: "CN=legacy_erp,OU=ServiceAccounts,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-1122",
        IsEnabled: true,
        UAC: 0x210000,
        PasswordNeverExpires: true,
        AllowedToDelegateTo: ["cifs/FILESRV01.corp.local"],
        DelegationType: "constrained",
        LastLogon: daysAgo(20),
        PasswordLastSet: daysAgo(700),
        IsPasswordStale: true
      },
      {
        SAMAccountName: "Guest",
        DisplayName: "Guest",
        DN: "CN=Guest,CN=Users,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-501",
        IsEnabled: false,
        NeverLoggedOn: true
      },
      {
        SAMAccountName: "svc_legacy_sync",
        DisplayName: "Legacy Sync Service",
        UPN: "svc_legacy_sync@corp.local",
        DN: "CN=svc_legacy_sync,OU=ServiceAccounts,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-1130",
        IsEnabled: true,
        IsActive: true,
        UAC: 0x400200, // NORMAL_ACCOUNT | DONT_REQ_PREAUTH: AS-REP roastable
        LastLogon: daysAgo(60),
        PasswordLastSet: daysAgo(900),
        IsPasswordStale: true,
        MemberOf: ["CN=Domain Users,CN=Users,DC=corp,DC=local"]
      },
      {
        SAMAccountName: "ghost_admin",
        DisplayName: "Migrated Admin (ghost)",
        UPN: "ghost_admin@corp.local",
        DN: "CN=ghost_admin,OU=Engineering,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-1140",
        SIDHistory: ["S-1-5-21-1000-2000-3000-512"], // carries Domain Admins' RID from a migration that was never cleaned up
        IsEnabled: true,
        IsActive: true,
        UAC: 0x210000,
        LastLogon: daysAgo(30),
        PasswordLastSet: daysAgo(300),
        MemberOf: ["CN=Domain Users,CN=Users,DC=corp,DC=local"]
      }
    ],
    Computers: [
      {
        Name: "SQL01",
        DN: "CN=SQL01,OU=Servers,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-2001",
        OperatingSystem: "Windows Server 2022 Standard",
        IsEnabled: true,
        HasLAPS: true,
        SPNs: ["MSSQLSvc/sql01.corp.local:1433"],
        DelegationType: "resource-based",
        AllowedToActPrincipals: ["S-1-5-21-1000-2000-3000-1105"],
        LastLogon: daysAgo(1),
        PasswordLastSet: daysAgo(12)
      },
      {
        Name: "FILESRV01",
        DN: "CN=FILESRV01,OU=Servers,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-2002",
        OperatingSystem: "Windows Server 2008 R2 Enterprise",
        IsEnabled: true,
        IsLegacyOS: true,
        HasLAPS: false,
        DelegationType: "unconstrained",
        UAC: 0x81000,
        LastLogon: daysAgo(3),
        PasswordLastSet: daysAgo(180)
      },
      {
        Name: "JUMPBOX01",
        DN: "CN=JUMPBOX01,OU=Operations,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-2003",
        OperatingSystem: "Windows 11 Enterprise",
        IsEnabled: true,
        HasLAPS: true,
        LastLogon: daysAgo(1),
        PasswordLastSet: daysAgo(20)
      },
      {
        Name: "APPDEV01",
        DN: "CN=APPDEV01,OU=Engineering,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-2004",
        OperatingSystem: "Windows 10 Enterprise",
        IsEnabled: true,
        HasLAPS: false,
        LastLogon: daysAgo(120),
        IsStale: true,
        PasswordLastSet: daysAgo(190)
      }
    ],
    Groups: [
      {
        SAMAccountName: "Domain Admins",
        DN: "CN=Domain Admins,CN=Users,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-512",
        IsPrivileged: true,
        AdminCount: 1,
        Members: ["CN=Administrator,CN=Users,DC=corp,DC=local"]
      },
      {
        SAMAccountName: "Enterprise Admins",
        DN: "CN=Enterprise Admins,CN=Users,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-519",
        IsPrivileged: true,
        AdminCount: 1,
        Members: ["CN=Administrator,CN=Users,DC=corp,DC=local"]
      },
      {
        SAMAccountName: "Backup Operators",
        DN: "CN=Backup Operators,CN=Builtin,DC=corp,DC=local",
        SID: "S-1-5-32-551",
        IsPrivileged: true,
        AdminCount: 1,
        Members: ["CN=svc_backup,OU=ServiceAccounts,DC=corp,DC=local"]
      },
      {
        SAMAccountName: "DnsAdmins",
        DN: "CN=DnsAdmins,CN=Users,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-1101",
        IsPrivileged: true,
        Members: ["CN=IT Helpdesk,OU=Operations,DC=corp,DC=local"]
      },
      {
        SAMAccountName: "IT Helpdesk",
        DN: "CN=IT Helpdesk,CN=Users,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-2101",
        Members: ["CN=IT Helpdesk,OU=Operations,DC=corp,DC=local"]
      },
      {
        SAMAccountName: "Domain Users",
        DN: "CN=Domain Users,CN=Users,DC=corp,DC=local",
        SID: "S-1-5-21-1000-2000-3000-513",
        Members: [
          "CN=John Doe,OU=Engineering,DC=corp,DC=local",
          "CN=svc_sql,OU=ServiceAccounts,DC=corp,DC=local"
        ]
      }
    ],
    OUs: [
      {
        Name: "Engineering",
        DN: "OU=Engineering,DC=corp,DC=local",
        ProtectedFromDeletion: false,
        LinkedGPOs: ["{6AC1786C-016F-11D2-945F-00C04FB984F9}"],
        GPLinks: [{ GUID: "{6AC1786C-016F-11D2-945F-00C04FB984F9}", Order: 1 }]
      },
      {
        Name: "Operations",
        DN: "OU=Operations,DC=corp,DC=local",
        ProtectedFromDeletion: true,
        LinkedGPOs: ["{31B2F340-016D-11D2-945F-00C04FB984F9}"],
        GPLinks: [{ GUID: "{31B2F340-016D-11D2-945F-00C04FB984F9}", Order: 1 }]
      },
      {
        Name: "Servers",
        DN: "OU=Servers,DC=corp,DC=local",
        ProtectedFromDeletion: true,
        LinkedGPOs: ["{9A1B2C3D-0001-4444-8888-1234567890AB}"],
        GPLinks: [{ GUID: "{9A1B2C3D-0001-4444-8888-1234567890AB}", Order: 1 }]
      }
    ],
    GPLinkScopeCollected: true,
    // AD site holding both DCs (a Tier-0 site node in the graph). j.doe can write it, which
    // gives a WriteGPLink edge: linking a GPO to the site would run it on every DC.
    adSites: [
      {
        DN: "CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=corp,DC=local",
        Name: "Default-First-Site-Name",
        DCDNs: ["CN=DC01,OU=Domain Controllers,DC=corp,DC=local", "CN=DC02,OU=Domain Controllers,DC=corp,DC=local"],
        ACEs: [
          {
            PrincipalSID: "S-1-5-21-1000-2000-3000-1105",
            PrincipalName: "j.doe",
            PrincipalType: "User",
            IsAllow: true,
            AccessMask: 0x40000000,
            Rights: ["GenericWrite"]
          }
        ]
      }
    ],
    adSitesCollected: true,
    SiteGPLinks: [
      {
        SiteDN: "CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=corp,DC=local",
        Links: [{ GUID: "{31B2F340-016D-11D2-945F-00C04FB984F9}", Order: 1 }]
      }
    ],
    // What this sample "collected", so the Overview can show the coverage card.
    coverage: {
      source: "json",
      ous: true,
      trusts: true,
      logonTimestamps: true,
      groupMembers: true,
      templateAcls: true,
      dnsZones: true,
      notes: [
        "Sample lab: SYSVOL files were not read, so GPO file settings are not evaluated",
        "Sample lab: no host sweep or DC/CA protocol probes were run"
      ],
      scanAccount: "kad_audit"
    },
    GPOs: [
      {
        GUID: "{31B2F340-016D-11D2-945F-00C04FB984F9}",
        Name: "Default Domain Policy",
        DN: "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=corp,DC=local",
        FileSysPath: "\\\\corp.local\\SysVol\\corp.local\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}",
        PasswordPolicy: { MinLength: 8, MaxAge: 90, HistoryCount: 12, ComplexityEnabled: true, ReversibleEncryption: false },
        LockoutPolicy: { Threshold: 5, Duration: 15, ObservationWindow: 15 },
        LDAPServerIntegrity: 1,
        SMBSigningRequired: false
      },
      {
        GUID: "{6AC1786C-016F-11D2-945F-00C04FB984F9}",
        Name: "Workstation Drive Mapping",
        DN: "CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=corp,DC=local",
        FileSysPath: "\\\\corp.local\\SysVol\\corp.local\\Policies\\{6AC1786C-016F-11D2-945F-00C04FB984F9}",
        HasCpassword: true,
        OrphanedGPPPasswordFiles: ["\\\\corp.local\\SysVol\\corp.local\\Policies\\{6AC1786C-016F-11D2-945F-00C04FB984F9}\\Machine\\Preferences\\Groups\\Groups.xml"],
        ACEs: [
          {
            PrincipalSID: "S-1-5-21-1000-2000-3000-2101",
            PrincipalName: "IT Helpdesk",
            PrincipalType: "Group",
            IsAllow: true,
            AccessType: "Allow",
            AccessMask: 0x80000,
            Rights: ["WriteOwner"]
          }
        ]
      },
      {
        GUID: "{9A1B2C3D-0001-4444-8888-1234567890AB}",
        Name: "Server Hardening Baseline",
        DN: "CN={9A1B2C3D-0001-4444-8888-1234567890AB},CN=Policies,CN=System,DC=corp,DC=local",
        FileSysPath: "\\\\corp.local\\SysVol\\corp.local\\Policies\\{9A1B2C3D-0001-4444-8888-1234567890AB}",
        SMBSigningRequired: true,
        LDAPServerIntegrity: 2
      }
    ],
    Trusts: [
      {
        PartnerDN: "CN=partner.local,CN=System,DC=corp,DC=local",
        TrustType: 2,
        TrustDirection: 3,
        TrustAttributes: 0,
        IsActive: true
      },
      {
        PartnerDN: "CN=legacy-sub.corp.local,CN=System,DC=corp,DC=local",
        TrustType: 2,
        TrustDirection: 1,
        TrustAttributes: 4,
        IsActive: false
      }
    ],
    DNSZones: [
      { Name: "corp.local", IsADIntegrated: true, AllowsTransfer: false, AllowAnyTransfer: false },
      { Name: "_msdcs.corp.local", IsADIntegrated: true, AllowsTransfer: true, AllowAnyTransfer: true }
    ],
    GMSAs: [
      {
        SAMAccountName: "gmsa_web$",
        DN: "CN=gmsa_web,CN=Managed Service Accounts,DC=corp,DC=local",
        IsGMSA: true,
        PasswordLastSet: daysAgo(15),
        PrincipalsAllowedToRetrieve: ["S-1-5-21-1000-2000-3000-2001"],
        SPNs: ["HTTP/portal.corp.local"]
      }
    ],
    CAs: [
      {
        Name: "corp-DC01-CA",
        DN: "CN=corp-DC01-CA,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local",
        DNSName: "DC01.corp.local",
        RegistryCollected: true,
        EditFlags: 262144,
        ArbitrarySANAllowed: true
      }
    ],
    CertTemplates: [
      {
        Name: "CorpUserWebAuth",
        DN: "CN=CorpUserWebAuth,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local",
        SchemaVersion: 2,
        EnrolleeSuppliesSubject: true,
        EKUs: ["1.3.6.1.5.5.7.3.2"],
        ACEs: [
          {
            PrincipalSID: "S-1-5-21-1000-2000-3000-513",
            PrincipalName: "Domain Users",
            PrincipalType: "Group",
            IsAllow: true,
            AccessType: "Allow",
            AccessMask: 0x100,
            ObjectType: "Certificate-Enrollment (0e10c968-78fb-11d2-90d4-00c04f79dc55)",
            Rights: ["ExtendedRight"]
          }
        ]
      },
      {
        Name: "SmartCardDelegated",
        DN: "CN=SmartCardDelegated,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local",
        SchemaVersion: 2,
        EKUs: ["1.3.6.1.4.1.311.20.2.2"],
        ACEs: [
          {
            PrincipalSID: "S-1-5-21-1000-2000-3000-1112",
            PrincipalName: "it_helpdesk",
            PrincipalType: "User",
            IsAllow: true,
            AccessType: "Allow",
            AccessMask: 0x40000,
            Rights: ["WriteDacl"]
          }
        ]
      }
    ],
    ACLs: [
      {
        ObjectDN: "DC=corp,DC=local",
        ObjectType: "domain",
        ACEs: [
          {
            PrincipalSID: "S-1-5-21-1000-2000-3000-1112",
            PrincipalName: "it_helpdesk",
            PrincipalType: "User",
            IsAllow: true,
            AccessType: "Allow",
            AccessMask: 0x100,
            ObjectType: "DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)",
            Rights: ["ExtendedRight"]
          }
        ]
      },
      {
        ObjectDN: "CN=Domain Admins,CN=Users,DC=corp,DC=local",
        ObjectType: "group",
        ACEs: [
          {
            PrincipalSID: "S-1-5-21-1000-2000-3000-1108",
            PrincipalName: "svc_sql",
            PrincipalType: "User",
            IsAllow: true,
            AccessType: "Allow",
            AccessMask: 0x40000,
            Rights: ["WriteDacl"]
          }
        ]
      },
      {
        ObjectDN: "CN=AdminSDHolder,CN=System,DC=corp,DC=local",
        ObjectType: "adminsdholder",
        ACEs: [
          {
            PrincipalSID: "S-1-5-21-1000-2000-3000-2101",
            PrincipalName: "IT Helpdesk",
            PrincipalType: "Group",
            IsAllow: true,
            AccessType: "Allow",
            AccessMask: 0x10000000,
            Rights: ["GenericAll"]
          }
        ]
      }
    ]
  };
}
