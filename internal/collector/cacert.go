package collector

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/go-ldap/ldap/v3"
)

// caCerts describes each certificate in a cACertificate attribute, in order. A value that does
// not parse keeps its thumbprint, so it still matches the thumbprint lists.
func caCerts(blobs [][]byte) []model.CACert {
	var out []model.CACert
	for _, raw := range blobs {
		if len(raw) == 0 {
			continue
		}
		sum := sha1.Sum(raw)
		c := model.CACert{Thumbprint: strings.ToUpper(hex.EncodeToString(sum[:]))}
		if cert, err := x509.ParseCertificate(raw); err == nil {
			c.Subject = cert.Subject.String()
			c.Issuer = cert.Issuer.String()
			c.SubjectKeyID = strings.ToUpper(hex.EncodeToString(cert.SubjectKeyId))
			c.AuthorityKeyID = strings.ToUpper(hex.EncodeToString(cert.AuthorityKeyId))
		}
		out = append(out, c)
	}
	return out
}

// enrollmentServiceCA reads one pKIEnrollmentService entry (an enterprise CA).
func enrollmentServiceCA(e *ldap.Entry) model.CertificateAuthority {
	_, aces := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
	certs := e.GetRawAttributeValues("cACertificate")
	sigAlg, keyAlg, keyBits := parseCACertInfo(certs)
	return model.CertificateAuthority{
		ObjectGUID:         objectGUID(e),
		Name:               e.GetAttributeValue("cn"),
		DN:                 e.GetAttributeValue("distinguishedName"),
		DNSName:            e.GetAttributeValue("dNSHostName"),
		EnabledTemplates:   e.GetAttributeValues("certificateTemplates"),
		ACEs:               aces,
		CertThumbprints:    certThumbprints(certs),
		Certs:              caCerts(certs),
		SignatureAlgorithm: sigAlg,
		PublicKeyAlgorithm: keyAlg,
		PublicKeyBits:      keyBits,
	}
}

// certificationAuthorityCA reads one certificationAuthority entry under CN=Certification
// Authorities that has no enrollment service of its name. rootOnly is false when the
// enrollment services could not be read, so kad cannot tell. Its certificate is kept in Certs,
// not CertThumbprints, which the NTAuth checks read for enterprise CAs.
func certificationAuthorityCA(e *ldap.Entry, rootOnly bool) model.CertificateAuthority {
	_, aces := parseSDRaw(e.GetRawAttributeValue("nTSecurityDescriptor"))
	certs := e.GetRawAttributeValues("cACertificate")
	sigAlg, keyAlg, keyBits := parseCACertInfo(certs)
	return model.CertificateAuthority{
		ObjectGUID:         objectGUID(e),
		Name:               e.GetAttributeValue("cn"),
		DN:                 e.GetAttributeValue("distinguishedName"),
		RootOnly:           rootOnly,
		ACEs:               aces,
		Certs:              caCerts(certs),
		SignatureAlgorithm: sigAlg,
		PublicKeyAlgorithm: keyAlg,
		PublicKeyBits:      keyBits,
	}
}
