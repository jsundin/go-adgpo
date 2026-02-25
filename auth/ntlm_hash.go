package auth

import (
	"encoding/hex"

	"github.com/cloudsoda/go-smb2"
	"github.com/go-ldap/ldap/v3"
	"github.com/sirupsen/logrus"
)

type ntlmHashAuthentication struct {
	domain   string
	username string
	hash     []byte
}

func NewNtlmHashAuthentication(domain, username string, hash []byte) (Authentication, error) {
	return &ntlmHashAuthentication{
		domain:   domain,
		username: username,
		hash:     hash,
	}, nil
}

func (a *ntlmHashAuthentication) LdapBind(ldapConn *ldap.Conn, spn string) error {
	encodedHash := hex.EncodeToString(a.hash)
	logrus.Debugf("binding to ldap using ntlm hash credentials: domain='%s', username='%s', hash='%s'", a.domain, a.username, encodedHash)
	return ldapConn.NTLMBindWithHash(a.domain, a.username, encodedHash)

}

func (a *ntlmHashAuthentication) GetSmb2Initiator(spn string) smb2.Initiator {
	logrus.Debugf("creating smb2 ntlm hash initiator: domain='%s', username='%s', hash='%s'", a.domain, a.username, hex.EncodeToString(a.hash))
	return &smb2.NTLMInitiator{
		User:   a.username,
		Hash:   a.hash,
		Domain: a.domain,
	}
}
