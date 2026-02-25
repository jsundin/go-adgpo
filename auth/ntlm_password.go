package auth

import (
	"github.com/cloudsoda/go-smb2"
	"github.com/go-ldap/ldap/v3"
	"github.com/sirupsen/logrus"
)

type ntlmPasswordAuthentication struct {
	domain   string
	username string
	password string
}

func NewNtlmPasswordAuthentication(domain, username, password string) (Authentication, error) {
	return &ntlmPasswordAuthentication{
		domain:   domain,
		username: username,
		password: password,
	}, nil
}

func (a *ntlmPasswordAuthentication) LdapBind(ldapConn *ldap.Conn, spn string) error {
	logrus.Debugf("binding to ldap using ntlm password credentials: domain='%s', username='%s', password='%s'", a.domain, a.username, a.password)
	return ldapConn.NTLMBind(a.domain, a.username, a.password)
}

func (a *ntlmPasswordAuthentication) GetSmb2Initiator(spn string) smb2.Initiator {
	logrus.Debugf("creating smb2 ntlm password initiator: domain='%s', username='%s', password='%s'", a.domain, a.username, a.password)
	return &smb2.NTLMInitiator{
		User:     a.username,
		Password: a.password,
		Domain:   a.domain,
	}
}
