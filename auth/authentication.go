package auth

import (
	"github.com/cloudsoda/go-smb2"
	"github.com/go-ldap/ldap/v3"
)

type Authentication interface {
	LdapBind(ldapConn *ldap.Conn, spn string) error
	GetSmb2Initiator(spn string) smb2.Initiator
}
