package ldap

import (
	"crypto/tls"
	"fmt"

	"github.com/jsundin/go-adgpo/auth"
	"github.com/sirupsen/logrus"

	"github.com/go-ldap/ldap/v3"
	ldapv3 "github.com/go-ldap/ldap/v3"
)

const (
	DefaultNamingContextAttribute  = "defaultNamingContext"
	MachineExtensionNamesAttribute = "gPCMachineExtensionNames"
	UserExtensionNamesAttribute    = "gPCUserExtensionNames"
	VersionNumberAttribute         = "versionNumber"
	CNAttribute                    = "cn"
	DisplayNameAttribute           = "displayName"
	FileSysPathAttribute           = "gPCFileSysPath"
)

type Repository struct {
	ldapConn *ldapv3.Conn
}

func NewConnection(secureLdap bool, host string, configuredPort int, auth auth.Authentication, configuredSpn string, enableDebug bool) (*Repository, string, error) {
	if host == "" {
		return nil, "", fmt.Errorf("no host")
	}

	scheme := "ldap"
	port := 389
	spn := configuredSpn
	if secureLdap {
		scheme = "ldaps"
		port = 636
	}

	if configuredPort != 0 {
		port = configuredPort
	}

	if spn == "" {
		spn = "ldap/" + host
	}

	ldapURL := fmt.Sprintf("%s://%s:%d", scheme, host, port)
	return newConnectionInternal(ldapURL, auth, spn, enableDebug)
}

func (r *Repository) Close() error {
	return r.ldapConn.Close()
}

func newConnectionInternal(ldapURL string, auth auth.Authentication, spn string, enableDebug bool) (*Repository, string, error) {
	ldapConn, err := ldapv3.DialURL(ldapURL, ldapv3.DialWithTLSConfig(&tls.Config{InsecureSkipVerify: true}))
	if err != nil {
		return nil, "", err
	}
	if enableDebug {
		ldapConn.Debug = true
	}

	if err := auth.LdapBind(ldapConn, spn); err != nil {
		ldapConn.Close()
		return nil, "", err
	}

	res, err := ldapConn.Search(&ldapv3.SearchRequest{
		BaseDN:       "",
		Scope:        ldap.ScopeBaseObject,
		DerefAliases: ldap.NeverDerefAliases,
		Filter:       "(objectClass=*)",
		Attributes:   []string{DefaultNamingContextAttribute},
	})

	if len(res.Entries) != 1 {
		ldapConn.Close()
		return nil, "", fmt.Errorf("expected one root dse, found %d", len(res.Entries))
	}
	defaultNamingContext := res.Entries[0].GetAttributeValue(DefaultNamingContextAttribute)
	logrus.Infof("connected to ldap server '%s' with default naming context '%s'", ldapURL, defaultNamingContext)

	return &Repository{ldapConn: ldapConn}, defaultNamingContext, nil
}
