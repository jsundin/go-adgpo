package auth

import (
	"fmt"

	"github.com/cloudsoda/go-smb2"
	"github.com/go-ldap/ldap/v3"
	"github.com/go-ldap/ldap/v3/gssapi"
	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/sirupsen/logrus"
)

func getKrb5Conf(realm, dchost string) *config.Config {
	krb5Conf := config.New()
	krb5Conf.Realms = append(krb5Conf.Realms, config.Realm{
		Realm: realm,
		KDC:   []string{fmt.Sprintf("%s:88", dchost)},
	})
	return krb5Conf
}

type kerberosAuthentication struct {
	krb5Client *client.Client
}

func (a *kerberosAuthentication) LdapBind(ldapConn *ldap.Conn, spn string) error {
	ldapClient := &gssapi.Client{
		Client: a.krb5Client,
	}

	ldapBindRequest := &ldap.GSSAPIBindRequest{
		ServicePrincipalName: spn,
	}

	logrus.Debugf("attempting ldap bind using kerberos client and spn '%s'", spn)
	return ldapConn.GSSAPIBindRequestWithAPOptions(ldapClient, ldapBindRequest, []int{flags.APOptionMutualRequired})
}

func (a *kerberosAuthentication) GetSmb2Initiator(spn string) smb2.Initiator {
	logrus.Debugf("created smb2 kerberos initiator with spn '%s'", spn)
	return &smb2.Krb5Initiator{
		Client:    a.krb5Client,
		TargetSPN: spn,
	}
}
