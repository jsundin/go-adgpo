package auth

import (
	"github.com/jcmturner/gokrb5/v8/client"
)

func NewKerberosPasswordAuthentication(realm, dchost, username, password string) (Authentication, error) {
	krb5Conf := getKrb5Conf(realm, dchost)
	krb5Client := client.NewWithPassword(username, realm, password, krb5Conf, client.DisablePAFXFAST(true))

	return &kerberosAuthentication{
		krb5Client: krb5Client,
	}, nil
}
