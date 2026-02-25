package auth

import (
	"encoding/base64"
	"fmt"
	"os"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/sirupsen/logrus"
)

func NewKerberosCCacheAuthentication(realm, dchost, ccacheData string) (Authentication, error) {
	var ccache *credentials.CCache

	if _, err := os.Stat(ccacheData); err == nil { // file exists; read it
		if ccache, err = credentials.LoadCCache(ccacheData); err != nil {
			return nil, fmt.Errorf("failed to load ccache from file '%s': %s", ccacheData, err)
		}
		logrus.Debugf("loaded ccache from file '%s'", ccacheData)
	} else if raw, err := base64.StdEncoding.DecodeString(ccacheData); err == nil { // looks like base64, let's try!
		tmp := new(credentials.CCache)
		if err = tmp.Unmarshal(raw); err != nil {
			return nil, fmt.Errorf("failed to decode ccache from base64 data: %s", err)
		}
		ccache = tmp
		logrus.Debugf("loaded ccache from base64 data")
	} else {
		return nil, fmt.Errorf("don't know how to decode the ccache")
	}

	logrus.Debugf("parsed ccache: realm='%s', principal='%s'", ccache.GetClientRealm(), ccache.GetClientPrincipalName().PrincipalNameString())

	krb5Conf := getKrb5Conf(realm, dchost)
	krb5Client, err := client.NewFromCCache(ccache, krb5Conf, client.DisablePAFXFAST(true))
	if err != nil {
		return nil, fmt.Errorf("unable to create client from ccache: %s", err)
	}

	return &kerberosAuthentication{
		krb5Client: krb5Client,
	}, nil
}
