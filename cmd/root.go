package cmd

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/google/shlex"
	"github.com/jsundin/go-adgpo/auth"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

type GlobalFlags struct {
	Kerberos bool
	Domain   string
	Username string
	Hash     string
	Password string
	CCache   string
	DCHost   string

	SecureLdap bool
	LdapHost   string
	LdapPort   int
	LdapSPN    string

	SmbHost string
	SmbPort int
	SmbSPN  string

	LogLevel  string
	LdapDebug bool
}

func (gf GlobalFlags) GetAuthentication() (auth.Authentication, error) {
	if gf.Domain == "" {
		return nil, fmt.Errorf("no domain")
	}

	if gf.Kerberos {
		return gf.getKerberosAuthentication()
	}

	if gf.Username == "" {
		return nil, fmt.Errorf("no username")
	}

	if gf.Hash != "" {
		if hashBytes, err := hex.DecodeString(gf.Hash); err != nil {
			return nil, fmt.Errorf("bad hash: %s", err)
		} else {
			logrus.Debugf("creating ntlm hash authentication")
			return auth.NewNtlmHashAuthentication(gf.Domain, gf.Username, hashBytes)
		}
	}

	if gf.Password == "" {
		return nil, fmt.Errorf("no password")
	}
	logrus.Debugf("creating ntlm password authentication")
	return auth.NewNtlmPasswordAuthentication(gf.Domain, gf.Username, gf.Password)
}

func (gf GlobalFlags) getKerberosAuthentication() (auth.Authentication, error) {
	dcHost := gf.DCHost
	if dcHost == "" {
		dcHost = gf.LdapHost
	}

	realm := strings.ToUpper(gf.Domain)

	if gf.CCache != "" {
		logrus.Debugf("creating kerberos ccache authentication")
		return auth.NewKerberosCCacheAuthentication(realm, dcHost, gf.CCache)
	}

	if gf.Username == "" {
		return nil, fmt.Errorf("no kerberos username")
	}

	if gf.Password == "" {
		return nil, fmt.Errorf("no kerberos password")
	}

	logrus.Debugf("creating kerberos password authentication")
	return auth.NewKerberosPasswordAuthentication(realm, dcHost, gf.Username, gf.Password)
}

var globalFlags GlobalFlags

var rootCmd = &cobra.Command{
	Use:   "go-adgpo",
	Short: "AD GPO mischief",
}

func init() {
	if opts := os.Getenv("ADGPO_OPTS"); opts != "" {
		parts, err := shlex.Split(opts)
		if err != nil {
			panic(err)
		}
		rootCmd.SetArgs(parts)
	}

	pf := rootCmd.PersistentFlags()
	pf.SortFlags = false

	pf.BoolVarP(&globalFlags.Kerberos, "kerberos", "k", false, "use kerberos")
	pf.StringVarP(&globalFlags.Domain, "domain", "d", "", "domain")
	pf.StringVarP(&globalFlags.Username, "username", "u", "", "username")
	pf.StringVarP(&globalFlags.Password, "password", "p", "", "password")
	pf.StringVarP(&globalFlags.Hash, "pth", "H", "", "hash")
	pf.StringVar(&globalFlags.CCache, "ccache", "", "kerberos ccache file (filename or base64 encoded)")
	pf.StringVar(&globalFlags.DCHost, "dc-host", "", "kerberos kdc (defaults to ldap-host, ip is ok)")

	pf.BoolVar(&globalFlags.SecureLdap, "secure-ldap", false, "use ldaps")
	pf.StringVar(&globalFlags.LdapHost, "ldap-host", "", "ldap hostname")
	pf.IntVar(&globalFlags.LdapPort, "ldap-port", 0, "ldap port (defaults to 389 for non-secure ldap and 636 for secure)")
	pf.StringVar(&globalFlags.LdapSPN, "ldap-spn", "", "ldap spn (defaults to \"ldap/\" followed by the ldap hostname)")

	pf.StringVar(&globalFlags.SmbHost, "smb-host", "", "smb hostname (uses ldap hostname by default)")
	pf.IntVar(&globalFlags.SmbPort, "smb-port", 445, "smb port")
	pf.StringVar(&globalFlags.SmbSPN, "smb-spn", "", "smb spn (defaults to \"cifs/\" followed by the smb hostname)")

	pf.StringVar(&globalFlags.LogLevel, "loglevel", "info", "logrus loglevel (eg: debug, info, warn, error)")
	pf.BoolVar(&globalFlags.LdapDebug, "ldap-debug", false, "enable ldap debugging")
}

func Execute() {
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}
