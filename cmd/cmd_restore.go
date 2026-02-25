package cmd

import (
	"fmt"
	"os"
	"slices"

	"github.com/jsundin/go-adgpo/flightrecorder"
	"github.com/jsundin/go-adgpo/ldap"
	"github.com/jsundin/go-adgpo/smb"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

var restoreCmd = &cobra.Command{
	Use:  "restore",
	Args: cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		if lvl, err := logrus.ParseLevel(globalFlags.LogLevel); err != nil {
			panic(err)
		} else {
			logrus.SetLevel(lvl)
		}

		if err := restore(args[0], globalFlags); err != nil {
			logrus.Error(err)
			os.Exit(1)
		}
	},
}

func init() {
	restoreCmd.InheritedFlags().SortFlags = false
	f := restoreCmd.Flags()
	f.SortFlags = false

	rootCmd.AddCommand(restoreCmd)
}

func restore(filename string, gflags GlobalFlags) error {
	fr := flightrecorder.New()
	if err := fr.Load(filename); err != nil {
		return err
	}
	logrus.Infof("attempting to restore gpo '%s' (%s)", fr.GPOInfo.DisplayName, fr.GPOInfo.ID)

	auth, err := gflags.GetAuthentication()
	if err != nil {
		return err
	}

	ldapRepo, _, err := ldap.NewConnection(gflags.SecureLdap, gflags.LdapHost, gflags.LdapPort, auth, gflags.LdapSPN, gflags.LdapDebug)
	if err != nil {
		return fmt.Errorf("ldap connection failed: %s", err)
	}
	defer ldapRepo.Close()

	smbHost := fr.SMBInfo.SmbHost
	smbShare := fr.SMBInfo.Share
	if gflags.SmbHost != "" && gflags.SmbHost != smbHost {
		logrus.Debugf("overriding smb host '%s' with '%s'", smbHost, gflags.SmbHost)
		smbHost = gflags.SmbHost
	}

	smbRepo, err := smb.Mount(auth, smbHost, gflags.SmbPort, gflags.SmbSPN, smbShare)
	if err != nil {
		return fmt.Errorf("smb mount failed: %s", err)
	}
	defer smbRepo.Close()

	events := fr.Events
	slices.Reverse(events)
	for _, event := range events {
		switch ev := event.(type) {
		case *flightrecorder.UpdateGpoEvent:
			logrus.Debugf("attempting to restore gpo attributes for '%s'", ev.DN)
			if ver, err := ldapRepo.UpdateGpoAttributesNoRecord(ev.DN, ev.Attributes); err != nil {
				logrus.Errorf("failed to update gpo attributes for '%s': %s (proceeding anyway)", ev.DN, err)
			} else {
				logrus.Infof("restored gpo attributes for '%s', new version is '%d'", ev.DN, ver)
			}

		case *flightrecorder.CreateFileEvent:
			logrus.Debugf("attempting to delete created file '%s'", ev.Filename)
			if err := smbRepo.DeleteNoRecord(ev.Filename); err != nil {
				logrus.Errorf("failed to delete file '%s': %s (proceeding anyway)", ev.Filename, err)
			} else {
				logrus.Infof("deleted file '%s'", ev.Filename)
			}

		case *flightrecorder.MkdirEvent:
			logrus.Debugf("attempting to delete created dir '%s'", ev.Dir)
			if err := smbRepo.DeleteNoRecord(ev.Dir); err != nil {
				logrus.Errorf("failed to delete dir '%s': %s (proceeding anyway)", ev.Dir, err)
			} else {
				logrus.Infof("deleted directory '%s'", ev.Dir)
			}

		case *flightrecorder.ReplaceFileEvent:
			logrus.Debugf("attempting to restore file '%s'", ev.Filename)
			if err := smbRepo.WriteFileNoRecord(ev.Filename, ev.Contents); err != nil {
				logrus.Errorf("failed to restore file '%s': %s (proceeding anyway)", ev.Filename, err)
			} else {
				logrus.Infof("restored file '%s'", ev.Filename)
			}

		default:
			logrus.Warnf("unknown event type '%T', proceeding anyway (but this is probably bad)", event)
		}
	}

	return nil
}
