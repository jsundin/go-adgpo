package smb

import (
	"context"
	"fmt"
	"os"

	"github.com/cloudsoda/go-smb2"
	"github.com/jsundin/go-adgpo/auth"
	"github.com/jsundin/go-adgpo/flightrecorder"
	"github.com/sirupsen/logrus"
)

type Repository struct {
	session   *smb2.Session
	share     *smb2.Share
	shareName string
}

func Mount(auth auth.Authentication, hostname string, port int, spn string, share string) (*Repository, error) {
	if spn == "" {
		spn = "cifs/" + hostname
	}

	dialer := &smb2.Dialer{
		Initiator: auth.GetSmb2Initiator(spn),
	}

	addr := fmt.Sprintf("%s:%d", hostname, port)
	session, err := dialer.Dial(context.Background(), addr)
	if err != nil {
		return nil, err
	}
	logrus.Debugf("connected to smb server '%s'", addr)

	smbShare, err := session.Mount(share)
	if err != nil {
		session.Logoff()
		return nil, err
	}
	logrus.Infof("mounted share '%s' on '%s'", share, addr)

	return &Repository{session: session, share: smbShare, shareName: share}, nil

}

func (r *Repository) Close() error {
	if err := r.share.Umount(); err != nil {
		logrus.Debugf("umount failed: %s", err)
		return err
	}
	if err := r.session.Logoff(); err != nil {
		logrus.Debugf("logoff failed: %s", err)
		return err
	}
	return nil
}

func (r *Repository) Mkdirs(fr *flightrecorder.FR, rootDir string, parts ...string) (string, error) {
	if _, err := r.share.Stat(rootDir); err != nil {
		return "", fmt.Errorf("failed to stat root directory '%s': %s", rootDir, err)
	}

	dir := rootDir
	for len(parts) > 0 {
		part := parts[0]
		parts = parts[1:]

		dir += "\\" + part
		if _, err := r.share.Stat(dir); err != nil {
			logrus.Debugf("failed to stat '%s' - will attempt to create (reason: %s)", dir, err)

			if err = r.share.Mkdir(dir, os.FileMode(0755)); err != nil {
				return "", fmt.Errorf("failed to create directory '%s': %s", dir, err)
			}
			logrus.Infof("created directory '%s'", dir)
			fr.Mkdir(r.shareName, dir)
		}
	}
	return dir, nil
}

func (r *Repository) UploadFile(fr *flightrecorder.FR, filename string, overwrite bool, newDataCallback func() ([]byte, error), updateDataCallback func([]byte) ([]byte, error)) error {
	exists := false
	existingData, err := r.share.ReadFile(filename)

	if err != nil {
		logrus.Debugf("failed to read '%s', assuming it does not exist (reason: %s)", filename, err)
		exists = false
	} else {
		if overwrite {
			logrus.Debugf("file '%s' exists, but will be overwritten", filename)
		} else {
			logrus.Debugf("file '%s' exists and will not be overwritten", filename)
		}
		exists = true
	}

	if !exists || overwrite {
		data, err := newDataCallback()
		if err != nil {
			return fmt.Errorf("failed to write '%s': %s", filename, err)
		}
		if err := r.share.WriteFile(filename, data, os.FileMode(0644)); err != nil {
			return fmt.Errorf("failed to write '%s': %s", filename, err)
		}

		if exists {
			logrus.Infof("replaced '%s'", filename)
			fr.ReplaceFile(r.shareName, filename, existingData)
		} else {
			logrus.Infof("created '%s'", filename)
			fr.CreateFile(r.shareName, filename)
		}
		return nil
	}

	data, err := updateDataCallback(existingData)
	if err != nil {
		return fmt.Errorf("failed to write '%s': %s", filename, err)
	}
	if err := r.share.WriteFile(filename, data, os.FileMode(0644)); err != nil {
		return fmt.Errorf("failed to write '%s': %s", filename, err)
	}
	logrus.Infof("updated '%s'", filename)
	fr.ReplaceFile(r.shareName, filename, existingData)
	return nil
}

func (r *Repository) DeleteNoRecord(path string) error {
	return r.share.Remove(path)
}

func (r *Repository) WriteFileNoRecord(filename string, contents []byte) error {
	return r.share.WriteFile(filename, contents, os.FileMode(0644))
}
