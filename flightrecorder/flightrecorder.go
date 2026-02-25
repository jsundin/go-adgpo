package flightrecorder

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/sirupsen/logrus"
)

type GPOInfo struct {
	LdapHost      string `json:"ldapHost"`
	DN            string `json:"dn"`
	ID            string `json:"id"`
	DisplayName   string `json:"displayName"`
	VersionNumber int    `json:"versionNumber"`
}

type SMBInfo struct {
	SmbHost string `json:"smbHost"`
	Share   string
}

type FR struct {
	GPOInfo GPOInfo `json:"gpoInfo"`
	SMBInfo SMBInfo `json:"smbInfo"`
	Events  []any   `json:"events"`
}

func New() *FR {
	return &FR{
		Events: []any{},
	}
}

func (fr *FR) Save(filename string) {
	if len(fr.Events) == 0 {
		logrus.Infof("no flightrecording saved, as no changes where logged")
		return
	}

	f, err := os.Create(filename)
	if err != nil {
		logrus.Errorf("failed to create flightrecording '%s': %s (attempting to dump to stdout instead)", filename, err)
		f = os.Stdout
	} else {
		defer f.Close()
	}

	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(fr); err != nil {
		logrus.Errorf("failed to serialize flightrecording: %s (restore won't be possible!)", err)
	} else {
		logrus.Infof("successfully saved flightrecording to '%s'", filename)
	}
}

func (fr *FR) Load(filename string) error {
	f, err := os.Open(filename)
	if err != nil {
		return fmt.Errorf("failed to open '%s': %s", filename, err)
	}
	defer f.Close()

	if err := json.NewDecoder(f).Decode(fr); err != nil {
		return fmt.Errorf("failed to unmarshal json from '%s': %s", filename, err)
	}

	return nil
}

func (fr *FR) UnmarshalJSON(data []byte) error {
	// this is ugly, but it works

	var rawEvents struct {
		GPOInfo GPOInfo
		SMBInfo SMBInfo
		Events  []json.RawMessage
	}

	if err := json.Unmarshal(data, &rawEvents); err != nil {
		return err
	}

	fr.GPOInfo = rawEvents.GPOInfo
	fr.SMBInfo = rawEvents.SMBInfo

	for _, rawEvent := range rawEvents.Events {
		var eventHeader Event
		if err := json.Unmarshal(rawEvent, &eventHeader); err != nil {
			return err
		}

		var target any
		switch eventHeader.Type {
		case MkdirEventType:
			target = &MkdirEvent{}

		case CreateFileEventType:
			target = &CreateFileEvent{}

		case ReplaceFileEventType:
			target = &ReplaceFileEvent{}

		case UpdateGpoEventType:
			target = &UpdateGpoEvent{}

		default:
			return fmt.Errorf("unknown event type '%s'", eventHeader.Type)
		}

		if err := json.Unmarshal(rawEvent, target); err != nil {
			return err
		}
		fr.Events = append(fr.Events, target)
	}

	return nil
}

func (fr *FR) SetGPOInfo(ldapHost, dn, id, displayName string, versionNumber int) {
	fr.GPOInfo.LdapHost = ldapHost
	fr.GPOInfo.DN = dn
	fr.GPOInfo.ID = id
	fr.GPOInfo.DisplayName = displayName
}

func (fr *FR) SetSMBInfo(smbHost, share string) {
	fr.SMBInfo.SmbHost = smbHost
	fr.SMBInfo.Share = share
}

func (fr *FR) Mkdir(share string, dir string) {
	fr.Events = append(fr.Events, MkdirEvent{
		Event: fr.newEvent(MkdirEventType),
		Share: share,
		Dir:   dir,
	})
}

func (fr *FR) ReplaceFile(share string, filename string, contents []byte) {
	fr.Events = append(fr.Events, ReplaceFileEvent{
		Event:    fr.newEvent(ReplaceFileEventType),
		Share:    share,
		Filename: filename,
		Contents: contents,
	})
}

func (fr *FR) CreateFile(share string, filename string) {
	fr.Events = append(fr.Events, CreateFileEvent{
		Event:    fr.newEvent(CreateFileEventType),
		Share:    share,
		Filename: filename,
	})
}

func (fr *FR) UpdateGpo(dn string, attributes map[string][]string) {
	fr.Events = append(fr.Events, UpdateGpoEvent{
		Event:      fr.newEvent(UpdateGpoEventType),
		DN:         dn,
		Attributes: attributes,
	})
}

func (fr *FR) newEvent(eventType EventType) Event {
	return Event{
		Type:      eventType,
		Timestamp: Timestamp{time.Now()},
	}
}
