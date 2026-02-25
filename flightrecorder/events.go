package flightrecorder

import "time"

const (
	MkdirEventType       EventType = "mkdir"
	CreateFileEventType  EventType = "createFile"
	ReplaceFileEventType EventType = "replaceFile"
	UpdateGpoEventType   EventType = "updateGpo"
)

type EventType string

type Timestamp struct {
	time.Time
}

type Event struct {
	Type      EventType `json:"type"`
	Timestamp Timestamp `json:"timestamp"`
}

type MkdirEvent struct {
	Event
	Share string `json:"share"`
	Dir   string `json:"dir"`
}

type ReplaceFileEvent struct {
	Event
	Share    string `json:"share"`
	Filename string `json:"filename"`
	Contents []byte `json:"contents"`
}

type CreateFileEvent struct {
	Event
	Share    string `json:"share"`
	Filename string `json:"filename"`
}

type UpdateGpoEvent struct {
	Event
	DN         string              `json:"string"`
	Attributes map[string][]string `json:"attributes"`
}
