package task

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

const (
	ScheduledTasksClsID = "{CC63F200-7309-4ba0-B154-A71CD118DBCC}"
)

func NewScheduledTasks(immediateTasks ...ImmediateTaskV2) *ScheduledTasks {
	scheduledTasks := ScheduledTasks{
		ClsID:          ScheduledTasksClsID,
		ImmediateTasks: immediateTasks,
	}
	return &scheduledTasks
}

func NewImmediateTask(name, description, runAs, logonType, principalLogonType, command, arguments, changed string) (*ImmediateTaskV2, error) {
	if command == "" {
		return nil, fmt.Errorf("no command for immediate task")
	}

	var uid string
	if gen, err := uuid.NewRandom(); err != nil {
		return nil, err
	} else {
		uid = strings.ToUpper(gen.String())
	}
	if uid[0] != '{' {
		uid = "{" + uid + "}"
	}

	task := ImmediateTaskV2{
		ClsID:        "{9756B581-76EC-4169-9AFC-0CA8D43ADB5F}",
		Name:         name,
		Image:        0,
		Changed:      changed,
		Uid:          uid,
		UserContext:  0,
		RemovePolicy: 0,

		Properties: ImmediateTaskV2Properties{
			Action:    "C",
			Name:      name,
			RunAs:     runAs,
			LogonType: logonType,

			Task: ImmediateTaskV2PropertiesTask{
				Version: "1.3",
				RegistrationInfo: ImmediateTaskV2PropertiesTaskRegistrationInfo{
					Author:      runAs,
					Description: description,
				},
				Triggers: ImmediateTaskV2PropertiesTaskTriggers{
					TimeTrigger: []ImmediateTaskV2PropertiesTaskTimeTrigger{
						{
							Enabled:       true,
							StartBoundary: "%LocalTimeXmlEx%",
							EndBoundary:   "%LocalTimeXmlEx%",
						},
					},
				},
				Principals: ImmediateTaskV2PropertiesTaskPrincipals{
					Principal: []ImmediateTaskV2PropertiesTaskPrincipal{
						{
							Id:        "Author",
							UserId:    runAs,
							RunLevel:  "HighestAvailable",
							LogonType: principalLogonType,
						},
					},
				},
				Settings: ImmediateTaskV2PropertiesTaskSettings{
					AllowStartOnDemand:         false,
					DisallowStartIfOnBatteries: true,
					StopIfGoingOnBatteries:     true,
					AllowHardTerminate:         false,
					StartWhenAvailable:         true,
					Enabled:                    true,
					Hidden:                     true,
					DeleteExpiredTaskAfter:     "PT0S",
					MultipleInstancesPolicy:    "IgnoreNew",
					Priority:                   7,
					ExecutionTimeLimit:         "PT0S",
					IdleSettings: ImmediateTaskV2PropertiesTaskSettingsIdleSettings{
						Duration:      "PT10M",
						WaitTimeout:   "PT1H",
						StopOnIdleEnd: true,
						RestartOnIdle: false,
					},
					RestartOnFailure: ImmediateTaskV2PropertiesTaskSettingsRestartOnFailure{
						Interval: "PT10M",
						Count:    3,
					},
				},
				Actions: ImmediateTaskV2PropertiesTaskActions{
					Context: "Author",
					Exec: []ImmediateTaskV2PropertiesTaskActionsExec{
						{
							Command:   command,
							Arguments: arguments,
						},
					},
				},
			},
		},
	}

	return &task, nil
}

func (s *ScheduledTasks) ToXML() ([]byte, error) {
	return toXml(s, "")
}

func (s *ScheduledTasks) FromXML(xmlData []byte) error {
	return xml.NewDecoder(bytes.NewReader(xmlData)).Decode(s)
}

func (i *ImmediateTaskV2) ToXml() ([]byte, error) {
	return toXml(i, "\t")
}

func toXml(v any, prefix string) ([]byte, error) {
	buf := bytes.NewBuffer(nil)
	encoder := xml.NewEncoder(buf)
	encoder.Indent(prefix, "\t")
	if err := encoder.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
