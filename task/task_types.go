package task

import "encoding/xml"

type ImmediateTaskV2PropertiesTaskActionsExec struct {
	Command   string `xml:"Command"`
	Arguments string `xml:"Arguments"`
}

type ImmediateTaskV2PropertiesTaskActions struct {
	Context string                                     `xml:"Context,attr"`
	Exec    []ImmediateTaskV2PropertiesTaskActionsExec `xml:"Exec"`
}

type ImmediateTaskV2PropertiesTaskSettingsRestartOnFailure struct {
	Interval string `xml:"Interval"`
	Count    int    `xml:"Count"`
}

type ImmediateTaskV2PropertiesTaskSettingsIdleSettings struct {
	Duration      string `xml:"Duration"`
	WaitTimeout   string `xml:"WaitTimeout"`
	StopOnIdleEnd bool   `xml:"StopOnIdleEnd"`
	RestartOnIdle bool   `xml:"RestartOnIdle"`
}

type ImmediateTaskV2PropertiesTaskSettings struct {
	AllowStartOnDemand         bool                                                  `xml:"AllowStartOnDemand"`
	DisallowStartIfOnBatteries bool                                                  `xml:"DisallowStartIfOnBatteries"`
	StopIfGoingOnBatteries     bool                                                  `xml:"StopIfGoingOnBatteries"`
	AllowHardTerminate         bool                                                  `xml:"AllowHardTerminate"`
	StartWhenAvailable         bool                                                  `xml:"StartWhenAvailable"`
	Enabled                    bool                                                  `xml:"Enabled"`
	Hidden                     bool                                                  `xml:"Hidden"`
	DeleteExpiredTaskAfter     string                                                `xml:"DeleteExpiredTaskAfter"`
	MultipleInstancesPolicy    string                                                `xml:"MultipleInstancesPolicy"`
	Priority                   int                                                   `xml:"Priority"`
	ExecutionTimeLimit         string                                                `xml:"ExecutionTimeLimit"`
	IdleSettings               ImmediateTaskV2PropertiesTaskSettingsIdleSettings     `xml:"IdleSettings"`
	RestartOnFailure           ImmediateTaskV2PropertiesTaskSettingsRestartOnFailure `xml:"RestartOnFailure"`
}

type ImmediateTaskV2PropertiesTaskTimeTrigger struct {
	Enabled       bool   `xml:"Enabled"`
	StartBoundary string `xml:"StartBoundary"`
	EndBoundary   string `xml:"EndBoundary"`
}

type ImmediateTaskV2PropertiesTaskTriggers struct {
	TimeTrigger []ImmediateTaskV2PropertiesTaskTimeTrigger `xml:"TimeTrigger"`
}

type ImmediateTaskV2PropertiesTaskPrincipal struct {
	Id        string `xml:"id,attr"`
	UserId    string `xml:"UserId"`
	RunLevel  string `xml:"RunLevel"`
	LogonType string `xml:"LogonType"`
}

type ImmediateTaskV2PropertiesTaskPrincipals struct {
	Principal []ImmediateTaskV2PropertiesTaskPrincipal `xml:"Principal"`
}

type ImmediateTaskV2PropertiesTaskRegistrationInfo struct {
	Author      string `xml:"Author"`
	Description string `xml:"Description"`
}

type ImmediateTaskV2PropertiesTask struct {
	Version          string                                        `xml:"version,attr"`
	RegistrationInfo ImmediateTaskV2PropertiesTaskRegistrationInfo `xml:"RegistrationInfo"`
	Triggers         ImmediateTaskV2PropertiesTaskTriggers         `xml:"Triggers"`
	Principals       ImmediateTaskV2PropertiesTaskPrincipals       `xml:"Principals"`
	Settings         ImmediateTaskV2PropertiesTaskSettings         `xml:"Settings"`
	Actions          ImmediateTaskV2PropertiesTaskActions          `xml:"Actions"`
}

type ImmediateTaskV2Properties struct {
	Action    string `xml:"action,attr"`
	Name      string `xml:"name,attr"`
	RunAs     string `xml:"runAs,attr"`
	LogonType string `xml:"logonType,attr"`

	Task ImmediateTaskV2PropertiesTask `xml:"Task"`
}

type ImmediateTaskV2 struct {
	XMLName      xml.Name `xml:"ImmediateTaskV2"`
	ClsID        string   `xml:"clsid,attr"`
	Name         string   `xml:"name,attr"`
	Image        int      `xml:"image,attr"`
	Changed      string   `xml:"changed,attr"`
	Uid          string   `xml:"uid,attr"`
	UserContext  int      `xml:"userContext,attr"`
	RemovePolicy int      `xml:"removePolicy,attr"`

	Properties ImmediateTaskV2Properties `xml:"Properties"`
}

type ScheduledTasks struct {
	XMLName        xml.Name          `xml:"ScheduledTasks"`
	ClsID          string            `xml:"clsid,attr"`
	ImmediateTasks []ImmediateTaskV2 `xml:"ImmediateTaskV2"`
}
