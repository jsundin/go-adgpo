package ldap

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/jsundin/go-adgpo/flightrecorder"
	"github.com/sirupsen/logrus"
)

type GpoType string

const (
	GpoTypeUser    GpoType = "USER"
	GpoTypeMachine GpoType = "MACHINE"
)

const (
	PoliciesRDN = "CN=Policies,CN=System"
)

const (
	GpoExtCoreGpoEngineGuid               = "00000000-0000-0000-0000-000000000000" // https://securelist.com/group-policies-in-cyberattacks/115331/
	GpoExtScheduledTasksCseGuid           = "AADCED64-746C-4633-A97C-D61349046527" // https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gppref/a00e597a-cd21-4a97-9277-f53fae251acf
	GpoExtScheduledTasksToolExtensionGuid = "CAB54552-DEEA-4691-817E-ED4A4D1AFC72" // https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gppref/a00e597a-cd21-4a97-9277-f53fae251acf
)

type GpoExtensionNames struct {
	Attribute     string
	Set           bool
	OriginalValue string
	Parsed        map[string][]string
}

type GpoProperties struct {
	DN             string
	CN             string
	DisplayName    string
	VersioNumber   int
	ExtensionNames GpoExtensionNames
	FileSysPath    string
}

func (r *Repository) GetGpoProperties(rootDN string, identifier string, gpoType GpoType) (*GpoProperties, error) {
	var extensionNamesAttribute string
	switch gpoType {
	case GpoTypeUser:
		extensionNamesAttribute = UserExtensionNamesAttribute
	case GpoTypeMachine:
		extensionNamesAttribute = MachineExtensionNamesAttribute
	}

	filter := fmt.Sprintf(
		"(&(objectClass=groupPolicyContainer)(|(%s=%s)(%s=%s)(%s=%s)))",
		DisplayNameAttribute, ldap.EscapeFilter(identifier),
		CNAttribute, ldap.EscapeFilter(identifier),
		CNAttribute, ldap.EscapeFilter("{"+identifier+"}"),
	)

	res, err := r.ldapConn.Search(&ldap.SearchRequest{
		BaseDN:       fmt.Sprintf("%s,%s", PoliciesRDN, rootDN),
		Scope:        ldap.ScopeWholeSubtree,
		DerefAliases: ldap.NeverDerefAliases,
		Filter:       filter,
		Attributes: []string{
			VersionNumberAttribute,
			CNAttribute,
			DisplayNameAttribute,
			FileSysPathAttribute,
			extensionNamesAttribute,
		},
	})
	if err != nil {
		return nil, err
	}

	if len(res.Entries) == 0 {
		return nil, nil
	}

	if len(res.Entries) != 1 {
		return nil, fmt.Errorf("expected exactly one gpo, but found %d", len(res.Entries))
	}

	ent := res.Entries[0]
	props := GpoProperties{
		DN:          ent.DN,
		CN:          ent.GetAttributeValue(CNAttribute),
		DisplayName: ent.GetAttributeValue(DisplayNameAttribute),
		FileSysPath: ent.GetAttributeValue(FileSysPathAttribute),
		ExtensionNames: GpoExtensionNames{
			Attribute:     extensionNamesAttribute,
			OriginalValue: ent.GetAttributeValue(extensionNamesAttribute),
			Set:           len(ent.GetAttributeValues(extensionNamesAttribute)) > 0,
			Parsed:        parseGpoExtensionNames(ent.GetAttributeValue(extensionNamesAttribute)),
		},
	}

	versionNumberStr := ent.GetAttributeValue(VersionNumberAttribute)
	if n, err := strconv.Atoi(versionNumberStr); err != nil {
		return nil, fmt.Errorf("failed to parse gpo version number '%s': %s", versionNumberStr, err)
	} else {
		props.VersioNumber = n
	}

	logrus.Infof("found gpo '%s' ('%s') with version number '%d'", props.DisplayName, props.CN, props.VersioNumber)
	logrus.Debugf("gpo '%s' data can be found at '%s'", props.CN, props.FileSysPath)
	logrus.Debugf("gpo '%s' attribute '%s' is '%s'", props.CN, props.ExtensionNames.Attribute, props.ExtensionNames.OriginalValue)
	return &props, nil
}

func (r *Repository) UpdateGpoProperties(fr *flightrecorder.FR, dn string, newVersionNumber int, extensionNames GpoExtensionNames, newExtensionNames map[string][]string) error {
	changes := []ldap.Change{}
	frAttributes := map[string][]string{}

	changes = append(changes, newSimpleChange(VersionNumberAttribute, strconv.Itoa(newVersionNumber)))
	logrus.Debugf("setting gpo version number to '%d'", newVersionNumber)

	serializedExtensionNames := serializeGpoExtensionNames(newExtensionNames)
	if serializedExtensionNames != extensionNames.OriginalValue {
		changes = append(changes, newSimpleChange(extensionNames.Attribute, serializedExtensionNames))
		frAttributes[extensionNames.Attribute] = []string{extensionNames.OriginalValue}
	}

	if err := r.ldapConn.Modify(&ldap.ModifyRequest{DN: dn, Changes: changes}); err != nil {
		return err
	}
	fr.UpdateGpo(dn, frAttributes)
	return nil
}

func (r *Repository) UpdateGpoAttributesNoRecord(dn string, attributes map[string][]string) (int, error) {
	res, err := r.ldapConn.Search(&ldap.SearchRequest{
		BaseDN:       dn,
		Scope:        ldap.ScopeBaseObject,
		DerefAliases: ldap.NeverDerefAliases,
		Filter:       "(objectClass=groupPolicyContainer)",
		Attributes:   []string{VersionNumberAttribute},
	})
	if err != nil {
		return 0, err
	}
	if len(res.Entries) != 1 {
		return 0, fmt.Errorf("could not find one entry for '%s' (found %d)", dn, len(res.Entries))
	}

	ent := res.Entries[0]
	versionNumberStr := ent.GetAttributeValue(VersionNumberAttribute)
	var versionNumber int

	if n, err := strconv.Atoi(versionNumberStr); err != nil {
		return 0, fmt.Errorf("failed to parse version number for '%s' ('%s'): %s", dn, versionNumberStr, err)
	} else {
		versionNumber = n
	}
	logrus.Debugf("found gpo '%s' with version '%d'", dn, versionNumber)

	newVersionNumber := versionNumber

	changes := []ldap.Change{}
	for k, vs := range attributes {
		if k == MachineExtensionNamesAttribute {
			newVersionNumber++
			logrus.Debugf("detected machine extension names attribute, new version is '%d'", newVersionNumber)
		}
		if k == UserExtensionNamesAttribute {
			newVersionNumber += 65536
			logrus.Debugf("detected user exten names attribute, new version is '%d'", newVersionNumber)
		}
		changes = append(changes, newSimpleChange(k, vs...))
	}
	changes = append(changes, newSimpleChange(VersionNumberAttribute, strconv.Itoa(newVersionNumber)))
	for _, c := range changes {
		fmt.Println(c.Modification.Type)
	}

	return newVersionNumber, r.ldapConn.Modify(&ldap.ModifyRequest{DN: dn, Changes: changes})
}

func newSimpleChange(attribute string, value ...string) ldap.Change {
	return ldap.Change{
		Operation: ldap.ReplaceAttribute,
		Modification: ldap.PartialAttribute{
			Type: attribute,
			Vals: value,
		},
	}
}

func parseGpoExtensionNames(extensionStr string) map[string][]string {
	extensions := map[string][]string{}

	input := strings.TrimSuffix(strings.TrimPrefix(extensionStr, "["), "]")
	entries := strings.Split(input, "][")
	for _, entry := range entries {
		entry = strings.TrimSuffix(strings.TrimPrefix(entry, "{"), "}")
		parts := strings.Split(entry, "}{")
		extensions[parts[0]] = append(extensions[parts[0]], parts[1:]...)
	}

	return extensions
}

func serializeGpoExtensionNames(extensions map[string][]string) string {
	keys := slices.Collect(maps.Keys(extensions))
	slices.Sort(keys)
	outputParts := []string{}
	for _, key := range keys {
		values := extensions[key]

		slices.Sort(values)
		values = slices.Compact(values)
		part := "{" + strings.Join(append([]string{key}, values...), "}{") + "}"
		outputParts = append(outputParts, part)
	}
	output := "[" + strings.Join(outputParts, "][") + "]"
	return output
}
