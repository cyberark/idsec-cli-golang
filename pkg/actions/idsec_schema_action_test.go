package actions

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/cyberark/idsec-cli-golang/pkg/actions/testutils"
	"github.com/cyberark/idsec-cli-golang/pkg/agentmode"
	"github.com/cyberark/idsec-cli-golang/pkg/registry"
	"github.com/cyberark/idsec-sdk-golang/pkg/models/actions"
)

// None of the tests in this file are parallel: they mutate agent mode, os.Args,
// os.Stdout/os.Stderr and SDK config.

type schemaFixtureReq struct {
	Name       string `flag:"name" validate:"required" desc:"the name"`
	Password   string `flag:"password" secret:"true" desc:"the password"`
	Mode       string `flag:"mode" default:"fast" choices:"fast,slow" desc:"the <mode> & more"`
	RetryCount int    `flag:"retry-count" default:"10" desc:"retries"`
	Old        string `flag:"old" deprecated:"name,use name instead" desc:"old flag"`
}

// setOSArgs makes dryRunRequested() deterministic and restores os.Args.
func setOSArgs(t *testing.T, args ...string) {
	t.Helper()
	orig := os.Args
	os.Args = args
	t.Cleanup(func() { os.Args = orig })
}

func boolPtr(b bool) *bool { return &b }

func schemaFixtureTree() []*actions.IdsecServiceCLIActionDefinition {
	def := func(name, desc string, aliases []string, schemas map[string]interface{}, subs ...*actions.IdsecServiceCLIActionDefinition) *actions.IdsecServiceCLIActionDefinition {
		return &actions.IdsecServiceCLIActionDefinition{
			IdsecServiceBaseActionDefinition: actions.IdsecServiceBaseActionDefinition{
				ActionName: name, ActionDescription: desc, Schemas: schemas,
			},
			ActionAliases: aliases,
			Subactions:    subs,
		}
	}
	beta := def("beta", "beta resource", nil, map[string]interface{}{
		"list":   nil,
		"create": &schemaFixtureReq{},
		"old":    actions.Deprecated(&schemaFixtureReq{}, actions.Deprecation{Message: "gone", Replacement: "create"}),
		"empty":  actions.DeprecatedNil(actions.Deprecation{}),
	})
	gamma := def("gamma", "disabled resource", nil, map[string]interface{}{"list": nil})
	gamma.Enabled = boolPtr(false)
	delta := def("delta", "deprecated resource", nil, map[string]interface{}{"list": nil})
	delta.Deprecation = &actions.Deprecation{Message: "node gone", Replacement: "beta"}
	return []*actions.IdsecServiceCLIActionDefinition{
		def("zeta", "last service", nil, nil, def("res", "", nil, map[string]interface{}{"get": nil})),
		def("alpha", "first service", []string{"al", "a"}, nil, gamma, beta, delta),
		def("policy", "service-level leaves", nil, map[string]interface{}{"list": nil, "create": &schemaFixtureReq{}}),
	}
}

func newSchemaTestRoot(top func() []*actions.IdsecServiceCLIActionDefinition) *cobra.Command {
	root := &cobra.Command{Use: "idsec", SilenceErrors: true, SilenceUsage: true}
	execCmd := &cobra.Command{Use: "exec"}
	execCmd.PersistentFlags().Int("retry-count", 1, "Retry count")
	execCmd.PersistentFlags().Bool("dry-run", false, "Dry run")
	root.AddCommand(execCmd)
	action := NewIdsecSchemaAction()
	action.actions = top
	action.DefineAction(root)
	return root
}

// runSchemaCmd executes `idsec schema args...` on a fixture root and returns
// the process-level stdout and stderr.
func runSchemaCmd(t *testing.T, agent bool, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	return runSchemaCmdWith(t, agent, schemaFixtureTree, args...)
}

// runSchemaCmdWith is runSchemaCmd with a caller-supplied action tree.
func runSchemaCmdWith(t *testing.T, agent bool, tree func() []*actions.IdsecServiceCLIActionDefinition, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	setResolvedAgentMode(t, agent)
	root := newSchemaTestRoot(tree)
	root.SetArgs(append([]string{"schema"}, args...))
	stdout, stderr = testutils.CaptureStreams(func() { err = root.Execute() })
	return stdout, stderr, err
}

func decodeSchemaDoc(t *testing.T, raw string) schemaDocument {
	t.Helper()
	var doc schemaDocument
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("output is not a schema document: %v\n%s", err, raw)
	}
	return doc
}

func findNode(nodes []schemaNode, name string) *schemaNode {
	for i := range nodes {
		if nodes[i].Name == name {
			return &nodes[i]
		}
	}
	return nil
}

func findAction(actionList []schemaAction, name string) *schemaAction {
	for i := range actionList {
		if actionList[i].Name == name {
			return &actionList[i]
		}
	}
	return nil
}

func findFlagDoc(flags []schemaFlagDoc, name string) *schemaFlagDoc {
	for i := range flags {
		if flags[i].Name == name {
			return &flags[i]
		}
	}
	return nil
}

func mustRunDoc(t *testing.T, args ...string) schemaDocument {
	t.Helper()
	stdout, _, err := runSchemaCmd(t, false, args...)
	if err != nil {
		t.Fatalf("schema %v: %v", args, err)
	}
	return decodeSchemaDoc(t, stdout)
}

func TestSchemaIndex(t *testing.T) {
	stdout, _, err := runSchemaCmd(t, false)
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeSchemaDoc(t, stdout)
	if doc.SchemaVersion != 1 {
		t.Errorf("schema_version = %d", doc.SchemaVersion)
	}
	var names []string
	for _, s := range doc.Services {
		names = append(names, s.Name)
	}
	if want := []string{"alpha", "policy", "zeta"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("services = %v, want %v", names, want)
	}
	if strings.Contains(stdout, `"operation"`) || strings.Contains(stdout, `"command"`) || strings.Contains(stdout, `"request_file_key"`) {
		t.Errorf("index must not contain action detail:\n%s", stdout)
	}
	var assertNoFlags func(n schemaNode)
	assertNoFlags = func(n schemaNode) {
		for _, a := range n.Actions {
			if a.Flags != nil {
				t.Errorf("index action %s/%s has flags", n.Name, a.Name)
			}
		}
		for _, r := range n.Resources {
			assertNoFlags(r)
		}
	}
	for _, s := range doc.Services {
		assertNoFlags(s)
	}
	alpha := findNode(doc.Services, "alpha")
	if !reflect.DeepEqual(alpha.Aliases, []string{"a", "al"}) {
		t.Errorf("aliases = %v", alpha.Aliases)
	}
	beta := findNode(alpha.Resources, "beta")
	var actionNames []string
	for _, a := range beta.Actions {
		actionNames = append(actionNames, a.Name)
	}
	if want := []string{"create", "empty", "list", "old"}; !reflect.DeepEqual(actionNames, want) {
		t.Errorf("beta actions = %v, want %v", actionNames, want)
	}
	if zeta := findNode(doc.Services, "zeta"); zeta.Aliases == nil || !strings.Contains(stdout, `"aliases": []`) {
		t.Errorf("aliases must always be an array")
	}
	if !reflect.DeepEqual(doc.Invocation.Prefix, []string{"idsec", "exec"}) {
		t.Errorf("prefix = %v", doc.Invocation.Prefix)
	}
}

func TestSchemaScoping(t *testing.T) {
	tests := []struct {
		name string
		args []string
		// check receives the document.
		check func(t *testing.T, doc schemaDocument)
	}{
		{"service by name", []string{"alpha"}, func(t *testing.T, doc schemaDocument) {
			if len(doc.Services) != 1 || doc.Services[0].Name != "alpha" {
				t.Fatalf("services = %+v", doc.Services)
			}
			beta := findNode(doc.Services[0].Resources, "beta")
			a := findAction(beta.Actions, "create")
			if a.Flags == nil || len(*a.Flags) != 5 {
				t.Fatalf("create flags = %+v", a.Flags)
			}
			if !reflect.DeepEqual(a.Command, []string{"alpha", "beta", "create"}) || a.Operation != "alpha.beta.create" {
				t.Errorf("command/operation = %v %q", a.Command, a.Operation)
			}
		}},
		{"service by alias", []string{"al"}, func(t *testing.T, doc schemaDocument) {
			if len(doc.Services) != 1 || doc.Services[0].Name != "alpha" {
				t.Fatalf("services = %+v", doc.Services)
			}
			// Canonical names are used in the emitted command path.
			beta := findNode(doc.Services[0].Resources, "beta")
			if got := findAction(beta.Actions, "create").Command[0]; got != "alpha" {
				t.Errorf("command[0] = %q, want alpha", got)
			}
		}},
		{"service and resource", []string{"alpha", "beta"}, func(t *testing.T, doc schemaDocument) {
			alpha := doc.Services[0]
			if len(alpha.Resources) != 1 || alpha.Resources[0].Name != "beta" {
				t.Fatalf("resources = %+v", alpha.Resources)
			}
			if len(alpha.Actions) != 0 {
				t.Errorf("service wrapper must not carry actions")
			}
			if findAction(alpha.Resources[0].Actions, "create").Flags == nil {
				t.Errorf("flags missing")
			}
		}},
		{"service-level leaf", []string{"policy"}, func(t *testing.T, doc schemaDocument) {
			pol := doc.Services[0]
			create := findAction(pol.Actions, "create")
			if create == nil || create.Flags == nil || len(*create.Flags) == 0 {
				t.Fatalf("policy create = %+v", create)
			}
			if !reflect.DeepEqual(create.Command, []string{"policy", "create"}) || create.Operation != "policy.create" {
				t.Errorf("command/operation = %v %q", create.Command, create.Operation)
			}
			list := findAction(pol.Actions, "list")
			if list.Flags == nil || len(*list.Flags) != 0 {
				t.Errorf("list must have an empty flags array, got %+v", list.Flags)
			}
		}},
		{"disabled node flagged", []string{"alpha"}, func(t *testing.T, doc schemaDocument) {
			gamma := findNode(doc.Services[0].Resources, "gamma")
			if gamma == nil || gamma.Enabled {
				t.Fatalf("gamma = %+v", gamma)
			}
			if !findNode(doc.Services[0].Resources, "beta").Enabled {
				t.Errorf("beta must be enabled")
			}
		}},
		{"node deprecation not repeated", []string{"alpha"}, func(t *testing.T, doc schemaDocument) {
			delta := findNode(doc.Services[0].Resources, "delta")
			if delta.Deprecation == nil || delta.Deprecation.Message != "node gone" || delta.Deprecation.Replacement != "beta" {
				t.Fatalf("delta deprecation = %+v", delta.Deprecation)
			}
			if a := findAction(delta.Actions, "list"); a.Deprecation != nil {
				t.Errorf("node deprecation must not be repeated on actions")
			}
			if doc.Services[0].Deprecation != nil {
				t.Errorf("service must not inherit deprecation")
			}
		}},
		{"leaf and empty entry deprecation", []string{"alpha", "beta"}, func(t *testing.T, doc schemaDocument) {
			beta := doc.Services[0].Resources[0]
			old := findAction(beta.Actions, "old")
			if old.Deprecation == nil || old.Deprecation.Message != "gone" || old.Deprecation.Replacement != "create" {
				t.Errorf("old = %+v", old.Deprecation)
			}
			if empty := findAction(beta.Actions, "empty"); empty.Deprecation == nil || *empty.Deprecation != (schemaDeprecation{}) {
				t.Errorf("empty SchemaEntry deprecation must be present and empty, got %+v", empty.Deprecation)
			}
			if findAction(beta.Actions, "create").Deprecation != nil {
				t.Errorf("plain action must not be deprecated")
			}
		}},
		{"flag attributes", []string{"alpha", "beta"}, func(t *testing.T, doc schemaDocument) {
			flags := *findAction(doc.Services[0].Resources[0].Actions, "create").Flags
			if pw := findFlagDoc(flags, "password"); pw == nil || !pw.Secret || pw.RequestFileKey != "password" {
				t.Errorf("password = %+v", pw)
			}
			name := findFlagDoc(flags, "name")
			if !name.Required || name.Validate != "required" || name.Default != "" {
				t.Errorf("name = %+v", name)
			}
			mode := findFlagDoc(flags, "mode")
			if mode.Default != "fast" || !reflect.DeepEqual(mode.Choices, []string{"fast", "slow"}) {
				t.Errorf("mode = %+v", mode)
			}
			if old := findFlagDoc(flags, "old"); old.Deprecation == nil || old.Deprecation.Replacement != "name" {
				t.Errorf("old = %+v", old)
			}
		}},
		{"shadows global flag", []string{"alpha", "beta"}, func(t *testing.T, doc schemaDocument) {
			flags := *findAction(doc.Services[0].Resources[0].Actions, "create").Flags
			if rc := findFlagDoc(flags, "retry-count"); !rc.ShadowsGlobalFlag || rc.Default != "10" {
				t.Errorf("retry-count = %+v", rc)
			}
			if findFlagDoc(flags, "name").ShadowsGlobalFlag {
				t.Errorf("name must not shadow")
			}
		}},
		{"global flags come from exec", []string{"policy"}, func(t *testing.T, doc schemaDocument) {
			var got []string
			for _, g := range doc.Invocation.GlobalFlags {
				got = append(got, g.Name)
			}
			if want := []string{"dry-run", "retry-count"}; !reflect.DeepEqual(got, want) {
				t.Errorf("global flags = %v, want %v", got, want)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.check(t, mustRunDoc(t, tt.args...))
		})
	}
}

func TestSchemaUnknownAndTooManyArgs(t *testing.T) {
	tests := []struct {
		name          string
		args          []string
		wantCode      agentmode.Code
		wantParent    string
		wantToken     string
		wantAvailable []string
	}{
		{"unknown service", []string{"nope"}, agentmode.CodeUnknownCommand, "idsec schema", "nope", []string{"alpha", "policy", "zeta"}},
		{"unknown resource", []string{"alpha", "nope"}, agentmode.CodeUnknownCommand, "idsec schema alpha", "nope", []string{"beta", "delta", "gamma"}},
		{"case sensitive", []string{"ALPHA"}, agentmode.CodeUnknownCommand, "idsec schema", "ALPHA", []string{"alpha", "policy", "zeta"}},
		{"too many args", []string{"alpha", "beta", "create"}, agentmode.CodeInvalidInput, "", "", nil},
	}
	for _, tt := range tests {
		for _, agent := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/agent=%v", tt.name, agent), func(t *testing.T) {
				stdout, stderr, err := runSchemaCmd(t, agent, tt.args...)
				if err == nil {
					t.Fatal("expected error")
				}
				var failure *agentmode.Failure
				if !errors.As(err, &failure) {
					t.Fatalf("error carries no Failure: %v", err)
				}
				if failure.Code != tt.wantCode {
					t.Errorf("code = %s, want %s", failure.Code, tt.wantCode)
				}
				if stdout != "" {
					t.Errorf("nothing may be written to stdout by the command on error, got %q", stdout)
				}
				if strings.TrimSpace(stderr) == "" {
					t.Errorf("human error must be reported on stderr")
				}
				if tt.wantCode == agentmode.CodeUnknownCommand {
					if failure.Details["kind"] != agentmode.KindUnknownCommand ||
						failure.Details["parent"] != tt.wantParent ||
						failure.Details["token"] != tt.wantToken ||
						!reflect.DeepEqual(failure.Details["available"], tt.wantAvailable) {
						t.Errorf("details = %#v", failure.Details)
					}
					if len(failure.Hints) == 0 {
						t.Errorf("missing hint")
					}
				}
			})
		}
	}
}

func TestSchemaDeterministicOrdering(t *testing.T) {
	first, _, err := runSchemaCmd(t, false, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		next, _, err := runSchemaCmd(t, false, "alpha")
		if err != nil {
			t.Fatal(err)
		}
		if next != first {
			t.Fatalf("output differs between runs")
		}
	}
	doc := decodeSchemaDoc(t, first)
	res := doc.Services[0].Resources
	if !sort.SliceIsSorted(res, func(i, j int) bool { return res[i].Name < res[j].Name }) {
		t.Errorf("resources not sorted: %+v", res)
	}
	acts := res[0].Actions
	if !sort.SliceIsSorted(acts, func(i, j int) bool { return acts[i].Name < acts[j].Name }) {
		t.Errorf("actions not sorted")
	}
	for _, a := range acts {
		if a.Flags == nil {
			continue
		}
		fl := *a.Flags
		if !sort.SliceIsSorted(fl, func(i, j int) bool { return fl[i].Name < fl[j].Name }) {
			t.Errorf("flags of %s not sorted", a.Name)
		}
	}
	gf := doc.Invocation.GlobalFlags
	if !sort.SliceIsSorted(gf, func(i, j int) bool { return gf[i].Name < gf[j].Name }) {
		t.Errorf("global flags not sorted")
	}
}

func TestSchemaDoesNotMutateRegistrySchemas(t *testing.T) {
	type withPtr struct {
		Inner *struct {
			X string `flag:"x"`
		} `flag:"inner"`
	}
	schema := &withPtr{}
	top := []*actions.IdsecServiceCLIActionDefinition{{
		IdsecServiceBaseActionDefinition: actions.IdsecServiceBaseActionDefinition{
			ActionName: "svc", Schemas: map[string]interface{}{"do": schema},
		},
	}}
	setResolvedAgentMode(t, false)
	root := newSchemaTestRoot(func() []*actions.IdsecServiceCLIActionDefinition { return top })
	root.SetArgs([]string{"schema", "svc"})
	var err error
	testutils.CaptureStreams(func() { err = root.Execute() })
	if err != nil {
		t.Fatal(err)
	}
	if schema.Inner != nil {
		t.Errorf("registry schema instance was mutated")
	}
}

func TestSchemaOutputModes(t *testing.T) {
	t.Run("human is pretty json with empty stderr", func(t *testing.T) {
		stdout, stderr, err := runSchemaCmd(t, false, "alpha", "beta")
		if err != nil {
			t.Fatal(err)
		}
		if stderr != "" {
			t.Errorf("stderr must be empty, got %q", stderr)
		}
		if !strings.HasPrefix(stdout, "{\n  \"schema_version\": 1,\n") {
			t.Errorf("not two-space indented JSON:\n%.200s", stdout)
		}
		if strings.Contains(stdout, `"status"`) {
			t.Errorf("human output must not be enveloped")
		}
		// HTML escaping is disabled: the fixture's mode description contains
		// '<', '>' and '&', which must appear literally rather than as \u003c etc.
		if !strings.Contains(stdout, "the <mode> & more") {
			t.Errorf("HTML escaping must be disabled, literal characters missing:\n%s", stdout)
		}
	})
	t.Run("agent is exactly one success envelope", func(t *testing.T) {
		humanOut, _, err := runSchemaCmd(t, false, "alpha", "beta")
		if err != nil {
			t.Fatal(err)
		}
		agentOut, _, err := runSchemaCmd(t, true, "alpha", "beta")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(strings.TrimRight(agentOut, "\n"), "\n") != 0 || !strings.HasSuffix(agentOut, "\n") {
			t.Fatalf("expected exactly one line, got %q", agentOut)
		}
		var env struct {
			Status string          `json:"status"`
			Data   json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal([]byte(agentOut), &env); err != nil {
			t.Fatal(err)
		}
		if env.Status != "success" {
			t.Errorf("status = %q", env.Status)
		}
		if got, want := decodeSchemaDoc(t, string(env.Data)), decodeSchemaDoc(t, humanOut); !reflect.DeepEqual(got, want) {
			t.Errorf("envelope data differs from the human document")
		}
	})
}

// TestSchemaNeverNeedsProfileLoader pins the constructor shape: the action has
// no way to load a profile or authenticate.
func TestSchemaNeverNeedsProfileLoader(t *testing.T) {
	a := NewIdsecSchemaAction()
	if a.actions == nil {
		t.Fatal("default actions source must be set")
	}
	if len(registry.TopLevelCLIActions()) == 0 {
		t.Fatal("registry empty")
	}
}

// crossCheckPlaceholder returns a value that satisfies pflag and the choices
// of a flag.
func crossCheckPlaceholder(f schemaFlagDoc) string {
	if len(f.Choices) > 0 {
		return f.Choices[0]
	}
	switch f.JSON {
	case jsonKindArray:
		return "[]"
	case jsonKindObject:
		return "{}"
	}
	switch f.Type {
	case "bool":
		return "false"
	case "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "float32", "float64", "count":
		return "0"
	case "intSlice", "int32Slice", "int64Slice", "uintSlice", "float32Slice", "float64Slice":
		return "0"
	case "stringToString":
		return "k=v"
	case "map[string]string":
		return "k:v"
	case "map[string]int", "map[string]int64":
		return "k:0"
	case "stringToInt", "stringToInt64":
		return "k=0"
	case "duration":
		return "1s"
	}
	return "x"
}

// crossCheckDryRunAllowlist lists actions (by space-joined exec command) whose
// minimal placeholder invocation legitimately cannot be accepted by exec. It
// must stay empty unless a real incompatibility is found; every entry needs a
// reason. Entries are matched against failures of the in-process dry-run, which
// can fail for reasons other than flag parsing (e.g. input validation of the
// placeholder values), but never for flag-parse errors.
var crossCheckDryRunAllowlist = map[string]string{}

// collectRealRegistrySchemaActions runs `idsec schema <service>` through the
// real command for every service of the real registry and returns every action
// found. It fails the test when there are none.
func collectRealRegistrySchemaActions(t *testing.T) []schemaAction {
	t.Helper()
	var docs []schemaDocument
	for _, def := range registry.TopLevelCLIActions() {
		root := newSchemaTestRoot(registry.TopLevelCLIActions)
		root.SetArgs([]string{"schema", def.ActionName})
		var err error
		out, _ := testutils.CaptureStreams(func() { err = root.Execute() })
		if err != nil {
			t.Fatalf("schema %s: %v", def.ActionName, err)
		}
		docs = append(docs, decodeSchemaDoc(t, out))
	}
	var found []schemaAction
	var collect func(n schemaNode)
	collect = func(n schemaNode) {
		found = append(found, n.Actions...)
		for _, r := range n.Resources {
			collect(r)
		}
	}
	for _, d := range docs {
		for _, s := range d.Services {
			collect(s)
		}
	}
	if len(found) == 0 {
		t.Fatal("no actions found in the real registry")
	}
	return found
}

// TestSchemaMatchesExecTree is the permanent real-registry cross-check: for
// every action `idsec schema` reports, the flags equal the flags of the real
// exec command, with equal types and cobra's required annotation, and a
// minimal invocation built from the schema is accepted by cobra.
func TestSchemaMatchesExecTree(t *testing.T) {
	setResolvedAgentMode(t, false)

	// Collect the schema of every real service through the real command.
	type entry struct {
		action schemaAction
	}
	var entries []entry
	for _, a := range collectRealRegistrySchemaActions(t) {
		entries = append(entries, entry{a})
	}

	// Part 1: flag sets, types, required annotation, against a tree built the
	// way a normal (non dry-run) invocation builds it.
	setOSArgs(t, "idsec", "exec")
	execTree := &cobra.Command{Use: "exec"}
	if err := NewIdsecServiceExecAction(nil).DefineExecAction(execTree); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		a := e.action
		leaf, _, err := execTree.Find(a.Command)
		if err != nil || leaf == nil || leaf == execTree || leaf.Name() != a.Command[len(a.Command)-1] {
			t.Errorf("no exec command for %v", a.Command)
			continue
		}
		if a.Flags == nil {
			t.Errorf("%v: scoped output has no flags member", a.Command)
			continue
		}
		local := map[string]*pflag.Flag{}
		leaf.LocalFlags().VisitAll(func(f *pflag.Flag) {
			if f.Name != "help" {
				local[f.Name] = f
			}
		})
		seen := map[string]bool{}
		for _, f := range *a.Flags {
			seen[f.Name] = true
			lf, ok := local[f.Name]
			if !ok {
				t.Errorf("%v: schema flag --%s does not exist on the command", a.Command, f.Name)
				continue
			}
			if lf.Value.Type() != f.Type {
				t.Errorf("%v --%s: type %q, command has %q", a.Command, f.Name, f.Type, lf.Value.Type())
			}
			cobraRequired := len(lf.Annotations[cobra.BashCompOneRequiredFlag]) > 0 && lf.Annotations[cobra.BashCompOneRequiredFlag][0] == "true"
			if cobraRequired != f.Required {
				t.Errorf("%v --%s: required %v, cobra enforces %v", a.Command, f.Name, f.Required, cobraRequired)
			}
			if lf.Usage != f.Description {
				t.Errorf("%v --%s: description %q, command has %q", a.Command, f.Name, f.Description, lf.Usage)
			}
			if lf.Shorthand != f.Shorthand {
				t.Errorf("%v --%s: shorthand %q, command has %q", a.Command, f.Name, f.Shorthand, lf.Shorthand)
			}
		}
		for name := range local {
			if !seen[name] {
				t.Errorf("%v: command flag --%s missing from schema", a.Command, name)
			}
		}
	}

	// Part 2: a minimal argv built from the schema is accepted by cobra. Each
	// leaf runs once, so flag values do not accumulate between runs.
	setOSArgs(t, "idsec", "exec", "--dry-run")
	dryRoot := &cobra.Command{Use: "idsec", SilenceErrors: true, SilenceUsage: true}
	dryExec := &cobra.Command{Use: "exec"}
	dryRoot.AddCommand(dryExec)
	if err := NewIdsecServiceExecAction(nil).DefineExecAction(dryExec); err != nil {
		t.Fatal(err)
	}
	dryExec.PersistentFlags().Bool("dry-run", false, "")
	var flagErrors []string
	dryRoot.SetFlagErrorFunc(func(c *cobra.Command, err error) error {
		flagErrors = append(flagErrors, err.Error())
		return err
	})
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = devNull.Close() }()
	dryRoot.SetOut(io.Discard)
	dryRoot.SetErr(io.Discard)

	var nonFlagFailures []string
	for _, e := range entries {
		a := e.action
		argv := append([]string{"exec"}, a.Command...)
		argv = append(argv, "--dry-run")
		for _, f := range *a.Flags {
			if !f.Required {
				continue
			}
			argv = append(argv, "--"+f.Name+"="+crossCheckPlaceholder(f))
		}
		flagErrors = flagErrors[:0]
		dryRoot.SetArgs(argv)
		key := strings.Join(a.Command, " ")
		runErr := executeWithStdioTo(devNull, dryRoot)
		if len(flagErrors) > 0 {
			t.Errorf("%s: cobra rejected %v: %s", key, argv, flagErrors[0])
			continue
		}
		if runErr != nil && strings.Contains(runErr.Error(), "required flag") {
			t.Errorf("%s: required flags not satisfied by %v: %v", key, argv, runErr)
			continue
		}
		if runErr != nil {
			if reason, ok := crossCheckDryRunAllowlist[key]; ok {
				t.Logf("%s: allowlisted (%s): %v", key, reason, runErr)
				continue
			}
			nonFlagFailures = append(nonFlagFailures, fmt.Sprintf("%s: %v", key, runErr))
		}
	}
	if len(nonFlagFailures) > 0 {
		t.Errorf("dry-run of the minimal invocation failed for %d actions (not flag-parse errors):\n%s",
			len(nonFlagFailures), strings.Join(nonFlagFailures, "\n"))
	}
}

// executeWithStdioTo runs cmd with os.Stdout and os.Stderr redirected to w,
// restoring them even if Execute panics.
func executeWithStdioTo(w *os.File, cmd *cobra.Command) error {
	origStdout, origStderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	defer func() { os.Stdout, os.Stderr = origStdout, origStderr }()
	return cmd.Execute()
}

// ---- secret default redaction ----

type redactEmb struct {
	EmbPass string `flag:"emb-pass" secret:"true" default:"SENTINEL-emb" mapstructure:"emb_pass"`
}
type redactInner struct {
	Token string `flag:"token" secret:"true" default:"SENTINEL-nested" mapstructure:"token"`
}
type redactSecretElem struct {
	Region string `mapstructure:"region" default:"SENTINEL-under-secret-parent"`
}
type redactPlainElem struct {
	Key    string `mapstructure:"key" secret:"true" default:"SENTINEL-elem"`
	Region string `mapstructure:"region" default:"us-east-1"`
}
type redactReq struct {
	redactEmb `mapstructure:",squash"`
	Password  string             `flag:"password" secret:"true" default:"SENTINEL-top"`
	Inner     *redactInner       `flag:"inner" mapstructure:"inner"`
	Creds     []redactSecretElem `flag:"creds" mapstructure:"creds" secret:"true" default:"SENTINEL-json"`
	Items     []redactPlainElem  `flag:"items" mapstructure:"items"`
	Mode      string             `flag:"mode" default:"fast"`
}

func redactTree() []*actions.IdsecServiceCLIActionDefinition {
	res := &actions.IdsecServiceCLIActionDefinition{
		IdsecServiceBaseActionDefinition: actions.IdsecServiceBaseActionDefinition{
			ActionName: "rres", ActionDescription: "redaction resource",
			Schemas: map[string]interface{}{"create": &redactReq{}},
		},
	}
	svc := &actions.IdsecServiceCLIActionDefinition{
		IdsecServiceBaseActionDefinition: actions.IdsecServiceBaseActionDefinition{
			ActionName: "rsvc", ActionDescription: "redaction service",
		},
		Subactions: []*actions.IdsecServiceCLIActionDefinition{res},
	}
	return []*actions.IdsecServiceCLIActionDefinition{svc}
}

// TestSchemaRedactsSecretDefaults pins that secret flags and fields never emit
// their default, in either output mode, and emit default_redacted instead.
func TestSchemaRedactsSecretDefaults(t *testing.T) {
	for _, agent := range []bool{false, true} {
		name := "human"
		if agent {
			name = "agent"
		}
		t.Run(name, func(t *testing.T) {
			stdout, _, err := runSchemaCmdWith(t, agent, redactTree, "rsvc", "rres")
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(stdout, "SENTINEL") {
				t.Fatalf("raw stdout leaks a secret default:\n%s", stdout)
			}
			if !agent && !strings.Contains(stdout, `"default_redacted": true`) {
				t.Fatalf("human output lacks default_redacted:\n%s", stdout)
			}
			raw := stdout
			if agent {
				var env struct {
					Data json.RawMessage `json:"data"`
				}
				if err := json.Unmarshal([]byte(stdout), &env); err != nil || len(env.Data) == 0 {
					t.Fatalf("agent output is not a success envelope: %v\n%s", err, stdout)
				}
				raw = string(env.Data)
			}
			doc := decodeSchemaDoc(t, raw)
			var create *schemaAction
			var walk func(n schemaNode)
			walk = func(n schemaNode) {
				for i := range n.Actions {
					if n.Actions[i].Name == "create" {
						create = &n.Actions[i]
					}
				}
				for _, r := range n.Resources {
					walk(r)
				}
			}
			for _, s := range doc.Services {
				walk(s)
			}
			if create == nil || create.Flags == nil {
				t.Fatalf("create action with flags not found:\n%s", stdout)
			}
			flags := map[string]schemaFlagDoc{}
			for _, f := range *create.Flags {
				flags[f.Name] = f
			}
			for _, n := range []string{"password", "emb-pass", "inner-token", "creds", "items", "mode"} {
				if _, ok := flags[n]; !ok {
					t.Fatalf("expected flag %q missing; have %v", n, flags)
				}
			}
			for _, n := range []string{"password", "emb-pass", "inner-token", "creds"} {
				f := flags[n]
				if !f.Secret || f.Default != "" || !f.DefaultRedacted {
					t.Errorf("--%s: want secret, no default, redacted; got %+v", n, f)
				}
			}
			field := func(flag, name string) schemaFieldDoc {
				for _, e := range flags[flag].Fields {
					if e.Name == name {
						return e
					}
				}
				t.Fatalf("field %s.%s missing: %+v", flag, name, flags[flag].Fields)
				return schemaFieldDoc{}
			}
			if e := field("creds", "region"); e.Default != "" || !e.DefaultRedacted {
				t.Errorf("creds.region under a secret parent: %+v", e)
			}
			if e := field("items", "key"); !e.Secret || e.Default != "" || !e.DefaultRedacted {
				t.Errorf("items.key: %+v", e)
			}
			if f := flags["mode"]; f.Default != "fast" || f.DefaultRedacted {
				t.Errorf("control --mode: %+v", f)
			}
			if e := field("items", "region"); e.Default != "us-east-1" || e.DefaultRedacted {
				t.Errorf("control items.region: %+v", e)
			}
		})
	}
}

// TestSchemaRealRegistryNeverEmitsSecretDefaults walks every action of the real
// registry and the real global flags. It reads the raw metadata layer
// (schemaFlags) for every registry schema and collects the secret flags, secret
// fields and fields under a secret parent whose raw Default is non-empty. Each
// such entry must be emitted with Default == "" and DefaultRedacted == true.
//
// The count with a raw default is currently 0, so this test is a regression
// tripwire for future registry data, not proof of the redaction logic.
// TestSchemaRedactsSecretDefaults is the fixture-based proof of that logic.
func TestSchemaRealRegistryNeverEmitsSecretDefaults(t *testing.T) {
	setResolvedAgentMode(t, false)

	// Raw side: join key is "<command path> --<flag>" (and ".<field>" for
	// fields), which is how the emitted docs are addressed per action.
	rawDefaults := map[string]bool{}
	var walk func(def *actions.IdsecServiceCLIActionDefinition, parents []string)
	walk = func(def *actions.IdsecServiceCLIActionDefinition, parents []string) {
		path := append(append([]string{}, parents...), def.ActionName)
		for name, sch := range def.Schemas {
			schema, _ := actions.UnwrapSchema(sch)
			flags, err := schemaFlags(schema)
			if err != nil {
				t.Fatalf("schemaFlags %v %s: %v", path, name, err)
			}
			cmd := strings.Join(append(append([]string{}, path...), name), " ")
			for _, f := range flags {
				if f.Secret && (f.HasDefault || f.Default != "") {
					rawDefaults[cmd+" --"+f.Name] = true
				}
				for _, e := range f.Fields {
					if (e.Secret || f.Secret) && e.Default != "" {
						rawDefaults[cmd+" --"+f.Name+"."+e.Name] = true
					}
				}
			}
		}
		for _, sub := range def.Subactions {
			if sub != nil {
				walk(sub, path)
			}
		}
	}
	for _, def := range registry.TopLevelCLIActions() {
		if def != nil {
			walk(def, nil)
		}
	}

	// Emitted side: the per-action docs, joined to the raw side by the same key.
	secretFlags := 0
	checkedWithDefault := map[string]bool{}
	for _, a := range collectRealRegistrySchemaActions(t) {
		if a.Flags == nil {
			continue
		}
		cmd := strings.Join(a.Command, " ")
		for _, f := range *a.Flags {
			if f.Secret {
				secretFlags++
				if f.Default != "" {
					t.Errorf("%v --%s: secret flag emits default %q", a.Command, f.Name, f.Default)
				}
			}
			if key := cmd + " --" + f.Name; rawDefaults[key] {
				checkedWithDefault[key] = true
				if f.Default != "" || !f.DefaultRedacted {
					t.Errorf("%s: raw secret default not redacted: %+v", key, f)
				}
			}
			for _, e := range f.Fields {
				if (e.Secret || f.Secret) && e.Default != "" {
					t.Errorf("%v --%s field %s: secret emits default %q", a.Command, f.Name, e.Name, e.Default)
				}
				if key := cmd + " --" + f.Name + "." + e.Name; rawDefaults[key] {
					checkedWithDefault[key] = true
					if e.Default != "" || !e.DefaultRedacted {
						t.Errorf("%s: raw secret default not redacted: %+v", key, e)
					}
				}
			}
		}
	}
	for key := range rawDefaults {
		if !checkedWithDefault[key] {
			t.Errorf("%s: raw secret default has no emitted doc entry", key)
		}
	}
	if secretFlags == 0 {
		t.Fatal("saw zero secret flags in the real registry: the check is vacuous")
	}
	t.Logf("emitted secret flags seen: %d (presence only, not redaction coverage)", secretFlags)
	t.Logf("secret flags/fields with a raw default (redaction asserted): %d", len(rawDefaults))

	// Real global flags, read from the live exec command.
	setOSArgs(t, "idsec", "schema")
	root := &cobra.Command{Use: "idsec", SilenceErrors: true, SilenceUsage: true}
	NewIdsecServiceExecAction(nil).DefineAction(root)
	NewIdsecSchemaAction().DefineAction(root)
	root.SetArgs([]string{"schema"})
	var err error
	out, _ := testutils.CaptureStreams(func() { err = root.Execute() })
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeSchemaDoc(t, out)
	found := false
	for _, g := range doc.Invocation.GlobalFlags {
		if g.Name == "proxy-password" {
			found = true
			if g.Default != "" {
				t.Errorf("proxy-password global default = %q, want empty", g.Default)
			}
		}
	}
	if !found {
		t.Fatalf("proxy-password missing from global_flags: %+v", doc.Invocation.GlobalFlags)
	}
}
