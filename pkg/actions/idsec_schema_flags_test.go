package actions

import (
	"reflect"
	"slices"
	"sort"
	"testing"

	"github.com/spf13/cobra"

	"github.com/cyberark/idsec-sdk-golang/pkg/models/actions"
)

func fixtureDefTree() []*actions.IdsecServiceCLIActionDefinition {
	mk := func(name string, aliases []string, subs ...*actions.IdsecServiceCLIActionDefinition) *actions.IdsecServiceCLIActionDefinition {
		return &actions.IdsecServiceCLIActionDefinition{
			IdsecServiceBaseActionDefinition: actions.IdsecServiceBaseActionDefinition{ActionName: name},
			ActionAliases:                    aliases,
			Subactions:                       subs,
		}
	}
	return []*actions.IdsecServiceCLIActionDefinition{
		mk("sia", []string{"dpa"},
			mk("access", nil),
			mk("db", nil, mk("deep", nil)),
		),
		mk("pcloud", nil),
	}
}

func TestFindActionDefinition(t *testing.T) {
	top := fixtureDefTree()
	tests := []struct {
		name     string
		path     []string
		wantName string
		wantOK   bool
	}{
		{"top level", []string{"pcloud"}, "pcloud", true},
		{"nested", []string{"sia", "access"}, "access", true},
		{"deeply nested", []string{"sia", "db", "deep"}, "deep", true},
		{"alias does not match", []string{"dpa"}, "", false},
		{"alias in nested path does not match", []string{"dpa", "access"}, "", false},
		{"missing first segment", []string{"nope", "access"}, "", false},
		{"missing middle segment", []string{"sia", "nope", "deep"}, "", false},
		{"missing last segment keeps no parent", []string{"sia", "nope"}, "", false},
		{"empty path", nil, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := findActionDefinition(top, tt.path)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if !ok {
				if got != nil {
					t.Fatalf("expected nil definition on miss, got %q", got.ActionName)
				}
				return
			}
			if got.ActionName != tt.wantName {
				t.Fatalf("name = %q, want %q", got.ActionName, tt.wantName)
			}
		})
	}
}

// ---- schemaFlags ----

type sfElem struct {
	Name     string            `mapstructure:"elem_name" json:"jsonName" validate:"required" desc:"element name"`
	Kind     string            `mapstructure:"kind" choices:"a,b" default:"a"`
	Pass     string            `mapstructure:"pass" secret:"true"`
	PassDef  string            `mapstructure:"pass_def" secret:"true" default:"SENTINEL"`
	NoTag    string            `json:"no_tag_json"`
	Inner    sfElemInner       `mapstructure:"inner"`
	Items    []sfElemInner     `mapstructure:"items"`
	Labels   map[string]string `mapstructure:"labels"`
	Ignored  string            `mapstructure:"-"`
	hidden   string            //nolint:unused // intentionally unexported, proves unexported fields are skipped
	Embedded sfElemEmbedded    `mapstructure:",squash"`
}

type sfElemInner struct {
	Deep string `mapstructure:"deep"`
}

type sfElemEmbedded struct {
	Flat string `mapstructure:"flat"`
}

type sfNested struct {
	Password string `flag:"password" secret:"true" desc:"nested pw" mapstructure:"password"`
	Plain    string
}

type sfEmbedded struct {
	EmbSecret string `flag:"emb-secret" secret:"true" mapstructure:"emb_secret"`
}

type sfSchema struct {
	sfEmbedded `mapstructure:",squash"`
	Plain      string            `desc:"plain field"`
	Tagged     string            `flag:"custom-name t" desc:"tagged"`
	CamelCase  string            `desc:"camel"`
	Skipped    string            `flag:"-"`
	Hidden     string            `flag:"hid,hidden"`
	SecretDef  string            `flag:"secret-def" secret:"true" default:"SENTINEL"`
	Mode       string            `flag:"mode" default:"fast" choices:"fast,slow" validate:"required"`
	Target     string            `flag:"target" validate:"required_unless=Mode slow"`
	Retries    int               `flag:"retries" default:"10"`
	Tags       []string          `flag:"tags"`
	Opts       map[string]string `flag:"opts"`
	Nested     *sfNested         `flag:"nested" mapstructure:"nested"`
	Elems      []sfElem          `flag:"elems" mapstructure:"elems" desc:"elements"`
	ByName     map[string]sfElem `mapstructure:"by_name,omitempty"`
	NoTagElems []sfElem
	DepBoth    string `flag:"dep-both" deprecated:"new-flag,use new"`
	DepRepl    string `flag:"dep-repl" deprecated:"new-flag"`
	DepMsg     string `flag:"dep-msg" deprecated:",just a message"`
	DepBare    string `flag:"dep-bare" deprecated:""`
}

func flagsByName(t *testing.T, schema any) map[string]schemaFlag {
	t.Helper()
	flags, err := schemaFlags(schema)
	if err != nil {
		t.Fatalf("schemaFlags: %v", err)
	}
	m := map[string]schemaFlag{}
	for _, f := range flags {
		if _, dup := m[f.Name]; dup {
			t.Fatalf("duplicate flag %q", f.Name)
		}
		m[f.Name] = f
	}
	return m
}

func TestSchemaFlags(t *testing.T) {
	got := flagsByName(t, &sfSchema{})

	tests := []struct {
		name  string
		check func(t *testing.T, f schemaFlag)
	}{
		{"plain", func(t *testing.T, f schemaFlag) {
			if f.Type != "string" || f.Description != "plain field" || f.Required || f.HasDefault || f.Nested {
				t.Errorf("unexpected: %+v", f)
			}
			if f.RequestFileKey != "plain" {
				t.Errorf("request key = %q", f.RequestFileKey)
			}
			if f.legacyField == nil || f.legacyField.Name != "Plain" {
				t.Errorf("legacyField = %v", f.legacyField)
			}
		}},
		{"custom-name", func(t *testing.T, f schemaFlag) {
			if f.Shorthand != "t" || f.Description != "tagged" {
				t.Errorf("flag tag name/shorthand not honored: %+v", f)
			}
			if f.legacyField != nil {
				t.Errorf("legacy matcher cannot find %q, legacyField must be nil: %v", f.Name, f.legacyField.Name)
			}
		}},
		{"camel-case", func(t *testing.T, f schemaFlag) {
			if f.Description != "camel" || f.RequestFileKey != "camel_case" {
				t.Errorf("unexpected: %+v", f)
			}
		}},
		{"hid", func(t *testing.T, f schemaFlag) {
			if !f.Hidden {
				t.Errorf("hidden option not reported: %+v", f)
			}
		}},
		{"secret-def", func(t *testing.T, f schemaFlag) {
			if !f.Secret || !f.HasDefault || f.Default != "SENTINEL" {
				t.Errorf("metadata layer must keep the raw secret default: %+v", f)
			}
		}},
		{"mode", func(t *testing.T, f schemaFlag) {
			if !f.Required || f.Validate != "required" || !f.HasDefault || f.Default != "fast" ||
				!slices.Equal(f.Choices, []string{"fast", "slow"}) {
				t.Errorf("unexpected: %+v", f)
			}
		}},
		{"target", func(t *testing.T, f schemaFlag) {
			// required_unless is enforced unconditionally by cobra today.
			if !f.Required || f.Validate != "required_unless=Mode slow" {
				t.Errorf("unexpected: %+v", f)
			}
		}},
		{"retries", func(t *testing.T, f schemaFlag) {
			if f.Type != "int" || f.Default != "10" {
				t.Errorf("unexpected: %+v", f)
			}
		}},
		{"tags", func(t *testing.T, f schemaFlag) {
			if f.Type != "stringSlice" {
				t.Errorf("type = %q", f.Type)
			}
		}},
		{"opts", func(t *testing.T, f schemaFlag) {
			if f.Type != "map[string]string" {
				t.Errorf("type = %q", f.Type)
			}
		}},
		{"emb-secret", func(t *testing.T, f schemaFlag) {
			if !f.Secret || f.Nested || f.RequestFileKey != "emb_secret" {
				t.Errorf("squash/anonymous field must be flattened, not nested: %+v", f)
			}
		}},
		{"nested-password", func(t *testing.T, f schemaFlag) {
			if !f.Secret || !f.Nested || f.RequestFileKey != "nested.password" || f.Description != "nested pw" {
				t.Errorf("unexpected: %+v", f)
			}
			if f.legacyField != nil {
				t.Errorf("legacy matcher skips nested flags, got %v", f.legacyField.Name)
			}
		}},
		{"nested-plain", func(t *testing.T, f schemaFlag) {
			if !f.Nested || f.RequestFileKey != "nested.plain" {
				t.Errorf("unexpected: %+v", f)
			}
		}},
		{"dep-both", func(t *testing.T, f schemaFlag) {
			if f.Deprecation == nil || f.Deprecation.Replacement != "new-flag" || f.Deprecation.Message != "use new" {
				t.Errorf("unexpected: %+v", f.Deprecation)
			}
		}},
		{"dep-repl", func(t *testing.T, f schemaFlag) {
			if f.Deprecation == nil || f.Deprecation.Replacement != "new-flag" || f.Deprecation.Message != "" {
				t.Errorf("unexpected: %+v", f.Deprecation)
			}
		}},
		{"dep-msg", func(t *testing.T, f schemaFlag) {
			if f.Deprecation == nil || f.Deprecation.Replacement != "" || f.Deprecation.Message != "just a message" {
				t.Errorf("unexpected: %+v", f.Deprecation)
			}
		}},
		{"dep-bare", func(t *testing.T, f schemaFlag) {
			if f.Deprecation == nil || *f.Deprecation != (actions.Deprecation{}) {
				t.Errorf("a bare deprecated tag must still report deprecation: %+v", f.Deprecation)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, ok := got[tt.name]
			if !ok {
				t.Fatalf("flag %q missing; have %v", tt.name, keysOf(got))
			}
			tt.check(t, f)
		})
	}

	t.Run("flag dash is skipped", func(t *testing.T) {
		if _, ok := got["skipped"]; ok {
			t.Error("flag:\"-\" field must not produce a flag")
		}
	})
}

func keysOf(m map[string]schemaFlag) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestSchemaFlagsJSONFlags(t *testing.T) {
	got := flagsByName(t, &sfSchema{})

	tests := []struct {
		name     string
		wantKind string
		wantDesc string
	}{
		{"elems", jsonKindArray, "elements" + complexFlagDescSuffix},
		// No flag tag: falls back to the raw mapstructure tag, suffix included.
		{"by_name,omitempty", jsonKindObject, ""},
		// No flag and no mapstructure tag: falls back to the Go field name.
		{"NoTagElems", jsonKindArray, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, ok := got[tt.name]
			if !ok {
				t.Fatalf("JSON flag %q missing; have %v", tt.name, keysOf(got))
			}
			if f.JSONKind != tt.wantKind || f.Type != "string" || f.Description != tt.wantDesc {
				t.Errorf("unexpected: %+v", f)
			}
			if len(f.Fields) == 0 {
				t.Error("expected element fields")
			}
		})
	}
}

func TestSchemaFlagsElementFields(t *testing.T) {
	f := flagsByName(t, &sfSchema{})["elems"]
	byName := map[string]schemaElemField{}
	for _, ef := range f.Fields {
		byName[ef.Name] = ef
	}
	want := map[string]schemaElemField{
		"elem_name": {Name: "elem_name", Type: "string", Required: true, Description: "element name"},
		"kind":      {Name: "kind", Type: "string", Default: "a", Choices: []string{"a", "b"}},
		"pass":      {Name: "pass", Type: "string", Secret: true},
		"pass_def":  {Name: "pass_def", Type: "string", Default: "SENTINEL", Secret: true},
		"NoTag":     {Name: "NoTag", Type: "string"},
		"inner":     {Name: "inner", Type: "object"},
		"items":     {Name: "items", Type: "array"},
		"labels":    {Name: "labels", Type: "object"},
		"flat":      {Name: "flat", Type: "string"},
	}
	if !reflect.DeepEqual(byName, want) {
		t.Errorf("element fields mismatch\n got: %+v\nwant: %+v", byName, want)
	}
}

// TestElementFieldDecodeKey proves which key a JSON flag value is decoded with:
// the real code path (parseFlag -> fillParsedFlag -> mapstructure with TagName
// "mapstructure") honors the mapstructure name and ignores the json tag.
// Not parallel, like the other exec tests that drive resolveActionArgs.
func TestElementFieldDecodeKey(t *testing.T) {
	type elem struct {
		Name  string `mapstructure:"elem_name" json:"jsonName"`
		Plain string
	}
	type decodeSchema struct {
		Elems []elem `flag:"elems" mapstructure:"elems"`
	}

	run := func(t *testing.T, payload string) decodeSchema {
		t.Helper()
		s := &decodeSchema{}
		parent := &cobra.Command{Use: "exec"}
		def := &actions.IdsecServiceCLIActionDefinition{
			IdsecServiceBaseActionDefinition: actions.IdsecServiceBaseActionDefinition{
				ActionName: "svc",
				Schemas:    map[string]interface{}{"create": s},
			},
		}
		action := NewIdsecServiceExecAction(nil)
		if _, err := action.defineServiceExecAction(def, parent, nil); err != nil {
			t.Fatal(err)
		}
		leaf, _, err := parent.Find([]string{"svc", "create"})
		if err != nil {
			t.Fatal(err)
		}
		if err := leaf.Flags().Set("elems", payload); err != nil {
			t.Fatal(err)
		}
		fresh := &decodeSchema{}
		exec := &cobra.Command{Use: "exec"}
		exec.PersistentFlags().String("request-file", "", "")
		if _, err := action.resolveActionArgs(leaf, exec, fresh); err != nil {
			t.Fatal(err)
		}
		return *fresh
	}

	got := run(t, `[{"elem_name":"via-mapstructure","Plain":"p"}]`)
	if len(got.Elems) != 1 || got.Elems[0].Name != "via-mapstructure" || got.Elems[0].Plain != "p" {
		t.Errorf("mapstructure key must decode, got %+v", got.Elems)
	}
	got = run(t, `[{"jsonName":"via-json","plain":"case-insensitive"}]`)
	if len(got.Elems) != 1 || got.Elems[0].Name != "" {
		t.Errorf("json tag name must NOT decode, got %+v", got.Elems)
	}
	if got.Elems[0].Plain != "case-insensitive" {
		t.Errorf("untagged field decodes by Go field name, case-insensitively; got %+v", got.Elems)
	}

	// The schema reports exactly the keys that decode.
	flags := flagsByName(t, &decodeSchema{})
	names := []string{}
	for _, ef := range flags["elems"].Fields {
		names = append(names, ef.Name)
	}
	if !slices.Equal(names, []string{"elem_name", "Plain"}) {
		t.Errorf("reported element keys = %v", names)
	}
}

func TestSchemaFlagsDoesNotMutateSchema(t *testing.T) {
	s := &sfSchema{}
	if _, err := schemaFlags(s); err != nil {
		t.Fatal(err)
	}
	if s.Nested != nil {
		t.Error("schemaFlags allocated a nil pointer field on the caller's instance")
	}
	if !reflect.DeepEqual(s, &sfSchema{}) {
		t.Error("schemaFlags mutated the schema instance")
	}
}

func TestSchemaFlagsNilAndInvalid(t *testing.T) {
	if got, err := schemaFlags(nil); err != nil || got != nil {
		t.Errorf("nil schema: got %v, %v", got, err)
	}
	if _, err := schemaFlags("not a struct"); err == nil {
		t.Error("expected an error for a non-struct schema")
	}
	if got, err := schemaFlags(&struct{}{}); err != nil || len(got) != 0 {
		t.Errorf("empty struct: got %v, %v", got, err)
	}
}

func TestLegacyFieldForFlag(t *testing.T) {
	type s struct {
		TargetMachine string
		PoolID        string
		Url           string
	}
	typ := reflect.TypeOf(s{})
	tests := []struct {
		flag    string
		want    string
		wantErr bool
	}{
		{"target-machine", "TargetMachine", false},
		{"pool-id", "PoolID", false}, // matched case-insensitively
		{"url", "Url", false},
		{"nope", "", true},
		{"k8s-details-password", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.flag, func(t *testing.T) {
			f, ok := legacyFieldForFlag(typ, tt.flag)
			if ok == tt.wantErr {
				t.Fatalf("ok = %v", ok)
			}
			if ok && f.Name != tt.want {
				t.Errorf("field = %q, want %q", f.Name, tt.want)
			}
		})
	}
}

// TestNestedStructFlagExecDecode records what happens when a nested-struct flag
// (e.g. --nested-password) is passed through the real exec decode path.
func TestNestedStructFlagExecDecode(t *testing.T) {
	type nested struct {
		Password string `flag:"password" mapstructure:"password"`
	}
	type nestedSchema struct {
		Nested *nested `flag:"nested" mapstructure:"nested"`
	}
	action := NewIdsecServiceExecAction(nil)
	parent := &cobra.Command{Use: "exec"}
	def := &actions.IdsecServiceCLIActionDefinition{
		IdsecServiceBaseActionDefinition: actions.IdsecServiceBaseActionDefinition{
			ActionName: "svc",
			Schemas:    map[string]interface{}{"create": &nestedSchema{}},
		},
	}
	if _, err := action.defineServiceExecAction(def, parent, nil); err != nil {
		t.Fatal(err)
	}
	leaf, _, err := parent.Find([]string{"svc", "create"})
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.Flags().Set("nested-password", "s3cret"); err != nil {
		t.Fatalf("flag nested-password should exist: %v", err)
	}
	exec := &cobra.Command{Use: "exec"}
	exec.PersistentFlags().String("request-file", "", "")
	fresh := &nestedSchema{}
	if _, err := action.resolveActionArgs(leaf, exec, fresh); err != nil {
		t.Fatal(err)
	}
	decoded := fresh.Nested != nil && fresh.Nested.Password == "s3cret"
	t.Logf("nested flag decoded into the struct via exec path: %v (Nested=%+v)", decoded, fresh.Nested)
	if decoded {
		t.Log("REFUTED: nested flags decode")
	} else {
		t.Log("CONFIRMED: nested flag value is lost")
	}
}

// resetSflagsNameCacheForTest empties the defaultFlagName cache.
func resetSflagsNameCacheForTest() { sflagsNameCache.Clear() }

// TestDefineExecActionDoesNotWalkSchema pins that building the real exec tree
// (which happens on every CLI invocation) never runs the schema walkers:
// defaultFlagName is their only writer to sflagsNameCache. Not parallel.
func TestDefineExecActionDoesNotWalkSchema(t *testing.T) {
	setOSArgs(t, "idsec", "exec")
	resetSflagsNameCacheForTest()
	t.Cleanup(resetSflagsNameCacheForTest)
	if err := NewIdsecServiceExecAction(nil).DefineExecAction(&cobra.Command{Use: "exec"}); err != nil {
		t.Fatal(err)
	}
	n := 0
	sflagsNameCache.Range(func(_, _ any) bool { n++; return true })
	if n != 0 {
		t.Fatalf("DefineExecAction populated sflagsNameCache (%d entries): exec must not call the schema walkers", n)
	}
	// The probe must be able to fail: schemaFlags does populate the cache.
	if _, err := schemaFlags(&sfSchema{}); err != nil {
		t.Fatal(err)
	}
	sflagsNameCache.Range(func(_, _ any) bool { n++; return true })
	if n == 0 {
		t.Fatal("probe is vacuous: schemaFlags did not populate sflagsNameCache")
	}
}
