package actions

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/cyberark/idsec-cli-golang/pkg/agentmode"
	"github.com/cyberark/idsec-cli-golang/pkg/registry"
	"github.com/cyberark/idsec-sdk-golang/pkg/config"
	"github.com/cyberark/idsec-sdk-golang/pkg/models/actions"
)

// schemaDocumentVersion is the version of the `idsec schema` document. Changes
// are additive only; it is bumped solely when a member is removed or renamed.
const schemaDocumentVersion = 1

// hintSchemaListSuffix completes schemaListHint.
const hintSchemaListSuffix = "` to list available names"

// schemaListHint: parent must be a registered `idsec schema` command path; it
// is checked against the same pattern as listCommandsHint.
func schemaListHint(parent string) string {
	if !reHintCommandPath.MatchString(parent) {
		return ""
	}
	return hintRunPrefix + parent + hintSchemaListSuffix
}

// schemaMaxArgs is the maximum number of positional arguments (service, resource).
const schemaMaxArgs = 2

// schemaDocument is the machine-readable description of the exec command
// surface printed by `idsec schema`.
type schemaDocument struct {
	SchemaVersion        int              `json:"schema_version"`
	CLIVersion           string           `json:"cli_version"`
	ReleasedFeaturesOnly bool             `json:"released_features_only"`
	Invocation           schemaInvocation `json:"invocation"`
	AgentMode            schemaAgentMode  `json:"agent_mode"`
	Services             []schemaNode     `json:"services"`
}

type schemaInvocation struct {
	Prefix      []string           `json:"prefix"`
	GlobalFlags []schemaGlobalFlag `json:"global_flags"`
}

type schemaGlobalFlag struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Default     string `json:"default"`
	Description string `json:"description"`
}

type schemaAgentMode struct {
	Flags           []string `json:"flags"`
	EnvVars         []string `json:"env_vars"`
	DetectorEnvVars []string `json:"detector_env_vars"`
}

// schemaNode is a service or resource. A node's deprecation applies to its
// whole subtree and is not repeated on descendants.
type schemaNode struct {
	Name        string             `json:"name"`
	Aliases     []string           `json:"aliases"`
	Description string             `json:"description,omitempty"`
	Enabled     bool               `json:"enabled"`
	Deprecation *schemaDeprecation `json:"deprecation,omitempty"`
	Actions     []schemaAction     `json:"actions"`
	Resources   []schemaNode       `json:"resources"`
}

// schemaAction is a leaf command. In the index only Name is set; Flags is a
// pointer so that an action without flags still emits "flags": [] when scoped.
type schemaAction struct {
	Name        string             `json:"name"`
	Command     []string           `json:"command,omitempty"`
	Operation   string             `json:"operation,omitempty"`
	Deprecation *schemaDeprecation `json:"deprecation,omitempty"`
	Flags       *[]schemaFlagDoc   `json:"flags,omitempty"`
}

// schemaDeprecation serializes to {} for an empty SchemaEntry deprecation,
// matching the CLI, which still marks such a command deprecated.
type schemaDeprecation struct {
	Message     string `json:"message,omitempty"`
	Replacement string `json:"replacement,omitempty"`
}

type schemaFlagDoc struct {
	Name              string             `json:"name"`
	Shorthand         string             `json:"shorthand,omitempty"`
	Type              string             `json:"type"`
	Description       string             `json:"description,omitempty"`
	Required          bool               `json:"required"`
	Validate          string             `json:"validate,omitempty"`
	Default           string             `json:"default,omitempty"`
	DefaultRedacted   bool               `json:"default_redacted,omitempty"` // secret with a default; the value is withheld
	Choices           []string           `json:"choices,omitempty"`
	Secret            bool               `json:"secret,omitempty"`
	Hidden            bool               `json:"hidden,omitempty"`
	Nested            bool               `json:"nested,omitempty"`
	JSON              string             `json:"json,omitempty"`
	RequestFileKey    string             `json:"request_file_key,omitempty"`
	Deprecation       *schemaDeprecation `json:"deprecation,omitempty"`
	Fields            []schemaFieldDoc   `json:"fields,omitempty"`
	ShadowsGlobalFlag bool               `json:"shadows_global_flag,omitempty"`
}

type schemaFieldDoc struct {
	Name            string   `json:"name"`
	Type            string   `json:"type"`
	Required        bool     `json:"required"`
	Default         string   `json:"default,omitempty"`
	DefaultRedacted bool     `json:"default_redacted,omitempty"` // secret with a default; the value is withheld
	Choices         []string `json:"choices,omitempty"`
	Secret          bool     `json:"secret,omitempty"`
	Description     string   `json:"description,omitempty"`
}

// IdsecSchemaAction implements `idsec schema`, which prints the exec command
// surface as JSON. It takes no ProfileLoader: it never loads a profile,
// authenticates or prompts.
type IdsecSchemaAction struct {
	*IdsecBaseAction
	// actions returns the registry tree; replaceable in tests.
	actions func() []*actions.IdsecServiceCLIActionDefinition
}

var _ IdsecAction = (*IdsecSchemaAction)(nil)

// NewIdsecSchemaAction creates the schema action over the real registry.
func NewIdsecSchemaAction() *IdsecSchemaAction {
	return &IdsecSchemaAction{
		IdsecBaseAction: NewIdsecBaseAction(),
		actions:         registry.TopLevelCLIActions,
	}
}

// DefineAction adds the `schema` command to cmd.
func (a *IdsecSchemaAction) DefineAction(cmd *cobra.Command) {
	schemaCmd := &cobra.Command{
		Use:   "schema [service] [resource]",
		Short: "Print the exec command surface (services, resources, actions and flags) as JSON",
		Long: "Print the exec command surface as JSON. Without arguments an index of services, resources and " +
			"action names is printed; scope to a service or a service and resource for full flag detail.",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > schemaMaxArgs {
				return reportFailure(agentmode.CodeInvalidInput,
					fmt.Sprintf("schema accepts at most %d arguments (service, resource), received %d", schemaMaxArgs, len(args)),
					nil,
					agentmode.WithDetail("kind", agentmode.KindValidation),
					agentmode.WithHint(schemaListHint("idsec schema")))
			}
			return nil
		},
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			// false: no upgrade check, so no network call.
			a.CommonActionsExecution(cmd, args, false)
		},
		RunE: a.runSchemaAction,
	}
	a.CommonActionsConfiguration(schemaCmd)
	cmd.AddCommand(schemaCmd)
}

func (a *IdsecSchemaAction) runSchemaAction(cmd *cobra.Command, args []string) error {
	top := a.actions()
	globals := execGlobalFlags(cmd)
	doc := schemaDocument{
		SchemaVersion:        schemaDocumentVersion,
		CLIVersion:           config.IdsecVersion(),
		ReleasedFeaturesOnly: registry.IsReleasedFeaturesOnly(),
		Invocation:           schemaInvocation{Prefix: []string{"idsec", "exec"}, GlobalFlags: globals},
		AgentMode: schemaAgentMode{
			Flags:           []string{"--agent", "--no-agent"},
			EnvVars:         []string{agentmode.EnvVar, agentmode.ForceEnvVar},
			DetectorEnvVars: sortedCopy(agentmode.DetectorEnvVars()),
		},
		Services: []schemaNode{},
	}

	shadow := map[string]bool{}
	for _, g := range globals {
		shadow[g.Name] = true
	}

	switch len(args) {
	case 0:
		for _, def := range sortedDefs(top) {
			node, err := buildSchemaNode(def, nil, false, shadow)
			if err != nil {
				return err
			}
			doc.Services = append(doc.Services, node)
		}
	default:
		svc, err := resolveSchemaSegment(top, args[0], "idsec schema")
		if err != nil {
			return err
		}
		scopePath := []string{svc.ActionName}
		if len(args) == 1 {
			node, err := buildSchemaNode(svc, nil, true, shadow)
			if err != nil {
				return err
			}
			doc.Services = append(doc.Services, node)
			break
		}
		res, err := resolveSchemaSegment(svc.Subactions, args[1], "idsec schema "+svc.ActionName)
		if err != nil {
			return err
		}
		resNode, err := buildSchemaNode(res, scopePath, true, shadow)
		if err != nil {
			return err
		}
		// Keep the service wrapper (name, aliases, deprecation) but only the
		// requested resource beneath it.
		svcNode, err := buildSchemaNode(svc, nil, false, shadow)
		if err != nil {
			return err
		}
		svcNode.Actions = []schemaAction{}
		svcNode.Resources = []schemaNode{resNode}
		doc.Services = append(doc.Services, svcNode)
	}
	return writeSchemaDocument(cmd, doc)
}

// writeSchemaDocument prints doc: one success envelope in agent mode, pretty
// JSON on stdout otherwise.
func writeSchemaDocument(cmd *cobra.Command, doc schemaDocument) error {
	if agentmode.IsEnabled() {
		return writeAgentSuccessStrict(doc)
	}
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// resolveSchemaSegment finds segment among defs by name or alias (case-sensitive).
func resolveSchemaSegment(defs []*actions.IdsecServiceCLIActionDefinition, segment, parent string) (*actions.IdsecServiceCLIActionDefinition, error) {
	for _, def := range defs {
		if def == nil {
			continue
		}
		if def.ActionName == segment {
			return def, nil
		}
		for _, alias := range def.ActionAliases {
			if alias == segment {
				return def, nil
			}
		}
	}
	available := make([]string, 0, len(defs))
	for _, def := range defs {
		if def != nil {
			available = append(available, def.ActionName)
		}
	}
	sort.Strings(available)
	return nil, reportFailure(agentmode.CodeUnknownCommand,
		fmt.Sprintf("unknown command %q for %q", segment, parent),
		nil,
		agentmode.WithDetail("kind", agentmode.KindUnknownCommand),
		agentmode.WithDetail("parent", parent),
		agentmode.WithDetail("token", segment),
		agentmode.WithDetail("available", available),
		agentmode.WithHint(schemaListHint(parent)),
	)
}

func sortedDefs(defs []*actions.IdsecServiceCLIActionDefinition) []*actions.IdsecServiceCLIActionDefinition {
	out := make([]*actions.IdsecServiceCLIActionDefinition, 0, len(defs))
	for _, d := range defs {
		if d != nil {
			out = append(out, d)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ActionName < out[j].ActionName })
	return out
}

func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

func toSchemaDeprecation(d *actions.Deprecation) *schemaDeprecation {
	if d == nil {
		return nil
	}
	return &schemaDeprecation{Message: d.Message, Replacement: d.Replacement}
}

// buildSchemaNode converts def (and its subtree) into a document node. parents
// are the canonical names above def. With detail false only action names are
// emitted.
func buildSchemaNode(
	def *actions.IdsecServiceCLIActionDefinition,
	parents []string,
	detail bool,
	shadow map[string]bool,
) (schemaNode, error) {
	node := schemaNode{
		Name:        def.ActionName,
		Aliases:     sortedCopy(def.ActionAliases),
		Description: def.ActionDescription,
		Enabled:     def.IsEnabled(),
		Deprecation: toSchemaDeprecation(def.Deprecation),
		Actions:     []schemaAction{},
		Resources:   []schemaNode{},
	}
	path := append(append([]string{}, parents...), def.ActionName)

	names := make([]string, 0, len(def.Schemas))
	for name := range def.Schemas {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		action := schemaAction{Name: name}
		if detail {
			schema, dep := actions.UnwrapSchema(def.Schemas[name])
			flags, err := schemaFlags(schema)
			if err != nil {
				return schemaNode{}, reportFailure(agentmode.CodeInternalError,
					fmt.Sprintf("failed to describe flags of %s %s: %v", strings.Join(path, " "), name, err), err)
			}
			docs := make([]schemaFlagDoc, 0, len(flags))
			for _, f := range flags {
				docs = append(docs, toSchemaFlagDoc(f, shadow))
			}
			sort.SliceStable(docs, func(i, j int) bool { return docs[i].Name < docs[j].Name })
			action.Command = append(append([]string{}, path...), name)
			action.Operation = deriveOperation(path, name)
			action.Deprecation = toSchemaDeprecation(dep)
			action.Flags = &docs
		}
		node.Actions = append(node.Actions, action)
	}

	for _, sub := range sortedDefs(def.Subactions) {
		child, err := buildSchemaNode(sub, path, detail, shadow)
		if err != nil {
			return schemaNode{}, err
		}
		node.Resources = append(node.Resources, child)
	}
	return node, nil
}

func toSchemaFlagDoc(f schemaFlag, shadow map[string]bool) schemaFlagDoc {
	doc := schemaFlagDoc{
		Name:              f.Name,
		Shorthand:         f.Shorthand,
		Type:              f.Type,
		Description:       f.Description,
		Required:          f.Required,
		Validate:          f.Validate,
		Choices:           f.Choices,
		Secret:            f.Secret,
		Hidden:            f.Hidden,
		Nested:            f.Nested,
		JSON:              f.JSONKind,
		RequestFileKey:    f.RequestFileKey,
		Deprecation:       toSchemaDeprecation(f.Deprecation),
		ShadowsGlobalFlag: shadow[f.Name],
	}
	// The doc layer is the single output boundary of `idsec schema`: secret
	// defaults are redacted here and nowhere else (the metadata layer stays raw).
	// Never substitute the dry-run mask: an agent could send it as the value.
	if f.HasDefault {
		if f.Secret {
			doc.DefaultRedacted = true
		} else {
			doc.Default = f.Default
		}
	}
	for _, e := range f.Fields {
		doc.Fields = append(doc.Fields, toSchemaFieldDoc(e, f.Secret))
	}
	return doc
}

// toSchemaFieldDoc converts one element field. Its default is redacted when
// the field is secret or its parent JSON flag is secret.
func toSchemaFieldDoc(e schemaElemField, parentSecret bool) schemaFieldDoc {
	doc := schemaFieldDoc{
		Name: e.Name, Type: e.Type, Required: e.Required, Choices: e.Choices,
		Secret: e.Secret, Description: e.Description,
	}
	if e.Default != "" {
		if e.Secret || parentSecret {
			doc.DefaultRedacted = true
		} else {
			doc.Default = e.Default
		}
	}
	return doc
}

// execGlobalFlags reads the persistent flags of the live exec command, the
// single source of truth for the flags every exec action accepts.
func execGlobalFlags(cmd *cobra.Command) []schemaGlobalFlag {
	out := []schemaGlobalFlag{}
	root := cmd.Root()
	if root == nil {
		return out
	}
	for _, c := range root.Commands() {
		if c.Name() != "exec" {
			continue
		}
		c.PersistentFlags().VisitAll(func(f *pflag.Flag) {
			out = append(out, schemaGlobalFlag{
				Name: f.Name, Type: f.Value.Type(), Default: f.DefValue, Description: f.Usage,
			})
		})
		break
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
