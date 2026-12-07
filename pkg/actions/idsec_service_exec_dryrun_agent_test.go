package actions

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/cyberark/idsec-cli-golang/pkg/agentmode"
)

const dryRunTestSecret = "s3cr3t-value-XYZ"

// newDryRunLeaf builds the real exec tree and returns the `identity users
// create` leaf with the given flag values set (password is a secret field).
// execCmd carries the same persistent flags as the real exec command.
func newDryRunLeaf(t *testing.T, query string, queryArgs ...string) *cobra.Command {
	t.Helper()
	execCmd := &cobra.Command{Use: "exec"}
	execCmd.PersistentFlags().String("query", "", "")
	execCmd.PersistentFlags().Bool("raw", false, "")
	execCmd.PersistentFlags().String("request-file", "", "")
	execCmd.PersistentFlags().StringArray("arg", nil, "")
	execCmd.PersistentFlags().StringArray("argjson", nil, "")
	execCmd.Flags().String("profile-name", "", "")
	if query != "" {
		if err := execCmd.PersistentFlags().Set("query", query); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range queryArgs {
		if err := execCmd.PersistentFlags().Set("arg", a); err != nil {
			t.Fatal(err)
		}
	}
	if err := NewIdsecServiceExecAction(nil).DefineExecAction(execCmd); err != nil {
		t.Fatalf("DefineExecAction: %v", err)
	}
	leaf, _, err := execCmd.Find([]string{"identity", "users", "create"})
	if err != nil || leaf == nil || leaf.Name() != "create" {
		t.Fatalf("leaf not found: %v", err)
	}
	if err := leaf.Flags().Set("username", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := leaf.Flags().Set("password", dryRunTestSecret); err != nil {
		t.Fatal(err)
	}
	return leaf
}

func runDryRun(t *testing.T, agent bool, query string, queryArgs ...string) (string, error) {
	t.Helper()
	setExecAgentMode(t, agent)
	agentmode.Resolve(false, false) // picks up IDSEC_AGENT_MODE, as the root pre-run does
	leaf := newDryRunLeaf(t, query, queryArgs...)
	var err error
	out := withCapturedOutput(func() {
		err = NewIdsecServiceExecAction(nil).dryRunExecAction(leaf)
	})
	return out, err
}

func TestDryRunExec_HumanGolden(t *testing.T) {
	out, err := runDryRun(t, false, "")
	if err != nil {
		t.Fatal(err)
	}
	want := `{
  "operation": "identity.users.create",
  "profile": "` + planProfile(t, out) + `",
  "resolved_args": {
    "password": "***",
    "state": "None",
    "username": "alice"
  },
  "secret_fields": [
    "password"
  ]
}
`
	if out != want {
		t.Errorf("human dry-run output changed:\n got: %q\nwant: %q", out, want)
	}
	if strings.Contains(out, dryRunTestSecret) {
		t.Error("secret leaked")
	}
}

func TestDryRunExec_HumanGoldenQuery(t *testing.T) {
	out, err := runDryRun(t, false, ".resolved_args")
	if err != nil {
		t.Fatal(err)
	}
	want := "{\n  \"password\": \"***\",\n  \"state\": \"None\",\n  \"username\": \"alice\"\n}\n"
	if out != want {
		t.Errorf("got %q want %q", out, want)
	}
	out, err = runDryRun(t, false, ".operation, .secret_fields[]")
	if err != nil {
		t.Fatal(err)
	}
	if want := "\"identity.users.create\"\n\"password\"\n"; out != want {
		t.Errorf("got %q want %q", out, want)
	}
}

// planProfile extracts the effective profile value from human output so the
// golden does not depend on the machine's configured profile.
func planProfile(t *testing.T, out string) string {
	t.Helper()
	const key = `"profile": "`
	i := strings.Index(out, key)
	if i < 0 {
		t.Fatalf("no profile in %q", out)
	}
	rest := out[i+len(key):]
	return rest[:strings.Index(rest, `"`)]
}

func agentPlan(t *testing.T, out string) (map[string]any, map[string]any) {
	t.Helper()
	env := decodeOneObject(t, out)
	if env["status"] != "success" {
		t.Fatalf("status = %v in %q", env["status"], out)
	}
	data, ok := env["data"].(map[string]any)
	if !ok || data["dry_run"] != true {
		t.Fatalf("data = %#v, want dry_run wrapper", env["data"])
	}
	return env, data
}

func assertCleanAgentOut(t *testing.T, out string) {
	t.Helper()
	if strings.Contains(out, "\x1b") {
		t.Errorf("ANSI escape in %q", out)
	}
	if strings.Contains(out, dryRunTestSecret) {
		t.Errorf("raw secret leaked in %q", out)
	}
	if agentmode.ClaimEnvelope() {
		t.Error("envelope was not claimed by the dry run")
	}
}

func TestDryRunExec_AgentNoQuery(t *testing.T) {
	out, err := runDryRun(t, true, "")
	if err != nil {
		t.Fatal(err)
	}
	_, data := agentPlan(t, out)
	plan, _ := data["plan"].(map[string]any)
	want := map[string]any{
		"operation":     "identity.users.create",
		"profile":       plan["profile"],
		"resolved_args": map[string]any{"password": "***", "state": "None", "username": "alice"},
		"secret_fields": []any{"password"},
	}
	if !reflect.DeepEqual(plan, want) {
		t.Errorf("plan = %#v, want %#v", plan, want)
	}
	assertCleanAgentOut(t, out)
}

func TestDryRunExec_AgentQueryMatrix(t *testing.T) {
	tests := []struct {
		name      string
		query     string
		wantPlan  any
		wantCount any
	}{
		{"zero", ".resolved_args | select(false)", []any{}, float64(0)},
		{"one", ".resolved_args", map[string]any{"password": "***", "state": "None", "username": "alice"}, nil},
		{"many", ".operation, .secret_fields[]", []any{"identity.users.create", "password"}, float64(2)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := runDryRun(t, true, tt.query)
			if err != nil {
				t.Fatal(err)
			}
			env, data := agentPlan(t, out)
			if !reflect.DeepEqual(data["plan"], tt.wantPlan) {
				t.Errorf("plan = %#v, want %#v", data["plan"], tt.wantPlan)
			}
			if env["count"] != tt.wantCount {
				t.Errorf("count = %v, want %v", env["count"], tt.wantCount)
			}
			assertCleanAgentOut(t, out)
		})
	}
}

// TestDryRunExec_AgentQueryVars checks --arg binding works on the plan.
func TestDryRunExec_AgentQueryVars(t *testing.T) {
	out, err := runDryRun(t, true, ".resolved_args[$k]", "k=username")
	if err != nil {
		t.Fatal(err)
	}
	_, data := agentPlan(t, out)
	if data["plan"] != "alice" {
		t.Errorf("plan = %#v", data["plan"])
	}
}

func TestDryRunExec_AgentQueryFailure(t *testing.T) {
	setExecAgentMode(t, true)
	agentmode.Resolve(false, false)
	for _, q := range []string{".[", "error(\"boom\")", "error(.resolved_args.password)"} {
		agentmode.ResetEnvelopeState()
		leaf := newDryRunLeaf(t, q)
		var err error
		var out string
		stderr := withCapturedStderr(func() {
			out = withCapturedOutput(func() { err = NewIdsecServiceExecAction(nil).dryRunExecAction(leaf) })
		})
		if err == nil {
			t.Fatalf("query %q: expected an error", q)
		}
		if out != "" {
			t.Errorf("query %q: stdout = %q, want empty", q, out)
		}
		if strings.Contains(stderr, dryRunTestSecret) {
			t.Errorf("query %q: raw secret leaked on stderr: %q", q, stderr)
		}
		if strings.Contains(err.Error(), dryRunTestSecret) {
			t.Errorf("query %q: raw secret leaked in error: %v", q, err)
		}
		if !agentmode.ClaimEnvelope() {
			t.Errorf("query %q: envelope must stay unclaimed so the error envelope can be written", q)
		}
	}
}

// TestDryRunExec_AgentMatchesHumanQuery asserts the agent plan holds the same
// content the human --query output prints.
func TestDryRunExec_AgentMatchesHumanQuery(t *testing.T) {
	for _, q := range []string{".resolved_args", ".operation", ".secret_fields", ".resolved_args | keys[]"} {
		human, err := runDryRun(t, false, q)
		if err != nil {
			t.Fatal(err)
		}
		agent, err := runDryRun(t, true, q)
		if err != nil {
			t.Fatal(err)
		}
		var humanVals []any
		dec := json.NewDecoder(strings.NewReader(human))
		for dec.More() {
			var v any
			if err := dec.Decode(&v); err != nil {
				t.Fatal(err)
			}
			humanVals = append(humanVals, v)
		}
		_, data := agentPlan(t, agent)
		got := data["plan"]
		if len(humanVals) == 1 {
			if !reflect.DeepEqual(got, humanVals[0]) {
				t.Errorf("%s: plan %#v != human %#v", q, got, humanVals[0])
			}
		} else if !reflect.DeepEqual(got, humanVals) {
			t.Errorf("%s: plan %#v != human %#v", q, got, humanVals)
		}
	}
}

// TestDryRunExec_AgentInvalidQueryVar checks a malformed --arg/--argjson value
// fails before anything is written and leaves the envelope unclaimed.
func TestDryRunExec_AgentInvalidQueryVar(t *testing.T) {
	setExecAgentMode(t, true)
	agentmode.Resolve(false, false)
	for _, flagName := range []string{"arg", "argjson"} {
		for _, val := range []string{"novalue", "k={not json"} {
			if flagName == "arg" && val != "novalue" {
				continue
			}
			t.Run(flagName+"/"+val, func(t *testing.T) {
				agentmode.ResetEnvelopeState()
				leaf := newDryRunLeaf(t, ".operation")
				if err := leaf.Flag(flagName).Value.Set(val); err != nil {
					t.Fatal(err)
				}
				var err error
				out := withCapturedOutput(func() { err = NewIdsecServiceExecAction(nil).dryRunExecAction(leaf) })
				if err == nil {
					t.Fatal("expected an error")
				}
				if out != "" {
					t.Errorf("stdout = %q, want empty", out)
				}
				if !agentmode.ClaimEnvelope() {
					t.Error("envelope must stay unclaimed so the error envelope can be written")
				}
			})
		}
	}
}

// TestDryRunExec_AgentSecretExtraction checks queries aiming at the secret
// only ever see the redacted plan.
func TestDryRunExec_AgentSecretExtraction(t *testing.T) {
	for _, q := range []string{"[..|strings]", ".resolved_args.password", "[.. | scalars | tostring]", ".resolved_args | tojson"} {
		t.Run(q, func(t *testing.T) {
			out, err := runDryRun(t, true, q)
			if err != nil {
				t.Fatal(err)
			}
			agentPlan(t, out)
			assertCleanAgentOut(t, out)
		})
	}
}
