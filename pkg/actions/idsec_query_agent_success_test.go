package actions

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/cyberark/idsec-cli-golang/pkg/agentmode"
	commonargs "github.com/cyberark/idsec-cli-golang/pkg/common/args"
	"github.com/cyberark/idsec-sdk-golang/pkg/config"
)

const queryTestJSON = `{"a":1,"items":[1,2,3]}`

func runQueryCaptured(t *testing.T, path, query string, raw bool) (stdout, stderr string, err error) {
	t.Helper()
	cmd := newQueryCmd(path, query, raw)
	stdout = withCapturedOutput(func() {
		stderr = withCapturedStderr(func() {
			err = NewIdsecQueryAction().runQueryAction(cmd, nil)
		})
	})
	return
}

// Human-mode goldens captured before the agent-mode change.
func TestQueryHumanGolden(t *testing.T) {
	path := writeTempJSON(t, `{"s":"hi","a":1}`)
	tests := []struct {
		name, query string
		raw         bool
		want        string
	}{
		{"one", ".a", false, "1\n"},
		{"string_quoted", ".s", false, "\"hi\"\n"},
		{"string_raw", ".s", true, "hi\n"},
		{"many", ".a, .s", false, "1\n\"hi\"\n"},
		{"zero", "empty", false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setResolvedAgentMode(t, false)
			out, er, err := runQueryCaptured(t, path, tt.query, tt.raw)
			if err != nil {
				t.Fatal(err)
			}
			if out != tt.want || er != "" {
				t.Errorf("out=%q err=%q, want out=%q", out, er, tt.want)
			}
		})
	}
}

func TestQueryAgentMatrix(t *testing.T) {
	path := writeTempJSON(t, queryTestJSON)
	tests := []struct {
		name, query string
		raw         bool
		wantData    any
		wantCount   any
	}{
		{"one_object", ".", false, map[string]any{"a": 1.0, "items": []any{1.0, 2.0, 3.0}}, nil},
		{"one_scalar", ".a", false, 1.0, nil},
		{"one_scalar_raw_ignored", ".a", true, 1.0, nil},
		{"zero", "empty", false, []any{}, 0.0},
		{"many", ".items[]", false, []any{1.0, 2.0, 3.0}, 3.0},
		{"many_raw_ignored", ".a, .items", true, []any{1.0, []any{1.0, 2.0, 3.0}}, 2.0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setResolvedAgentMode(t, true)
			out, er, err := runQueryCaptured(t, path, tt.query, tt.raw)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out, "\x1b") || er != "" {
				t.Errorf("out=%q stderr=%q", out, er)
			}
			v := decodeOneObject(t, out)
			if v["status"] != "success" || !reflect.DeepEqual(v["data"], tt.wantData) || v["count"] != tt.wantCount {
				t.Errorf("envelope = %#v", v)
			}
			if agentmode.ClaimEnvelope() {
				t.Error("success envelope should have claimed the envelope")
			}
		})
	}
}

func TestQueryAgentStdinAndNullInput(t *testing.T) {
	setResolvedAgentMode(t, true)
	var out string
	var err error
	withStdin(t, `{"a":"from-stdin"}`, func() {
		out, _, err = runQueryCaptured(t, "", ".a", false)
	})
	if err != nil {
		t.Fatal(err)
	}
	if v := decodeOneObject(t, out); v["data"] != "from-stdin" {
		t.Errorf("data = %v", v["data"])
	}
}

func TestQueryAgentRuntimeFailure(t *testing.T) {
	path := writeTempJSON(t, queryTestJSON)
	// ".items[] | if . == 3 then error(\"boom\") else . end" yields 1, 2 and then
	// fails: nothing may reach stdout.
	setResolvedAgentMode(t, true)
	out, _, err := runQueryCaptured(t, path, `.items[] | if . == 3 then error("boom") else . end`, false)
	var exitErr *ExitCodeError
	if err == nil || !errors.As(err, &exitErr) {
		t.Fatalf("err = %#v, want failure", err)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if !agentmode.ClaimEnvelope() {
		t.Error("envelope should be claimable for the error envelope")
	}
}

func TestQueryAgentParseFailure(t *testing.T) {
	setResolvedAgentMode(t, true)
	path := writeTempJSON(t, `{not json`)
	out, _, err := runQueryCaptured(t, path, ".", false)
	var exitErr *ExitCodeError
	if err == nil || !errors.As(err, &exitErr) {
		t.Fatalf("err = %#v, want failure", err)
	}
	if out != "" || strings.Contains(out, "\x1b") {
		t.Errorf("stdout = %q, want empty", out)
	}
	if !agentmode.ClaimEnvelope() {
		t.Error("envelope should be claimable for the error envelope")
	}
}

func TestQueryAgentStdinTTY_MissingRequiredInput(t *testing.T) {
	setResolvedAgentMode(t, true)
	config.DisableInteractive()
	defer config.EnableInteractive()
	orig := commonargs.IsStdinTTY
	t.Cleanup(func() { commonargs.IsStdinTTY = orig })
	commonargs.IsStdinTTY = func() bool { return true }

	cmd := newQueryCmd("", ".", false)
	var err error
	var out string
	withStdin(t, `{"a":1}`, func() {
		out = withCapturedOutput(func() { err = NewIdsecQueryAction().runQueryAction(cmd, nil) })
	})
	var exitErr *ExitCodeError
	if !errors.As(err, &exitErr) {
		t.Fatalf("err = %#v, want exit error", err)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	var failure *agentmode.Failure
	if !errors.As(err, &failure) || failure.Code != agentmode.CodeMissingRequiredInput {
		t.Errorf("err = %#v, want MISSING_REQUIRED_INPUT", err)
	}
	if !agentmode.ClaimEnvelope() {
		t.Error("envelope should be claimable for the error envelope")
	}
}
