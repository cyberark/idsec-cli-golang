package actions

import (
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/cyberark/idsec-cli-golang/pkg/actions/testutils"
	"github.com/cyberark/idsec-cli-golang/pkg/agentmode"
	"github.com/cyberark/idsec-sdk-golang/pkg/models"
)

func newStatusCmdFlags(profileName string, set map[string]string) *cobra.Command {
	cmd := &cobra.Command{}
	cmd.Flags().String("profile-name", "", "")
	cmd.Flags().Bool("json", false, "")
	cmd.Flags().Bool("quiet", false, "")
	cmd.Flags().String("query", "", "")
	cmd.Flags().Bool("raw", false, "")
	registerQueryVarFlags(cmd.Flags())
	_ = cmd.Flags().Set("profile-name", profileName)
	for k, v := range set {
		_ = cmd.Flags().Set(k, v)
	}
	return cmd
}

func statusLoader(missing bool) *testutils.MockProfileLoader {
	mock := testutils.NewMockProfileLoader()
	mock.LoadProfileFunc = func(n string) (*models.IdsecProfile, error) {
		if missing {
			return nil, nil
		}
		return testutils.CreateTestProfile(n), nil
	}
	return mock
}

func runStatusCaptured(t *testing.T, missing bool, set map[string]string) (stdout, stderr string, err error) {
	t.Helper()
	stdout = withCapturedOutput(func() {
		stderr = withCapturedStderr(func() {
			err = NewIdsecStatusAction(statusLoader(missing).AsProfileLoader()).runStatusAction(newStatusCmdFlags("p", set), nil)
		})
	})
	return
}

// decodeStream decodes every JSON document in s.
func decodeStream(t *testing.T, s string) []any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(s))
	var out []any
	for {
		var v any
		if err := dec.Decode(&v); err == io.EOF {
			return out
		} else if err != nil {
			t.Fatalf("decode %q: %v", s, err)
		}
		out = append(out, v)
	}
}

// Human-mode goldens (must stay byte-identical).
func TestStatusHumanGolden(t *testing.T) {
	t.Setenv("IDSEC_BASIC_KEYRING", "true")
	setResolvedAgentMode(t, false)
	jsonNormal := "{\n  \"profile\": \"p\",\n  \"exists\": true,\n  \"authenticated\": false,\n  \"authenticators\": [\n    {\n      \"authenticator\": \"isp\",\n      \"name\": \"Identity Security Platform\",\n      \"username\": \"testuser\",\n      \"auth_method\": \"identity\",\n      \"authenticated\": false\n    }\n  ]\n}\n"
	jsonMissing := "{\n  \"profile\": \"p\",\n  \"exists\": false,\n  \"authenticated\": false,\n  \"authenticators\": []\n}\n"
	tests := []struct {
		name            string
		missing         bool
		set             map[string]string
		wantOut, wantEr string
	}{
		{"normal", false, nil, "Profile: p\n", "Identity Security Platform: Not Authenticated (run `idsec login`)\n"},
		{"json", false, map[string]string{"json": "true"}, jsonNormal, ""},
		{"missing", true, nil, "", "No profile was found for the name p. Run `idsec configure` to set one up.\n"},
		{"missing_json", true, map[string]string{"json": "true"}, jsonMissing, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, er, err := runStatusCaptured(t, tt.missing, tt.set)
			if err != nil {
				t.Fatal(err)
			}
			if out != tt.wantOut || er != tt.wantEr {
				t.Errorf("out=%q err=%q, want out=%q err=%q", out, er, tt.wantOut, tt.wantEr)
			}
		})
	}
}

func TestStatusAgentSuccess(t *testing.T) {
	t.Setenv("IDSEC_BASIC_KEYRING", "true")
	tests := []struct {
		name    string
		missing bool
		set     map[string]string
		exists  bool
		wantMsg string
	}{
		{"existing", false, nil, true, ""},
		{"existing_json_ignored", false, map[string]string{"json": "true"}, true, ""},
		{"existing_raw_ignored", false, map[string]string{"raw": "true"}, true, ""},
		{"missing", true, nil, false, "No profile was found for the name p. Run `idsec configure` to set one up."},
		{"missing_json_ignored", true, map[string]string{"json": "true"}, false, "No profile was found for the name p. Run `idsec configure` to set one up."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setResolvedAgentMode(t, true)
			out, _, err := runStatusCaptured(t, tt.missing, tt.set)
			if err != nil {
				t.Fatalf("err = %v, want nil (exit 0 with a success envelope)", err)
			}
			if strings.Contains(out, "\x1b") {
				t.Errorf("ANSI in %q", out)
			}
			v := decodeOneObject(t, out)
			if v["status"] != "success" {
				t.Fatalf("status = %v", v["status"])
			}
			data, _ := v["data"].(map[string]any)
			if data["profile"] != "p" || data["exists"] != tt.exists || data["authenticated"] != false {
				t.Errorf("data = %#v", data)
			}
			if _, ok := data["authenticators"].([]any); !ok {
				t.Errorf("authenticators missing: %#v", data)
			}
			if _, ok := v["count"]; ok {
				t.Errorf("unexpected count: %v", v)
			}
			if tt.wantMsg == "" {
				if _, ok := v["message"]; ok {
					t.Errorf("unexpected message: %v", v["message"])
				}
			} else if v["message"] != tt.wantMsg {
				t.Errorf("message = %v", v["message"])
			}
			if agentmode.ClaimEnvelope() {
				t.Error("success envelope should have claimed the envelope")
			}
		})
	}
}

// --quiet in agent mode: exit code only, nothing on stdout, envelope unclaimed.
func TestStatusAgentQuiet_NoEnvelope(t *testing.T) {
	t.Setenv("IDSEC_BASIC_KEYRING", "true")
	for _, missing := range []bool{true, false} {
		setResolvedAgentMode(t, true)
		out, er, err := runStatusCaptured(t, missing, map[string]string{"quiet": "true"})
		var exitErr *ExitCodeError
		if !errors.As(err, &exitErr) || !exitErr.Quiet || exitErr.Code == 0 {
			t.Fatalf("err = %#v, want quiet exit", err)
		}
		if out != "" || er != "" {
			t.Errorf("stdout=%q stderr=%q, want empty", out, er)
		}
		if !agentmode.ClaimEnvelope() {
			t.Error("envelope should still be claimable under --quiet")
		}
	}
}

func TestStatusAgentQuery_Matrix(t *testing.T) {
	t.Setenv("IDSEC_BASIC_KEYRING", "true")
	tests := []struct {
		name      string
		query     string
		quiet     bool
		wantCount any
	}{
		{"one", ".profile", false, nil},
		{"one_quiet", ".profile", true, nil},
		{"zero", "empty", false, 0.0},
		{"many", ".profile, .exists", false, 2.0},
		{"many_quiet", ".profile, .exists", true, 2.0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set := map[string]string{"query": tt.query}
			if tt.quiet {
				set["quiet"] = "true"
			}
			setResolvedAgentMode(t, false)
			humanOut, _, herr := runStatusCaptured(t, false, set)
			if herr != nil {
				t.Fatal(herr)
			}
			human := decodeStream(t, humanOut)

			setResolvedAgentMode(t, true)
			out, _, err := runStatusCaptured(t, false, set)
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			v := decodeOneObject(t, out)
			if v["status"] != "success" || strings.Contains(out, "\x1b") {
				t.Fatalf("bad envelope %q", out)
			}
			if tt.wantCount == nil {
				if v["count"] != nil || !reflect.DeepEqual(v["data"], human[0]) {
					t.Errorf("data=%#v count=%v human=%#v", v["data"], v["count"], human)
				}
			} else {
				arr, _ := v["data"].([]any)
				if v["count"] != tt.wantCount || len(arr) != len(human) || (len(human) > 0 && !reflect.DeepEqual(arr, human)) {
					t.Errorf("data=%#v count=%v human=%#v", v["data"], v["count"], human)
				}
			}
			if agentmode.ClaimEnvelope() {
				t.Error("success envelope should have claimed the envelope")
			}
		})
	}
}

func TestStatusAgentQuery_Failure(t *testing.T) {
	t.Setenv("IDSEC_BASIC_KEYRING", "true")
	for _, quiet := range []bool{false, true} {
		setResolvedAgentMode(t, true)
		set := map[string]string{"query": ".["}
		if quiet {
			set["quiet"] = "true"
		}
		out, _, err := runStatusCaptured(t, false, set)
		var exitErr *ExitCodeError
		if err == nil || errors.As(err, &exitErr) {
			t.Fatalf("err = %#v, want query failure", err)
		}
		if out != "" {
			t.Errorf("stdout = %q, want empty", out)
		}
		if !agentmode.ClaimEnvelope() {
			t.Error("envelope should be claimable for the error envelope")
		}
	}
}
