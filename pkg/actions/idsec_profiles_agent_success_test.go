package actions

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/cyberark/idsec-cli-golang/pkg/actions/testutils"
	"github.com/cyberark/idsec-cli-golang/pkg/agentmode"
	"github.com/cyberark/idsec-sdk-golang/pkg/models"
)

// runProfilesAgent runs fn in agent mode with stdout captured and returns stdout and the error.
func runProfilesAgent(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	setResolvedAgentMode(t, true)
	setInteractiveForTest(t)
	var err error
	stdout := withCapturedOutput(func() { err = fn() })
	return stdout, err
}

func assertAgentSuccess(t *testing.T, stdout string) map[string]any {
	t.Helper()
	if strings.Contains(stdout, "\x1b") {
		t.Errorf("ANSI in stdout: %q", stdout)
	}
	obj := decodeOneObject(t, stdout)
	if obj["status"] != "success" {
		t.Errorf("status = %v, want success (%q)", obj["status"], stdout)
	}
	if agentmode.ClaimEnvelope() {
		t.Error("envelope was not claimed after the success write")
	}
	return obj
}

func TestProfilesAgentSuccess(t *testing.T) {
	a := testutils.CreateTestProfile("a")
	b := testutils.CreateTestProfile("b")
	profileMap := func(p *models.IdsecProfile) any {
		// Round trip through the human JSON to compare against the same shape.
		return jsonRoundTrip(t, p)
	}
	cases := []struct {
		name      string
		run       func(t *testing.T) error
		wantData  func() any
		wantCount *float64
		wantMsg   string
	}{
		{"list_names", func(t *testing.T) error {
			return profilesTestAction(profilesMock(a, b)).runListAction(newProfilesTestCmd(t, nil), nil)
		}, func() any { return []any{"a", "b"} }, fp(2), ""},
		{"list_empty", func(t *testing.T) error {
			return profilesTestAction(profilesMock()).runListAction(newProfilesTestCmd(t, nil), nil)
		}, func() any { return []any{} }, fp(0), ""},
		{"list_all", func(t *testing.T) error {
			return profilesTestAction(profilesMock(a)).runListAction(newProfilesTestCmd(t, map[string]string{"all": "true"}), nil)
		}, func() any { return []any{profileMap(a)} }, fp(1), ""},
		{"show", func(t *testing.T) error {
			return profilesTestAction(profilesMock(a)).runShowAction(newProfilesTestCmd(t, map[string]string{"profile-name": "a"}), nil)
		}, func() any { return profileMap(a) }, nil, ""},
		{"add_new", func(t *testing.T) error {
			path := writeAddProfileFile(t, marshalTestProfile(t, "x"))
			return profilesTestAction(profilesMock()).runAddAction(newProfilesTestCmd(t, map[string]string{"profile-path": path}), nil)
		}, func() any {
			return map[string]any{"profile_name": "x", "overwritten": false, "profile": profileMap(testutils.CreateTestProfile("x"))}
		}, nil, `Profile "x" added successfully`},
		{"add_overwrite_yes", func(t *testing.T) error {
			path := writeAddProfileFile(t, marshalTestProfile(t, "a"))
			return profilesTestAction(profilesMock(a)).runAddAction(newProfilesTestCmd(t, map[string]string{"profile-path": path, "yes": "true"}), nil)
		}, func() any {
			return map[string]any{"profile_name": "a", "overwritten": true, "profile": profileMap(a)}
		}, nil, `Profile "a" added successfully`},
		{"delete", func(t *testing.T) error {
			return profilesTestAction(profilesMock(a)).runDeleteAction(newProfilesTestCmd(t, map[string]string{"profile-name": "a", "yes": "true"}), nil)
		}, func() any { return map[string]any{"profile_name": "a", "deleted": true} }, nil, "Profile a deleted"},
		{"clear", func(t *testing.T) error {
			return profilesTestAction(profilesMock(a)).runClearAction(newProfilesTestCmd(t, map[string]string{"yes": "true"}), nil)
		}, func() any { return nil }, nil, "All profiles cleared"},
		{"clone_new", func(t *testing.T) error {
			return profilesTestAction(profilesMock(a)).runCloneAction(newProfilesTestCmd(t, map[string]string{"profile-name": "a"}), nil)
		}, func() any {
			c := testutils.CreateTestProfile("a_clone")
			c.ProfileDescription = "Test profile for a"
			return map[string]any{"source_profile_name": "a", "profile_name": "a_clone", "overwritten": false, "profile": profileMap(c)}
		}, nil, "Profile a cloned to a_clone"},
		{"clone_overwrite_yes", func(t *testing.T) error {
			return profilesTestAction(profilesMock(a, b)).runCloneAction(newProfilesTestCmd(t, map[string]string{"profile-name": "a", "new-profile-name": "b", "yes": "true"}), nil)
		}, func() any {
			c := testutils.CreateTestProfile("b")
			c.ProfileDescription = "Test profile for a"
			return map[string]any{"source_profile_name": "a", "profile_name": "b", "overwritten": true, "profile": profileMap(c)}
		}, nil, "Profile a cloned to b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stdout, err := runProfilesAgent(t, func() error { return tc.run(t) })
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			obj := assertAgentSuccess(t, stdout)
			if want := tc.wantData(); !reflect.DeepEqual(obj["data"], want) {
				t.Errorf("data = %#v, want %#v", obj["data"], want)
			}
			if tc.wantCount == nil {
				if _, ok := obj["count"]; ok {
					t.Errorf("unexpected count %v", obj["count"])
				}
			} else if obj["count"] != *tc.wantCount {
				t.Errorf("count = %v, want %v", obj["count"], *tc.wantCount)
			}
			msg, _ := obj["message"].(string)
			if msg != tc.wantMsg {
				t.Errorf("message = %q, want %q", msg, tc.wantMsg)
			}
		})
	}
}

func TestProfilesAgentList_QueryMatrix(t *testing.T) {
	a := testutils.CreateTestProfile("a")
	b := testutils.CreateTestProfile("b")
	cases := []struct {
		name      string
		query     string
		flags     map[string]string
		wantData  any
		wantCount *float64
	}{
		{"zero_results", ".[] | select(. == \"zzz\")", nil, []any{}, fp(0)},
		{"one_result", "length", nil, 2.0, nil},
		{"one_result_string", ".[0]", nil, "a", nil},
		{"n_results", ".[]", nil, []any{"a", "b"}, fp(2)},
		{"all_projection", ".[].profile_name", map[string]string{"all": "true"}, []any{"a", "b"}, fp(2)},
		{"raw_ignored", ".[0]", map[string]string{"raw": "true"}, "a", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flags := map[string]string{"query": tc.query}
			for k, v := range tc.flags {
				flags[k] = v
			}
			stdout, err := runProfilesAgent(t, func() error {
				return profilesTestAction(profilesMock(a, b)).runListAction(newProfilesTestCmd(t, flags), nil)
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			obj := assertAgentSuccess(t, stdout)
			if !reflect.DeepEqual(obj["data"], tc.wantData) {
				t.Errorf("data = %#v, want %#v", obj["data"], tc.wantData)
			}
			if tc.wantCount == nil {
				if _, ok := obj["count"]; ok {
					t.Errorf("unexpected count %v", obj["count"])
				}
			} else if obj["count"] != *tc.wantCount {
				t.Errorf("count = %v, want %v", obj["count"], *tc.wantCount)
			}
		})
	}
}

func TestProfilesAgentList_QueryFailureWritesNothing(t *testing.T) {
	stdout, err := runProfilesAgent(t, func() error {
		return profilesTestAction(profilesMock(testutils.CreateTestProfile("a"))).
			runListAction(newProfilesTestCmd(t, map[string]string{"query": ".[] | error(\"bad\")"}), nil)
	})
	if err == nil {
		t.Fatal("expected a query error")
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty", stdout)
	}
	if !agentmode.ClaimEnvelope() {
		t.Error("envelope must stay unclaimed so the error envelope can be written")
	}
}

func TestProfilesAgent_SaveFailureWritesNoSuccess(t *testing.T) {
	a := testutils.CreateTestProfile("a")
	saveFail := func(m *testutils.MockProfileLoader) *testutils.MockProfileLoader {
		m.SaveProfileFunc = func(*models.IdsecProfile) error { return errors.New("disk full") }
		return m
	}
	cases := []struct {
		name string
		run  func(t *testing.T) error
	}{
		{"add", func(t *testing.T) error {
			path := writeAddProfileFile(t, marshalTestProfile(t, "x"))
			return profilesTestAction(saveFail(profilesMock())).runAddAction(newProfilesTestCmd(t, map[string]string{"profile-path": path}), nil)
		}},
		{"clone", func(t *testing.T) error {
			return profilesTestAction(saveFail(profilesMock(a))).runCloneAction(newProfilesTestCmd(t, map[string]string{"profile-name": "a"}), nil)
		}},
		{"delete", func(t *testing.T) error {
			m := profilesMock(a)
			m.DeleteProfileFunc = func(string) error { return errors.New("denied") }
			return profilesTestAction(m).runDeleteAction(newProfilesTestCmd(t, map[string]string{"profile-name": "a", "yes": "true"}), nil)
		}},
		{"clear", func(t *testing.T) error {
			m := profilesMock(a)
			m.ClearAllProfilesFunc = func() error { return errors.New("denied") }
			return profilesTestAction(m).runClearAction(newProfilesTestCmd(t, map[string]string{"yes": "true"}), nil)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stderr string
			stdout, err := runProfilesAgent(t, func() error {
				var e error
				stderr = withCapturedStderr(func() { e = tc.run(t) })
				return e
			})
			_ = stderr
			if !errors.Is(err, ErrActionFailed) {
				t.Fatalf("err = %v, want ErrActionFailed", err)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty (no success envelope)", stdout)
			}
			if !agentmode.ClaimEnvelope() {
				t.Error("envelope must stay unclaimed so exactly one error envelope can follow")
			}
		})
	}
}

// Agent mode never prompts: without --yes each confirming command returns a
// MISSING_REQUIRED_INPUT failure and writes nothing to stdout.
func TestProfilesAgent_ConfirmationRequiresYes(t *testing.T) {
	a := testutils.CreateTestProfile("a")
	b := testutils.CreateTestProfile("b")
	cases := []struct {
		name string
		mock func() *testutils.MockProfileLoader
		run  func(t *testing.T, a *IdsecProfilesAction) error
	}{
		{"delete", func() *testutils.MockProfileLoader { return profilesMock(a) }, func(t *testing.T, act *IdsecProfilesAction) error {
			return act.runDeleteAction(newProfilesTestCmd(t, map[string]string{"profile-name": "a"}), nil)
		}},
		{"clear", func() *testutils.MockProfileLoader { return profilesMock(a) }, func(t *testing.T, act *IdsecProfilesAction) error {
			return act.runClearAction(newProfilesTestCmd(t, nil), nil)
		}},
		{"clone_existing_target", func() *testutils.MockProfileLoader { return profilesMock(a, b) }, func(t *testing.T, act *IdsecProfilesAction) error {
			return act.runCloneAction(newProfilesTestCmd(t, map[string]string{"profile-name": "a", "new-profile-name": "b"}), nil)
		}},
		{"add_existing_target", func() *testutils.MockProfileLoader { return profilesMock(a) }, func(t *testing.T, act *IdsecProfilesAction) error {
			path := writeAddProfileFile(t, marshalTestProfile(t, "a"))
			return act.runAddAction(newProfilesTestCmd(t, map[string]string{"profile-path": path}), nil)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := false
			m := tc.mock()
			m.SaveProfileFunc = func(*models.IdsecProfile) error { mutated = true; return nil }
			m.DeleteProfileFunc = func(string) error { mutated = true; return nil }
			m.ClearAllProfilesFunc = func() error { mutated = true; return nil }
			act := profilesTestAction(m)
			stdout, err := runProfilesAgent(t, func() error {
				var e error
				_ = withCapturedStderr(func() { e = tc.run(t, act) })
				return e
			})
			var f *agentmode.Failure
			if !errors.As(err, &f) || f.Code != agentmode.CodeMissingRequiredInput {
				t.Fatalf("err = %#v, want MISSING_REQUIRED_INPUT failure", err)
			}
			var exitErr *ExitCodeError
			if errors.As(err, &exitErr) && exitErr.Code != 1 {
				t.Errorf("exit code = %d, want 1", exitErr.Code)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty", stdout)
			}
			if mutated {
				t.Error("profile store was modified without --yes")
			}
			if !agentmode.ClaimEnvelope() {
				t.Error("no success envelope may be claimed")
			}
		})
	}
}

// profiles edit always fails in agent mode with INTERACTIVE_REQUIRED and
// writes no success envelope.
func TestProfilesAgent_EditIsInteractiveRequired(t *testing.T) {
	m := profilesMock(testutils.CreateTestProfile("a"))
	stdout, err := runProfilesAgent(t, func() error {
		var e error
		_ = withCapturedStderr(func() {
			e = profilesTestAction(m).runEditAction(newProfilesTestCmd(t, map[string]string{"profile-name": "a"}), nil)
		})
		return e
	})
	var f *agentmode.Failure
	if !errors.As(err, &f) || f.Code != agentmode.CodeInteractiveRequired {
		t.Fatalf("err = %#v, want INTERACTIVE_REQUIRED failure", err)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty", stdout)
	}
	if !agentmode.ClaimEnvelope() {
		t.Error("no success envelope may be claimed")
	}
}

func fp(f float64) *float64 { return &f }

// jsonRoundTrip returns v as generic JSON (map/slice/scalars), the shape a
// consumer decodes from the envelope.
func jsonRoundTrip(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
