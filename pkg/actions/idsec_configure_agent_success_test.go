package actions

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/cyberark/idsec-cli-golang/pkg/actions/testutils"
	"github.com/cyberark/idsec-cli-golang/pkg/agentmode"
	"github.com/cyberark/idsec-sdk-golang/pkg/config"
	"github.com/cyberark/idsec-sdk-golang/pkg/models"
	"github.com/cyberark/idsec-sdk-golang/pkg/profiles"
)

const cfgProfileJSON = "{\n  \"profile_name\": \"gold\",\n  \"profile_description\": \"\",\n  \"auth_profiles\": {\n    \"isp\": {\n      \"username\": \"user@example.com\",\n      \"auth_method\": \"identity\",\n      \"auth_method_settings\": {\n        \"identity_mfa_method\": \"\",\n        \"identity_mfa_interactive\": false,\n        \"identity_url\": \"\",\n        \"identity_tenant_subdomain\": \"\"\n      }\n    }\n  }\n}\n"

func newCfgMock(saveErr error) *testutils.MockProfileLoader {
	m := testutils.NewMockProfileLoader()
	m.LoadProfileFunc = func(string) (*models.IdsecProfile, error) { return nil, nil }
	m.SaveProfileFunc = func(*models.IdsecProfile) error { return saveErr }
	return m
}

func runCfg(t *testing.T, saveErr error, set map[string]string, plain bool) (string, error) {
	t.Helper()
	config.DisableInteractive() // resolving agent mode may re-enable it; withSilentMode restores the original
	cmd := newConfigureCmd("gold")
	for k, v := range set {
		if err := cmd.Flags().Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	var err error
	out := withCapturedOutput(func() {
		a := NewIdsecConfigureAction(newCfgMock(saveErr).AsProfileLoader())
		if plain {
			_, err = a.runConfigureAction(cmd, nil)
		} else {
			err = a.runConfigureCommand(cmd, nil)
		}
	})
	return out, err
}

func TestConfigureHumanGolden(t *testing.T) {
	withSilentMode(t)
	setResolvedAgentMode(t, false)
	folder := profiles.GetProfilesFolder()
	saved := "Profile has been saved to " + folder + "\n"
	dry := "Dry run: profile is valid and would be saved to " + folder + " (not saved)\n"
	tests := []struct {
		name  string
		set   map[string]string
		plain bool
		want  string
	}{
		{"plain", nil, true, cfgProfileJSON + saved},
		{"command_no_flags", nil, false, cfgProfileJSON + saved},
		{"dry_run", map[string]string{"dry-run": "true"}, false, cfgProfileJSON + dry},
		{"dry_run_query", map[string]string{"dry-run": "true", "query": ".auth_profiles.isp.username"}, false, "\"user@example.com\"\n" + dry},
		{"query_saved", map[string]string{"query": ".profile_name"}, false, saved + "\"gold\"\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := runCfg(t, nil, tt.set, tt.plain)
			if err != nil || out != tt.want {
				t.Errorf("err=%v out=%q want %q", err, out, tt.want)
			}
		})
	}
}

func TestConfigureAgentSuccess(t *testing.T) {
	withSilentMode(t)
	folder := profiles.GetProfilesFolder()
	savedMsg := "Profile has been saved to " + folder
	dryMsg := "Dry run: profile is valid and would be saved to " + folder + " (not saved)"
	tests := []struct {
		name    string
		set     map[string]string
		plain   bool
		dryRun  bool
		wantMsg string
	}{
		{"plain", nil, true, false, savedMsg},
		{"command", nil, false, false, savedMsg},
		{"command_raw_ignored", map[string]string{"raw": "true"}, false, false, savedMsg},
		{"dry_run", map[string]string{"dry-run": "true"}, false, true, dryMsg},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setResolvedAgentMode(t, true)
			out, err := runCfg(t, nil, tt.set, tt.plain)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out, "\x1b") {
				t.Errorf("ANSI in %q", out)
			}
			v := decodeOneObject(t, out)
			if v["status"] != "success" || v["message"] != tt.wantMsg {
				t.Fatalf("envelope = %v", v)
			}
			if _, ok := v["count"]; ok {
				t.Errorf("unexpected count")
			}
			data, _ := v["data"].(map[string]any)
			profile := data
			if tt.dryRun {
				if data["dry_run"] != true {
					t.Fatalf("data = %v", data)
				}
				profile, _ = data["plan"].(map[string]any)
			}
			if profile["profile_name"] != "gold" {
				t.Errorf("profile = %v", profile)
			}
			if agentmode.ClaimEnvelope() {
				t.Error("success envelope should have claimed the envelope")
			}
		})
	}
}

func TestConfigureAgentDryRunQuery_Matrix(t *testing.T) {
	withSilentMode(t)
	dryMsg := "Dry run: profile is valid and would be saved to " + profiles.GetProfilesFolder() + " (not saved)"
	tests := []struct {
		name      string
		query     string
		wantCount any
	}{
		{"one", ".auth_profiles.isp.username", nil},
		{"zero", "empty", 0.0},
		{"many", ".profile_name, .auth_profiles.isp.auth_method", 2.0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set := map[string]string{"dry-run": "true", "query": tt.query}
			setResolvedAgentMode(t, false)
			humanOut, err := runCfg(t, nil, set, false)
			if err != nil {
				t.Fatal(err)
			}
			human := decodeStream(t, strings.Replace(humanOut, dryMsg+"\n", "", 1))

			setResolvedAgentMode(t, true)
			out, err := runCfg(t, nil, set, false)
			if err != nil {
				t.Fatal(err)
			}
			v := decodeOneObject(t, out)
			data, _ := v["data"].(map[string]any)
			if v["status"] != "success" || data["dry_run"] != true || v["message"] != dryMsg {
				t.Fatalf("envelope = %v", v)
			}
			if tt.wantCount == nil {
				if v["count"] != nil || !reflect.DeepEqual(data["plan"], human[0]) {
					t.Errorf("plan=%#v count=%v human=%#v", data["plan"], v["count"], human)
				}
			} else {
				arr, _ := data["plan"].([]any)
				if v["count"] != tt.wantCount || len(arr) != len(human) || (len(human) > 0 && !reflect.DeepEqual(arr, human)) {
					t.Errorf("plan=%#v count=%v human=%#v", data["plan"], v["count"], human)
				}
			}
			if agentmode.ClaimEnvelope() {
				t.Error("success envelope should have claimed the envelope")
			}
		})
	}
}

func TestConfigureAgentQuery_SavedPath(t *testing.T) {
	withSilentMode(t)
	setResolvedAgentMode(t, true)
	out, err := runCfg(t, nil, map[string]string{"query": ".profile_name"}, false)
	if err != nil {
		t.Fatal(err)
	}
	v := decodeOneObject(t, out)
	if v["data"] != "gold" || v["message"] != "Profile has been saved to "+profiles.GetProfilesFolder() {
		t.Errorf("envelope = %v", v)
	}
}

func TestConfigureAgentDryRunQuery_Failure(t *testing.T) {
	withSilentMode(t)
	setResolvedAgentMode(t, true)
	out, err := runCfg(t, nil, map[string]string{"dry-run": "true", "query": ".["}, false)
	if err == nil || out != "" {
		t.Fatalf("err=%v out=%q, want error and empty stdout", err, out)
	}
	if !agentmode.ClaimEnvelope() {
		t.Error("envelope should be claimable for the error envelope")
	}
}

// Exclusivity: a failed save yields an error and no success envelope.
func TestConfigureAgentSaveFailure_NoSuccessEnvelope(t *testing.T) {
	withSilentMode(t)
	for _, plain := range []bool{true, false} {
		setResolvedAgentMode(t, true)
		out, err := runCfg(t, errors.New("disk full"), nil, plain)
		if err == nil {
			t.Fatalf("plain=%v: expected error", plain)
		}
		if out != "" {
			t.Errorf("plain=%v: stdout = %q, want empty", plain, out)
		}
		if !agentmode.ClaimEnvelope() {
			t.Error("envelope should be claimable for the error envelope")
		}
	}
}

// Build errors (here: no authenticator, so validation fails) come back as errors in agent mode.
func TestConfigureAgentValidateFailure_ReturnsError(t *testing.T) {
	withSilentMode(t)
	setResolvedAgentMode(t, true)
	out, err := runCfg(t, nil, map[string]string{"work-with-isp": "false"}, true)
	if err == nil || out != "" {
		t.Fatalf("err=%v out=%q", err, out)
	}
}
