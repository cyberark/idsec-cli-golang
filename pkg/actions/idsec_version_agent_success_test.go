package actions

import (
	"strings"
	"testing"

	"github.com/blang/semver"
	"github.com/spf13/cobra"
	"github.com/cyberark/idsec-cli-golang/pkg/agentmode"
	"github.com/cyberark/idsec-sdk-golang/pkg/config"
)

// stubVersionBuild pins the build metadata and the upgrade hint for a test.
func stubVersionBuild(t *testing.T, latest *semver.Version) {
	t.Helper()
	origV, origN, origD, origC, origB := config.IdsecVersion(), config.IdsecBuildNumber(),
		config.IdsecBuildDate(), config.IdsecGitCommit(), config.IdsecGitBranch()
	origHint := getUpgradeHint
	config.SetIdsecVersion("v1.2.3")
	config.SetIdsecBuildNumber("42")
	config.SetIdsecBuildDate("2026-05-20T13:31:52Z")
	config.SetIdsecGitCommit("abc123")
	config.SetIdsecGitBranch("main")
	getUpgradeHint = func() *semver.Version { return latest }
	t.Cleanup(func() {
		config.SetIdsecVersion(origV)
		config.SetIdsecBuildNumber(origN)
		config.SetIdsecBuildDate(origD)
		config.SetIdsecGitCommit(origC)
		config.SetIdsecGitBranch(origB)
		getUpgradeHint = origHint
	})
}

// execVersion runs `version <args...>` through a real cobra root so flag
// parsing and PersistentPreRun are exercised.
func execVersion(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	root := &cobra.Command{Use: "idsec", SilenceUsage: true, SilenceErrors: true}
	NewIdsecVersionAction().DefineAction(root)
	root.SetArgs(append([]string{"version"}, args...))
	root.SetOut(&strings.Builder{})
	root.SetErr(&strings.Builder{})
	stdout = withCapturedOutput(func() {
		stderr = withCapturedStderr(func() { err = root.Execute() })
	})
	return
}

const versionHumanBlock = "Idsec v1.2.3\nBuild Number: 42\nBuild Date: 2026-05-20T13:31:52Z\nGit Commit: abc123\nGit Branch: main\n"

// Human-mode goldens captured before the agent-mode change.
func TestVersionHumanGolden(t *testing.T) {
	newer := semver.MustParse("0.5.0")
	tests := []struct {
		name            string
		latest          *semver.Version
		args            []string
		wantOut, wantEr string
	}{
		{"default", nil, nil, versionHumanBlock, ""},
		{"outdated", &newer, nil, versionHumanBlock,
			"\nA newer version of idsec is available. Run `idsec upgrade` to upgrade to version 0.5.0.\n"},
		{"silent", &newer, []string{"--silent"}, "1.2.3\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setResolvedAgentMode(t, false)
			stubVersionBuild(t, tt.latest)
			out, er, err := execVersion(t, tt.args...)
			if err != nil {
				t.Fatal(err)
			}
			if out != tt.wantOut || er != tt.wantEr {
				t.Errorf("out=%q err=%q, want out=%q err=%q", out, er, tt.wantOut, tt.wantEr)
			}
		})
	}
}

// Before --agent/--no-agent were registered on version, passing either failed
// flag parsing with "unknown flag: --agent". Regression test for that gap.
func TestVersionAgentFlagAccepted(t *testing.T) {
	setResolvedAgentMode(t, false)
	stubVersionBuild(t, nil)
	for _, flag := range []string{"--agent", "--no-agent"} {
		if _, _, err := execVersion(t, flag); err != nil {
			t.Errorf("version %s: unexpected error %v", flag, err)
		}
	}
	if _, _, err := execVersion(t, "--agent", "--no-agent"); err == nil {
		t.Error("--agent with --no-agent should be mutually exclusive")
	}
	if _, _, err := execVersion(t, "--bogus"); err == nil {
		t.Error("unknown flags must still fail")
	}
}

func TestVersionAgentSuccess(t *testing.T) {
	newer := semver.MustParse("0.5.0")
	tests := []struct {
		name        string
		latest      *semver.Version
		args        []string
		suppressEnv bool
		wantLatest  string
		wantWarning bool
	}{
		{"flag_no_newer", nil, []string{"--agent"}, false, "", false},
		{"flag_newer", &newer, []string{"--agent"}, false, "0.5.0", true},
		{"silent_ignored", nil, []string{"--agent", "--silent"}, false, "", false},
		{"silent_ignored_newer", &newer, []string{"--agent", "-s"}, false, "0.5.0", true},
		{"env_agent_no_flag", &newer, nil, false, "0.5.0", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setResolvedAgentMode(t, tt.args == nil)
			stubVersionBuild(t, tt.latest)
			out, er, err := execVersion(t, tt.args...)
			if err != nil {
				t.Fatal(err)
			}
			checkVersionEnvelope(t, out, er, tt.wantLatest, tt.wantWarning)
		})
	}
}

// The agent flag must take effect through the cobra path even when nothing
// resolved agent mode beforehand.
func TestVersionAgentFlagResolvesMode(t *testing.T) {
	setResolvedAgentMode(t, false)
	stubVersionBuild(t, nil)
	out, er, err := execVersion(t, "--agent")
	if err != nil {
		t.Fatal(err)
	}
	checkVersionEnvelope(t, out, er, "", false)
}

// IDSEC_SUPPRESS_UPGRADE_CHECK short-circuits the real getUpgradeHint.
func TestVersionAgentSuppressUpgradeCheck(t *testing.T) {
	setResolvedAgentMode(t, true)
	prod := getUpgradeHint
	stubVersionBuild(t, nil)
	t.Setenv(suppressUpgradeCheckEnvVar, "1")
	// Use the production hint so the env var is what suppresses it.
	getUpgradeHint = prod
	out, er, err := execVersion(t, "--agent")
	if err != nil {
		t.Fatal(err)
	}
	checkVersionEnvelope(t, out, er, "", false)
}

func checkVersionEnvelope(t *testing.T, out, er, wantLatest string, wantWarning bool) {
	t.Helper()
	if strings.Contains(out, "\x1b") || strings.Contains(er, "\x1b") {
		t.Errorf("ANSI in out=%q err=%q", out, er)
	}
	if er != "" {
		t.Errorf("stderr = %q, want empty", er)
	}
	v := decodeOneObject(t, out)
	if v["status"] != "success" {
		t.Fatalf("status = %v", v["status"])
	}
	data, _ := v["data"].(map[string]any)
	want := map[string]any{"version": "v1.2.3", "build_number": "42", "build_date": "2026-05-20T13:31:52Z",
		"git_commit": "abc123", "git_branch": "main"}
	for k, w := range want {
		if data[k] != w {
			t.Errorf("data[%s] = %v, want %v", k, data[k], w)
		}
	}
	if wantLatest == "" {
		if _, ok := data["latest_version"]; ok {
			t.Errorf("unexpected latest_version: %v", data)
		}
	} else if data["latest_version"] != wantLatest {
		t.Errorf("latest_version = %v, want %s", data["latest_version"], wantLatest)
	}
	warnings, _ := v["warnings"].([]any)
	if wantWarning {
		if len(warnings) != 1 {
			t.Fatalf("warnings = %v", v["warnings"])
		}
		if w, _ := warnings[0].(string); !strings.Contains(w, "idsec upgrade") || !strings.Contains(w, wantLatest) {
			t.Errorf("warning = %q", w)
		}
	} else if _, ok := v["warnings"]; ok {
		t.Errorf("unexpected warnings: %v", v["warnings"])
	}
	if agentmode.ClaimEnvelope() {
		t.Error("success envelope should have claimed the envelope")
	}
}
