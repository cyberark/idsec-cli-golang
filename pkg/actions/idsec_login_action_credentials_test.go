package actions

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/cyberark/idsec-cli-golang/pkg/actions/testutils"
	"github.com/cyberark/idsec-cli-golang/pkg/agentmode"
	"github.com/cyberark/idsec-cli-golang/pkg/credentials"
	"github.com/cyberark/idsec-sdk-golang/pkg/auth"
	"github.com/cyberark/idsec-sdk-golang/pkg/config"
	"github.com/cyberark/idsec-sdk-golang/pkg/models"
	authmodels "github.com/cyberark/idsec-sdk-golang/pkg/models/auth"
)

func TestFirstNonEmpty(t *testing.T) {
	cases := []struct {
		name   string
		values []string
		want   string
	}{
		{"all empty", []string{"", "", ""}, ""},
		{"first wins", []string{"a", "b"}, "a"},
		{"skips empty", []string{"", "", "c"}, "c"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := firstNonEmpty(c.values...); got != c.want {
				t.Errorf("firstNonEmpty(%v) = %q, want %q", c.values, got, c.want)
			}
		})
	}
}

func TestFirstNonEmptyWithSource(t *testing.T) {
	value, source := firstNonEmptyWithSource(
		credSource{"", credSourceFlag},
		credSource{"from-env", credSourceEnv},
		credSource{"from-file", credSourceFile},
	)
	if value != "from-env" || source != credSourceEnv {
		t.Errorf("expected (from-env, env), got (%q, %v)", value, source)
	}

	value, source = firstNonEmptyWithSource(
		credSource{"", credSourceFlag},
		credSource{"", credSourceEnv},
		credSource{"", credSourceFile},
	)
	if value != "" || source != credSourceNone {
		t.Errorf("expected empty/none, got (%q, %v)", value, source)
	}

	value, source = firstNonEmptyWithSource(
		credSource{"flagval", credSourceFlag},
		credSource{"envval", credSourceEnv},
	)
	if value != "flagval" || source != credSourceFlag {
		t.Errorf("expected (flagval, flag), got (%q, %v)", value, source)
	}
}

func TestAnnotateSecretPrompt(t *testing.T) {
	base := "ISP Secret"

	if got := annotateSecretPrompt(base, credSourceNone, "isp", nil); got != base {
		t.Errorf("none source should not annotate, got %q", got)
	}
	if got := annotateSecretPrompt(base, credSourceFlag, "isp", nil); got != base {
		t.Errorf("flag source should not annotate, got %q", got)
	}

	envAnnotated := annotateSecretPrompt(base, credSourceEnv, "isp", nil)
	if !strings.Contains(envAnnotated, "IDSEC_ISP_SECRET") {
		t.Errorf("env annotation should mention IDSEC_ISP_SECRET, got %q", envAnnotated)
	}

	// For the file source, load a real file so Path() is populated.
	dir := t.TempDir()
	path := filepath.Join(dir, ".idsecrc")
	if err := os.WriteFile(path, []byte("[default]\nisp_secret = x\n"), 0o600); err != nil {
		t.Fatalf("failed to write temp rc: %v", err)
	}
	file, err := credentials.Load(path, false)
	if err != nil {
		t.Fatalf("failed to load temp rc: %v", err)
	}
	fileAnnotated := annotateSecretPrompt(base, credSourceFile, "isp", file)
	if !strings.Contains(fileAnnotated, path) {
		t.Errorf("file annotation should mention the file path %q, got %q", path, fileAnnotated)
	}
}

// isolateCredentialEnv points HOME and the working directory at empty temp
// directories and clears credential env vars, so credential resolution is not
// influenced by the developer's real environment.
func isolateCredentialEnv(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	cwd := t.TempDir()
	t.Setenv("HOME", home)
	orig, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get cwd: %v", err)
	}
	if err := os.Chdir(cwd); err != nil {
		t.Fatalf("failed to chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })

	for _, name := range []string{
		credentials.CredentialsFileEnvVar,
		"IDSEC_ISP_USERNAME", "IDSEC_ISP_SECRET",
		"IDSEC_PVWA_USERNAME", "IDSEC_PVWA_SECRET",
	} {
		t.Setenv(name, "")
		_ = os.Unsetenv(name)
	}
}

// newSilentLoginCmd builds a login command with the flags runLoginAction reads,
// configured for silent execution with output allowed (so failures are printed).
func newSilentLoginCmd(profileName string) *cobra.Command {
	cmd := &cobra.Command{Use: "login"}
	cmd.Flags().String("profile-name", profileName, "Profile name")
	cmd.Flags().Bool("force", true, "Force login")
	cmd.Flags().Bool("refresh-auth", false, "Refresh auth")
	cmd.Flags().Bool("no-shared-secrets", false, "No shared secrets")
	cmd.Flags().Bool("show-tokens", false, "Show tokens")
	cmd.Flags().String("credentials-file", "", "Credentials file")
	cmd.Flags().Bool("no-credentials-file", false, "Suppress .idsecrc discovery")
	cmd.Flags().Bool("silent", true, "Silent mode")
	cmd.Flags().Bool("allow-output", true, "Allow output")
	cmd.Flags().String("pvwa-username", "", "PVWA username")
	cmd.Flags().String("pvwa-secret", "", "PVWA secret")
	return cmd
}

func TestRunLoginActionSilentMissingSecretMessage(t *testing.T) {
	isolateCredentialEnv(t)

	mockLoader := testutils.NewMockProfileLoader()
	mockLoader.LoadProfileFunc = func(name string) (*models.IdsecProfile, error) {
		return testutils.CreateTestProfileWithAuth(name, "pvwa", authmodels.PVWA), nil
	}
	action := NewIdsecLoginAction(mockLoader.AsProfileLoader())
	cmd := newSilentLoginCmd("test-profile")

	output := testutils.CaptureStderr(func() {
		_ = action.runLoginAction(cmd, []string{})
	})

	for _, want := range []string{"IDSEC_PVWA_SECRET", "IDSEC_PVWA_SECRET_FILE", "--pvwa-secret", "pvwa_secret"} {
		if !strings.Contains(output, want) {
			t.Errorf("expected silent missing-secret message to contain %q, got:\n%s", want, output)
		}
	}
}

// TestRunLoginActionSilentUsernameResolution verifies the silent-mode username
// precedence wiring: with no username anywhere the run reports the
// username-required guidance, and setting the env var satisfies it (the run
// then falls through to the missing-secret guidance instead).
func TestRunLoginActionSilentUsernameResolution(t *testing.T) {
	newAction := func() *IdsecLoginAction {
		mockLoader := testutils.NewMockProfileLoader()
		mockLoader.LoadProfileFunc = func(name string) (*models.IdsecProfile, error) {
			profile := testutils.CreateTestProfileWithAuth(name, "pvwa", authmodels.PVWA)
			profile.AuthProfiles["pvwa"].Username = ""
			return profile, nil
		}
		return NewIdsecLoginAction(mockLoader.AsProfileLoader())
	}

	capture := func(action *IdsecLoginAction, cmd *cobra.Command) string {
		return testutils.CaptureStderr(func() {
			_ = action.runLoginAction(cmd, []string{})
		})
	}

	t.Run("no_username_anywhere", func(t *testing.T) {
		isolateCredentialEnv(t)
		output := capture(newAction(), newSilentLoginCmd("test-profile"))
		if !strings.Contains(output, "A username is required") {
			t.Errorf("expected the username-required guidance, got:\n%s", output)
		}
	})

	t.Run("username_from_env_var", func(t *testing.T) {
		isolateCredentialEnv(t)
		t.Setenv("IDSEC_PVWA_USERNAME", "alice@example.com")
		output := capture(newAction(), newSilentLoginCmd("test-profile"))
		if strings.Contains(output, "A username is required") {
			t.Errorf("expected the env-var username to satisfy the username check, got:\n%s", output)
		}
		if !strings.Contains(output, "A secret is required") {
			t.Errorf("expected the run to proceed to the secret check, got:\n%s", output)
		}
	})
}

// recordingAuth wraps a real authenticator and records the secret passed to
// Authenticate instead of performing a network login.
type recordingAuth struct {
	auth.IdsecAuth
	gotSecret         *authmodels.IdsecSecret
	calls             int
	interactiveAtAuth bool
}

func (r *recordingAuth) IsAuthenticated(*models.IdsecProfile) bool { return false }

func (r *recordingAuth) Authenticate(_ *models.IdsecProfile, _ *authmodels.IdsecAuthProfile, secret *authmodels.IdsecSecret, _ bool, _ bool) (*authmodels.IdsecToken, error) {
	r.calls++
	r.gotSecret = secret
	// Captured at the point the real SDK authenticators decide whether they
	// may prompt (e.g. ISP's interactive MFA).
	r.interactiveAtAuth = config.IsInteractive()
	return &authmodels.IdsecToken{Token: "tok", Username: "testuser"}, nil
}

// stubPVWAAuthenticator swaps the pvwa authenticator for a recordingAuth for the
// duration of the test.
func stubPVWAAuthenticator(t *testing.T) *recordingAuth {
	t.Helper()
	orig := auth.SupportedAuthenticators["pvwa"]
	rec := &recordingAuth{IdsecAuth: orig}
	auth.SupportedAuthenticators["pvwa"] = rec
	t.Cleanup(func() { auth.SupportedAuthenticators["pvwa"] = orig })
	return rec
}

// stubStdin replaces the stdin secret reader with one that reads from input
// (or returns err), and counts how many times it is called.
func stubStdin(t *testing.T, input string, err error) *int {
	t.Helper()
	calls := 0
	orig := readStdinSecret
	readStdinSecret = func() (string, error) {
		calls++
		if err != nil {
			return "", err
		}
		return credentials.ReadSecret(strings.NewReader(input))
	}
	t.Cleanup(func() { readStdinSecret = orig })
	return &calls
}

// newStdinLoginCmd extends newSilentLoginCmd with the stdin flags.
func newStdinLoginCmd(profileName string, silent bool) *cobra.Command {
	cmd := newSilentLoginCmd(profileName)
	_ = cmd.Flags().Set("silent", strconv.FormatBool(silent))
	cmd.Flags().Bool("pvwa-secret-stdin", false, "PVWA secret from stdin")
	cmd.Flags().String("isp-username", "", "ISP username")
	cmd.Flags().String("isp-secret", "", "ISP secret")
	cmd.Flags().Bool("isp-secret-stdin", false, "ISP secret from stdin")
	return cmd
}

func newPVWALoginAction() *IdsecLoginAction {
	mockLoader := testutils.NewMockProfileLoader()
	mockLoader.LoadProfileFunc = func(name string) (*models.IdsecProfile, error) {
		return testutils.CreateTestProfileWithAuth(name, "pvwa", authmodels.PVWA), nil
	}
	return NewIdsecLoginAction(mockLoader.AsProfileLoader())
}

// TestLoginCommandStdinSecretFlagsMutuallyExclusive verifies the stdin flags
// conflict through cobra's flag groups, so the failure is the standard
// INVALID_INPUT / flag_conflict shared with every other flag conflict, and it
// happens before the login action runs (nothing is read or authenticated).
func TestLoginCommandStdinSecretFlagsMutuallyExclusive(t *testing.T) {
	isolateCredentialEnv(t)
	calls := stubStdin(t, "unused", nil)
	root := &cobra.Command{Use: "idsec", SilenceErrors: true, SilenceUsage: true}
	NewIdsecLoginAction(testutils.NewMockProfileLoader().AsProfileLoader()).DefineAction(root)
	root.SetArgs([]string{"login", "--silent", "--isp-secret-stdin", "--pvwa-secret-stdin"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)

	err := root.Execute()
	if err == nil {
		t.Fatal("expected an error when two stdin flags are set")
	}
	if *calls != 0 {
		t.Errorf("stdin must not be read on a flag conflict; reads=%d", *calls)
	}
	f := ClassifyError(err)
	if f.Code != agentmode.CodeInvalidInput {
		t.Errorf("code = %s, want %s (err: %v)", f.Code, agentmode.CodeInvalidInput, err)
	}
	if f.Details["kind"] != agentmode.KindFlagConflict {
		t.Errorf("details.kind = %v, want %s", f.Details["kind"], agentmode.KindFlagConflict)
	}
	flags, _ := f.Details["flags"].([]string)
	if !slices.Equal(flags, []string{"isp-secret-stdin", "pvwa-secret-stdin"}) {
		t.Errorf("details.flags = %v, want [isp-secret-stdin pvwa-secret-stdin]", f.Details["flags"])
	}
}

func TestLoginCommandRegistersStdinSecretFlags(t *testing.T) {
	root := &cobra.Command{Use: "idsec"}
	NewIdsecLoginAction(testutils.NewMockProfileLoader().AsProfileLoader()).DefineAction(root)
	loginCmd, _, err := root.Find([]string{"login"})
	if err != nil {
		t.Fatalf("login command not found: %v", err)
	}
	for _, name := range []string{"isp-secret-stdin", "pvwa-secret-stdin"} {
		f := loginCmd.Flags().Lookup(name)
		if f == nil {
			t.Errorf("expected flag --%s to be registered", name)
			continue
		}
		if f.Value.Type() != "bool" {
			t.Errorf("--%s should be a bool flag, got %s", name, f.Value.Type())
		}
	}
}

func TestRunLoginActionSecretStdin(t *testing.T) {
	const pipedSecret = "piped-s3cr3t"

	t.Run("silent_pipe_read_succeeds", func(t *testing.T) {
		isolateCredentialEnv(t)
		rec := stubPVWAAuthenticator(t)
		stubStdin(t, pipedSecret+"\n", nil)
		cmd := newStdinLoginCmd("test-profile", true)
		_ = cmd.Flags().Set("pvwa-secret-stdin", "true")

		var err error
		output := testutils.CaptureStderr(func() { err = newPVWALoginAction().runLoginAction(cmd, nil) })
		if err != nil {
			t.Fatalf("expected login to succeed, got %v\n%s", err, output)
		}
		if rec.calls != 1 || rec.gotSecret == nil || rec.gotSecret.Secret != pipedSecret {
			t.Fatalf("expected Authenticate to receive the piped secret, got calls=%d secret=%v", rec.calls, rec.gotSecret)
		}
		if strings.Contains(output, pipedSecret) {
			t.Errorf("piped secret leaked to stderr:\n%s", output)
		}
	})

	t.Run("interactive_mode_does_not_prompt", func(t *testing.T) {
		// Without --silent the run would normally prompt; with the secret
		// piped in it must use the piped value instead of reading a prompt.
		isolateCredentialEnv(t)
		rec := stubPVWAAuthenticator(t)
		stubStdin(t, pipedSecret, nil)
		cmd := newStdinLoginCmd("test-profile", false)
		_ = cmd.Flags().Set("pvwa-secret-stdin", "true")

		if err := newPVWALoginAction().runLoginAction(cmd, nil); err != nil {
			t.Fatalf("expected login to succeed, got %v", err)
		}
		if rec.gotSecret == nil || rec.gotSecret.Secret != pipedSecret {
			t.Fatalf("expected the piped secret, got %v", rec.gotSecret)
		}
	})

	t.Run("stdin_disables_sdk_interactive_mode", func(t *testing.T) {
		// Without --silent, a piped secret must still turn interactive mode
		// off globally, so SDK-side prompts (ISP interactive MFA) cannot try
		// to read from the pipe.
		isolateCredentialEnv(t)
		t.Cleanup(config.EnableInteractive)
		rec := stubPVWAAuthenticator(t)
		stubStdin(t, pipedSecret, nil)
		cmd := newStdinLoginCmd("test-profile", false)
		_ = cmd.Flags().Set("pvwa-secret-stdin", "true")

		if err := newPVWALoginAction().runLoginAction(cmd, nil); err != nil {
			t.Fatalf("expected login to succeed, got %v", err)
		}
		if rec.interactiveAtAuth {
			t.Error("expected interactive mode to be disabled when the SDK authenticates with a piped secret")
		}
	})

	t.Run("silent_closed_stdin_fails_fast", func(t *testing.T) {
		isolateCredentialEnv(t)
		rec := stubPVWAAuthenticator(t)
		stubStdin(t, "", nil)
		cmd := newStdinLoginCmd("test-profile", true)
		_ = cmd.Flags().Set("pvwa-secret-stdin", "true")

		var err error
		output := testutils.CaptureStderr(func() { err = newPVWALoginAction().runLoginAction(cmd, nil) })
		if err == nil {
			t.Fatal("expected an error for empty stdin")
		}
		if rec.calls != 0 {
			t.Errorf("Authenticate must not be called when stdin is empty")
		}
		for _, want := range []string{"--pvwa-secret-stdin", "reason=SECRET_REQUIRED authenticator=pvwa"} {
			if !strings.Contains(output, want) {
				t.Errorf("expected output to contain %q, got:\n%s", want, output)
			}
		}
	})

	t.Run("terminal_stdin_fails_fast", func(t *testing.T) {
		isolateCredentialEnv(t)
		stubPVWAAuthenticator(t)
		stubStdin(t, "", credentials.ErrStdinIsTerminal)
		cmd := newStdinLoginCmd("test-profile", true)
		_ = cmd.Flags().Set("pvwa-secret-stdin", "true")

		output := testutils.CaptureStderr(func() { _ = newPVWALoginAction().runLoginAction(cmd, nil) })
		if !strings.Contains(output, "reason=SECRET_REQUIRED") || !strings.Contains(output, "stdin is a terminal") {
			t.Errorf("expected a terminal-stdin SECRET_REQUIRED failure, got:\n%s", output)
		}
	})

	t.Run("stdin_timeout_is_secret_required", func(t *testing.T) {
		isolateCredentialEnv(t)
		stubPVWAAuthenticator(t)
		stubStdin(t, "", credentials.ErrStdinSecretTimeout)
		cmd := newStdinLoginCmd("test-profile", true)
		_ = cmd.Flags().Set("pvwa-secret-stdin", "true")

		output := testutils.CaptureStderr(func() { _ = newPVWALoginAction().runLoginAction(cmd, nil) })
		if !strings.Contains(output, "reason=SECRET_REQUIRED authenticator=pvwa") || !strings.Contains(output, "timed out") {
			t.Errorf("expected a timeout SECRET_REQUIRED failure, got:\n%s", output)
		}
	})

	t.Run("stdin_read_error_is_config_error", func(t *testing.T) {
		isolateCredentialEnv(t)
		stubPVWAAuthenticator(t)
		stubStdin(t, "", errors.New("read /dev/stdin: bad file descriptor"))
		cmd := newStdinLoginCmd("test-profile", true)
		_ = cmd.Flags().Set("pvwa-secret-stdin", "true")

		output := testutils.CaptureStderr(func() { _ = newPVWALoginAction().runLoginAction(cmd, nil) })
		if !strings.Contains(output, "reason=CONFIG_ERROR authenticator=pvwa") {
			t.Errorf("expected CONFIG_ERROR, got:\n%s", output)
		}
	})

	t.Run("stdin_beats_env_var", func(t *testing.T) {
		isolateCredentialEnv(t)
		t.Setenv("IDSEC_PVWA_SECRET", "from-env")
		rec := stubPVWAAuthenticator(t)
		stubStdin(t, pipedSecret, nil)
		cmd := newStdinLoginCmd("test-profile", true)
		_ = cmd.Flags().Set("pvwa-secret-stdin", "true")

		if err := newPVWALoginAction().runLoginAction(cmd, nil); err != nil {
			t.Fatalf("expected login to succeed, got %v", err)
		}
		if rec.gotSecret == nil || rec.gotSecret.Secret != pipedSecret {
			t.Fatalf("expected stdin to win over IDSEC_PVWA_SECRET, got %v", rec.gotSecret)
		}
	})

	t.Run("stdin_beats_credentials_file", func(t *testing.T) {
		isolateCredentialEnv(t)
		rc := filepath.Join(t.TempDir(), ".idsecrc")
		if err := os.WriteFile(rc, []byte("[default]\npvwa_secret = from-file\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		rec := stubPVWAAuthenticator(t)
		stubStdin(t, pipedSecret, nil)
		cmd := newStdinLoginCmd("test-profile", true)
		_ = cmd.Flags().Set("pvwa-secret-stdin", "true")
		_ = cmd.Flags().Set("credentials-file", rc)

		if err := newPVWALoginAction().runLoginAction(cmd, nil); err != nil {
			t.Fatalf("expected login to succeed, got %v", err)
		}
		if rec.gotSecret == nil || rec.gotSecret.Secret != pipedSecret {
			t.Fatalf("expected stdin to win over the .idsecrc secret, got %v", rec.gotSecret)
		}
	})

	t.Run("flag_beats_stdin_and_stdin_is_not_read", func(t *testing.T) {
		isolateCredentialEnv(t)
		rec := stubPVWAAuthenticator(t)
		calls := stubStdin(t, pipedSecret, nil)
		cmd := newStdinLoginCmd("test-profile", true)
		_ = cmd.Flags().Set("pvwa-secret-stdin", "true")
		_ = cmd.Flags().Set("pvwa-secret", "from-flag")

		if err := newPVWALoginAction().runLoginAction(cmd, nil); err != nil {
			t.Fatalf("expected login to succeed, got %v", err)
		}
		if rec.gotSecret == nil || rec.gotSecret.Secret != "from-flag" {
			t.Fatalf("expected --pvwa-secret to win, got %v", rec.gotSecret)
		}
		if *calls != 0 {
			t.Errorf("stdin must not be read when --pvwa-secret is set, read %d times", *calls)
		}
	})

	t.Run("stdin_not_read_without_flag", func(t *testing.T) {
		isolateCredentialEnv(t)
		t.Setenv("IDSEC_PVWA_SECRET", "from-env")
		rec := stubPVWAAuthenticator(t)
		calls := stubStdin(t, pipedSecret, nil)
		cmd := newStdinLoginCmd("test-profile", true)

		if err := newPVWALoginAction().runLoginAction(cmd, nil); err != nil {
			t.Fatalf("expected login to succeed, got %v", err)
		}
		if *calls != 0 {
			t.Errorf("stdin must not be read unless --pvwa-secret-stdin is set")
		}
		if rec.gotSecret == nil || rec.gotSecret.Secret != "from-env" {
			t.Fatalf("expected the env secret, got %v", rec.gotSecret)
		}
	})

	t.Run("stdin_flag_for_unconfigured_authenticator_rejected", func(t *testing.T) {
		isolateCredentialEnv(t)
		rec := stubPVWAAuthenticator(t)
		calls := stubStdin(t, pipedSecret, nil)
		cmd := newStdinLoginCmd("test-profile", true)
		// The profile only uses pvwa, so --isp-secret-stdin would otherwise be
		// silently ignored and the login would fail with a misleading
		// "pvwa secret required".
		_ = cmd.Flags().Set("isp-secret-stdin", "true")

		var err error
		output := testutils.CaptureStderr(func() { err = newPVWALoginAction().runLoginAction(cmd, nil) })
		if err == nil {
			t.Fatal("expected an error for a stdin flag naming an unconfigured authenticator")
		}
		if *calls != 0 || rec.calls != 0 {
			t.Errorf("stdin must not be read and nothing authenticated; reads=%d auths=%d", *calls, rec.calls)
		}
		for _, want := range []string{"--isp-secret-stdin", "configured: pvwa", "reason=INVALID_INPUT authenticator=isp"} {
			if !strings.Contains(output, want) {
				t.Errorf("expected output to contain %q, got:\n%s", want, output)
			}
		}
		if strings.Contains(output, pipedSecret) {
			t.Error("piped secret leaked into output")
		}
		f := ClassifyError(err)
		if f.Code != agentmode.CodeInvalidInput || f.Details["kind"] != agentmode.KindValidation {
			t.Errorf("failure = %s/%v, want %s/%s", f.Code, f.Details["kind"], agentmode.CodeInvalidInput, agentmode.KindValidation)
		}
	})
}

// TestRunLoginActionSecretStdinAgentMode verifies a stdin-sourced secret works
// under --agent: one success envelope is written and neither the piped secret
// nor any stdin-specific text leaks into it.
func TestRunLoginActionSecretStdinAgentMode(t *testing.T) {
	const pipedSecret = "piped-agent-s3cr3t"

	t.Run("success_envelope", func(t *testing.T) {
		isolateCredentialEnv(t)
		setExecAgentMode(t, true)
		rec := stubPVWAAuthenticator(t)
		stubStdin(t, pipedSecret+"\n", nil)
		cmd := newStdinLoginCmd("test-profile", true)
		_ = cmd.Flags().Set("pvwa-secret-stdin", "true")

		stdout, stderr, err := captureLoginRun(t, newPVWALoginAction(), cmd)
		if err != nil {
			t.Fatalf("expected login to succeed, got %v\n%s", err, stderr)
		}
		if rec.gotSecret == nil || rec.gotSecret.Secret != pipedSecret {
			t.Fatalf("expected Authenticate to receive the piped secret, got %v", rec.gotSecret)
		}
		decodeLogin(t, stdout)
		if strings.Contains(stdout+stderr, pipedSecret) {
			t.Errorf("piped secret leaked into agent output:\nstdout=%s\nstderr=%s", stdout, stderr)
		}
	})

	t.Run("closed_stdin_error_envelope", func(t *testing.T) {
		isolateCredentialEnv(t)
		setExecAgentMode(t, true)
		stubPVWAAuthenticator(t)
		stubStdin(t, "", nil)
		cmd := newStdinLoginCmd("test-profile", true)
		_ = cmd.Flags().Set("pvwa-secret-stdin", "true")

		_, _, err := captureLoginRun(t, newPVWALoginAction(), cmd)
		var failure *agentmode.Failure
		if !errors.As(err, &failure) {
			t.Fatalf("expected an agentmode.Failure, got %v", err)
		}
		if failure.Code != agentmode.CodeSecretRequired {
			t.Errorf("code = %s, want %s", failure.Code, agentmode.CodeSecretRequired)
		}
		if failure.Details["flag"] != "pvwa-secret-stdin" || failure.Details["source"] != "secret_stdin" {
			t.Errorf("unexpected details: %v", failure.Details)
		}
	})
}
