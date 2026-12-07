package actions

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/cyberark/idsec-cli-golang/pkg/actions/testutils"
	"github.com/cyberark/idsec-cli-golang/pkg/agentmode"
	"github.com/cyberark/idsec-sdk-golang/pkg/auth"
	"github.com/cyberark/idsec-sdk-golang/pkg/models"
	authmodels "github.com/cyberark/idsec-sdk-golang/pkg/models/auth"
)

const (
	stubAccessToken  = "stub-access-token-SECRET-1"
	stubRefreshToken = "stub-refresh-token-SECRET-2"
	stubCookieValue  = "stub-cookie-SECRET-3"
)

// stubLoginAuth is a fake authenticator. It embeds auth.IdsecAuth so the
// interface's unexported methods are satisfied.
type stubLoginAuth struct {
	auth.IdsecAuth
	name          string
	human         string
	authenticated bool
	refreshErr    error
	authErr       error
}

func (s *stubLoginAuth) AuthenticatorName() string                 { return s.name }
func (s *stubLoginAuth) AuthenticatorHumanReadableName() string    { return s.human }
func (s *stubLoginAuth) IsAuthenticated(*models.IdsecProfile) bool { return s.authenticated }
func (s *stubLoginAuth) LoadAuthentication(*models.IdsecProfile, bool) (*authmodels.IdsecToken, error) {
	return s.token(), s.refreshErr
}
func (s *stubLoginAuth) Authenticate(*models.IdsecProfile, *authmodels.IdsecAuthProfile, *authmodels.IdsecSecret, bool, bool) (*authmodels.IdsecToken, error) {
	if s.authErr != nil {
		return nil, s.authErr
	}
	return s.token(), nil
}
func (s *stubLoginAuth) token() *authmodels.IdsecToken {
	return &authmodels.IdsecToken{
		Token:        stubAccessToken + "-" + s.name,
		RefreshToken: stubRefreshToken + "-" + s.name,
		TokenType:    authmodels.JWT,
		Username:     "testuser",
		Endpoint:     "https://" + s.name + ".example.com",
		AuthMethod:   authmodels.PVWA,
		Metadata:     map[string]interface{}{"cookies": stubCookieValue, "keep": "me"},
	}
}

// installStubAuthenticators swaps the global authenticator map for the stubs.
// Must not be used from parallel tests.
func installStubAuthenticators(t *testing.T, stubs ...*stubLoginAuth) {
	t.Helper()
	prev := auth.SupportedAuthenticators
	t.Cleanup(func() { auth.SupportedAuthenticators = prev })
	m := make(map[string]auth.IdsecAuth, len(stubs))
	for _, s := range stubs {
		m[s.name] = s
	}
	auth.SupportedAuthenticators = m
}

func newStubLoginAction(names ...string) *IdsecLoginAction {
	mockLoader := testutils.NewMockProfileLoader()
	mockLoader.LoadProfileFunc = func(name string) (*models.IdsecProfile, error) {
		p := testutils.CreateTestProfile(name)
		p.AuthProfiles = map[string]*authmodels.IdsecAuthProfile{}
		for _, n := range names {
			p.AuthProfiles[n] = &authmodels.IdsecAuthProfile{Username: "testuser", AuthMethod: authmodels.PVWA}
		}
		return p, nil
	}
	return NewIdsecLoginAction(mockLoader.AsProfileLoader())
}

type loginFlags struct {
	force, refresh, showTokens bool
	// showTokensUnset leaves --show-tokens untouched (not Set), as when the
	// user does not pass the flag. showTokens is ignored when it is true.
	showTokensUnset bool
	query           string
	args            []string // --arg values, each as name=value
}

func newStubLoginCmd(t *testing.T, f loginFlags, names ...string) *cobra.Command {
	t.Helper()
	cmd := newSilentLoginCmd("test-profile")
	cmd.Flags().Bool("raw", true, "")
	cmd.Flags().String("query", "", "")
	registerQueryVarFlags(cmd.Flags())
	for _, n := range names {
		if cmd.Flags().Lookup(n+"-username") == nil {
			cmd.Flags().String(n+"-username", "", "")
		}
		if cmd.Flags().Lookup(n+"-secret") == nil {
			cmd.Flags().String(n+"-secret", "", "")
		}
		_ = cmd.Flags().Set(n+"-secret", "stub-secret")
	}
	set := func(k, v string) {
		if err := cmd.Flags().Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	set("force", boolStr(f.force))
	set("refresh-auth", boolStr(f.refresh))
	if !f.showTokensUnset {
		set("show-tokens", boolStr(f.showTokens))
	}
	if f.query != "" {
		set("query", f.query)
	}
	for _, a := range f.args {
		set("arg", a)
	}
	return cmd
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func runStubLogin(t *testing.T, agent bool, f loginFlags, stubs ...*stubLoginAuth) (string, error) {
	t.Helper()
	isolateCredentialEnv(t)
	setExecAgentMode(t, agent)
	installStubAuthenticators(t, stubs...)
	names := make([]string, 0, len(stubs))
	for _, s := range stubs {
		names = append(names, s.name)
	}
	action := newStubLoginAction(names...)
	cmd := newStubLoginCmd(t, f, names...)
	stdout, _, err := captureLoginRun(t, action, cmd)
	return stdout, err
}

func pvwaStub() *stubLoginAuth {
	return &stubLoginAuth{name: "pvwa", human: "PVWA"}
}

// pvwaTokenJSON is the indented token JSON human mode prints for the pvwa stub.
func pvwaTokenBody(showTokens bool) string {
	var b strings.Builder
	b.WriteString("{\n")
	b.WriteString("  \"auth_method\": \"pvwa\",\n")
	b.WriteString("  \"endpoint\": \"https://pvwa.example.com\",\n")
	b.WriteString("  \"expires_in\": \"0001-01-01T00:00:00Z\",\n")
	b.WriteString("  \"metadata\": {\n    \"keep\": \"me\"\n  },\n")
	if showTokens {
		b.WriteString("  \"refresh_token\": \"" + stubRefreshToken + "-pvwa\",\n")
		b.WriteString("  \"token\": \"" + stubAccessToken + "-pvwa\",\n")
	}
	b.WriteString("  \"token_type\": \"JSON Web Token\",\n")
	b.WriteString("  \"username\": \"testuser\"\n}")
	return b.String()
}

// Human-mode goldens: byte-exact output, must not change.
func TestRunLoginAction_HumanGolden(t *testing.T) {
	tests := []struct {
		name  string
		flags loginFlags
		stub  *stubLoginAuth
		want  string
	}{
		{"already authenticated", loginFlags{}, &stubLoginAuth{name: "pvwa", human: "PVWA", authenticated: true},
			"PVWA Already Authenticated\n"},
		{"refreshed", loginFlags{refresh: true}, &stubLoginAuth{name: "pvwa", human: "PVWA", authenticated: true},
			"PVWA Authentication Refreshed\n"},
		{"hidden tokens", loginFlags{force: true}, pvwaStub(),
			"Login tokens are hidden\nPVWA Token\n" + pvwaTokenBody(false) + "\n"},
		{"show tokens", loginFlags{force: true, showTokens: true}, pvwaStub(),
			"PVWA Token\n" + pvwaTokenBody(true) + "\n"},
		// --query implies --show-tokens in human mode, even when the flag is
		// explicitly false. These must never change.
		{"query token show-tokens unset", loginFlags{force: true, showTokensUnset: true, query: ".PVWA.token"}, pvwaStub(),
			stubAccessToken + "-pvwa\n"},
		{"query token show-tokens false", loginFlags{force: true, query: ".PVWA.token"}, pvwaStub(),
			stubAccessToken + "-pvwa\n"},
		{"query object show-tokens unset", loginFlags{force: true, showTokensUnset: true, query: ".PVWA"}, pvwaStub(),
			pvwaTokenBody(true) + "\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := runStubLogin(t, false, tt.flags, tt.stub)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if out != tt.want {
				t.Errorf("human output changed.\n got: %q\nwant: %q", out, tt.want)
			}
			if strings.Contains(out, stubCookieValue) {
				t.Error("cookies leaked in human output")
			}
		})
	}
}

func decodeLogin(t *testing.T, out string) map[string]any {
	t.Helper()
	if strings.Contains(out, "\x1b") {
		t.Errorf("ANSI escape in agent output: %q", out)
	}
	env := decodeOneObject(t, out)
	if env["status"] != "success" {
		t.Fatalf("status = %v, want success: %s", env["status"], out)
	}
	return env
}

func TestRunLoginAction_AgentSuccess(t *testing.T) {
	authed := func(n, h string) *stubLoginAuth { return &stubLoginAuth{name: n, human: h, authenticated: true} }
	tests := []struct {
		name      string
		flags     loginFlags
		stubs     []*stubLoginAuth
		wantMsg   string
		wantNames []string
		wantToken bool
		wantData  bool
	}{
		{"already authenticated", loginFlags{}, []*stubLoginAuth{authed("pvwa", "PVWA")},
			"PVWA Already Authenticated", nil, false, false},
		{"refreshed", loginFlags{refresh: true}, []*stubLoginAuth{authed("pvwa", "PVWA")},
			"PVWA Authentication Refreshed", nil, false, false},
		{"hidden tokens", loginFlags{force: true}, []*stubLoginAuth{pvwaStub()},
			"Login tokens are hidden; PVWA Token", []string{"PVWA"}, false, true},
		{"show tokens", loginFlags{force: true, showTokens: true}, []*stubLoginAuth{pvwaStub()},
			"PVWA Token", []string{"PVWA"}, true, true},
		{"two authenticators mixed", loginFlags{}, []*stubLoginAuth{authed("isp", "ISP"), pvwaStub()},
			"ISP Already Authenticated; Login tokens are hidden; PVWA Token", []string{"PVWA"}, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := runStubLogin(t, true, tt.flags, tt.stubs...)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			env := decodeLogin(t, out)
			if env["message"] != tt.wantMsg {
				t.Errorf("message = %q, want %q", env["message"], tt.wantMsg)
			}
			data, _ := env["data"].(map[string]any)
			if len(data) != len(tt.wantNames) {
				t.Fatalf("data keys = %v, want %v", data, tt.wantNames)
			}
			for _, n := range tt.wantNames {
				entry, ok := data[n].(map[string]any)
				if !ok {
					t.Fatalf("data[%q] missing: %v", n, data)
				}
				_, hasTok := entry["token"]
				_, hasRef := entry["refresh_token"]
				if hasTok != tt.wantToken || hasRef != tt.wantToken {
					t.Errorf("token fields present=%v/%v, want %v", hasTok, hasRef, tt.wantToken)
				}
				md, _ := entry["metadata"].(map[string]any)
				if _, ok := md["cookies"]; ok || md["keep"] != "me" {
					t.Errorf("metadata = %v, want only keep=me", md)
				}
			}
			if strings.Contains(out, stubCookieValue) {
				t.Error("cookies leaked")
			}
			if !tt.wantToken && (strings.Contains(out, stubAccessToken) || strings.Contains(out, stubRefreshToken)) {
				t.Errorf("token values leaked without --show-tokens: %s", out)
			}
			if msg, _ := env["message"].(string); strings.Contains(msg, "SECRET") {
				t.Errorf("message contains a secret: %q", msg)
			}
			if agentmode.ClaimEnvelope() {
				t.Error("envelope still claimable after success")
			}
		})
	}
}

func TestRunLoginAction_AgentQueryMatrix(t *testing.T) {
	tests := []struct {
		name      string
		query     string
		want      any
		wantCount *float64
	}{
		{"zero results", "empty", []any{}, ptrF(0)},
		{"one result", ".PVWA.username", "testuser", nil},
		{"many results", ".PVWA | .username, .token_type", []any{"testuser", "JSON Web Token"}, ptrF(2)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := runStubLogin(t, true, loginFlags{force: true, query: tt.query}, pvwaStub())
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			env := decodeLogin(t, out)
			if !jsonEqual(env["data"], tt.want) {
				t.Errorf("data = %#v, want %#v", env["data"], tt.want)
			}
			if tt.wantCount == nil {
				if _, ok := env["count"]; ok {
					t.Errorf("unexpected count: %v", env["count"])
				}
			} else if env["count"] != *tt.wantCount {
				t.Errorf("count = %v, want %v", env["count"], *tt.wantCount)
			}
			if env["message"] != withheldNote {
				t.Errorf("message = %q, want %q", env["message"], withheldNote)
			}
			if agentmode.ClaimEnvelope() {
				t.Error("envelope still claimable after success")
			}
		})
	}
}

func TestRunLoginAction_AgentQueryAlreadyAuthenticated(t *testing.T) {
	out, err := runStubLogin(t, true, loginFlags{query: ".", showTokensUnset: true},
		&stubLoginAuth{name: "pvwa", human: "PVWA", authenticated: true})
	if err != nil {
		t.Fatal(err)
	}
	env := decodeLogin(t, out)
	if !jsonEqual(env["data"], map[string]any{}) {
		t.Errorf("data = %#v, want {}", env["data"])
	}
	if env["message"] != "PVWA Already Authenticated" {
		t.Errorf("message = %q, want only the authenticated note (no withheld note)", env["message"])
	}
}

const withheldNote = "Login tokens are hidden; pass --show-tokens to include token and refresh_token in --query input"

func TestRunLoginAction_AgentQueryWithholdsTokens(t *testing.T) {
	for name, f := range map[string]loginFlags{
		"show-tokens unset":          {force: true, showTokensUnset: true, query: ".PVWA.token"},
		"show-tokens explicit false": {force: true, query: ".PVWA.token"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := runStubLogin(t, true, f, pvwaStub())
			if err != nil {
				t.Fatal(err)
			}
			env := decodeLogin(t, out)
			if v, ok := env["data"]; !ok || v != nil {
				t.Errorf("data present=%v value=%#v, want present and null", ok, v)
			}
			if _, ok := env["count"]; ok {
				t.Errorf("unexpected count: %v", env["count"])
			}
			if env["message"] != withheldNote {
				t.Errorf("message = %q, want %q", env["message"], withheldNote)
			}
			if strings.Contains(out, stubAccessToken) || strings.Contains(out, stubRefreshToken) {
				t.Errorf("token leaked: %s", out)
			}
			if agentmode.ClaimEnvelope() {
				t.Error("envelope still claimable after success")
			}
		})
	}
}

func TestRunLoginAction_AgentQueryShowTokensIncludes(t *testing.T) {
	for query, want := range map[string]string{
		".PVWA.token":         stubAccessToken + "-pvwa",
		".PVWA.refresh_token": stubRefreshToken + "-pvwa",
	} {
		t.Run(query, func(t *testing.T) {
			out, err := runStubLogin(t, true, loginFlags{force: true, showTokens: true, query: query}, pvwaStub())
			if err != nil {
				t.Fatal(err)
			}
			env := decodeLogin(t, out)
			if env["data"] != want {
				t.Errorf("data = %#v, want %q", env["data"], want)
			}
			if _, ok := env["message"]; ok {
				t.Errorf("unexpected message %q", env["message"])
			}
			if _, ok := env["count"]; ok {
				t.Errorf("unexpected count: %v", env["count"])
			}
		})
	}
}

func TestRunLoginAction_AgentQueryLeakProbes(t *testing.T) {
	strippedPVWA := map[string]any{
		"auth_method": "pvwa",
		"endpoint":    "https://pvwa.example.com",
		"expires_in":  "0001-01-01T00:00:00Z",
		"metadata":    map[string]any{"keep": "me"},
		"token_type":  "JSON Web Token",
		"username":    "testuser",
	}
	tests := []struct {
		name      string
		query     string
		args      []string
		check     func(t *testing.T, env map[string]any)
		wantCount *float64
	}{
		{name: "identity", query: ".", check: func(t *testing.T, env map[string]any) {
			if !jsonEqual(env["data"], map[string]any{"PVWA": strippedPVWA}) {
				t.Errorf("data = %#v", env["data"])
			}
		}},
		{name: "recurse", query: "..", wantCount: ptrF(9)},
		{name: "recurse token", query: "[..|.token?]", check: func(t *testing.T, env map[string]any) {
			arr, ok := env["data"].([]any)
			if !ok {
				t.Fatalf("data = %#v, want array", env["data"])
			}
			for _, v := range arr {
				if v != nil {
					t.Errorf("non-null element %#v", v)
				}
			}
		}},
		{name: "paths", query: "[paths]"},
		{name: "to_entries", query: "to_entries"},
		{name: "tostream", query: "tostream", wantCount: ptrF(9)},
		{name: "getpath", query: `getpath(["PVWA","token"])`, check: func(t *testing.T, env map[string]any) {
			if v, ok := env["data"]; !ok || v != nil {
				t.Errorf("data = %#v present=%v, want null", v, ok)
			}
		}},
		{name: "variable index", query: ".[$a].token", args: []string{"a=PVWA"}, check: func(t *testing.T, env map[string]any) {
			if v, ok := env["data"]; !ok || v != nil {
				t.Errorf("data = %#v present=%v, want null", v, ok)
			}
		}},
		{name: "both fields", query: ".[] | .token, .refresh_token", wantCount: ptrF(2), check: func(t *testing.T, env map[string]any) {
			if !jsonEqual(env["data"], []any{nil, nil}) {
				t.Errorf("data = %#v, want [null,null]", env["data"])
			}
		}},
		{name: "empty", query: "empty", wantCount: ptrF(0), check: func(t *testing.T, env map[string]any) {
			if !jsonEqual(env["data"], []any{}) {
				t.Errorf("data = %#v, want []", env["data"])
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := runStubLogin(t, true,
				loginFlags{force: true, showTokensUnset: true, query: tt.query, args: tt.args}, pvwaStub())
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("envelope: %s", out)
			if strings.Contains(out, stubAccessToken) || strings.Contains(out, stubRefreshToken) {
				t.Errorf("token leaked: %s", out)
			}
			env := decodeLogin(t, out)
			if env["message"] != withheldNote {
				t.Errorf("message = %q, want %q", env["message"], withheldNote)
			}
			if tt.wantCount == nil {
				if _, ok := env["count"]; ok {
					t.Errorf("unexpected count: %v", env["count"])
				}
			} else if env["count"] != *tt.wantCount {
				t.Errorf("count = %v, want %v", env["count"], *tt.wantCount)
			}
			if tt.check != nil {
				tt.check(t, env)
			}
		})
	}
}

func TestRunLoginAction_AgentNoQueryTokens(t *testing.T) {
	t.Run("show-tokens unset", func(t *testing.T) {
		out, err := runStubLogin(t, true, loginFlags{force: true, showTokensUnset: true}, pvwaStub())
		if err != nil {
			t.Fatal(err)
		}
		env := decodeLogin(t, out)
		if env["message"] != "Login tokens are hidden; PVWA Token" {
			t.Errorf("message = %q", env["message"])
		}
		pvwa, _ := env["data"].(map[string]any)["PVWA"].(map[string]any)
		if _, ok := pvwa["token"]; ok {
			t.Error("token present")
		}
		if _, ok := pvwa["refresh_token"]; ok {
			t.Error("refresh_token present")
		}
	})
	t.Run("show-tokens", func(t *testing.T) {
		out, err := runStubLogin(t, true, loginFlags{force: true, showTokens: true}, pvwaStub())
		if err != nil {
			t.Fatal(err)
		}
		env := decodeLogin(t, out)
		if env["message"] != "PVWA Token" {
			t.Errorf("message = %q", env["message"])
		}
		pvwa, _ := env["data"].(map[string]any)["PVWA"].(map[string]any)
		if pvwa["token"] != stubAccessToken+"-pvwa" || pvwa["refresh_token"] != stubRefreshToken+"-pvwa" {
			t.Errorf("tokens missing: %v", pvwa)
		}
	})
}

func TestRunLoginAction_AgentQueryFailure(t *testing.T) {
	out, err := runStubLogin(t, true, loginFlags{force: true, query: ".["}, pvwaStub())
	if err == nil {
		t.Fatal("expected an error for an invalid query")
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if !agentmode.ClaimEnvelope() {
		t.Error("envelope should still be claimable so an error envelope can follow")
	}
	if strings.Contains(err.Error(), withheldNote) || strings.Contains(err.Error(), "Login tokens are hidden") {
		t.Errorf("failure message carries the withheld note: %v", err)
	}
	if strings.Contains(err.Error(), stubAccessToken) || strings.Contains(err.Error(), stubRefreshToken) {
		t.Errorf("failure message leaks a token: %v", err)
	}
}

func TestRunLoginAction_AgentAuthFailureMidLoop(t *testing.T) {
	failing := &stubLoginAuth{name: "pvwa", human: "PVWA", authErr: errors.New("boom")}
	ok := &stubLoginAuth{name: "isp", human: "ISP", authenticated: true}
	out, err := runStubLogin(t, true, loginFlags{}, ok, failing)
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(out, `"status":"success"`) || strings.Contains(out, `"success"`) {
		t.Errorf("success envelope written on failure: %q", out)
	}
	if !agentmode.ClaimEnvelope() {
		t.Error("envelope should still be claimable for the error envelope")
	}
}

func jsonEqual(a, b any) bool { return reflect.DeepEqual(a, b) }
