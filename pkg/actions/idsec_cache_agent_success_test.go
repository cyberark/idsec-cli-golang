package actions

import (
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/cyberark/idsec-cli-golang/pkg/agentmode"
	"github.com/cyberark/idsec-sdk-golang/pkg/common/keyring"
)

// stubCacheKeyringOpenErr makes resolveCacheKeyring fail with err.
func stubCacheKeyringOpenErr(t *testing.T, err error) {
	t.Helper()
	orig := resolveCacheKeyring
	t.Cleanup(func() { resolveCacheKeyring = orig })
	resolveCacheKeyring = func() (keyring.IdsecKeyringImpl, error) { return nil, err }
}

// stubClearKeyring makes resolveCacheKeyring return a keyring whose clear returns clearErr.
func stubClearKeyring(t *testing.T, clearErr error) {
	t.Helper()
	orig := resolveCacheKeyring
	t.Cleanup(func() { resolveCacheKeyring = orig })
	resolveCacheKeyring = func() (keyring.IdsecKeyringImpl, error) { return &stubKeyring{clearErr: clearErr}, nil }
}

func TestCacheClear_HumanGolden(t *testing.T) {
	setResolvedAgentMode(t, false)
	stubClearKeyring(t, nil)
	var err error
	stdout := withCapturedOutput(func() { err = NewIdsecCacheAction().runClearCacheAction(&cobra.Command{}, nil) })
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "Credential cache cleared\n" {
		t.Errorf("stdout = %q", stdout)
	}
}

func TestCacheClear_AgentSuccess(t *testing.T) {
	setResolvedAgentMode(t, true)
	stubClearKeyring(t, nil)
	var err error
	stdout := withCapturedOutput(func() { err = NewIdsecCacheAction().runClearCacheAction(&cobra.Command{}, nil) })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout, "\x1b") {
		t.Errorf("ANSI in stdout: %q", stdout)
	}
	obj := decodeOneObject(t, stdout)
	if obj["status"] != "success" || obj["message"] != "Credential cache cleared" {
		t.Errorf("envelope = %#v", obj)
	}
	if v, ok := obj["data"]; ok && v != nil {
		t.Errorf("data = %#v, want null", v)
	}
	if agentmode.ClaimEnvelope() {
		t.Error("envelope was not claimed")
	}
}

func TestCacheClear_AgentFailureWritesNoSuccess(t *testing.T) {
	setResolvedAgentMode(t, true)
	stubCacheKeyringOpenErr(t, errors.New("no keyring"))
	var err error
	stdout := withCapturedOutput(func() { err = NewIdsecCacheAction().runClearCacheAction(&cobra.Command{}, nil) })
	if err == nil {
		t.Fatal("expected error")
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty", stdout)
	}
	if !agentmode.ClaimEnvelope() {
		t.Error("envelope must stay unclaimed so the error envelope can be written")
	}
}
