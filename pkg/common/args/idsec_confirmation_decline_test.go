package args

import (
	"io"
	"os"
	"testing"

	"github.com/Iilun/survey/v2"
	"github.com/spf13/cobra"
)

// captureStdoutStderr runs fn and returns what it wrote to stdout and stderr.
func captureStdoutStderr(t *testing.T, fn func()) (stdout, stderr string) {
	t.Helper()
	origOut, origErr := os.Stdout, os.Stderr
	outR, outW, _ := os.Pipe()
	errR, errW, _ := os.Pipe()
	os.Stdout, os.Stderr = outW, errW
	defer func() { os.Stdout, os.Stderr = origOut, origErr }()
	fn()
	_ = outW.Close()
	_ = errW.Close()
	o, _ := io.ReadAll(outR)
	e, _ := io.ReadAll(errR)
	return string(o), string(e)
}

// Declining the interactive prompt in human mode returns (false, nil) and
// prints nothing, so callers return quietly with exit 0.
func TestGetConfirmation_InteractiveDecline(t *testing.T) {
	restore := setConfigState(true, true)
	defer restore()
	orig := askOne
	t.Cleanup(func() { askOne = orig })
	prompted := false
	askOne = func(p survey.Prompt, resp interface{}, _ ...survey.AskOpt) error {
		prompted = true
		if c, ok := p.(*survey.Confirm); !ok || c.Message != "Confirm?" {
			t.Errorf("unexpected prompt %#v", p)
		}
		*(resp.(*bool)) = false
		return nil
	}
	cmd := &cobra.Command{}
	cmd.Flags().Bool("yes", false, "")

	var ok bool
	var err error
	stdout, stderr := captureStdoutStderr(t, func() { ok, err = GetConfirmation(cmd, "yes", "Confirm?") })

	if !prompted {
		t.Fatal("askOne was not called")
	}
	if ok || err != nil {
		t.Errorf("got ok=%v err=%v, want false, nil", ok, err)
	}
	if stdout != "" || stderr != "" {
		t.Errorf("stdout=%q stderr=%q, want nothing", stdout, stderr)
	}
}
