package actions

import (
	"errors"
	"testing"

	"github.com/spf13/cobra"
	"github.com/cyberark/idsec-cli-golang/pkg/actions/testutils"
	"github.com/cyberark/idsec-sdk-golang/pkg/models"
	"github.com/cyberark/idsec-sdk-golang/pkg/profiles"
)

// newProfilesTestCmd builds a command carrying every flag the cache/profiles
// subcommands read, with the given flag values applied.
func newProfilesTestCmd(t *testing.T, flags map[string]string) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{Use: "test"}
	for _, f := range []string{"name", "auth-profile", "query", "profile-name", "new-profile-name", "profile-path"} {
		cmd.Flags().String(f, "", "")
	}
	for _, f := range []string{"all", "raw", "yes"} {
		cmd.Flags().Bool(f, false, "")
	}
	registerQueryVarFlags(cmd.Flags())
	for k, v := range flags {
		if err := cmd.Flags().Set(k, v); err != nil {
			t.Fatalf("set flag %s: %v", k, err)
		}
	}
	return cmd
}

// profilesTestAction returns an action over mock with default stubs.
func profilesTestAction(mock *testutils.MockProfileLoader) *IdsecProfilesAction {
	loader := profiles.ProfileLoader(mock)
	return NewIdsecProfilesAction(&loader)
}

// profilesMock returns a mock holding the given profiles by name.
func profilesMock(ps ...*models.IdsecProfile) *testutils.MockProfileLoader {
	mock := testutils.NewMockProfileLoader()
	mock.LoadAllProfilesFunc = func() ([]*models.IdsecProfile, error) { return ps, nil }
	mock.LoadProfileFunc = func(name string) (*models.IdsecProfile, error) {
		for _, p := range ps {
			if p.ProfileName == name {
				c := *p
				return &c, nil
			}
		}
		return nil, nil
	}
	mock.ProfileExistsFunc = func(name string) bool {
		for _, p := range ps {
			if p.ProfileName == name {
				return true
			}
		}
		return false
	}
	return mock
}

const goldenProfileA = `{
  "profile_name": "a",
  "profile_description": "Test profile for a",
  "auth_profiles": {
    "isp": {
      "username": "testuser",
      "auth_method": "identity",
      "auth_method_settings": {
        "identity_mfa_method": "",
        "identity_mfa_interactive": false,
        "identity_url": "https://identity.example.com",
        "identity_tenant_subdomain": "test"
      }
    }
  }
}
`

// Human-mode golden output for every cache/profiles success path. These pin the
// bytes that must not change when agent-mode output is added.
func TestProfilesHumanGolden(t *testing.T) {
	a := testutils.CreateTestProfile("a")
	b := testutils.CreateTestProfile("b")
	cases := []struct {
		name       string
		run        func(t *testing.T) error
		wantStdout string
		wantStderr string
	}{
		{"list_names", func(t *testing.T) error {
			return profilesTestAction(profilesMock(a, b)).runListAction(newProfilesTestCmd(t, nil), nil)
		}, "[\n  \"a\",\n  \"b\"\n]\n", ""},
		{"list_empty", func(t *testing.T) error {
			return profilesTestAction(profilesMock()).runListAction(newProfilesTestCmd(t, nil), nil)
		}, "[]\n", ""},
		{"list_query", func(t *testing.T) error {
			return profilesTestAction(profilesMock(a, b)).runListAction(newProfilesTestCmd(t, map[string]string{"query": ".[]"}), nil)
		}, "\"a\"\n\"b\"\n", ""},
		{"list_query_raw", func(t *testing.T) error {
			return profilesTestAction(profilesMock(a, b)).runListAction(newProfilesTestCmd(t, map[string]string{"query": ".[]", "raw": "true"}), nil)
		}, "a\nb\n", ""},
		{"show", func(t *testing.T) error {
			return profilesTestAction(profilesMock(a)).runShowAction(newProfilesTestCmd(t, map[string]string{"profile-name": "a"}), nil)
		}, goldenProfileA, ""},
		{"delete", func(t *testing.T) error {
			return profilesTestAction(profilesMock(a)).runDeleteAction(newProfilesTestCmd(t, map[string]string{"profile-name": "a", "yes": "true"}), nil)
		}, "", ""},
		{"clear", func(t *testing.T) error {
			return profilesTestAction(profilesMock(a)).runClearAction(newProfilesTestCmd(t, map[string]string{"yes": "true"}), nil)
		}, "", ""},
		{"clone", func(t *testing.T) error {
			return profilesTestAction(profilesMock(a)).runCloneAction(newProfilesTestCmd(t, map[string]string{"profile-name": "a"}), nil)
		}, "", ""},
		{"add", func(t *testing.T) error {
			path := writeAddProfileFile(t, marshalTestProfile(t, "x"))
			return profilesTestAction(profilesMock()).runAddAction(newProfilesTestCmd(t, map[string]string{"profile-path": path}), nil)
		}, "Profile \"x\" added successfully\n", ""},
		{"delete_failure", func(t *testing.T) error {
			m := profilesMock(a)
			m.DeleteProfileFunc = func(string) error { return errors.New("boom") }
			err := profilesTestAction(m).runDeleteAction(newProfilesTestCmd(t, map[string]string{"profile-name": "a", "yes": "true"}), nil)
			if !errors.Is(err, ErrActionFailed) {
				t.Errorf("err = %v, want ErrActionFailed", err)
			}
			return nil
		}, "", "Failed to delete profile: boom\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setResolvedAgentMode(t, false)
			setInteractiveForTest(t)
			var err error
			var stderr string
			stdout := withCapturedOutput(func() {
				stderr = withCapturedStderr(func() { err = tc.run(t) })
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if stdout != tc.wantStdout {
				t.Errorf("stdout = %q, want %q", stdout, tc.wantStdout)
			}
			if stderr != tc.wantStderr {
				t.Errorf("stderr = %q, want %q", stderr, tc.wantStderr)
			}
		})
	}
}
