package actions

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/cyberark/idsec-cli-golang/pkg/agentmode"
	"github.com/cyberark/idsec-cli-golang/pkg/common/args"
	"github.com/cyberark/idsec-cli-golang/pkg/credentials"
	"github.com/cyberark/idsec-sdk-golang/pkg/auth"
	authcommon "github.com/cyberark/idsec-sdk-golang/pkg/auth/common"
	"github.com/cyberark/idsec-sdk-golang/pkg/auth/identity"
	"github.com/cyberark/idsec-sdk-golang/pkg/config"
	"github.com/cyberark/idsec-sdk-golang/pkg/models"
	authmodels "github.com/cyberark/idsec-sdk-golang/pkg/models/auth"
	"github.com/cyberark/idsec-sdk-golang/pkg/profiles"
	"gopkg.in/ini.v1"
)

// Login failure reasons emitted on the machine-readable reason line. The
// deterministic pre-flight reasons are recognized entirely CLI-side; auth-time
// reasons come from authcommon.Classify (MFA_REQUIRED, ENDPOINT_UNREACHABLE,
// KEYRING_FAILURE, CERTIFICATE_ERROR), and anything unrecognized is AUTH_FAILED.
// CONFIG_ERROR covers a malformed environment, credentials file or profile
// file, i.e. a problem with the inputs rather than with the credentials
// themselves.
const (
	loginReasonProfileNotFound  = string(agentmode.CodeProfileNotFound)
	loginReasonUsernameRequired = string(agentmode.CodeUsernameRequired)
	loginReasonSecretRequired   = string(agentmode.CodeSecretRequired)
	loginReasonConfigError      = string(agentmode.CodeConfigError)
	loginReasonAuthFailed       = string(agentmode.CodeAuthFailed)
)

// loginFailure prints msg via args.PrintFailure, then a stable, greppable
// machine-readable reason line to stderr, and returns an exit-1 error carrying
// reason as the agent-mode code. The line format is:
//
//	idsec: login failed reason=<REASON>[ authenticator=<name>][ key=value ...]
//
// Fields are always appended after reason= so that the existing
// ${REASON_LINE#*reason=} shell parse keeps working. Consumers match on this
// line instead of parsing human error prose (which silently rots when a
// message is reworded). opts add details and hints; authenticator is added as
// a detail when set.
func loginFailure(msg, reason, authenticator string, extra []string, opts ...agentmode.FailureOption) error {
	args.PrintFailure(msg)
	line := "idsec: login failed reason=" + reason
	if authenticator != "" {
		line += " authenticator=" + authenticator
	}
	for _, kv := range extra {
		line += " " + kv
	}
	fmt.Fprintln(os.Stderr, line)
	if authenticator != "" {
		opts = append([]agentmode.FailureOption{agentmode.WithDetail("authenticator", authenticator)}, opts...)
	}
	return failed(agentmode.Code(reason), msg, nil, opts...)
}

// credentialRequiredOptions describes a missing silent-login credential: the
// flag, the env vars that can supply it, and the credentials file in play.
func credentialRequiredOptions(flag string, envVars []string, rcPath string, hint agentmode.FailureOption) []agentmode.FailureOption {
	opts := []agentmode.FailureOption{
		agentmode.WithDetail("missing_flags", []string{flag}),
		agentmode.WithDetail("env", envVars),
		hint,
	}
	if rcPath != "" {
		opts = append(opts, agentmode.WithDetail("rc_available", rcPath))
	}
	return opts
}

// credentialsFileMessage is the envelope message for every credentials file
// failure: go-ini parse errors quote the offending line, which may hold a secret.
const credentialsFileMessage = "failed to load credentials file; see stderr for details"

// profileUnreadableMessage is the envelope message for a profile that exists
// but failed to load; the human text says "no profile found".
const profileUnreadableMessage = "the profile exists but can't be read or parsed"

const noProfileNonInteractiveMessage = "no profile found. Please run 'idsec configure' to set up a profile before using login"

// profileUnreadableError marks a profile that exists but failed to load. Its
// text is the missing-profile text, which login prints in human mode.
type profileUnreadableError struct{ err error }

func (e *profileUnreadableError) Error() string { return noProfileNonInteractiveMessage }
func (e *profileUnreadableError) Unwrap() error { return e.err }

// credentialsFileFailureOptions describes a credentials file that failed to
// load without echoing its content: details.problem is derived from the
// go-ini error type only.
func credentialsFileFailureOptions(flagValue string, noDiscovery bool, err error) []agentmode.FailureOption {
	opts := []agentmode.FailureOption{
		agentmode.WithMessage(credentialsFileMessage),
		agentmode.WithDetail("source", "credentials_file"),
	}
	if path, _, _ := credentials.ResolveFilePath(flagValue, noDiscovery); path != "" {
		opts = append(opts, agentmode.WithDetail("path", path))
	}
	var delimiter ini.ErrDelimiterNotFound
	var emptyKey ini.ErrEmptyKeyName
	switch {
	case errors.As(err, &delimiter):
		opts = append(opts, agentmode.WithDetail("problem", "line_format"))
	case errors.As(err, &emptyKey):
		opts = append(opts, agentmode.WithDetail("problem", "empty_key"))
	}
	return opts
}

// IdsecLoginAction is a struct that implements the IdsecAction interface for login action.
//
// IdsecLoginAction provides authentication functionality for the Idsec SDK CLI.
// It handles user authentication across multiple authentication methods and
// manages token storage and retrieval. The action supports interactive and
// non-interactive modes, shared secrets between authenticators, token refresh,
// and forced re-authentication.
//
// Key features:
//   - Multi-authenticator support (e.g., ISP, identity providers)
//   - Interactive credential prompting with shared secrets
//   - Token caching and refresh capabilities
//   - Force login and token display options
//   - Profile-based configuration management
type IdsecLoginAction struct {
	*IdsecBaseAction
	profilesLoader *profiles.ProfileLoader
}

// NewIdsecLoginAction creates a new instance of IdsecLoginAction.
//
// NewIdsecLoginAction initializes a new IdsecLoginAction with the provided profile
// loader for managing authentication profiles. The action inherits common
// functionality from IdsecBaseAction and configures profile-specific behavior.
//
// Parameters:
//   - profilesLoader: A ProfileLoader interface for loading and managing authentication profiles
//
// Returns a new IdsecLoginAction instance ready for CLI integration.
//
// Example:
//
//	loader := profiles.DefaultProfilesLoader()
//	action := NewIdsecLoginAction(loader)
//	action.DefineAction(rootCmd)
func NewIdsecLoginAction(profilesLoader *profiles.ProfileLoader) *IdsecLoginAction {
	return &IdsecLoginAction{
		IdsecBaseAction: NewIdsecBaseAction(),
		profilesLoader:  profilesLoader,
	}
}

// DefineAction defines the CLI `login` action, and adds the login function.
//
// DefineAction configures the login command with all necessary flags and
// behavior for authentication operations. The command supports various
// authentication options including profile selection, forced login,
// shared secrets management, token display, and refresh capabilities.
//
// Command flags added:
//   - profile-name: Specifies which profile to use for authentication
//   - force: Forces login even if valid tokens exist
//   - no-shared-secrets: Disables credential sharing between authenticators
//   - show-tokens: Displays authentication tokens in output; in agent mode it is
//     also required for --query to see token and refresh_token (outside agent
//     mode --query implies --show-tokens)
//   - refresh-auth: Attempts to refresh existing tokens from cache
//   - [authenticator]-username: Username for specific authenticators
//   - [authenticator]-secret: Secret/password for specific authenticators
//   - [authenticator]-secret-stdin: Read the secret for an authenticator from stdin
//
// Parameters:
//   - cmd: The parent cobra command to attach the login command to
//
// The login command will be added as a subcommand with all configured flags
// and will execute the authentication workflow when invoked.
//
// Example:
//
//	action := NewIdsecLoginAction(loader)
//	action.DefineAction(rootCmd)
//	// Now 'idsec login' command is available
func (a *IdsecLoginAction) DefineAction(cmd *cobra.Command) {
	loginCmd := &cobra.Command{
		Use:   "login",
		Short: "Login to the system",
		RunE:  a.runLoginAction,
	}
	loginCmd.PersistentPreRun = func(cmd *cobra.Command, args []string) {
		a.CommonActionsExecution(cmd, args, true)
	}
	a.CommonActionsConfiguration(loginCmd)

	loginCmd.Flags().String("profile-name", profiles.DefaultProfileName(), "Profile name to load")
	loginCmd.Flags().Bool("force", false, "Whether to force login even though token has not expired yet")
	loginCmd.Flags().Bool("no-shared-secrets", false, "Do not share secrets between different authenticators with the same username")
	loginCmd.Flags().Bool("show-tokens", false, "Print out tokens as well if not silent; in agent mode also required for --query to see token and refresh_token")
	loginCmd.Flags().Bool("refresh-auth", false, "If a cache exists, will also try to refresh it")
	loginCmd.Flags().String("credentials-file", "", "Path to an .idsecrc credentials file (INI). Overrides auto-discovery and IDSEC_CREDENTIALS_FILE")
	loginCmd.Flags().Bool("no-credentials-file", false, "Do not auto-discover an .idsecrc credentials file; only an explicit --credentials-file or IDSEC_CREDENTIALS_FILE is used")
	loginCmd.Flags().String("query", "", "jq expression to apply to the JSON token output (implies --show-tokens; in agent mode token and refresh_token are included only with --show-tokens)")
	registerQueryVarFlags(loginCmd.Flags())

	stdinFlags := make([]string, 0, len(auth.SupportedAuthenticatorsList))
	for _, authenticator := range auth.SupportedAuthenticatorsList {
		loginCmd.Flags().String(fmt.Sprintf("%s-username", authenticator.AuthenticatorName()), "", fmt.Sprintf("Username to authenticate with to %s", authenticator.AuthenticatorHumanReadableName()))
		loginCmd.Flags().String(fmt.Sprintf("%s-secret", authenticator.AuthenticatorName()), "", fmt.Sprintf("Secret to authenticate with to %s. WARNING: a secret passed on the command line is exposed via ps -ef, /proc/<pid>/cmdline and shell history; prefer --%s-secret-stdin", authenticator.AuthenticatorHumanReadableName(), authenticator.AuthenticatorName()))
		stdinFlag := credentials.StdinSecretFlag(authenticator.AuthenticatorName())
		loginCmd.Flags().Bool(stdinFlag, false, fmt.Sprintf("Read the secret to authenticate with to %s from stdin (first line), keeping it out of the process list and shell history", authenticator.AuthenticatorHumanReadableName()))
		stdinFlags = append(stdinFlags, stdinFlag)
	}
	// There is a single stdin stream, so only one authenticator can read its
	// secret from it. Letting cobra own the conflict yields the standard
	// INVALID_INPUT / flag_conflict failure before any work happens.
	if len(stdinFlags) > 1 {
		loginCmd.MarkFlagsMutuallyExclusive(stdinFlags...)
	}

	cmd.AddCommand(loginCmd)
}

// runLoginAction executes the authentication workflow for the login command.
//
// runLoginAction handles the complete authentication process including profile
// loading, credential gathering, authentication execution, and token management.
// It supports multiple authenticators simultaneously and manages shared secrets
// between compatible authentication methods.
//
// The function performs the following operations:
//  1. Loads the specified authentication profile
//  2. Iterates through configured authenticators
//  3. Checks existing authentication status and handles refresh/force options
//  4. Gathers credentials interactively or from command flags
//  5. Executes authentication for each configured authenticator
//  6. Manages shared secrets between compatible authenticators
//  7. Displays authentication results and tokens (if requested)
//
// Parameters:
//   - cmd: The cobra command containing parsed flags and configuration
//   - loginArgs: Command line arguments (currently unused)
//
// The function handles various authentication scenarios:
//   - Skip authentication if already authenticated (unless force=true)
//   - Refresh tokens if requested and possible
//   - Interactive credential prompting in interactive mode
//   - Shared secret reuse for compatible authentication methods
//   - Special handling for identity authentication without passwords
//   - Error handling and user feedback for failed authentication attempts
//
// Example:
//   Command: idsec login --profile-name prod --force --show-tokens
//   Result: Authenticates to all configured authenticators and displays tokens

func (a *IdsecLoginAction) runLoginAction(cmd *cobra.Command, loginArgs []string) error {
	a.CommonActionsExecution(cmd, loginArgs, false)

	stdinAuthenticator := stdinSecretAuthenticator(cmd)
	// A piped secret means stdin is not a terminal anyone can answer prompts
	// on. Disable interactive mode globally (not just for the CLI's own
	// username/secret prompts) so the SDK's MFA prompts and the configure
	// fallback for a missing profile take their non-interactive paths instead
	// of prompting on the pipe.
	if stdinAuthenticator != "" {
		config.DisableInteractive()
	}

	profileName, _ := cmd.Flags().GetString("profile-name")
	profile, err := a.loadProfileWithConfigureFlow(profileName, cmd)
	if err != nil {
		msg := fmt.Sprintf("Failed to load or configure profile: %v", err)
		deduced := profiles.DeduceProfileName(profileName)
		var unreadable *profileUnreadableError
		if errors.As(err, &unreadable) {
			return loginFailure(msg, loginReasonConfigError, "", nil,
				agentmode.WithMessage(profileUnreadableMessage),
				agentmode.WithDetail("profile", deduced), agentmode.WithDetail("source", "profile"),
				agentmode.WithHint(hintProfileUnreadable))
		}
		return loginFailure(msg, loginReasonProfileNotFound, "", nil,
			agentmode.WithDetail("profile", deduced),
			agentmode.WithHint(hintProfilesList), agentmode.WithHint(hintProfileCreate))
	}

	if stdinAuthenticator != "" {
		if _, ok := profile.AuthProfiles[stdinAuthenticator]; !ok {
			return stdinAuthenticatorNotConfigured(profile, stdinAuthenticator)
		}
	}

	credentialsFileFlag, _ := cmd.Flags().GetString("credentials-file")
	noCredentialsFile, _ := cmd.Flags().GetBool("no-credentials-file")
	credentialsFile, err := credentials.Load(credentialsFileFlag, noCredentialsFile)
	if err != nil {
		return loginFailure(fmt.Sprintf("Failed to load credentials file: %v", err), loginReasonConfigError, "", nil,
			credentialsFileFailureOptions(credentialsFileFlag, noCredentialsFile, err)...)
	}

	sharedSecretsMap := make(map[authmodels.IdsecAuthMethod][][2]string)
	tokensMap := make(map[string]*authmodels.IdsecToken)

	// In agent mode the per-authenticator status lines are collected into the
	// envelope message instead of being printed. Authenticators are visited in
	// sorted order so the message is deterministic.
	agent := agentmode.IsEnabled()
	var agentNotes []string
	note := func(msg string) {
		if agent {
			agentNotes = append(agentNotes, msg)
			return
		}
		args.PrintSuccess(msg)
	}
	authenticatorNames := make([]string, 0, len(profile.AuthProfiles))
	for name := range profile.AuthProfiles {
		authenticatorNames = append(authenticatorNames, name)
	}
	if agent {
		slices.Sort(authenticatorNames)
	}

	for _, authenticatorName := range authenticatorNames {
		authProfile := profile.AuthProfiles[authenticatorName]
		authenticator := auth.SupportedAuthenticators[authenticatorName]
		force, _ := cmd.Flags().GetBool("force")
		refreshAuth, _ := cmd.Flags().GetBool("refresh-auth")
		if !force {
			if authenticator.IsAuthenticated(profile) {
				if refreshAuth {
					_, err := authenticator.LoadAuthentication(profile, true)
					if err == nil {
						note(fmt.Sprintf("%s Authentication Refreshed", authenticator.AuthenticatorHumanReadableName()))
						continue
					}
					a.logger.Info("%s Failed to refresh token, performing normal login [%s]", authenticator.AuthenticatorHumanReadableName(), err.Error())
				} else {
					note(fmt.Sprintf("%s Already Authenticated", authenticator.AuthenticatorHumanReadableName()))
					continue
				}
			}
		}
		flagSecret, _ := cmd.Flags().GetString(fmt.Sprintf("%s-secret", authenticatorName))
		flagUser, _ := cmd.Flags().GetString(fmt.Sprintf("%s-username", authenticatorName))
		envUser := credentials.EnvUsername(authenticatorName)
		envSecret, err := credentials.EnvSecret(authenticatorName)
		if err != nil {
			return loginFailure(fmt.Sprintf("Failed to resolve %s secret: %v", authenticatorName, err), loginReasonConfigError, authenticatorName, nil,
				agentmode.WithDetail("source", "secret_env"))
		}
		rcUser := credentialsFile.Username(profile.ProfileName, authenticatorName)
		rcSecret := credentialsFile.Secret(profile.ProfileName, authenticatorName)

		// stdin is read only when requested and not overridden by the explicit
		// flag, so `--<auth>-secret` keeps the highest precedence.
		useStdin, _ := cmd.Flags().GetBool(credentials.StdinSecretFlag(authenticatorName))
		stdinSecret := ""
		if useStdin && flagSecret == "" {
			stdinSecret, err = readStdinSecret()
			if err != nil {
				return stdinSecretFailure(authenticator.AuthenticatorHumanReadableName(), authenticatorName, err)
			}
		}

		// Secret precedence for both modes: flag > stdin > env var > .idsecrc file.
		resolvedSecret, secretSource := firstNonEmptyWithSource(
			credSource{flagSecret, credSourceFlag},
			credSource{stdinSecret, credSourceStdin},
			credSource{envSecret, credSourceEnv},
			credSource{rcSecret, credSourceFile},
		)
		secret := &authmodels.IdsecSecret{Secret: resolvedSecret}

		// Interactive mode is already disabled above when any secret is piped
		// in; !useStdin is kept as a local guard for this authenticator.
		interactive := config.IsInteractive() && !useStdin

		if interactive && slices.Contains(authmodels.IdsecAuthMethodsRequireCredentials, authProfile.AuthMethod) {
			// Username default shown in the prompt: flag > env var > .idsecrc file > profile.
			usernameDefault := firstNonEmpty(flagUser, envUser, rcUser, authProfile.Username)
			authProfile.Username, err = args.GetArg(
				cmd,
				fmt.Sprintf("%s-username", authenticatorName),
				fmt.Sprintf("%s Username", authenticator.AuthenticatorHumanReadableName()),
				usernameDefault,
				false,
				true,
				false,
			)
			if err != nil {
				return loginFailure(fmt.Sprintf("Failed to get %s username: %s", authenticatorName, err), loginReasonAuthFailed, authenticatorName, nil)
			}
			if slices.Contains(authmodels.IdsecAuthMethodSharableCredentials, authProfile.AuthMethod) && len(sharedSecretsMap[authProfile.AuthMethod]) > 0 && !viper.GetBool("no-shared-secrets") {
				for _, s := range sharedSecretsMap[authProfile.AuthMethod] {
					if s[0] == authProfile.Username {
						secret = &authmodels.IdsecSecret{Secret: s[1]}
						break
					}
				}
			} else {
				if authenticatorName == "isp" &&
					authProfile.AuthMethod == authmodels.Identity &&
					resolvedSecret == "" &&
					!identity.IsPasswordRequired(authProfile.Username,
						authProfile.AuthMethodSettings.(*authmodels.IdentityIdsecAuthMethodSettings).IdentityURL,
						authProfile.AuthMethodSettings.(*authmodels.IdentityIdsecAuthMethodSettings).IdentityTenantSubdomain) {
					secret = &authmodels.IdsecSecret{Secret: ""}
				} else {
					secretPrompt := fmt.Sprintf("%s Secret", authenticator.AuthenticatorHumanReadableName())
					if resolvedSecret != "" {
						secretPrompt = annotateSecretPrompt(secretPrompt, secretSource, authenticatorName, credentialsFile)
					}
					secretStr, err := args.GetArg(
						cmd,
						fmt.Sprintf("%s-secret", authenticatorName),
						secretPrompt,
						resolvedSecret,
						true,
						true,
						false,
					)
					if err != nil {
						return loginFailure(fmt.Sprintf("Failed to get %s secret: %s", authenticatorName, err), loginReasonAuthFailed, authenticatorName, nil)
					}
					secret = &authmodels.IdsecSecret{Secret: secretStr}
				}
			}
		} else if !interactive && slices.Contains(authmodels.IdsecAuthMethodsRequireCredentials, authProfile.AuthMethod) {
			// Silent username precedence: flag > env var > .idsecrc file > profile.
			effectiveUser := firstNonEmpty(flagUser, envUser, rcUser, authProfile.Username)
			if effectiveUser == "" {
				msg := fmt.Sprintf(
					"A username is required to authenticate to %s when running silently. Provide --%s-username, set the %s environment variable, or add %s_username to an .idsecrc file",
					authenticator.AuthenticatorHumanReadableName(),
					authenticatorName,
					credentials.EnvUsernameVar(authenticatorName),
					authenticatorName,
				)
				return loginFailure(msg, loginReasonUsernameRequired, authenticatorName, rcAvailable(credentialsFile),
					credentialRequiredOptions(authenticatorName+"-username",
						[]string{credentials.EnvUsernameVar(authenticatorName)},
						credentialsFile.Path(), agentmode.WithHint(usernameRequiredHint(authenticatorName)))...)
			}
			authProfile.Username = effectiveUser
			if secret.Secret == "" {
				msg := fmt.Sprintf(
					"A secret is required to authenticate to %s when running silently. Provide --%s-secret, set the %s or %s environment variable, or add %s_secret to an .idsecrc file",
					authenticator.AuthenticatorHumanReadableName(),
					authenticatorName,
					credentials.EnvSecretVar(authenticatorName),
					credentials.EnvSecretFileVar(authenticatorName),
					authenticatorName,
				)
				return loginFailure(msg, loginReasonSecretRequired, authenticatorName, rcAvailable(credentialsFile),
					credentialRequiredOptions(authenticatorName+"-secret",
						[]string{credentials.EnvSecretVar(authenticatorName), credentials.EnvSecretFileVar(authenticatorName)},
						credentialsFile.Path(), agentmode.WithHint(secretRequiredHint(authenticatorName)))...)
			}
		}

		// Reaching here means we need to authenticate for sure, as we either are forced to or not authenticated yet
		token, err := authenticator.Authenticate(profile, nil, secret, true, false)
		if err != nil {
			reason := loginReasonAuthFailed
			if classified, ok := authcommon.Classify(err); ok {
				reason = string(classified)
			}
			return loginFailure(fmt.Sprintf("Failed to authenticate with %s: %s", authenticator.AuthenticatorHumanReadableName(), err), reason, authenticatorName, nil)
		}

		noSharedSecrets, _ := cmd.Flags().GetBool("no-shared-secrets")
		if !noSharedSecrets && slices.Contains(authmodels.IdsecAuthMethodSharableCredentials, authProfile.AuthMethod) {
			sharedSecretsMap[authProfile.AuthMethod] = append(sharedSecretsMap[authProfile.AuthMethod], [2]string{authProfile.Username, secret.Secret})
		}
		tokensMap[authenticator.AuthenticatorHumanReadableName()] = token
	}
	showTokens, _ := cmd.Flags().GetBool("show-tokens")
	query, _ := cmd.Flags().GetString("query")
	// Human mode: --query implies --show-tokens (unchanged). Agent mode: the
	// envelope is a captured channel, so token/refresh_token reach the query
	// input only when --show-tokens is passed (the flag value, not Changed).
	// includeTokens is used only where the tokens are stripped from the
	// marshalled copy; the no-query output keeps following showTokens.
	includeTokens := showTokens || (query != "" && !agent)
	tokensWithheld := agent && query != "" && !includeTokens && len(tokensMap) > 0

	// Build a per-authenticator map regardless of output mode so --query and
	// normal printing share the same preparation logic.
	allTokens := make(map[string]interface{}, len(tokensMap))
	for k, v := range tokensMap {
		if v.Metadata != nil {
			delete(v.Metadata, "cookies")
		}
		tokenMap := make(map[string]interface{})
		data, _ := json.Marshal(v)
		_ = json.Unmarshal(data, &tokenMap)
		if !includeTokens {
			delete(tokenMap, "token")
			delete(tokenMap, "refresh_token")
		}
		allTokens[k] = tokenMap
	}

	if query != "" {
		raw, _ := cmd.Flags().GetBool("raw")
		vars, err := queryVarsFromFlags(cmd.Flags())
		if err != nil {
			return err
		}
		if agent {
			if tokensWithheld {
				// Constant text only; never include token values.
				agentNotes = append(agentNotes, "Login tokens are hidden; pass --show-tokens to include token and refresh_token in --query input")
			}
			return writeAgentQuery(allTokens, query, vars, loginAgentMessageOpts(agentNotes)...)
		}
		return applyGojqQuery(allTokens, query, raw, vars...)
	}

	if agent {
		// The token JSON is already in data; the message only names the
		// authenticators so secrets are never duplicated into it.
		if !showTokens && len(tokensMap) > 0 {
			agentNotes = append(agentNotes, "Login tokens are hidden")
		}
		names := make([]string, 0, len(allTokens))
		for k := range allTokens {
			names = append(names, k)
		}
		slices.Sort(names)
		for _, k := range names {
			agentNotes = append(agentNotes, fmt.Sprintf("%s Token", k))
		}
		return writeAgentSuccess(allTokens, loginAgentMessageOpts(agentNotes)...)
	}

	if !showTokens && len(tokensMap) > 0 {
		args.PrintSuccess("Login tokens are hidden")
	}
	for k, tokenMap := range allTokens {
		jsonData, _ := json.MarshalIndent(tokenMap, "", "  ")
		args.PrintSuccess(fmt.Sprintf("%s Token\n%s", k, jsonData))
	}
	return nil
}

// loginAgentMessageOpts joins the collected login status lines with "; " into
// the envelope message. No option is returned when there are no lines.
func loginAgentMessageOpts(notes []string) []agentmode.SuccessOption {
	if len(notes) == 0 {
		return nil
	}
	return []agentmode.SuccessOption{agentmode.WithSuccessMessage(strings.Join(notes, "; "))}
}

// rcAvailable returns the extra reason-line fields describing the credentials
// file that was in play, so a script that hits USERNAME_REQUIRED or
// SECRET_REQUIRED can tell "no .idsecrc was found" apart from "an .idsecrc was
// loaded but has no entry for this profile/authenticator". Nothing is added when
// no file was loaded.
func rcAvailable(credentialsFile *credentials.IdsecRCFile) []string {
	if path := credentialsFile.Path(); path != "" {
		return []string{"rc_available=" + path}
	}
	return nil
}

// credSourceKind identifies where a resolved credential value came from.
type credSourceKind int

const (
	credSourceNone credSourceKind = iota
	credSourceFlag
	credSourceStdin
	credSourceEnv
	credSourceFile
)

// readStdinSecret reads a piped secret from stdin. It is a variable so tests
// can substitute a reader without touching the process's real stdin.
var readStdinSecret = credentials.ReadStdinSecret

// stdinSecretAuthenticator returns the name of the authenticator whose secret
// was requested from stdin, or "" when no --<auth>-secret-stdin flag is set.
// At most one can be set: the flags are mutually exclusive (see DefineAction).
func stdinSecretAuthenticator(cmd *cobra.Command) string {
	for _, authenticator := range auth.SupportedAuthenticatorsList {
		name := authenticator.AuthenticatorName()
		if set, _ := cmd.Flags().GetBool(credentials.StdinSecretFlag(name)); set {
			return name
		}
	}
	return ""
}

// stdinAuthenticatorNotConfigured reports a --<auth>-secret-stdin flag naming
// an authenticator the profile does not use. Without this the flag would be
// silently ignored (stdin never read) and the login would fail later with a
// misleading "secret required" for a different authenticator.
func stdinAuthenticatorNotConfigured(profile *models.IdsecProfile, authenticatorName string) error {
	flag := "--" + credentials.StdinSecretFlag(authenticatorName)
	configured := make([]string, 0, len(profile.AuthProfiles))
	for name := range profile.AuthProfiles {
		configured = append(configured, name)
	}
	slices.Sort(configured)
	return loginFailure(
		fmt.Sprintf("%s was set, but profile %q does not use the %s authenticator (configured: %s)",
			flag, profile.ProfileName, authenticatorName, strings.Join(configured, ", ")),
		string(agentmode.CodeInvalidInput), authenticatorName, nil,
		agentmode.WithDetail("kind", agentmode.KindValidation),
		agentmode.WithDetail("flag", flag),
		agentmode.WithDetail("profile", profile.ProfileName),
		agentmode.WithDetail("configured_authenticators", configured))
}

// stdinSecretFailure reports a secret that was requested from stdin but could
// not be read. A terminal, empty or closed stdin is SECRET_REQUIRED (the caller
// asked for stdin but supplied nothing), as is an open stdin that never
// delivers a line before the read deadline; any other read error is
// CONFIG_ERROR.
// The message never contains data read from stdin.
func stdinSecretFailure(humanName, authenticatorName string, err error) error {
	flag := credentials.StdinSecretFlag(authenticatorName)
	reason := loginReasonConfigError
	if errors.Is(err, credentials.ErrStdinIsTerminal) || errors.Is(err, credentials.ErrStdinSecretEmpty) ||
		errors.Is(err, credentials.ErrStdinSecretTimeout) {
		reason = loginReasonSecretRequired
	}
	return loginFailure(
		fmt.Sprintf("Failed to read the %s secret from stdin (--%s): %v", humanName, flag, err),
		reason, authenticatorName, nil,
		agentmode.WithDetail("source", "secret_stdin"),
		agentmode.WithDetail("flag", flag))
}

// credSource pairs a candidate credential value with its source.
type credSource struct {
	value string
	kind  credSourceKind
}

// firstNonEmptyWithSource returns the first non-empty value among the given
// sources, together with the source it came from.
func firstNonEmptyWithSource(sources ...credSource) (string, credSourceKind) {
	for _, s := range sources {
		if s.value != "" {
			return s.value, s.kind
		}
	}
	return "", credSourceNone
}

// firstNonEmpty returns the first non-empty string among the given values.
func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// annotateSecretPrompt appends a note to the secret prompt indicating that a
// value was pre-loaded from an environment variable or the credentials file, so
// the user can press Enter to use it or type a new value to override it. The
// secret value itself is never included.
func annotateSecretPrompt(prompt string, source credSourceKind, authName string, credentialsFile *credentials.IdsecRCFile) string {
	switch source {
	case credSourceEnv:
		return fmt.Sprintf("%s (loaded from %s; press Enter to use)", prompt, credentials.EnvSecretSourceVar(authName))
	case credSourceFile:
		return fmt.Sprintf("%s (loaded from %s; press Enter to use)", prompt, credentialsFile.Path())
	default:
		return prompt
	}
}

// loadProfileWithConfigureFlow loads a profile by name, automatically triggering configure flow if no profile exists.
//
// loadProfileWithConfigureFlow attempts to load the specified profile and, if no valid profile
// is found, automatically starts the configuration flow to help users set up a profile.
// This provides a seamless user experience for login commands by eliminating the need to
// manually run configure commands when profiles are missing.
//
// Parameters:
//   - profileName: The name of the profile to load (will be processed through DeduceProfileName)
//   - cmd: The cobra command context for configuration
//
// Returns the loaded profile and any error that occurred during loading or configuration.
//
// Example usage:
//
//	profile, err := a.loadProfileWithConfigureFlow("production", cmd)
//	if err != nil {
//	    return fmt.Errorf("failed to load or configure profile: %v", err)
//	}
func (a *IdsecLoginAction) loadProfileWithConfigureFlow(profileName string, cmd *cobra.Command) (*models.IdsecProfile, error) {
	profile, err := (*a.profilesLoader).LoadProfile(profiles.DeduceProfileName(profileName))
	if err != nil || profile == nil {
		// Only start configure flow in interactive mode
		if config.IsInteractive() {
			args.PrintWarning("No profile found. Starting configuration flow...")

			// Run configure and use the returned profile directly
			configureAction := NewIdsecConfigureAction(a.profilesLoader)
			profile, err = configureAction.runConfigureAction(cmd, []string{})
			if err != nil || profile == nil {
				return nil, fmt.Errorf("failed to load profile after configuration")
			}
		} else {
			// In non-interactive mode, just return an error
			if err != nil {
				return nil, &profileUnreadableError{err: err}
			}
			return nil, errors.New(noProfileNonInteractiveMessage)
		}
	}
	return profile, nil
}
