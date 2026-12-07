package actions

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/mitchellh/mapstructure"
	"github.com/octago/sflags"
	"github.com/octago/sflags/gen/gpflag"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/cyberark/idsec-cli-golang/pkg/agentmode"
	"github.com/cyberark/idsec-cli-golang/pkg/common/args"
	"github.com/cyberark/idsec-sdk-golang/pkg/config"

	"github.com/cyberark/idsec-sdk-golang/pkg/auth"
	"github.com/cyberark/idsec-sdk-golang/pkg/models"
	authmodels "github.com/cyberark/idsec-sdk-golang/pkg/models/auth"
	"github.com/cyberark/idsec-sdk-golang/pkg/profiles"
)

const (
	flagAccessedNotDefinedErr = "flag accessed but not defined"
)

// IdsecConfigureAction is a struct that implements the IdsecAction interface for configuring the CLI profiles.
//
// IdsecConfigureAction provides functionality for managing CLI configuration profiles,
// including both interactive and silent configuration modes. It handles profile
// creation, modification, and persistence, as well as configuring authentication
// profiles for different authenticators supported by the Idsec SDK.
//
// The action supports dynamic flag generation based on available authenticators
// and their supported authentication methods, allowing for flexible configuration
// of different authentication backends.
type IdsecConfigureAction struct {
	// IdsecBaseAction provides common action functionality
	*IdsecBaseAction
	// profilesLoader handles loading and saving of profile configurations
	profilesLoader *profiles.ProfileLoader
}

// NewIdsecConfigureAction creates a new instance of IdsecConfigureAction.
//
// NewIdsecConfigureAction initializes a new IdsecConfigureAction with the provided
// profile loader and an embedded IdsecBaseAction for common CLI functionality.
// The profile loader is used for loading existing profiles and saving new
// or modified profile configurations.
//
// Parameters:
//   - profilesLoader: A pointer to a ProfileLoader for handling profile operations
//
// Returns a new IdsecConfigureAction instance ready for defining configure commands.
//
// Example:
//
//	loader := profiles.NewProfileLoader()
//	configAction := NewIdsecConfigureAction(loader)
//	configAction.DefineAction(rootCmd)
func NewIdsecConfigureAction(profilesLoader *profiles.ProfileLoader) *IdsecConfigureAction {
	return &IdsecConfigureAction{
		IdsecBaseAction: NewIdsecBaseAction(),
		profilesLoader:  profilesLoader,
	}
}

// defaultFlagValue retrieves the default value for a given flag from struct tags.
func (a *IdsecConfigureAction) defaultFlagValue(schema interface{}, flag *sflags.Flag, authName string) string {
	structType := reflect.TypeOf(schema)
	if structType.Kind() == reflect.Pointer {
		structType = structType.Elem()
	}
	fieldName := ""
	for i := 0; i < structType.NumField(); i++ {
		field := structType.Field(i)
		tag := field.Tag.Get("flag")
		expectedFlagName := tag
		if expectedFlagName == "" {
			expectedFlagName = strings.ReplaceAll(field.Name, "_", "-")
			expectedFlagName = strings.ToLower(expectedFlagName)
			if strings.HasPrefix(flag.Name, authName+"-") {
				expectedFlagName = authName + "-" + expectedFlagName
			}
		} else if strings.HasPrefix(flag.Name, authName+"-") {
			expectedFlagName = authName + "-" + expectedFlagName
		}
		if flag.Name == expectedFlagName {
			fieldName = field.Name
			break
		}
	}
	if fieldName != "" {
		field, _ := structType.FieldByName(fieldName)
		defaultVal := field.Tag.Get("default")
		if defaultVal != "" {
			return defaultVal
		}
	}
	return ""
}

// hasAuthenticatorKey checks if a given key is in the ignored keys for an authenticator.
func (a *IdsecConfigureAction) hasAuthenticatorKey(authName string, key string, items map[string][]string) bool {
	if ignoredKeys, ok := items[authName]; ok {
		for _, ignoredKey := range ignoredKeys {
			if key == fmt.Sprintf("%s-%s", authName, ignoredKey) {
				return true
			}
		}
	}
	return false
}

// DefineAction defines the CLI configure action and adds configuration management commands.
//
// DefineAction creates a "configure" command that allows users to set up and modify
// CLI profiles for the Idsec SDK. The command supports both interactive and silent
// modes of operation, dynamically generates flags based on available authenticators,
// and handles complex profile configuration scenarios.
//
// The function performs the following setup:
//  1. Creates a "configure" command with appropriate usage and help text
//  2. Sets up common action configuration through embedded IdsecBaseAction
//  3. Dynamically generates flags for IdsecProfile struct fields
//  4. Iterates through supported authenticators and adds their specific flags
//  5. Generates flags for authentication methods and their settings
//  6. Handles flag conflicts by filtering duplicate flags
//
// Parameters:
//   - cmd: The parent cobra command to which the configure command will be added
//
// The configure command supports extensive flag generation including:
//   - Profile-level settings (from models.IdsecProfile)
//   - Authenticator enablement flags (work-with-<authenticator>)
//   - Authentication method selection flags
//   - Authenticator-specific configuration flags
//   - Authentication method-specific settings flags
//
// Example:
//
//	configAction := NewIdsecConfigureAction(loader)
//	configAction.DefineAction(rootCmd)
//	// This adds: myapp configure [flags]
func (a *IdsecConfigureAction) DefineAction(cmd *cobra.Command) {
	confCmd := &cobra.Command{
		Use:   "configure",
		Short: "Configure the CLI",
		RunE:  a.runConfigureCommand,
	}
	confCmd.PersistentPreRun = func(cmd *cobra.Command, args []string) {
		a.CommonActionsExecution(cmd, args, true)
	}
	a.CommonActionsConfiguration(confCmd)

	confCmd.Flags().Bool("dry-run", false, "Validate and print the profile that would be saved, without writing it")
	confCmd.Flags().String("query", "", "jq expression to apply to the profile JSON output")
	registerQueryVarFlags(confCmd.Flags())

	// Add the profile settings to the arguments
	err := gpflag.ParseTo(&models.IdsecProfile{}, confCmd.Flags())
	if err != nil {
		a.logger.Error("Error parsing flags to IdsecProfile %v", err)
		panic(err)
	}

	// Add the supported authenticator settings and whether to work with them or not
	for _, authenticator := range auth.SupportedAuthenticatorsList {
		confCmd.Flags().Bool(
			"work-with-"+strings.ReplaceAll(authenticator.AuthenticatorName(), "_", "-"),
			false,
			"Whether to work with "+authenticator.AuthenticatorHumanReadableName()+" services",
		)
		if len(authenticator.SupportedAuthMethods()) > 1 {
			confCmd.Flags().String(
				strings.ReplaceAll(authenticator.AuthenticatorName(), "_", "-")+"-auth-method",
				string(authmodels.Default),
				"Authentication method for "+authenticator.AuthenticatorHumanReadableName(),
			)
		}
		// Add the rest of the idsec auth profile params
		err = gpflag.ParseTo(&authmodels.IdsecAuthProfile{}, confCmd.Flags(), sflags.Prefix(strings.ReplaceAll(authenticator.AuthenticatorName(), "_", "-")+"-"))
		if err != nil {
			a.logger.Error("Error parsing flags to IdsecAuthProfile %v", err)
			panic(err)
		}

		// Add the supported authentication methods settings of the authenticators
		for _, authMethod := range authenticator.SupportedAuthMethods() {
			authSettings := authmodels.IdsecAuthMethodSettingsMap[authMethod]
			flags, err := sflags.ParseStruct(authSettings, sflags.Prefix(strings.ReplaceAll(authenticator.AuthenticatorName(), "_", "-")+"-"))
			if err != nil {
				a.logger.Error("Error parsing flags to IdsecAuthMethod settings %v", err)
				panic(err)
			}
			existingFlags := make([]string, 0)
			for _, flag := range flags {
				confCmd.Flags().VisitAll(func(f *pflag.Flag) {
					if f.Name == flag.Name {
						existingFlags = append(existingFlags, flag.Name)
					}
				})
			}
			filteredFlags := make([]*sflags.Flag, 0)
			for _, flag := range flags {
				if a.hasAuthenticatorKey(authenticator.AuthenticatorName(), flag.Name, configurationAuthenticatorIgnoredDefinitionKeys) {
					continue
				}
				defaultValue := a.defaultFlagValue(authSettings, flag, authenticator.AuthenticatorName())
				if defaultValue != "" {
					flag.DefValue = defaultValue
					if flag.Value != nil {
						_ = flag.Value.Set(defaultValue)
					}
				}
				if !slices.Contains(existingFlags, flag.Name) {
					filteredFlags = append(filteredFlags, flag)
				}
			}
			gpflag.GenerateTo(filteredFlags, confCmd.Flags())
		}
	}
	cmd.AddCommand(confCmd)
}

// runInteractiveConfigureAction handles interactive profile configuration through prompts.
//
// runInteractiveConfigureAction provides an interactive mode for configuring CLI profiles
// where users are prompted for each configuration value. It loads existing profiles,
// presents current values as defaults, and guides users through the configuration
// process for both profile settings and authenticator configurations.
//
// The function performs the following operations:
//  1. Prompts for profile name with intelligent default deduction
//  2. Loads existing profile or creates new one if not found
//  3. Prompts for each profile field with existing values as defaults
//  4. Presents checkbox selection for which authenticators to configure
//  5. For each selected authenticator, prompts for authentication method and settings
//  6. Handles authentication method-specific configuration dynamically
//
// Parameters:
//   - cmd: The cobra command containing flag definitions and values
//   - configureArgs: Command line arguments (not currently used)
//
// Returns the configured IdsecProfile and any error encountered during configuration.
//
// The function uses the args package for interactive prompting and supports
// complex scenarios like multiple authenticators and different authentication methods.
func (a *IdsecConfigureAction) runInteractiveConfigureAction(cmd *cobra.Command, configureArgs []string) (*models.IdsecProfile, error) {
	profileName, err := args.GetArg(
		cmd,
		"profile-name",
		"Profile Name",
		profiles.DeduceProfileName(""),
		false,
		true,
		false,
	)
	if err != nil {
		return nil, err
	}
	profile, err := (*a.profilesLoader).LoadProfile(profileName)
	if err != nil || profile == nil {
		profile = &models.IdsecProfile{
			ProfileName:  profileName,
			AuthProfiles: make(map[string]*authmodels.IdsecAuthProfile),
		}
	}
	flags, err := sflags.ParseStruct(profile)
	if err != nil {
		return nil, err
	}
	answers := map[string]interface{}{}
	err = mapstructure.Decode(profile, &answers)
	if err != nil {
		return nil, err
	}
	for _, flag := range flags {
		if flag.Name == "profile-name" {
			continue
		}
		val, err := cmd.Flags().GetString(flag.Name)
		if err != nil && !strings.Contains(err.Error(), flagAccessedNotDefinedErr) {
			return nil, err
		}
		if val == "" {
			existingVal, ok := answers[strings.ReplaceAll(flag.Name, "-", "_")]
			if ok {
				val = existingVal.(string)
			}
		}
		val, err = args.GetArg(
			cmd,
			flag.Name,
			flag.Usage,
			val,
			false,
			true,
			true,
		)
		if err != nil {
			return nil, err
		}
		answers[strings.ReplaceAll(flag.Name, "-", "_")] = val
	}
	err = mapstructure.Decode(answers, &profile)
	if err != nil {
		return nil, err
	}

	var workWithAuthenticators []string
	if len(auth.SupportedAuthenticatorsList) == 1 {
		workWithAuthenticators = []string{auth.SupportedAuthenticatorsList[0].AuthenticatorHumanReadableName()}
	} else {
		// Use radio/switch selection instead of checkbox to enforce single selection
		selectedAuthName, err := args.GetSwitchArg(
			cmd,
			"authenticator",
			"Which authenticator would you like to configure (select one)",
			func() []string {
				names := make([]string, len(auth.SupportedAuthenticatorsList))
				for i, a := range auth.SupportedAuthenticatorsList {
					names[i] = a.AuthenticatorHumanReadableName()
				}
				return names
			}(),
			func() string {
				// Default to existing authenticator if profile has one
				for _, a := range auth.SupportedAuthenticatorsList {
					if _, exists := profile.AuthProfiles[a.AuthenticatorName()]; exists {
						return a.AuthenticatorHumanReadableName()
					}
				}
				// Default to first authenticator if none exists
				if len(auth.SupportedAuthenticatorsList) > 0 {
					return auth.SupportedAuthenticatorsList[0].AuthenticatorHumanReadableName()
				}
				return ""
			}(),
			true,
		)
		if err != nil {
			return nil, err
		}
		// Find the selected authenticator
		for _, a := range auth.SupportedAuthenticatorsList {
			if a.AuthenticatorHumanReadableName() == selectedAuthName {
				workWithAuthenticators = []string{selectedAuthName}
				break
			}
		}
		if len(workWithAuthenticators) == 0 {
			return nil, fmt.Errorf("selected authenticator not found: %s", selectedAuthName)
		}
	}
	for _, authenticator := range auth.SupportedAuthenticatorsList {
		authProfile, ok := profile.AuthProfiles[authenticator.AuthenticatorName()]
		if !ok || authProfile == nil {
			authProfile = &authmodels.IdsecAuthProfile{}
		}

		if slices.Contains(workWithAuthenticators, authenticator.AuthenticatorHumanReadableName()) {
			args.PrintSuccessBright(fmt.Sprintf("\n◉ Configuring %s", authenticator.AuthenticatorHumanReadableName()))

			var authMethod authmodels.IdsecAuthMethod
			if len(authenticator.SupportedAuthMethods()) > 1 {
				authMethodStr, err := args.GetSwitchArg(
					cmd,
					fmt.Sprintf("%s_auth_method", strings.ReplaceAll(authenticator.AuthenticatorName(), "-", "_")),
					"Authentication Method",
					func() []string {
						methods := make([]string, len(authenticator.SupportedAuthMethods()))
						for i, m := range authenticator.SupportedAuthMethods() {
							methods[i] = authmodels.IdsecAuthMethodsDescriptionMap[m]
						}
						return methods
					}(),
					func() string {
						if _, exists := profile.AuthProfiles[authenticator.AuthenticatorName()]; exists {
							return authmodels.IdsecAuthMethodsDescriptionMap[authProfile.AuthMethod]
						}
						authMethod, _ := authenticator.DefaultAuthMethod()
						return authmodels.IdsecAuthMethodsDescriptionMap[authMethod]
					}(),
					true,
				)
				if err != nil {
					return nil, err
				}
				for key, val := range authmodels.IdsecAuthMethodsDescriptionMap {
					if val == authMethodStr {
						authMethod = key
						break
					}
				}
				if authMethod == authmodels.Default {
					authMethod, _ = authenticator.DefaultAuthMethod()
				}
			} else {
				authMethod, _ = authenticator.DefaultAuthMethod()
			}
			authPrefix := strings.ReplaceAll(authenticator.AuthenticatorName(), "_", "-") + "-"
			authProfileFlags, err := sflags.ParseStruct(authProfile, sflags.Prefix(authPrefix))
			if err != nil {
				return nil, err
			}
			authProfileAnswers := map[string]interface{}{}
			err = mapstructure.Decode(authProfile, &authProfileAnswers)
			if err != nil {
				return nil, err
			}
			for _, flag := range authProfileFlags {
				val, err := cmd.Flags().GetString(flag.Name)
				if err != nil && !strings.Contains(err.Error(), flagAccessedNotDefinedErr) {
					return nil, err
				}
				if val == "" {
					existingVal, ok := authProfileAnswers[strings.ReplaceAll(strings.TrimPrefix(flag.Name, authPrefix), "-", "_")]
					if ok {
						val = existingVal.(string)
					}
				}
				val, err = args.GetArg(
					cmd,
					flag.Name,
					flag.Usage,
					val,
					false,
					true,
					false,
				)
				if err != nil {
					return nil, err
				}
				authProfileAnswers[strings.ReplaceAll(strings.TrimPrefix(flag.Name, authPrefix), "-", "_")] = val
			}
			err = mapstructure.Decode(authProfileAnswers, &authProfile)
			if err != nil {
				return nil, err
			}
			var methodSettings interface{}
			if authMethod != authProfile.AuthMethod {
				methodSettings = authmodels.IdsecAuthMethodSettingsMap[authMethod]
			} else {
				methodSettings = authmodels.IdsecAuthMethodSettingsMap[authMethod]
				err = mapstructure.Decode(authProfile.AuthMethodSettings, methodSettings)
				if err != nil {
					return nil, err
				}
			}
			if authMethodDefaults, ok := configurationDefaultInteractiveValues[authenticator.AuthenticatorName()]; ok {
				for key, val := range authMethodDefaults {
					value := reflect.ValueOf(methodSettings).Elem().FieldByNameFunc(func(fieldName string) bool {
						field, _ := reflect.TypeOf(methodSettings).Elem().FieldByName(fieldName)
						tag := field.Tag.Get("flag")
						expectedFlagName := tag
						if expectedFlagName == "" {
							expectedFlagName = strings.ReplaceAll(field.Name, "_", "-")
							expectedFlagName = strings.ToLower(expectedFlagName)
							expectedFlagName = authenticator.AuthenticatorName() + "-" + expectedFlagName
						} else if strings.HasPrefix(expectedFlagName, authenticator.AuthenticatorName()+"-") {
							expectedFlagName = authenticator.AuthenticatorName() + "-" + expectedFlagName
						}
						return expectedFlagName == key
					})
					if !value.IsValid() {
						continue
					}
					value.Set(reflect.ValueOf(val))
				}
			}
			methodSettingsFlags, err := sflags.ParseStruct(methodSettings, sflags.Prefix(strings.ReplaceAll(authenticator.AuthenticatorName(), "_", "-")+"-"))
			if err != nil {
				return nil, err
			}
			methodSettingsAnswers := map[string]interface{}{}
			err = mapstructure.Decode(methodSettings, &methodSettingsAnswers)
			if err != nil {
				return nil, err
			}
			for _, flag := range methodSettingsFlags {
				if a.hasAuthenticatorKey(authenticator.AuthenticatorName(), flag.Name, configurationAuthenticatorIgnoredInteractiveKeys) {
					continue
				}
				if flag.Value.Type() == "bool" {
					_, err := cmd.Flags().GetBool(flag.Name)
					if err != nil {
						return nil, err
					}
					val, err := args.GetBoolArg(
						cmd,
						flag.Name,
						flag.Usage,
						nil,
						true,
					)
					if err != nil {
						return nil, err
					}
					methodSettingsAnswers[strings.ReplaceAll(strings.TrimPrefix(flag.Name, authPrefix), "-", "_")] = val
				} else {
					val, err := cmd.Flags().GetString(flag.Name)
					if err != nil && !strings.Contains(err.Error(), flagAccessedNotDefinedErr) {
						return nil, err
					}
					if val == "" {
						existingVal, ok := methodSettingsAnswers[strings.ReplaceAll(strings.TrimPrefix(flag.Name, authPrefix), "-", "_")]
						if ok {
							val = existingVal.(string)
						}
					}
					defaultValue := a.defaultFlagValue(methodSettings, flag, authenticator.AuthenticatorName())
					if val == "" && defaultValue != "" {
						val = defaultValue
					}
					emptyValAllowed := a.hasAuthenticatorKey(authenticator.AuthenticatorName(), flag.Name, configurationAllowedEmptyValues)
					val, err = args.GetArg(
						cmd,
						flag.Name,
						flag.Usage,
						val,
						false,
						true,
						emptyValAllowed,
					)
					if err != nil {
						return nil, err
					}
					methodSettingsAnswers[strings.ReplaceAll(strings.TrimPrefix(flag.Name, authPrefix), "-", "_")] = val
				}
			}
			err = mapstructure.Decode(methodSettingsAnswers, methodSettings)
			if err != nil {
				return nil, err
			}

			authProfile.AuthMethod = authMethod
			authProfile.AuthMethodSettings = methodSettings
			profile.AuthProfiles[authenticator.AuthenticatorName()] = authProfile
		} else {
			delete(profile.AuthProfiles, authenticator.AuthenticatorName())
		}
	}
	return profile, nil
}

// runSilentConfigureAction handles non-interactive profile configuration using command flags.
//
// runSilentConfigureAction processes configuration in silent mode where all configuration
// values are provided through command line flags rather than interactive prompts. It
// loads existing profiles, merges flag values, and validates the configuration for
// completeness and correctness.
//
// The function performs the following operations:
//  1. Extracts profile name from flags or deduces default
//  2. Loads existing profile or creates new one if not found
//  3. Processes all changed flags and merges them into the profile
//  4. Iterates through authenticators based on work-with-* flags
//  5. Validates required fields (like username for credential-based auth methods)
//  6. Processes authenticator-specific flags and settings
//  7. Removes authenticator profiles that are no longer configured
//
// Parameters:
//   - cmd: The cobra command containing parsed flags and values
//   - args: Command line arguments (not currently used)
//
// Returns the configured IdsecProfile and any error encountered during configuration.
//
// The function requires all necessary configuration to be provided via flags and
// will return errors for missing required fields or invalid configurations.
func (a *IdsecConfigureAction) runSilentConfigureAction(cmd *cobra.Command, _ []string) (*models.IdsecProfile, error) {
	// Load the profile based on the CLI params and merge the rest of the params
	profileName, err := cmd.Flags().GetString("profile-name")
	if err != nil {
		return nil, err
	}
	if profileName == "" {
		profileName = profiles.DeduceProfileName("")
	}
	profile, err := (*a.profilesLoader).LoadProfile(profileName)
	if err != nil || profile == nil {
		profile = &models.IdsecProfile{
			ProfileName:  profileName,
			AuthProfiles: make(map[string]*authmodels.IdsecAuthProfile),
		}
	}
	flags := map[string]interface{}{}
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		if f.Changed {
			flags[strings.ReplaceAll(f.Name, "-", "_")] = f.Value.String()
		}
	})
	err = mapstructure.Decode(flags, &profile)
	if err != nil {
		return nil, err
	}

	// Load the authenticators
	for _, authenticator := range auth.SupportedAuthenticatorsList {
		authProfile, ok := profile.AuthProfiles[authenticator.AuthenticatorName()]
		if !ok || authProfile == nil {
			authProfile = &authmodels.IdsecAuthProfile{}
		}
		workWithAuth, err := cmd.Flags().GetBool(fmt.Sprintf("work-with-%s", authenticator.AuthenticatorName()))
		if err != nil {
			continue
		}
		if workWithAuth {
			var authMethod authmodels.IdsecAuthMethod
			if len(authenticator.SupportedAuthMethods()) > 1 {
				authMethodStr, err := cmd.Flags().GetString(fmt.Sprintf("%s-auth-method", authenticator.AuthenticatorName()))
				if err != nil && !strings.Contains(err.Error(), flagAccessedNotDefinedErr) {
					return nil, err
				}
				if authMethodStr == "" {
					authMethod, _ = authenticator.DefaultAuthMethod()
					authMethodStr = string(authMethod)
				}
				authMethod = authmodels.IdsecAuthMethod(authMethodStr)
				if authMethod == authmodels.Default {
					authMethod, _ = authenticator.DefaultAuthMethod()
				} else if !slices.Contains(authenticator.SupportedAuthMethods(), authMethod) {
					return nil, fmt.Errorf("auth method %s is not supported by %s", authMethod, authenticator.AuthenticatorHumanReadableName())
				}
			} else {
				authMethod, _ = authenticator.DefaultAuthMethod()
			}
			authSpecificFlags := map[string]interface{}{}
			authPrefix := strings.ReplaceAll(authenticator.AuthenticatorName(), "_", "-") + "-"
			cmd.Flags().VisitAll(func(f *pflag.Flag) {
				if f.Changed && strings.HasPrefix(f.Name, authPrefix) {
					authSpecificFlags[strings.ReplaceAll(strings.TrimPrefix(f.Name, authPrefix), "-", "_")] = f.Value.String()
				}
			})
			err = mapstructure.Decode(authSpecificFlags, &authProfile)
			if err != nil {
				return nil, err
			}
			if slices.Contains(authmodels.IdsecAuthMethodsRequireCredentials, authMethod) && authProfile.Username == "" {
				// Name the flag so configureFailure reports MISSING_REQUIRED_INPUT
				// with details.missing_flags instead of a generic CONFIG_ERROR.
				return nil, fmt.Errorf("missing username for authenticator [%s]: %w",
					authenticator.AuthenticatorHumanReadableName(), args.NewMissingRequiredInputError(authPrefix+"username"))
			}

			var methodSettings interface{}
			if authMethod != authProfile.AuthMethod {
				methodSettings = authmodels.IdsecAuthMethodSettingsMap[authMethod]
			} else {
				methodSettings = authmodels.IdsecAuthMethodSettingsMap[authMethod]
				err = mapstructure.Decode(authProfile.AuthMethodSettings, methodSettings)
				if err != nil {
					return nil, err
				}
			}
			err = mapstructure.Decode(authSpecificFlags, methodSettings)
			if err != nil {
				return nil, err
			}

			authProfile.AuthMethod = authMethod
			authProfile.AuthMethodSettings = methodSettings
			profile.AuthProfiles[authenticator.AuthenticatorName()] = authProfile
		} else {
			delete(profile.AuthProfiles, authenticator.AuthenticatorName())
		}
	}
	return profile, nil
}

// runConfigureAction is the main entry point for the configure command execution.
//
// runConfigureAction determines whether to run in interactive or silent mode based
// on the current CLI environment settings, executes the appropriate configuration
// method, saves the resulting profile, and displays the configuration results to
// the user. It returns the saved profile so callers (e.g. the inline login flow)
// can use it directly without re-loading by name.
//
// The function performs the following operations:
//  1. Checks if the CLI is running in interactive mode
//  2. Calls either runInteractiveConfigureAction or runSilentConfigureAction
//  3. Saves the configured profile using the profile loader
//  4. Marshals the profile to JSON for display
//  5. Prints success messages and profile location information
//
// Parameters:
//   - cmd: The cobra command containing configuration and flags
//   - configureArgs: Command line arguments passed to the configure command
//
// The function handles errors by logging them and panicking for critical failures
// like configuration errors, following the CLI pattern of failing fast for
// configuration issues that prevent proper operation.
//
// Example output:
//
//	{
//	  "profile_name": "default",
//	  "auth_profiles": {...}
//	}
//	Profile has been saved to /home/user/.idsec/profiles
//
// buildConfiguredProfile assembles a profile from flags and/or prompts according
// to the current interactive/silent mode, without validating or saving it. It is
// shared by the normal save path and the --dry-run preview path.
func (a *IdsecConfigureAction) buildConfiguredProfile(cmd *cobra.Command, configureArgs []string) (*models.IdsecProfile, error) {
	if config.IsInteractive() {
		return a.runInteractiveConfigureAction(cmd, configureArgs)
	}
	return a.runSilentConfigureAction(cmd, configureArgs)
}

// runConfigureCommand is the cobra entry point for `configure`.
//
// Two modifiers sit on top of the plain save-and-print behavior:
//
//   - --dry-run builds and validates the profile and prints what would be
//     saved, without writing anything.
//   - --query replaces the JSON profile dump with the result of applying a jq
//     expression to the profile.
//
// They compose, so --dry-run --query previews a single field of the profile
// that would be saved. Either one exits non-zero on a build or validation
// failure. With neither flag it delegates to runConfigureAction, preserving the
// existing save-and-print behavior.
func (a *IdsecConfigureAction) runConfigureCommand(cmd *cobra.Command, configureArgs []string) error {
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	query, _ := cmd.Flags().GetString("query")
	if !dryRun && query == "" {
		_, err := a.runConfigureAction(cmd, configureArgs)
		return err
	}

	rawOutput, _ := cmd.Flags().GetBool("raw")
	queryVars, err := queryVarsFromFlags(cmd.Flags())
	if err != nil {
		return reportFailure(classifiedOr(err, agentmode.CodeInvalidInput), err.Error(), err)
	}

	// Failures are prefixed under --dry-run so it is obvious nothing was written.
	failPrefix := ""
	if dryRun {
		failPrefix = "Dry run: "
	}

	profile, err := a.buildConfiguredProfile(cmd, configureArgs)
	if err != nil {
		return configureFailure(configureStageBuild, fmt.Sprintf("%sfailed to build profile: %v", failPrefix, err), err)
	}
	if err := profile.Validate(); err != nil {
		return configureFailure(configureStageValidate, fmt.Sprintf("%sprofile is invalid: %v", failPrefix, err), err)
	}
	if !dryRun {
		if err := (*a.profilesLoader).SaveProfile(profile); err != nil {
			return configureFailure(configureStageSave, fmt.Sprintf("Failed to save profile: %v", err), err)
		}
		if !agentmode.IsEnabled() {
			args.PrintSuccessBright(fmt.Sprintf("Profile has been saved to %s", profiles.GetProfilesFolder()))
		}
	}

	if agentmode.IsEnabled() {
		// One envelope, written last. The profile holds no secrets (username,
		// auth method and non-secret method settings only), so it is emitted as is.
		if dryRun {
			return writeAgentDryRun(profile, query, queryVars, agentmode.WithSuccessMessage(
				fmt.Sprintf("Dry run: profile is valid and would be saved to %s (not saved)", profiles.GetProfilesFolder())))
		}
		savedMsg := agentmode.WithSuccessMessage(fmt.Sprintf("Profile has been saved to %s", profiles.GetProfilesFolder()))
		return writeAgentQuery(profile, query, queryVars, savedMsg)
	}

	if query != "" {
		if err := applyGojqQuery(profile, query, rawOutput, queryVars...); err != nil {
			return err
		}
	} else {
		data, err := json.MarshalIndent(profile, "", "  ")
		if err != nil {
			return reportFailure(agentmode.CodeActionFailed, fmt.Sprintf("%sfailed to serialize profile: %v", failPrefix, err), err)
		}
		args.PrintNormal(string(data))
	}

	if dryRun {
		args.PrintNormalBright(fmt.Sprintf("Dry run: profile is valid and would be saved to %s (not saved)", profiles.GetProfilesFolder()))
	}
	return nil
}

// runConfigureAction saves and prints the configured profile. In human mode a
// build or validation error panics and a save or serialize error returns
// (nil, nil), so the command exits 0; in agent mode each is reported and
// returned as an error.
func (a *IdsecConfigureAction) runConfigureAction(cmd *cobra.Command, configureArgs []string) (*models.IdsecProfile, error) {
	profile, err := a.buildConfiguredProfile(cmd, configureArgs)
	if err != nil {
		a.logger.Error("Error configuring idsec profile %v", err)
		if agentmode.IsEnabled() {
			return nil, configureFailure(configureStageBuild, fmt.Sprintf("failed to build profile: %v", err), err)
		}
		panic(err)
	}
	if err := profile.Validate(); err != nil {
		a.logger.Error("Profile validation failed: %v", err)
		if agentmode.IsEnabled() {
			return nil, configureFailure(configureStageValidate, fmt.Sprintf("profile is invalid: %v", err), err)
		}
		panic(err)
	}
	err = (*a.profilesLoader).SaveProfile(profile)
	if err != nil {
		a.logger.Error("Error saving idsec profile %v", err)
		if agentmode.IsEnabled() {
			return nil, configureFailure(configureStageSave, fmt.Sprintf("Failed to save profile: %v", err), err)
		}
		return nil, nil
	}
	if agentmode.IsEnabled() {
		// The envelope is written last; a serialize failure is returned as an
		// error (nothing written), never after a success envelope.
		if err := writeAgentSuccess(profile, agentmode.WithSuccessMessage(
			fmt.Sprintf("Profile has been saved to %s", profiles.GetProfilesFolder()))); err != nil {
			a.logger.Error("Error serializing idsec profile %v", err)
			return nil, err
		}
		return profile, nil
	}
	data, err := json.MarshalIndent(profile, "", "  ")
	if err != nil {
		a.logger.Error("Error serializing idsec profile %v", err)
		if agentmode.IsEnabled() {
			return nil, reportFailure(agentmode.CodeActionFailed, fmt.Sprintf("failed to serialize profile: %v", err), err)
		}
		return nil, nil
	}
	args.PrintSuccess(string(data))
	args.PrintSuccessBright(fmt.Sprintf("Profile has been saved to %s", profiles.GetProfilesFolder()))
	return profile, nil
}

// Configure failure stages, reported in details.stage.
const (
	configureStageBuild    = "build"
	configureStageValidate = "validate"
	configureStageSave     = "save"
)

// configureFailure reports a configure failure at stage: a build error from a
// missing required flag is MISSING_REQUIRED_INPUT, anything else CONFIG_ERROR.
func configureFailure(stage, msg string, err error) error {
	var missing *args.MissingRequiredInputError
	if stage == configureStageBuild && errors.As(err, &missing) {
		return reportFailure(agentmode.CodeMissingRequiredInput, msg, err, missingFlagOptions(missing.Flag)...)
	}
	return reportFailure(agentmode.CodeConfigError, msg, err,
		agentmode.WithDetail("source", "configure"), agentmode.WithDetail("stage", stage))
}
