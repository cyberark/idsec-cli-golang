---
title: Agent mode
description: How the Idsec CLI behaves when driven by AI coding agents and scripts, and how agent mode is enabled.
---

# Agent mode

Agent mode makes `idsec` safe to drive from AI coding agents and scripts. In agent mode the CLI never prompts, never uses color, and writes exactly one JSON envelope to stdout per invocation. Failures are reported in the same envelope with a stable error code.

To discover which services, actions and flags exist, use [`idsec schema`](../commands/schema.md). It prints the same surface as JSON and does not need a profile.

## Activation

Agent mode is turned on or off by flags, environment variables, the configuration file, or auto-detection of a known AI coding agent.

### Flags

- `--agent` turns agent mode on for the command.
- `--no-agent` turns agent mode off, even when an agent is detected.
- `--agent` and `--no-agent` are mutually exclusive. Passing both is a usage error and is printed as plain text on stderr (no envelope).

Both flags are accepted on every command, including `version`.

!!! note "Flag position"

    Put the flag after the command, as in `idsec version --agent` or `idsec profiles list --agent`. Placing it before the command (`idsec --agent version`) does not enable agent mode: the root command falls through to `exec`, so the output is exec's help text.

### Environment variables

- `IDSEC_AGENT_MODE` sets agent mode explicitly. It accepts `1`, `true`, `yes`, `on` to turn agent mode on, and `0`, `false`, `no`, `off` to turn it off. Values are case-insensitive. Any other value is ignored.
- `IDSEC_FORCE_AGENT_MODE` forces agent mode on. It accepts only the truthy values (`1`, `true`, `yes`, `on`). It never forces agent mode off: a falsy value is treated as not set.

Both variables can also be set in `~/.idsec/config.yaml`. The configuration file is loaded before agent mode is resolved, so a key there takes effect like an environment variable. See [Configuration file](config_file.md).

```yaml
# ~/.idsec/config.yaml
IDSEC_AGENT_MODE: 1
```

### Auto-detection

When no flag or variable decides the mode, the CLI looks for variables set by known AI coding agents. A variable counts if it is set to a non-empty value, so `CURSOR_AGENT=0` still enables agent mode. The first match wins, in the order below.

| # | Variable | Slug |
|---|----------|------|
| 1 | `CLAUDECODE` | `claude-code` |
| 2 | `CLAUDE_CODE` | `claude-code` |
| 3 | `CURSOR_AGENT` | `cursor` |
| 4 | `CODEX` | `codex` |
| 5 | `OPENAI_CODEX` | `codex` |
| 6 | `AIDER` | `aider` |
| 7 | `CLINE` | `cline` |
| 8 | `WINDSURF_AGENT` | `windsurf` |
| 9 | `GITHUB_COPILOT` | `copilot` |
| 10 | `AMAZON_Q` | `amazon-q` |
| 11 | `AWS_Q_DEVELOPER` | `amazon-q` |
| 12 | `GEMINI_CODE_ASSIST` | `gemini` |
| 13 | `SRC_CODY` | `cody` |
| 14 | `PI_CODING_AGENT` | `pi` |
| 15 | `AGENT` | `generic` |

To opt out of auto-detection, pass `--no-agent` or set `IDSEC_AGENT_MODE=0`. CI variables are not detectors, so a CI system alone does not enable agent mode.

### What changes in agent mode

- Color is off.
- Prompts and interactive paging are off. Commands that need a prompt refuse instead (see [Confirmations and interactive commands](#confirmations-and-interactive-commands)).
- Informational output is forced on, even with `--silent`.
- Stdout carries only the envelope.
- `--format`, `--page-size` and `--raw` have no effect. `--query` runs on the payload inside the envelope.

## Precedence

The first matching row decides the mode:

| Precedence | Source | Result |
|-----------:|--------|--------|
| 1 (highest) | `--no-agent` | off |
| 2 | `--agent` | on |
| 3 | `IDSEC_FORCE_AGENT_MODE` (truthy only) | on |
| 4 | `IDSEC_AGENT_MODE` | on or off, as set |
| 5 | Auto-detection | on, if an agent variable is set |
| 6 (lowest) | Default | off |

Two worked examples:

- `IDSEC_AGENT_MODE=0` with `CLAUDECODE=1` gives off. Row 4 beats row 5.
- `IDSEC_FORCE_AGENT_MODE=1` with `--no-agent` gives off. Row 1 beats row 3.

## Output contract

### Streams and exit codes

- **stdout** carries the envelope only.
- **stderr** carries human text and stable `idsec:` lines.
- Exit code `0` means success. A failing command exits non-zero, with exit code `1` for most failures.
- Exception: `status --quiet` writes nothing and reports only through its exit code, described under [Success output](#success-output).

See [Getting started](../getting_started.md#output-streams) for the general stream rules.

### Envelope

Every envelope is one compact JSON line with no HTML escaping. Fields appear in this order:

`status`, `data`, `message`, `error` (`code`, `message`, `details`), `count`, `truncated`, `warnings`, `hints`, `agent`

- A success envelope always carries `data`, which may be `null`.
- `agent` is the detected agent slug. It is omitted when no agent was detected.

**Stability.** Error codes and `details.kind` values are never changed or reused. Envelope changes are additive only. The `idsec:` stderr lines are also stable.

### Success output

The following describes the shape of `data` by command.

- **Lists** (`data` is an array plus `count`). `truncated: true` appears only if the stream stopped early because an item could not be serialized. Agents must check it.
- **`--query`** runs on the payload, not on the envelope. One result becomes `data`. Several results become an array with `count`. No result gives `[]` with `count: 0`.
- **Dry runs** (`exec --dry-run`, `configure --dry-run`) give `{"dry_run": true, "plan": ...}`. Secrets are masked before `--query` runs, and the query result replaces `plan`.

Per-command `data`:

| Command | `data` |
|---------|--------|
| `exec` | The action result (a list, an object, or a scalar). Dry runs follow the rule above. |
| `schema` | The schema document. |
| `login` | Per-authenticator tokens. `token` and `refresh_token` are hidden unless `--show-tokens` is passed, which also gates their use as `--query` input. |
| `status` | The profile status. A missing profile gives `exists: false` with exit code `0`. `--json` is ignored. `--quiet` writes nothing and exits `2` (no profile), `3` (no authenticators), `4` (not authenticated) or `5` (token expired). |
| `profiles list`, `show`, `add`, `clone`, `delete`, `clear` | See the next section. |
| `configure` | The saved profile. |
| `cache clear` | `null`, with a message. |
| `query` | The query result. |
| `version` | Version metadata. A newer release adds `latest_version` and a warning. |

Sample, from `idsec version --agent` (the `version` field is the release version of the build used to produce this page):

```json
{"status":"success","data":{"build_date":"26-11-2026T11:12:30Z","build_number":"0","git_branch":"main","git_commit":"aacca257c0924797bd6bfbf5ffa40801b80e922b","version":"v1.0.0"}}
```

Sample dry run, from `idsec exec sia access install-connector --dry-run --agent` with the connector flags:

```json
{"status":"success","data":{"dry_run":true,"plan":{"operation":"sia.access.install_connector","profile":"idsec","resolved_args":{"connector-os":"Linux","connector-type":"ON-PREMISE","private-key-path":"/home/user/.ssh/connector_key.pem","retry-count":"10","retry-delay":"5","target-machine":"10.0.0.5","username":"ec2-user","winrm-protocol":"https"},"secret_fields":[]}}}
```

### Errors

When a command fails, the envelope has `status: "error"` and an `error` object. Exit code is `1` unless the command documents another code.

Sample, from `idsec exec pcloud nosuch --agent`:

```json
{"status":"error","error":{"code":"UNKNOWN_COMMAND","message":"unknown command \"nosuch\" for \"idsec exec pcloud\"","details":{"available":["accounts","applications","platforms","safes","target-platforms"],"kind":"unknown_command","parent":"idsec exec pcloud","token":"nosuch"}},"hints":["run `idsec exec pcloud --help` to list available commands"]}
```

Error codes:

| Code | Meaning |
|------|---------|
| `PROFILE_NOT_FOUND` | The named profile does not exist. |
| `CONFIG_ERROR` | The profile or configuration is invalid. |
| `USERNAME_REQUIRED` | A login needs a username and none was supplied. |
| `SECRET_REQUIRED` | A login needs a secret and none was supplied. |
| `AUTH_FAILED` | Authentication was rejected. |
| `MFA_REQUIRED` | The login requires a second factor that agent mode cannot provide. |
| `ENDPOINT_UNREACHABLE` | A service endpoint could not be reached. |
| `KEYRING_FAILURE` | The credential store could not be read or written. |
| `CERTIFICATE_ERROR` | A TLS certificate could not be verified. |
| `MISSING_REQUIRED_INPUT` | A required flag or input was not provided. |
| `INTERACTIVE_REQUIRED` | The command needs a terminal. |
| `UNKNOWN_COMMAND` | The command or service name is not known. |
| `INVALID_INPUT` | A flag, value or query is invalid. |
| `NOT_AUTHENTICATED` | The profile is not logged in. |
| `ACTION_FAILED` | The action failed for another reason. |
| `INTERNAL_ERROR` | The CLI failed on its own side, such as a result that could not be serialized. |

`details.kind` refines `UNKNOWN_COMMAND` and `INVALID_INPUT`:

| `kind` | Meaning |
|--------|---------|
| `unknown_command` | The token matches no subcommand. |
| `incomplete_command` | A parent command needs a subcommand. |
| `unknown_flag` | The flag is not defined for the command. |
| `missing_value` | A flag that needs a value was given none. |
| `invalid_value` | A flag value is not valid. |
| `flag_conflict` | Flags that cannot be combined were given together. |
| `validation` | The action input failed validation. |
| `invalid_query` | The `--query` expression is invalid. |
| `invalid_json` | Input that must be JSON is not valid JSON. |
| `unreadable_input` | The input file could not be read. |

Common `details` keys (all hold flag names or constants, never values):

- `missing_flags`: the flags that must be passed.
- `parent`, `available`, `token`: for unknown or incomplete commands.
- `flag`, `command`: the flag or command concerned.
- `flags`: the flags involved in a `flag_conflict`.
- `source`: where a failing input came from, for example `secret_stdin` (`--<auth>-secret-stdin`), `secret_env` or `profile`.
- `configured_authenticators`: the authenticators the profile uses, when a login flag names one it does not.
- `profile`: the profile concerned.
- `authenticators`: the state of each authenticator.

Hints are constants. For example, a missing profile suggests `idsec profiles list`.

A warning can appear in `warnings` on a success or error envelope. For example, when some authenticators are not logged in, the warning reads "Not all authenticators are logged in, some of the functionality will be disabled".

Sample, a refusal without a required flag, from `idsec profiles clear --agent`:

```json
{"status":"error","error":{"code":"MISSING_REQUIRED_INPUT","message":"Refusing to clear all profiles without confirmation: flag --yes is required but was not provided","details":{"missing_flags":["yes"]}},"hints":["agent mode never prompts; pass --yes"]}
```

**Redaction.** Messages, `details` and `hints` never contain flag values, secrets, jq expression text or input data. Where a message could echo input, it is replaced by a fixed text. `details` holds flag names only.

## Confirmations and interactive commands

Commands that would overwrite or delete data take `--yes`. In agent mode they never ask for confirmation.

| Command | `--yes` needed | Success `data` with `--yes` |
|---------|----------------|-----------------------------|
| `profiles delete` | always (after the profile is found) | `{profile_name, deleted: true}` |
| `profiles clear` | always | `null`, message "All profiles cleared" |
| `profiles add` | only if the target profile exists | `{profile_name, overwritten, profile}` |
| `profiles clone` | only if the target profile exists | `{source_profile_name, profile_name, overwritten, profile}` |

- Without `--yes` in agent mode, the command fails with `MISSING_REQUIRED_INPUT`, `details.missing_flags: ["yes"]`, a hint, exit code `1`, and the stderr line `idsec: missing_required_input flag=--yes`. The agent can retry with `--yes`.
- `overwritten` is `false` when the profile was created and `true` when it was replaced.
- `delete` and `clone` check that the source profile exists first. A missing source gives `PROFILE_NOT_FOUND`.
- No prompt is ever shown, and agent mode has no decline path.

Sample, creating a profile from a file, then running the same command again without `--yes`:

```shell
idsec profiles add --profile-path profile.json --agent
idsec profiles add --profile-path profile.json --agent
```

The first run gives `overwritten: false`. The second run, without `--yes`, fails with `MISSING_REQUIRED_INPUT`. Passing `--yes` makes it succeed with `overwritten: true`.

Other interactive commands:

- `profiles edit` always fails with `INTERACTIVE_REQUIRED` and the stderr line `idsec: interactive_required`. The hint points to `profiles add --profile-path` or to `configure` flags.
- `query` without `--path` or `--null-input` on a terminal fails with `MISSING_REQUIRED_INPUT` and `details.missing_flags: ["path"]`.
- The `idsec:` stderr lines are stable. They are emitted whenever the session is non-interactive, including with `--silent`, and not only in agent mode. The envelope is the primary channel.

## Telemetry tag

The `cla` telemetry tag holds the detected agent slug, `unknown` when agent mode is on but no agent was detected, or `human` otherwise. It is set on every usage report. A caller-supplied value is overwritten. Exec API calls also carry the tag as `cli_agent` in the `X-Cybr-Telemetry` header. See [Telemetry](telemetry.md).

## Related

- [`idsec schema`](../commands/schema.md): discover services, actions and flags as JSON.
- [Configuration file](config_file.md): set `IDSEC_AGENT_MODE` or `IDSEC_FORCE_AGENT_MODE` in `config.yaml`.
- [Telemetry](telemetry.md): the `cla` tag.
