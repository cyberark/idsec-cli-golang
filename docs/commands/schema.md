---
title: Schema
description: Schema Command
---

# Schema

Use the `schema` command to print the `exec` command surface (services, resources, actions and flags) as JSON. It is intended for agents and scripts that need to discover what the CLI can run and which flags each action takes, without calling the service.

`idsec schema` never prompts, never authenticates, never makes a network call, and does not need a profile. It is safe to run before `idsec configure`.

## Discovery flow

The command takes at most two positional arguments, a service and a resource. It has no action segment. Each segment matches a canonical name or an alias, case-sensitively (`dpa` and `sia` both select the SIA service; `SIA` does not).

```shell linenums="0"
idsec schema
```

Plain `idsec schema` returns a lightweight index. For each service and resource it carries `name`, `aliases`, `description`, `enabled`, `deprecation` and the action names only. It carries no flags.

Scope to a service, or to a service and a resource, to get full flag detail for the actions beneath it:

```shell linenums="0"
idsec schema sia
```

```shell linenums="0"
idsec schema sia access --agent
```

The recommended discovery flow is three steps: read the index, scope to a service, then scope to a resource.

Scoping keeps the output small. In agent mode the measured sizes are about 23 KB for the full index, about 163 KB for `sia` (the largest service), and about 25 KB for `sia access`. Prefer resource scoping for `sia`, `policy` and `pcloud`.

Errors are reported in the standard envelope. An unknown segment returns `UNKNOWN_COMMAND`, with `details` containing `kind`, `parent`, `token` and `available`. Passing more than two arguments returns `INVALID_INPUT`.

## Output

The document has these top-level fields:

- `schema_version` - the version of the document format. It is `1`. Changes are additive only; the version is bumped only when a member is removed or renamed.
- `cli_version` - the version of the CLI that produced the document.
- `released_features_only` - `true` for release builds, `false` for development builds (see below).
- `invocation` - `prefix` (`["idsec", "exec"]`) and `global_flags`, the flags every exec action accepts.
- `agent_mode` - the agent-mode flags, environment variables and detector variables.
- `services` - the service tree.

Each action has `name`, `command` (the full path, e.g. `["sia", "access", "install-connector"]`), `operation` (the same value that `--dry-run` prints) and `deprecation`, plus `flags`.

Each flag has:

- `name`, `shorthand`, `type` - `type` uses pflag type names (`string`, `bool`, `int`, `stringSlice`, `map[string]string`). `stringSlice` takes comma-separated or repeated values. `map[string]string` takes `key:value` pairs.
- `required` - what cobra enforces. It is also `true` for `required_if` and `required_unless` tags, and `validate` carries the raw tag.
- `default`, `default_redacted`, `choices`, `secret`, `hidden`, `nested`.
- `json` - `array` or `object` for JSON-typed flags.
- `fields` - one level of element fields for JSON-typed flags, keyed by the mapstructure name. Deeper structs appear as `object` or `array` without `fields`.
- `request_file_key` - the key to use in a `--request-file` document. It is dotted for nested flags.
- `deprecation`, and `shadows_global_flag` (see below).

A node's `deprecation` applies to its whole subtree and is not repeated on descendants. An empty leaf deprecation is emitted as `{}`.

```json
{
  "name": "install-connector",
  "command": ["sia", "access", "install-connector"],
  "operation": "sia.access.install_connector",
  "flags": [
    {
      "name": "target-machine",
      "type": "string",
      "required": true,
      "validate": "required_unless=ConnectorOS k8s-ephemeral",
      "request_file_key": "target_machine"
    },
    {
      "name": "password",
      "type": "string",
      "required": false,
      "secret": true,
      "request_file_key": "password"
    },
    {
      "name": "retry-count",
      "type": "int",
      "required": false,
      "default": "10",
      "request_file_key": "retry_count",
      "shadows_global_flag": true
    }
  ]
}
```

The output above is trimmed; the real `flags` array lists every flag of the action.

### Secrets and nested flags

A secret flag or field never shows its `default`; when it has one, `default_redacted: true` is emitted instead and the value must be supplied explicitly.

Agents should pass secrets with `--request-file`, using the `request_file_key` of each flag, rather than on the command line where they can appear in process listings and logs. Nested flags (`nested: true`) should also be supplied through `--request-file`.

### Required flags

`required` reflects what cobra enforces at run time. `validate` carries the raw tag, so a `required_unless` flag shows `required: true` even though it is only needed in some configurations. Read `validate` to see the actual condition.

### Shadowed global flags

`shadows_global_flag` is `true` when an action defines a local flag with the same name as an exec global flag. The local flag takes precedence, so the global value cannot be set for that action. For example, `sia access install-connector` defines its own `--retry-count`, which overrides the exec global `--retry-count`.

## Agent mode and the output envelope

In agent mode (`--agent`, or auto-detected from the environment), the document is wrapped in one compact success envelope, `{"status":"success","data":<document>,...}`. Human mode prints the document as pretty-printed JSON. Use `--no-agent` to force human mode when running from an agent environment.

```shell linenums="0"
idsec schema sia access --agent
```

## Development and release builds

`idsec schema` reflects the `Enabled` filtering used by the CLI's feature flags (see `CONTRIBUTING.md`, "Enable Attribute"):

- In development builds, actions and resources with `Enabled: false` are included, with `enabled` set to `false`.
- In release builds (built with `-ldflags "-X github.com/cyberark/idsec-cli-golang/pkg/registry.releasedFeaturesOnly=true"`, which is set for release branches and the COM release), those nodes are omitted entirely.

Check `released_features_only` in the output to see which kind of build you are running.

## Usage
```shell
Print the exec command surface (services, resources, actions and flags) as JSON

Usage:
  idsec schema [service] [resource] [flags]

Flags:
      --agent                       Run in agent mode (machine-readable output, no prompts, no color)
      --allow-output                Allow informational output even when silent and not interactive (failures are always printed to stderr)
      --disable-cert-verification   Disables certificate verification on HTTPS calls, unsafe! Avoid using in production environments!
      --disable-telemetry           Disables telemetry data collection
  -h, --help                        help for schema
      --log-level string            Log level to use while verbose (default "INFO")
      --logger-style string         Which verbose logger style to use (default "default")
      --no-agent                    Explicitly disable agent mode even when auto-detected
      --proxy-address string        Proxy address to use for HTTP/HTTPS calls, if not given will resolve from environment variables
      --proxy-password string       Password for proxy authentication
      --proxy-username string       Username for proxy authentication
      --raw                         Raw output: disable colored output; with --query, also print string results unquoted (like jq -r)
      --silent                      Silent execution, no interactiveness
      --suppress-version-check      Whether to suppress version check
      --trusted-cert string         Certificate to use for HTTPS calls
      --verbose                     Whether to verbose log
```
