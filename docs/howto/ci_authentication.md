---
title: Non-interactive / CI authentication
description: Log in to Idsec from CI/CD pipelines, cron jobs and containers without prompts
---

# Non-interactive / CI authentication

Pipelines, cron jobs and containers have no terminal, so `idsec login` cannot
prompt for credentials. Run it with `--silent` and supply the username and
secret through one of the non-interactive channels below.

For the full list of credential sources and their precedence, see
[Supplying credentials without prompts](../commands/login.md#supplying-credentials-without-prompts).

## Use a service user

Headless logins need an identity that never asks for interactive MFA. A regular
user logs in with the default `identity` authentication method, and if that
login requires MFA, `login` fails with `MFA_REQUIRED` because nothing can answer
the challenge.

Use a dedicated **service user** created as an OAuth client
(`idsec identity users create --is-oauth-client`), with only the permissions the
job needs (least privilege). Configure its profile with
`--isp-auth-method identity_service_user`. That method logs in with the OAuth2
client credentials grant, so there is no MFA challenge. See
[Create Identity Service User With Attributes](create_identity_service_user_with_attributes.md)
for how to create one.

The examples below use `identity_service_user`. A profile on the default
`identity` method also works headlessly, but only if your tenant does not
require MFA for that user.

## Choose a secret channel

| Channel | How | Best for | Trade-off |
| :--- | :--- | :--- | :--- |
| Standard input | `--isp-secret-stdin` | CI pipelines and secret managers | Secret never appears in `ps`, `/proc/<pid>/cmdline`, shell history or CI logs |
| Environment variable | `IDSEC_ISP_SECRET` | Simple CI secret injection | Can leak through process dumps or CI debug output |
| Secret file | `IDSEC_ISP_SECRET_FILE` | Containers and cron with a mounted secret | Keep the file `0600` (not enforced); an unreadable file fails the login |
| Credentials file | `.idsecrc` | Long-lived hosts | Stores the secret in plaintext on disk; see [Credentials file](../config/credentials_file.md) |

Avoid `--isp-secret`: a secret passed as a flag is visible in the process list
and shell history. When several channels are set, the first match wins in this
order: flag → stdin → environment variable → `.idsecrc`.

The same channels exist for every authenticator. Replace `ISP` with `PVWA` (for
example `--pvwa-secret-stdin`) for Password Vault Web Access. Only one
authenticator can read from stdin per login.

## CI examples

All examples assume the secret is stored in your CI system's secret store,
never in the repository.

A fresh runner has no [profile](working_with_profiles.md), and `login` fails
with `PROFILE_NOT_FOUND` without one. Create it once per runner, without
prompts, before the first login:

```shell linenums="0"
idsec configure --silent --work-with-isp \
  --isp-username ci-service-user@example.com \
  --isp-auth-method identity_service_user
```

Skip this step if your image or job already ships a configured profile. It is
safe to rerun: `configure --silent` merges the flags into an existing profile.
Two exceptions:

- It removes any authenticator that is not named with a `--work-with-*` flag,
  so pass every authenticator the profile should keep (for example add
  `--work-with-pvwa` if the profile also uses PVWA).
- It resets the authentication method to the default `identity` method when
  `--isp-auth-method` is omitted, even on a profile that used
  `identity_service_user`. Always pass `--isp-auth-method` when rerunning.

## Token cache on macOS and Windows runners

`login` caches the token in the operating system's secure storage on macOS
(Keychain) and Windows. On a headless runner the Keychain can prompt for access
or be locked, which blocks or fails the job. Set `IDSEC_BASIC_KEYRING=true` to
use the file-based cache instead:

```shell linenums="0"
export IDSEC_BASIC_KEYRING=true
```

Linux runners without a desktop session, Docker containers and WSL already use
the file-based cache. See
[Work with Idsec cache](working_with_idsec_cache.md).

### Environment variable

```shell linenums="0"
export IDSEC_ISP_USERNAME=ci-service-user@example.com
export IDSEC_ISP_SECRET="$ISP_SECRET"   # injected from the CI secret store
idsec login --silent
```

Environment variables can show up in process dumps and in the output of some CI
debug modes. Prefer the secret file or stdin when your CI system supports them.

### Secret file

```shell linenums="0"
export IDSEC_ISP_USERNAME=ci-service-user@example.com
IDSEC_ISP_SECRET_FILE=~/.secrets/isp idsec login --silent
```

Keep the file readable only by the CI user (`chmod 600`). `login` does not check
its permissions, so a world-readable file is accepted without a warning. An
unreadable or missing file fails the login with `CONFIG_ERROR` instead of
silently continuing.

### Stdin pipe

```shell linenums="0"
export IDSEC_ISP_USERNAME=ci-service-user@example.com
cat ~/.secrets/isp | idsec login --silent --isp-secret-stdin
```

The secret is read from the pipe, so it never appears in `ps`,
`/proc/<pid>/cmdline`, shell history or CI logs. If stdin is empty, closed or a
terminal, or no line arrives within 30 seconds, `login` fails fast with
`SECRET_REQUIRED`. See
[Reading the secret from stdin](../commands/login.md#reading-the-secret-from-stdin).

## Complete CI job

A copy-pasteable shell job that creates the profile, logs in, verifies the
login, and reports the failure reason if it fails. Replace the example username
and the `# idsec exec ...` line with your own:

```shell
#!/usr/bin/env bash
set -euo pipefail

export IDSEC_ISP_USERNAME="ci-service-user@example.com"
# Cache the token in a file, not the OS keychain (needed on macOS runners).
export IDSEC_BASIC_KEYRING=true

# Create the profile. Safe to rerun: it merges into an existing profile.
# Keep --isp-auth-method: omitting it resets the profile to the default method.
idsec configure --silent --work-with-isp --isp-username "$IDSEC_ISP_USERNAME" \
  --isp-auth-method identity_service_user

# Log in. printf is a shell builtin, so the secret is not visible in ps.
if ! LOGIN_ERR=$(printf '%s' "$ISP_SECRET" \
    | idsec login --silent --isp-secret-stdin 2>&1 >/dev/null); then
  reason_line=$(grep '^idsec: login failed ' <<<"$LOGIN_ERR" || true)
  echo "Idsec login failed: ${reason_line:-$LOGIN_ERR}" >&2
  exit 1
fi

# Confirm the login left a valid cached token (exit 0 means authenticated).
idsec status --quiet

# Run your workflow. Later idsec commands reuse the cached token.
# idsec exec ...
```

### GitHub Actions

```yaml
jobs:
  idsec:
    runs-on: ubuntu-latest
    steps:
      - name: Log in to Idsec
        env:
          IDSEC_ISP_USERNAME: ${{ vars.IDSEC_ISP_USERNAME }}
          ISP_SECRET: ${{ secrets.IDSEC_ISP_SECRET }}
        run: |
          idsec configure --silent --work-with-isp --isp-username "$IDSEC_ISP_USERNAME" \
            --isp-auth-method identity_service_user
          printf '%s' "$ISP_SECRET" | idsec login --silent --isp-secret-stdin
          idsec status --quiet
```

This assumes `idsec` is already installed on the runner (see
[Getting started](../getting_started.md)).

GitHub masks the secret in logs, and `printf` keeps it out of the process list.

## Troubleshooting

`login` prints a stable `idsec: login failed reason=<REASON>` line to stderr and
exits non-zero. Branch on that line instead of the prose message. The reasons
are listed in
[Failure exit codes and reasons](../commands/login.md#failure-exit-codes-and-reasons).
The most common in CI are:

- `SECRET_REQUIRED`: the secret was not supplied or stdin was empty.
- `MFA_REQUIRED`: the profile uses the default `identity` method and the account
  needs interactive MFA. Rerun `configure` with
  `--isp-auth-method identity_service_user` for an OAuth client service user.
- `AUTH_FAILED`: the credentials were rejected. With `identity_service_user`,
  check that the user was created as an OAuth client (`--is-oauth-client`) and
  that the secret is current.
