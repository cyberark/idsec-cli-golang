---
title: Create Identity Service User With Attributes
description: Create an Identity service user for headless and CI/CD use, and modify its attributes alongside the schema
---

# Create Identity Service User With Attributes

## Why a service user for headless use

`idsec login` in a pipeline, cron job or container cannot answer an interactive
challenge. A regular user logs in with the default `identity` authentication
method, which can require MFA. With `--silent`, a login that needs MFA fails
with `MFA_REQUIRED`, because nothing can approve a push notification or type a
one-time code.

For headless jobs, use a dedicated **service user** that is an OAuth client, and
log in with the `identity_service_user` authentication method. That method
exchanges the username and secret for a token using the OAuth2 client
credentials grant, so there is no MFA challenge to answer.

A dedicated service user also limits the impact of a leak:

- Its permissions are scoped to what one job needs.
- It can be rotated or disabled without affecting any person's access.
- Audit logs show which job acted, when you use one service user per pipeline or
  purpose.

## Least privilege

- Grant only the roles and permissions the job needs, and nothing administrative
  unless the job manages identities. A service user created as an OAuth client
  starts with no roles, so add it to a role that holds just those permissions:
  ```shell linenums="0"
  idsec identity roles add-member --role-id <role-id> --member-name myuser --member-type USER
  ```
- Do not reuse a human administrator's account for automation.
- Store the service user's secret in your CI secret store, never in the
  repository, and supply it through stdin or a secret file. See
  [Non-interactive / CI authentication](ci_authentication.md).
- Rotate the secret on a schedule and when anyone with access leaves.

## Example workflow

Here is an example workflow for creating an identity service user, and modifying its attributes alongside the schema:

1. Create a service user with random password
    ```shell linenums="0"
    idsec identity users create --username "myuser" --is-service-user --is-oauth-client
    ```
    Create the user as an OAuth client (`--is-oauth-client`) so it can log in
    with the `identity_service_user` method. This also sets `--is-service-user`
    and removes the user from the everybody role, so the user starts with no
    permissions beyond the roles you grant it. If you do not pass `--password`, a random one
    is generated and returned in the output: store it in your CI secret store.
1. Configure user attributes schema
    ```shell linenums="0"
    idsec identity users upsert-attributes-schema --columns '[{"name": "department_attr1", "Title": "department_attr1", "Type": "Text", "Description": "Department attribute 1"}, {"name": "location_attr2", "Title": "location_attr2", "Type": "Text", "Description": "Location attribute 2"}]'
    ```
1. Set service user attributes
    ```shell linenums="0"
    idsec identity users upsert-attributes --user-id 692d75bf-a7a5-4abe-8e37-7056d3337beb --attributes department_attr1:engineering --attributes location_attr2:NYC
    ```

## Use the service user in CI

Create a profile that uses the `identity_service_user` authentication method,
then log in with `--silent` and a non-interactive secret channel:

```shell linenums="0"
idsec configure --silent --work-with-isp \
  --isp-username myuser@example.com \
  --isp-auth-method identity_service_user
printf '%s' "$ISP_SECRET" | idsec login --silent --isp-secret-stdin
```

Pass the method as `identity_service_user`, not its display name. The
authorization application defaults to `__idaptive_cybr_user_oidc`. Set
`--isp-identity-authorization-application` only if your tenant uses a different
one. When you rerun `configure` on an existing profile, pass
`--isp-auth-method identity_service_user` again: omitting it resets the profile
to the default `identity` method.

If login fails with `MFA_REQUIRED`, the profile is still using the default
`identity` method. Rerun `configure` with
`--isp-auth-method identity_service_user`. See the full
[CI guide](ci_authentication.md) for the other secret channels and
troubleshooting.
