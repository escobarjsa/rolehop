# Daily workflow

## At a glance

| Situation | Command |
|---|---|
| Start the day | `rolehop login` |
| See every profile | `rolehop list` |
| See session status per organization | `rolehop status` |
| Use a profile | `AWS_PROFILE=acme-prod-admin aws s3 ls` |
| Open the AWS console of a profile | `rolehop console acme-prod-admin` |
| Log in to one organization | `rolehop login acme` |
| Renew now, even with a live session | `rolehop login --force` |
| Before leaving an agent working | `rolehop run --login --max 6h` |

## Morning login

```bash
rolehop login
```

`rolehop login` checks each organization and runs `aws sso login --sso-session <org>` **only where needed**. Organizations that already have a session are skipped:

```console
$ rolehop login
✓ acme: already has a session (~6h40m estimated). Use --force to renew it.
Running: aws sso login --sso-session personal --use-device-code
✓ personal: logged in · account 333333333333
```

One login per organization unlocks **all** of its accounts and roles. Inside the portal session, the AWS CLI and SDKs renew each role's credentials whenever they expire - an Administrator role every hour, a ReadOnly role every eight - and nobody notices.

## Checking the session

```bash
rolehop status          # human-readable
rolehop status --json   # for scripts and agents
```

`status` probes each organization with a cheap `sts get-caller-identity` call and shows the **estimated** time left in the portal session.

!!! warning "The remaining time is an estimate"

    AWS does not expose when a portal session ends. `rolehop` estimates it from the time of your last `rolehop login` and `portal_session_hours` in `orgs.toml`.

When an estimated 30 minutes or less are left, `status` shows a warning with the command that renews the session. If an AI agent is working, its hook tells it too, once per login, so it can finish what needs AWS and let you know before anything fails:

```console
$ rolehop status
! acme  active, ends soon · ~0h25m left (estimated) · account 111111111111
        → to renew it now, run: rolehop login acme --force
```

If the warning comes too early or too late, set `portal_session_hours` to your organization's real session length.

## When the session ends

You will see errors like `Token has expired and refresh failed` or `The SSO session associated with this profile has expired`. Run:

```bash
rolehop login <org>
```

and continue. If an AI agent hits the error, its hook marks the organization as blocked and the agent asks you to log in; the next `rolehop login` logs in straight away without probing.

## Approving from your phone

`rolehop login` uses the **device code** flow by default (ideal for WSL, SSH and remote terminals). The verification link works in any browser, so you can approve a login from your phone when you are away from your desk.
