# Security Policy

## Reporting a vulnerability

Please use **GitHub → Security → Report a vulnerability** on this repository to report privately. Do not open a public issue for security problems.

## Security model

- `rolehop` never stores or writes tokens or keys. Login and credential refresh are handled by the AWS CLI.
- `init`, `discover` and `refresh` read the SSO token from the AWS CLI cache in memory only, to query the AWS access portal (`portal.sso.<region>.amazonaws.com`). It is never printed, logged or sent anywhere else.
- `orgs.toml` contains no secrets. Every value, and all data from the access portal, is validated before anything is written or shown.
- AI agents get rules, Claude Code deny rules and a command guard (`rolehop hook pre-tool`) that refuses commands printing credentials or reading `~/.aws/sso`, even behind `sudo`, `env` or `bash -c`. Treat them as guardrails, not a barrier: also use each agent's own sandbox.
- `tests/test_security.py` checks all of this deterministically on every pull request.

See the [security documentation](https://escobarjsa.github.io/rolehop/reference/security/) for details.
