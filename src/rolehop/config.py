"""orgs.toml: loading, validation, the profile catalog and serialization."""

from __future__ import annotations

import datetime as dt
import difflib
import json
import re
import tomllib
from pathlib import Path

from rolehop import errors, files, paths, ui
from rolehop.i18n import _

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
# Values written to ~/.aws/config: no whitespace, control, invisible or bidirectional characters, brackets or comments.
# Invisible and bidirectional characters: a name that looks right but is not.
INVISIBLE = r"\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f"
VAL_RE = re.compile(r"^[^\s\x00-\x1f\x7f-\x9f" + INVISIBLE + r"\[\]#;]+$")
URL_RE = re.compile(r"^https://[A-Za-z0-9.-]+(:\d+)?(/[^\s\x00-\x1f\x7f-\x9f" + INVISIBLE + r"\[\]#;]*)?$")
# Hosts of the AWS access portal (classic, GovCloud and dual-stack endpoints).
AWS_PORTAL_HOST_RE = re.compile(r"^(?:[a-z0-9-]+\.)+(?:awsapps\.com|app\.aws)$")


def is_aws_portal(url: str) -> bool:
    """True for a start URL on an AWS access-portal host; anything else could be a look-alike sign-in page."""
    from urllib.parse import urlsplit
    try:
        return bool(AWS_PORTAL_HOST_RE.fullmatch(urlsplit(url).hostname or ""))
    except ValueError:
        return False
REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
ARN_RE = re.compile(r"^arn:aws[\w-]*:iam::\d{12}:role/[\w+=,.@/-]+$")


class FixableError(errors.ConfigError):
    """A ConfigError that knows the user's next step; `rolehop` prints `fix` on its own line after the error."""

    def __init__(self, message: str, fix: str = "") -> None:
        super().__init__(message)
        self.fix = fix


def load_orgs(path: Path | None = None) -> list[dict]:
    """Load and validate orgs.toml (default: the configured path), filling in defaults. Raise ConfigError on any problem."""
    path = path or paths.CONFIG_PATH
    shown = ui.short(path)
    if not path.exists():
        raise FixableError(_("{path} not found.", path=shown), _("run: {cmd}", cmd="rolehop init"))

    def bad(message: str) -> FixableError:
        return FixableError(message, _("fix {path}, then run the command again", path=shown))

    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        raise bad(_("{path} is not valid TOML: {error}", path=shown, error=exc)) from None
    orgs = data.get("org", [])
    if not orgs:
        raise bad(_("{path} does not define any [[org]].", path=shown))
    seen = set()
    for org in orgs:
        if not isinstance(org, dict):
            raise bad(_("Each [[org]] must be a table."))
        for key in ("name", "start_url", "sso_region"):
            if not isinstance(org.get(key), str) or not org.get(key):
                raise bad(_("An organization is missing '{key}' (a quoted string).", key=key))
        name = org["name"]
        if not NAME_RE.fullmatch(name):
            raise bad(_("Invalid organization name: {name} (use lowercase letters, digits, - or _).", name=repr(name)))
        if name in seen:
            raise bad(_("Duplicate organization: {name}", name=name))
        seen.add(name)
        org.setdefault("region", org["sso_region"])
        org.setdefault("login_flow", "device")
        org.setdefault("portal_session_hours", 8)
        org.setdefault("roles", {})
        org.setdefault("accounts", [])
        org.setdefault("assume_roles", [])
        if not URL_RE.fullmatch(org["start_url"]):
            raise bad(_("[{org}] invalid start_url: {value} (expected https://<name>.awsapps.com/start)",
                        org=name, value=repr(org["start_url"])))
        for key in ("sso_region", "region"):
            if not isinstance(org[key], str) or not REGION_RE.fullmatch(org[key]):
                raise bad(_("[{org}] invalid {key}: {value} (e.g. us-east-1)", org=name, key=key, value=repr(org[key])))
        if org["login_flow"] not in ("device", "pkce"):
            raise bad(_('[{org}] login_flow must be "device" or "pkce".', org=name))
        if not isinstance(org["portal_session_hours"], (int, float)) or org["portal_session_hours"] <= 0:
            raise bad(_("[{org}] portal_session_hours must be a number of hours.", org=name))
        if not isinstance(org["roles"], dict):
            raise bad(_('[{org}] [org.roles] must be a table (alias = "PermissionSet").', org=name))
        for alias, ps in org["roles"].items():
            if not NAME_RE.fullmatch(alias) or not isinstance(ps, str) or not VAL_RE.fullmatch(ps):
                raise bad(_("[{org}] invalid role in [org.roles]: {alias} = {value}", org=name, alias=alias, value=repr(ps)))
        if not isinstance(org["accounts"], list) or not isinstance(org["assume_roles"], list):
            raise bad(_("[{org}] accounts and assume_roles must be arrays of tables.", org=name))
        for acc in org["accounts"]:
            if not isinstance(acc, dict) or not acc.get("name") or not acc.get("id"):
                raise bad(_("[{org}] each account needs 'name' and 'id'.", org=name))
            if not isinstance(acc["name"], str) or not NAME_RE.fullmatch(acc["name"]):
                raise bad(_("[{org}] invalid account name: {value} (a string of lowercase letters, digits, - or _)",
                            org=name, value=repr(acc["name"])))
            if not re.fullmatch(r"\d{12}", str(acc["id"])):
                raise bad(_("[{org}] invalid account id for {account}: {value} (must be 12 digits)",
                            org=name, account=acc["name"], value=repr(acc["id"])))
            acc["id"] = str(acc["id"])
            if not isinstance(acc.get("roles"), list) or not acc["roles"]:
                raise bad(_('[{org}] roles for account {account} must be a list, e.g. ["admin"].',
                            org=name, account=acc["name"]))
            for role in acc["roles"]:
                if not isinstance(role, str) or not VAL_RE.fullmatch(role):
                    raise bad(_("[{org}] invalid role in account {account}: {value}",
                                org=name, account=acc["name"], value=repr(role)))
            if "region" in acc and (not isinstance(acc["region"], str) or not REGION_RE.fullmatch(acc["region"])):
                raise bad(_("[{org}] invalid region in account {account}: {value}",
                            org=name, account=acc["name"], value=repr(acc["region"])))
        sources = {f"{a['name']}-{k}" for a in org["accounts"] for k, _r in role_pairs(org, a)}
        for ar in org["assume_roles"]:
            for k in ("name", "role_arn", "source"):
                if not isinstance(ar, dict) or not isinstance(ar.get(k), str) or not ar.get(k):
                    raise bad(_("[{org}] each [[org.assume_roles]] needs '{key}'.", org=name, key=k))
            if not NAME_RE.fullmatch(ar["name"]):
                raise bad(_("[{org}] invalid name in assume_roles: {value}", org=name, value=repr(ar["name"])))
            if not ARN_RE.fullmatch(ar["role_arn"]):
                raise bad(_("[{org}] invalid role_arn: {value}", org=name, value=repr(ar["role_arn"])))
            if ar["source"] not in sources:
                raise bad(_("[{org}] unknown source in assume_roles: {value} (valid: {valid})",
                            org=name, value=repr(ar["source"]), valid=", ".join(sorted(sources))))
            if "external_id" in ar and (not isinstance(ar["external_id"], str) or not VAL_RE.fullmatch(ar["external_id"])):
                raise bad(_("[{org}] invalid external_id in assume_roles {name}", org=name, name=ar["name"]))
            if "duration_seconds" in ar and not isinstance(ar["duration_seconds"], int):
                raise bad(_("[{org}] duration_seconds must be an integer", org=name))
            if "region" in ar and (not isinstance(ar["region"], str) or not REGION_RE.fullmatch(ar["region"])):
                raise bad(_("[{org}] invalid region in assume_roles {name}: {value}", org=name, name=ar["name"],
                            value=repr(ar["region"])))
    for org in orgs:
        pp = org.get("probe_profile")
        if pp and pp not in {r["profile"] for r in catalog([org])}:
            raise bad(_("[{org}] probe_profile {value} is not one of this organization's profiles.",
                        org=org["name"], value=repr(pp)))
    from collections import Counter
    dups = sorted(p for p, c in Counter(r["profile"] for r in catalog(orgs)).items() if c > 1)
    if dups:
        raise bad(_("Duplicate profiles: {profiles}. Check orgs.toml for repeated accounts or roles.",
                    profiles=", ".join(dups)))
    return orgs


# Every key rolehop reads. Anything else is kept when the file is rewritten, and reported by lint().
ORG_KEYS = ("name", "start_url", "sso_region", "region", "login_flow", "portal_session_hours", "default_role",
            "probe_profile", "roles", "accounts", "assume_roles")
ACCOUNT_KEYS = ("name", "id", "roles", "region")
ASSUME_ROLE_KEYS = ("name", "role_arn", "source", "account", "external_id", "duration_seconds", "region")


def lint(orgs: list[dict]) -> list[tuple[str, str]]:
    """Likely mistakes in a valid orgs.toml, as (message, fix): unknown keys and a default_role no account has.

    They are warnings, not errors, so a file that already worked with an older version keeps working.
    """
    shown = ui.short(paths.CONFIG_PATH)

    def fix(value: str, known: list[str]) -> str:
        close = difflib.get_close_matches(value, known, n=1)
        return (_("Did you mean: {suggestion}?", suggestion=close[0]) if close
                else _("remove it from {path}, or check the spelling", path=shown))

    found: list[tuple[str, str]] = []

    def check_keys(table: dict, known: tuple[str, ...], where: str) -> None:
        for key in table:
            if key not in known:
                found.append((_("{where}: unknown key {key}, ignored", where=where, key=repr(key)), fix(key, list(known))))

    try:
        with paths.CONFIG_PATH.open("rb") as fh:
            check_keys(tomllib.load(fh), ("org",), shown)
    except (OSError, tomllib.TOMLDecodeError):
        pass
    for org in orgs:
        name = org["name"]
        check_keys(org, ORG_KEYS, f"[{name}]")
        for acc in org["accounts"]:
            check_keys(acc, ACCOUNT_KEYS, f"[{name}] {acc['name']}")
        for ar in org["assume_roles"]:
            check_keys(ar, ASSUME_ROLE_KEYS, f"[{name}] {ar['name']}")
        if not is_aws_portal(org["start_url"]):
            found.append((_("[{org}] start_url {value} is not an AWS access portal address", org=name,
                            value=repr(org["start_url"])),
                          _("check it in {path}: it should end in .awsapps.com/start", path=shown)))
        roles = sorted({key for acc in org["accounts"] for key, _ps in role_pairs(org, acc)})
        default = org.get("default_role")
        if default and roles and default not in roles:
            found.append((_("[{org}] default_role {value} is not a role of any account, ignored", org=name,
                            value=repr(default)), fix(str(default), roles)))
    return found


def role_pairs(org: dict, acc: dict) -> list[tuple[str, str]]:
    """Return [(short_key, permission_set_name)] for an account."""
    pairs = []
    reverse = {ps: alias for alias, ps in org["roles"].items()}
    for role in acc["roles"]:
        if role in org["roles"]:
            pairs.append((role, org["roles"][role]))
        elif role in reverse:  # a permission set name that matches an alias → use the alias
            pairs.append((reverse[role], role))
        else:  # a raw permission set name
            key = re.sub(r"[^a-z0-9]+", "-", role.lower()).strip("-")
            pairs.append((key, role))
    return pairs


def catalog(orgs: list[dict]) -> list[dict]:
    """Return one row per generated profile across all orgs."""
    rows = []
    for org in orgs:
        for acc in org["accounts"]:
            for key, ps in role_pairs(org, acc):
                rows.append({
                    "profile": f"{org['name']}-{acc['name']}-{key}",
                    "org": org["name"], "account": acc["name"], "account_id": acc["id"],
                    "role": key, "permission_set": ps, "type": "sso",
                    "region": acc.get("region", org["region"]),
                })
        for ar in org["assume_roles"]:
            rows.append({
                "profile": f"{org['name']}-{ar['name']}", "org": org["name"],
                "account": ar.get("account", ""), "account_id": ar["role_arn"].split(":")[4],
                "role": ar["role_arn"].split("/")[-1], "permission_set": "",
                "type": f"assume-role (from {org['name']}-{ar['source']})",
                "region": ar.get("region", org["region"]),
            })
    return rows


def probe_profile(org: dict) -> str | None:
    """Pick the profile used to check an org's session: probe_profile, then default_role, then the first one."""
    if org.get("probe_profile"):
        return org["probe_profile"]
    default = org.get("default_role")
    if default:
        for acc in org["accounts"]:
            if default in [k for k, _ps in role_pairs(org, acc)]:
                return f"{org['name']}-{acc['name']}-{default}"
    for acc in org["accounts"]:
        pairs = role_pairs(org, acc)
        if pairs:
            return f"{org['name']}-{acc['name']}-{pairs[0][0]}"
    return None


def select(orgs: list[dict], names: list[str]) -> list[dict]:
    """Return the named orgs (all of them if names is empty). Raise ConfigError on unknown names."""
    if not names:
        return orgs
    by = {o["name"]: o for o in orgs}
    missing = [n for n in names if n not in by]
    if missing:
        raise errors.ConfigError(_("Unknown organization: {names}. Available: {available}.",
                                   names=", ".join(missing), available=", ".join(by)))
    return [by[n] for n in names]


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "account"


def role_alias(ps_name: str) -> str:
    low = ps_name.lower()
    if low in ("administrator", "administratoraccess", "admin", "adminaccess"):
        return "admin"
    if low.startswith("poweruser"):
        return "power"
    if low in ("readonly", "readonlyaccess", "viewonly", "viewonlyaccess"):
        return "ro"
    return slug(ps_name)


def short_account_name(account_name: str, org: str) -> str:
    s = slug(account_name)
    for pre in (f"{org}-", f"{org}_"):
        if s.startswith(pre) and len(s) > len(pre):
            return s[len(pre):]
    return s


def _toml_value(value: object) -> str:
    """Serialize any value tomllib can return (tables as inline tables)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, (dt.datetime, dt.date, dt.time)):
        return value.isoformat()
    if isinstance(value, list):
        return "[" + ", ".join(map(_toml_value, value)) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(f"{_toml_key(k)} = {_toml_value(v)}" for k, v in value.items()) + "}"
    raise TypeError(f"not a TOML value: {value!r}")


def _toml_key(key: str) -> str:
    return key if re.fullmatch(r"[A-Za-z0-9_-]+", key) else _toml_value(key)


def _unknown(table: dict, known: tuple[str, ...]) -> list[str]:
    """Lines for the keys rolehop does not use, so rewriting the file never loses them."""
    return [f"{_toml_key(k)} = {_toml_value(v)}" for k, v in table.items() if k not in known]


def toml_dump(orgs: list[dict]) -> str:
    """Serialize orgs to orgs.toml text."""
    q = _toml_value
    lines = ["# orgs.toml - AWS IAM Identity Center organizations for rolehop.",
             "# Generated/updated by `rolehop init`. You can edit it by hand; then run `rolehop sync`.",
             "# Documentation: https://github.com/escobarjsa/rolehop", ""]
    for org in orgs:
        lines += ["[[org]]", f"name = {q(org['name'])}", f"start_url = {q(org['start_url'])}",
                  f"sso_region = {q(org['sso_region'])}", f"region = {q(org.get('region', org['sso_region']))}",
                  f"login_flow = {q(org.get('login_flow', 'device'))}",
                  f"portal_session_hours = {org.get('portal_session_hours', 8)}"]
        if org.get("default_role"):
            lines.append(f"default_role = {q(org['default_role'])}")
        if org.get("probe_profile"):
            lines.append(f"probe_profile = {q(org['probe_profile'])}")
        lines += _unknown(org, ORG_KEYS)
        lines += ["", "[org.roles]"] + [f"{k} = {q(v)}" for k, v in org.get("roles", {}).items()] + [""]
        for acc in org.get("accounts", []):
            lines += ["[[org.accounts]]", f"name = {q(acc['name'])}", f"id = {q(str(acc['id']))}",
                      f"roles = {q(list(acc['roles']))}"]
            if acc.get("region"):
                lines.append(f"region = {q(acc['region'])}")
            lines += _unknown(acc, ACCOUNT_KEYS)
            lines.append("")
        for ar in org.get("assume_roles", []):
            lines.append("[[org.assume_roles]]")
            for k, v in ar.items():
                lines.append(f"{_toml_key(k)} = {q(v)}")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def validate(orgs: list[dict]) -> None:
    """Check orgs with the same rules as `sync` (ConfigError if they fail), without touching orgs.toml."""
    import os
    import tempfile
    text = toml_dump(orgs)
    paths.CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".orgs-", suffix=".toml", dir=paths.CONFIG_PATH.parent)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        load_orgs(Path(tmp))
    finally:
        os.unlink(tmp)


def write_orgs(orgs: list[dict]) -> None:
    validate(orgs)  # never save what `sync` would refuse (the wizard fills orgs from the access portal)
    text = toml_dump(orgs)
    paths.CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    if paths.CONFIG_PATH.exists():
        backup = files.backup(paths.CONFIG_PATH)
        ui.echo("  ✓ " + _("Backup: {path}", path=ui.short(backup)))
    files.atomic_write(paths.CONFIG_PATH, text, mode=0o600)
    ui.echo("  ✓ " + _("Saved {path}", path=ui.short(paths.CONFIG_PATH)))


def alias_for(ps: str, roles_map: dict) -> str:
    """Return the [org.roles] alias for a permission set, creating a non-clashing one if missing."""
    alias = next((k for k, v in roles_map.items() if v == ps), None)
    if alias is None:
        alias = role_alias(ps)
        if alias in roles_map:
            alias = slug(ps)
        base, n = alias, 2
        while alias in roles_map:
            alias, n = f"{base}-{n}", n + 1
        roles_map[alias] = ps
    return alias
