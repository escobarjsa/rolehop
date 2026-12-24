"""`rolehop console`: open the AWS console of a profile with an access portal shortcut link.

The link only names an account and a role (https://docs.aws.amazon.com/singlesignon/latest/userguide/createshortcutlink.html):
the browser signs in through the portal, so rolehop needs no credentials and no active session.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from urllib.parse import quote, urlencode

from rolehop import config, paths, ui
from rolehop.i18n import _

WINDOWS_RUNDLL = "/mnt/c/Windows/System32/rundll32.exe"  # when WSL does not add the Windows PATH


def portal_link(start_url: str, account_id: str, permission_set: str, destination: str | None = None) -> str:
    params = {"account_id": account_id, "role_name": permission_set}
    if destination:
        params["destination"] = destination
    return f"{start_url.rstrip('/')}/#/console?{urlencode(params, safe='', quote_via=quote)}"


def is_wsl() -> bool:
    return bool(os.environ.get("WSL_DISTRO_NAME")) or "microsoft" in platform.release().lower()


def _launchers() -> list[list[str]]:
    """Commands that open a URL here, best first; the URL goes last."""
    found: list[list[str]] = []

    def add(name: str, *args: str) -> None:
        if path := shutil.which(name):
            found.append([path, *args])

    if browser := os.environ.get("BROWSER"):  # remote editors and dev containers set it to their own helper
        add(browser)
    if is_wsl():
        add("wslview")
        add("rundll32.exe", "url.dll,FileProtocolHandler")
        if not found:
            add(WINDOWS_RUNDLL, "url.dll,FileProtocolHandler")
    if sys.platform == "darwin":
        add("open")
    elif os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):  # without one it may start a text browser
        add("xdg-open")
    return found


def open_browser(url: str) -> bool:
    for launcher in _launchers():
        ui.debug(f"$ {' '.join(launcher)} {url}")
        try:
            process = subprocess.Popen([*launcher, url], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, start_new_session=True)
            if process.wait(timeout=5) == 0:
                return True
        except subprocess.TimeoutExpired:  # some launchers stay in the foreground while the browser is open
            return True
        except OSError:
            continue
    return False


def cmd_console(args) -> int:
    if args.to and not args.to.startswith("https://"):
        ui.echo("✗ " + _("Invalid destination: {url}", url=args.to), err=True)
        ui.fix(_("use an AWS console address that starts with {prefix}", prefix="https://"), indent=2, err=True)
        return 2
    orgs = config.load_orgs()
    row = next((r for r in config.catalog(orgs) if r["profile"] == args.profile), None)
    if row is None:
        ui.echo("✗ " + _("Unknown profile: {profile}", profile=args.profile), err=True)
        ui.fix(_("see the available profiles with: {cmd}", cmd="rolehop list"), indent=2, err=True)
        return 2
    org = next(o for o in orgs if o["name"] == row["org"])
    if row["type"] != "sso":
        source = next(f"{org['name']}-{ar['source']}" for ar in org["assume_roles"]
                      if f"{org['name']}-{ar['name']}" == args.profile)
        ui.echo("✗ " + _("{profile} is a chained role, and the access portal only opens your own roles.",
                         profile=args.profile), err=True)
        ui.fix(_("open its source and switch roles there: {cmd}", cmd=f"rolehop console {source}"), indent=2, err=True)
        return 2
    if not config.is_aws_portal(org["start_url"]):  # a shared orgs.toml could point at a look-alike sign-in page
        ui.echo("✗ " + _("[{org}] start_url {value} is not an AWS access portal address", org=org["name"],
                         value=repr(org["start_url"])), err=True)
        ui.fix(_("check it in {path}: it should end in .awsapps.com/start", path=ui.short(paths.CONFIG_PATH)),
               indent=2, err=True)
        return 2
    link = portal_link(org["start_url"], row["account_id"], row["permission_set"], args.to)
    if args.url:
        print(link)
        return 0
    if open_browser(link):
        ui.echo("✓ " + _("Opening {profile} in your browser", profile=args.profile))
        ui.hint("  " + link)
        return 0
    ui.echo("✗ " + _("Could not open a browser from here."), err=True)
    ui.fix(_("open this link yourself: {url}", url=link), indent=2, err=True)
    return 1


def register(sub) -> None:
    s = sub.add_parser("console", help=_("open the AWS console of a profile in your browser"))
    s.add_argument("profile", help=_("profile to open (see `rolehop list`)"))
    s.add_argument("--to", metavar="URL", help=_("AWS console page to go to (default: the console home)"))
    s.add_argument("--url", action="store_true", help=_("print the link instead of opening it"))
    s.set_defaults(func=cmd_console)
