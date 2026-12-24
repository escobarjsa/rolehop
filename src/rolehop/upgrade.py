"""`rolehop upgrade`: install the latest GitHub release with the same installer, after verifying its checksum.

The wheel is downloaded to a temporary directory and its SHA-256 is checked against the digest GitHub reports
for the release asset and, when present, against the release's ``SHA256SUMS`` file. Only the verified local file
is handed to ``uv``/``pipx``. Releases also carry a signed build provenance attestation that can be checked with
``gh attestation verify``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from rolehop import __version__, paths, ui
from rolehop.i18n import _

REPO = "escobarjsa/rolehop"
API = f"https://api.github.com/repos/{REPO}/releases/latest"
RELEASES_PAGE = f"https://github.com/{REPO}/releases"
DOWNLOADS = f"https://github.com/{REPO}/releases/download/"  # every file rolehop installs comes from here
WHEEL_RE = re.compile(r"rolehop-\d+(\.\d+)*((a|b|rc)\d+)?(\.post\d+)?(\.dev\d+)?-py3-none-any\.whl")
USER_AGENT = f"rolehop/{__version__}"


class VerificationError(Exception):
    """The release does not come from where it should, or does not match its published checksum."""


def _parse(version: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", version.split("+")[0])[:3]
    return tuple(int(n) for n in nums) + (0,) * (3 - len(nums))


# The test suite points this at its local mock release feed. No environment variable: whoever serves the feed would choose
# the wheel and its checksums.
FEED_FOR_TESTS: str | None = None


def _check_source(url: str, local_feed: bool) -> None:
    """Accept only this project's release downloads (or, for the test suite, files served on this computer)."""
    from urllib.parse import unquote, urlsplit
    try:
        parts = urlsplit(url)
        parts.port  # noqa: B018 - raises ValueError for a malformed port
    except ValueError:
        parts = None
    if parts is not None:
        path = unquote(parts.path)
        if (parts.scheme == "https" and parts.hostname == "github.com" and parts.port is None and "@" not in parts.netloc
                and path.startswith(f"/{REPO}/releases/download/") and ".." not in path.split("/")
                and not parts.query and not parts.fragment):
            return
        if local_feed and paths.is_local_url(url):
            return
    raise VerificationError(_("unexpected download address {url}; refusing it", url=url))


def _get(url: str, accept: str = "application/octet-stream") -> bytes:
    import urllib.request  # imported here: loading it would slow down every rolehop command
    if not (url.startswith("https://") or paths.is_local_url(url)):  # no file:// or plain http to another host
        raise VerificationError(_("unexpected download address {url}; refusing it", url=url))
    ui.debug(f"GET {url}")
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def latest_release() -> dict:
    """Latest release metadata: tag, version, page URL, wheel URL, wheel digest and SHA256SUMS URL."""
    feed = FEED_FOR_TESTS
    if feed and not paths.is_local_url(feed):
        raise VerificationError("the test feed must be on this computer")
    data = json.loads(_get(feed or API, accept="application/vnd.github+json"))
    tag = data.get("tag_name") or ""
    if tag and not re.fullmatch(r"v\d+\.\d+\.\d+", tag):  # it becomes part of a version and a git reference
        raise VerificationError(_("unexpected release tag {tag}; refusing it", tag=repr(tag)))
    assets = {str(a.get("name", "")): a for a in data.get("assets", [])}
    if any("/" in name or "\\" in name or name.startswith(".") for name in assets):
        raise VerificationError(_("unexpected file in the release: {name}; refusing it",
                                  name=next(n for n in assets if "/" in n or "\\" in n or n.startswith("."))))
    wheel = next((a for name, a in assets.items() if name.endswith(".whl")), None)
    sums = assets.get("SHA256SUMS")
    if wheel is not None:
        if not WHEEL_RE.fullmatch(wheel["name"]):  # it becomes a file name: no paths, no other packages
            raise VerificationError(_("unexpected file in the release: {name}; refusing it", name=wheel["name"]))
        _check_source(str(wheel.get("browser_download_url", "")), bool(feed))
    if sums is not None:
        _check_source(str(sums.get("browser_download_url", "")), bool(feed))
    digest = str((wheel or {}).get("digest") or "")
    return {
        "tag": tag,
        "version": tag.lstrip("v"),
        "url": data.get("html_url", ""),
        "wheel": wheel["browser_download_url"] if wheel else None,
        "wheel_name": wheel["name"] if wheel else None,
        "wheel_sha256": digest.removeprefix("sha256:") if digest.startswith("sha256:") else None,
        "sums": sums["browser_download_url"] if sums else None,
    }


def download_verified(rel: dict, dest: Path) -> Path:
    """Download the release wheel into ``dest`` and verify it. Raises VerificationError on any mismatch."""
    expected: dict[str, str] = {}
    if rel.get("wheel_sha256"):
        expected["GitHub asset digest"] = rel["wheel_sha256"].lower()
    if rel.get("sums"):
        for line in _get(rel["sums"]).decode().splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].lstrip("*") == rel["wheel_name"]:
                expected["SHA256SUMS"] = parts[0].lower()
    if not expected:
        raise VerificationError(_("the release publishes no checksum for the wheel; refusing to install it"))
    if len(set(expected.values())) > 1:
        raise VerificationError(_("the GitHub asset digest and SHA256SUMS disagree"))
    data = _get(rel["wheel"])
    actual = hashlib.sha256(data).hexdigest()
    want = next(iter(expected.values()))
    if actual != want:
        raise VerificationError(_("checksum mismatch for {name}: expected {expected}, got {actual}",
                                  name=rel["wheel_name"], expected=want, actual=actual))
    path = dest / rel["wheel_name"]  # keep the original name: installers require a valid wheel file name
    path.write_bytes(data)
    labels = {"GitHub asset digest": _("GitHub asset digest"), "SHA256SUMS": "SHA256SUMS"}
    ui.echo("✓ " + _("Verified {name} (sha256 {digest}…, {sources})", name=rel["wheel_name"], digest=actual[:12],
                     sources=" + ".join(labels[k] for k in expected)))
    return path


def installer() -> str | None:
    """Return 'uv' or 'pipx' depending on where rolehop is installed; None if unknown (e.g. a development venv)."""
    prefix = sys.prefix.replace("\\", "/")
    uv_dir = (os.environ.get("UV_TOOL_DIR") or "").replace("\\", "/").rstrip("/")
    if "/uv/tools/" in prefix or (uv_dir and prefix.startswith(uv_dir + "/")):
        return "uv"
    if "/pipx/venvs/" in prefix:
        return "pipx"
    return None


def upgrade_command(source: str, tool: str | None) -> list[str] | None:
    if tool == "uv" and shutil.which("uv"):
        return ["uv", "tool", "install", "--force", source]
    if tool == "pipx" and shutil.which("pipx"):
        return ["pipx", "install", "--force", source]
    return None


def _retry_hint() -> None:
    ui.fix(_("try again later, or download it from {url}", url=RELEASES_PAGE), indent=2, err=True)


def cmd_upgrade(args) -> int:
    import urllib.error
    try:
        rel = latest_release()
    except VerificationError as exc:
        ui.echo("✗ " + _("Not upgrading: {reason}.", reason=exc), err=True)
        ui.fix(_("do not install this release by hand; report it at {url}", url=f"https://github.com/{REPO}/issues"),
               indent=2, err=True)
        return 1
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            ui.echo("✗ " + _("{repo} has no published releases on GitHub yet.", repo=REPO), err=True)
            return 1
        ui.echo("✗ " + _("GitHub returned HTTP {code} when fetching releases.", code=exc.code), err=True)
        _retry_hint()
        return 1
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        ui.echo("✗ " + _("Could not fetch releases from GitHub: {error}", error=exc), err=True)
        _retry_hint()
        return 1
    if not rel["tag"]:
        ui.echo("✗ " + _("GitHub returned no release."), err=True)
        _retry_hint()
        return 1
    current, latest = _parse(__version__), _parse(rel["version"])
    if latest < current and not args.force:  # installed from a branch, before its release
        ui.echo("✓ " + _("rolehop {version} is newer than the latest release ({latest}). Nothing to upgrade.",
                         version=__version__, latest=rel["version"]))
        return 0
    if latest == current and not args.force:
        ui.echo("✓ " + _("rolehop {version} is already the latest version ({tag}).", version=__version__, tag=rel["tag"]))
        return 0
    ui.echo(_("New version available: {latest} (installed: {current}). Release notes: {url}",
              latest=rel["version"], current=__version__, url=rel["url"]))
    if not rel["wheel"]:  # nothing to verify: never fall back to an unverified install
        ui.echo("✗ " + _("Not upgrading: {reason}.", reason=_("the release has no wheel to verify")), err=True)
        ui.fix(_("do not install this release by hand; report it at {url}", url=f"https://github.com/{REPO}/issues"),
               indent=2, err=True)
        return 1
    tool = installer()
    if args.check or tool is None:
        source = rel["wheel"]
        cmd = upgrade_command(source, tool)
        if cmd is None:
            ui.echo("! " + _("Could not detect the installer (uv or pipx), so the upgrade cannot run automatically."))
            # Never suggest installing straight from a URL: that skips the checksum check.
            ui.fix(_("download {name} and SHA256SUMS from {url}, check them with: {check}, then install the file",
                     name=rel["wheel_name"], url=rel["url"], check="sha256sum -c SHA256SUMS --ignore-missing"), indent=2)
            return 0 if args.check else 1
        ui.fix(_("run: {cmd}", cmd="rolehop upgrade"), indent=2)
        ui.hint("    " + _("It installs {name} after verifying its checksum.", name=rel["wheel_name"]))
        return 0
    with tempfile.TemporaryDirectory(prefix="rolehop-upgrade-") as tmp:
        try:
            source = str(download_verified(rel, Path(tmp)))
        except VerificationError as exc:
            ui.echo("✗ " + _("Not upgrading: {reason}.", reason=exc), err=True)
            ui.fix(_("do not install this release by hand; report it at {url}",
                     url=f"https://github.com/{REPO}/issues"), indent=2, err=True)
            return 1
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            ui.echo("✗ " + _("Could not download the release: {error}", error=exc), err=True)
            _retry_hint()
            return 1
        cmd = upgrade_command(source, tool)
        if cmd is None:
            ui.echo("✗ " + _("{tool} is not on PATH, so the upgrade cannot run automatically.", tool=tool), err=True)
            ui.fix(_("download {name} and SHA256SUMS from {url}, check them with: {check}, then install the file",
                     name=rel["wheel_name"], url=rel["url"], check="sha256sum -c SHA256SUMS --ignore-missing"),
                   indent=2, err=True)
            return 1
        ui.echo(_("Running: {cmd}", cmd=" ".join(cmd)))
        rc = subprocess.run(cmd).returncode
    if rc == 0:
        ui.echo("✓ " + _("Upgraded to {version}.", version=rel["version"]))
        ui.hint(_("If the agent integration changed, run: {cmd}", cmd="rolehop agent install"))
    return rc


def register(sub) -> None:
    s = sub.add_parser("upgrade", help=_("upgrade to the latest GitHub release (checksum-verified)"))
    s.add_argument("--check", action="store_true", help=_("only check whether a new version is available"))
    s.add_argument("--force", action="store_true", help=_("reinstall even if already on the latest version"))
    s.set_defaults(func=cmd_upgrade)
