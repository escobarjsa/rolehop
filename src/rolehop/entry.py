"""Entry point of the `rolehop` command.

AI agents run `rolehop hook ...` after every shell command, so hooks skip the CLI: loading it would cost several times
what the hook itself does. Everything else goes to rolehop.cli.
"""

from __future__ import annotations

import os
import sys

FORMATS = ("claude", "codex", "copilot", "gemini", "qwen", "text")


def main() -> int:
    argv = sys.argv[1:]
    if argv[:1] == ["hook"] and not os.environ.get("ROLEHOP_DEBUG"):  # debug output is set up by the CLI
        try:
            if argv == ["hook", "cwd"]:
                from rolehop import hooks
                return hooks.cwd_direnv()
            if argv[1:2] in (["post-tool"], ["pre-tool"]) and (len(argv) == 2 or (
                    len(argv) == 4 and argv[2] == "--format" and argv[3] in FORMATS)):
                from rolehop import hooks
                run = hooks.pre_tool if argv[1] == "pre-tool" else hooks.post_tool
                return run(argv[3] if len(argv) == 4 else "claude")
        except Exception:  # noqa: BLE001 - a hook must never break the agent's session
            return 0
    from rolehop import cli
    return cli.main()
