"""Command line: python -m zap_mcp [setup] [--mode stdio|http] [--config PATH] [--check].

Mode comes from --mode, else the config's "mode". With neither:
* in a terminal it asks "Local (laptop, stdio) or Server (HTTP + OAuth)?";
* when not a terminal (an MCP client started it) it never prompts: it exits with an error.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import setup as setup_mod


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="zap_mcp", description="zap-mcp: approved ZAP scans over MCP")
    p.add_argument("command", nargs="?", choices=["run", "setup"], default="run")
    p.add_argument("--mode", choices=["stdio", "http"])
    p.add_argument("--config", default=None)
    p.add_argument("--profile", choices=["local", "server"], help="setup: skip the question")
    p.add_argument("--force", action="store_true", help="setup: replace an existing config")
    p.add_argument("--check", action="store_true", help="validate the config and exit")
    return p


def resolve_mode(cli_mode: str | None, config_path: Path, interactive: bool,
                 ask=None) -> str:
    if cli_mode:
        return cli_mode
    try:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
        if raw.get("mode"):
            return str(raw["mode"])
    except (OSError, ValueError):
        pass
    if not interactive:
        raise SystemExit("zap-mcp: no mode. Pass --mode stdio|http or set \"mode\" in the "
                         f"config ({config_path}). Not prompting: stdin is not a terminal.")
    profile = setup_mod.choose_profile(ask or setup_mod.tty_ask)
    return "stdio" if profile == "local" else "http"


def main(argv: list[str] | None = None) -> None:
    args = _parser().parse_args(argv)
    if args.command == "setup":
        setup_mod.run_setup(profile=args.profile, force=args.force)
        return
    interactive = setup_mod.is_interactive()
    config = Path(args.config or os.environ.get("ZAP_MCP_CONFIG", "config.json"))
    mode = resolve_mode(args.mode, config, interactive)
    if not config.exists():
        if interactive and args.config is None:
            name = setup_mod.CONFIG_NAMES["local" if mode == "stdio" else "server"]
            if Path(name).exists():
                config = Path(name)
            else:
                raise SystemExit(f"No config found. Run: python -m zap_mcp setup "
                                 f"--profile {'local' if mode == 'stdio' else 'server'}")
        else:
            raise SystemExit(f"Config file {config} not found.")
    from .config import load_settings
    from .server import run

    settings = load_settings(str(config), mode=mode)
    if args.check:
        print(f"zap-mcp config OK: mode={settings.mode} hosts="
              f"{sorted(settings.policy.allowed_hosts)} rules={settings.rule_profile}",
              file=sys.stderr)
        return
    run(settings)


if __name__ == "__main__":
    main()
