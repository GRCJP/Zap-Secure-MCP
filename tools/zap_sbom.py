"""Add OWASP ZAP (and, from a live ZAP, its installed add-ons) to a CycloneDX SBOM.

Round 5 (Sentinel L-5). ZAP is the component that sends traffic to the target, so it
belongs in the SBOM next to the Python dependencies.

  python tools/zap_sbom.py --sbom sbom.cdx.json --zap-version 2.17.1 -o sbom.cdx.json
  python tools/zap_sbom.py --sbom sbom.cdx.json --zap-url http://127.0.0.1:8080 \
      --key-env ZAP_API_KEY -o sbom-with-zap.cdx.json

The live form reads core/view/version and autoupdate/view/installedAddons; the API key
is read from the environment and never written to the output.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


def zap_components(version: str, addons: list[dict] | None = None) -> list[dict]:
    out = [{"type": "application", "bom-ref": f"pkg:generic/zaproxy@{version}",
            "name": "zaproxy", "group": "org.zaproxy", "version": version,
            "purl": f"pkg:generic/zaproxy@{version}",
            "licenses": [{"license": {"id": "Apache-2.0"}}],
            "externalReferences": [{"type": "website", "url": "https://www.zaproxy.org/"}]}]
    for a in addons or []:
        aid, ver = str(a.get("id", "")), str(a.get("version", ""))
        if not aid:
            continue
        out.append({"type": "library", "bom-ref": f"pkg:generic/zap-addon-{aid}@{ver}",
                    "name": f"zap-addon-{aid}", "group": "org.zaproxy.addon",
                    "version": ver, "purl": f"pkg:generic/zap-addon-{aid}@{ver}",
                    "description": str(a.get("name", ""))[:200],
                    "properties": [{"name": "zap:status", "value": str(a.get("status", ""))}]})
    return out


def live(zap_url: str, key_env: str) -> tuple[str, list[dict]]:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from zap_mcp.zap_client import ZapClient

    key = os.environ.get(key_env, "")
    if not key:
        raise SystemExit(f"Set {key_env}.")
    z = ZapClient(zap_url, key)
    return z.version(), z.installed_addons()


def merge(sbom: dict, comps: list[dict]) -> dict:
    refs = {c.get("bom-ref") for c in sbom.get("components", [])}
    sbom.setdefault("components", []).extend(c for c in comps if c["bom-ref"] not in refs)
    return sbom


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--sbom", required=True)
    p.add_argument("-o", "--out", required=True)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--zap-version")
    g.add_argument("--zap-url")
    p.add_argument("--key-env", default="ZAP_API_KEY")
    a = p.parse_args(argv)
    if a.zap_url:
        version, addons = live(a.zap_url, a.key_env)
    else:
        version, addons = a.zap_version, []
    sbom = json.loads(Path(a.sbom).read_text(encoding="utf-8"))
    merge(sbom, zap_components(version, addons))
    Path(a.out).write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    print(f"added zaproxy {version} and {len(addons)} add-ons to {a.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
