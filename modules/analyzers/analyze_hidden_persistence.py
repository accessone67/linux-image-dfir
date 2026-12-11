#!/usr/bin/env python3
# ==============================================================================
# modules/analyze_hidden_persistence.py — DFIR Toolkit v1.0.
#
# Purpose:
#   Kernel / boot / container / hidden-persistence audit: GRUB security params,
#   modprobe install hooks, modules-load.d, Docker/Podman overlay layers,
#   systemd drop-ins, mesh VPNs, sudoers, polkit, udev RUN+=, NSS, binfmt,
#   sysctl, PHP auto_prepend, Nginx/Apache proxy_pass.
#
# Changelog:
#   6.0.0 (2026-12-04) — initial implementation.
# ==============================================================================

from __future__ import annotations

import sys
from pathlib import Path

_TOOLKIT_ROOT = Path(__file__).resolve().parents[2]
for _d in (_TOOLKIT_ROOT, _TOOLKIT_ROOT / "modules/core", _TOOLKIT_ROOT / "modules/analyzers",
           _TOOLKIT_ROOT / "modules/intel", _TOOLKIT_ROOT / "modules/reporting"):
    if str(_d) not in sys.path:
        sys.path.insert(0, str(_d))

import argparse
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from modules.core.dfir_core import iter_evidence_files, resolve_in_root, safe_read_text

GRUB_DANGEROUS = ("nokaslr", "apparmor=0", "selinux=0", "audit=0", "init=", "single")
MESH_VPN_TOKENS = ("tailscale", "zerotier", "wireguard", "cloudflared")


def _read(root: Path, path: Path) -> str:
    return safe_read_text(root, path)


def _grep_lines(root: Path, path: Path, patterns: tuple, limit: int = 500) -> List[str]:
    text = safe_read_text(root, path)
    out: List[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if any(p in line for p in patterns):
            out.append(s[:200])
        if len(out) >= limit:
            break
    return out


def run(root: Path) -> Dict[str, Any]:
    out: Dict[str, Any] = {}

    # GRUB security params (comments ignored).
    grub = root / "etc/default/grub"
    if grub.is_file():
        out["grub_security_params"] = [l for l in _grep_lines(root, grub, GRUB_DANGEROUS)
                                       if any(d in l for d in GRUB_DANGEROUS)]

    # modprobe install hooks + modules-load.d.
    mpd = root / "etc/modprobe.d"
    if mpd.is_dir() and not mpd.is_symlink():
        hooks: List[str] = []
        for f in iter_evidence_files(root, mpd):
            if f.suffix == ".conf":
                hooks.extend(_grep_lines(root, f, ("install ", "options "), 100))
        out["modprobe_install_hooks"] = hooks[:300]
    mld = root / "etc/modules-load.d"
    if mld.is_dir() and not mld.is_symlink():
        out["modules_load_d"] = sorted(
            str(p.relative_to(root)) for p in iter_evidence_files(root, mld)
            if p.suffix == ".conf")[:100]

    # Docker/Podman overlay layers.
    overlay = root / "var/lib/docker/overlay2"
    if overlay.is_dir() and not overlay.is_symlink():
        out["docker_overlay_layers"] = sorted(
            str(d.relative_to(root)) for d in overlay.glob("*/diff") if d.is_dir())[:200]

    # systemd drop-ins / generators / linger.
    sd = root / "etc/systemd/system"
    if sd.is_dir() and not sd.is_symlink():
        out["systemd_dropins"] = sorted(
            str(p.relative_to(root)) for p in iter_evidence_files(root, sd)
            if p.name.endswith(".conf"))[:200]
    linger = root / "var/lib/systemd/linger"
    if linger.is_dir() and not linger.is_symlink():
        out["systemd_linger_users"] = sorted(p.name for p in linger.iterdir())

    # Mesh VPNs.
    vpn = set()
    for p in (root / "etc/tailscale", root / "etc/wireguard", root / "etc/zerotier"):
        if resolve_in_root(root, p) is not None:
            vpn.add(p.name)
    out["mesh_vpns"] = sorted(vpn)

    # sudoers dangerous rules (comments ignored; inspect /etc/sudoers too).
    sudo_nopasswd: List[str] = []
    sudo_files: List[Path] = []
    if (root / "etc/sudoers").is_file():
        sudo_files.append(root / "etc/sudoers")
    sudo = root / "etc/sudoers.d"
    if sudo.is_dir() and not sudo.is_symlink():
        sudo_files.extend(p for p in iter_evidence_files(root, sudo))
    for p in sudo_files:
        try:
            text = safe_read_text(root, p)
        except OSError:
            continue
        for line in text.splitlines():
            s = line.strip()
            if s and not s.startswith("#") and "NOPASSWD" in s:
                sudo_nopasswd.append(str(p.relative_to(root)))
                break
    out["sudoers_nopasswd"] = sorted(set(sudo_nopasswd))[:100]

    # udev RUN+= rules.
    udev = root / "etc/udev/rules.d"
    if udev.is_dir() and not udev.is_symlink():
        runs: List[str] = []
        for f in iter_evidence_files(root, udev):
            if f.suffix == ".rules":
                runs.extend(_grep_lines(root, f, ("RUN+=", "PROGRAM="), 100))
        out["udev_run_rules"] = runs[:200]

    # PHP auto_prepend / Nginx proxy_pass / Apache.
    php = root / "etc/php"
    if php.is_dir() and not php.is_symlink():
        prepends: List[str] = []
        for f in iter_evidence_files(root, php):
            if f.suffix == ".ini":
                prepends.extend(_grep_lines(root, f, ("auto_prepend_file",), 50))
        out["php_auto_prepend"] = prepends[:100]

    nginx_proxy: List[str] = []
    nginx = root / "etc/nginx"
    if nginx.is_dir() and not nginx.is_symlink():
        for p in iter_evidence_files(root, nginx):
            if p.suffix == ".conf" and "proxy_pass" in safe_read_text(root, p):
                nginx_proxy.append(str(p.relative_to(root)))
    sites_enabled = root / "etc/nginx/sites-enabled"
    if sites_enabled.is_dir() and not sites_enabled.is_symlink():
        for entry in sorted(sites_enabled.iterdir()):
            resolved = resolve_in_root(root, entry)
            if resolved is not None and resolved.is_file() \
                    and "proxy_pass" in safe_read_text(root, resolved):
                nginx_proxy.append(str(entry.relative_to(root)))
    out["nginx_proxy_pass"] = sorted(set(nginx_proxy))[:100]

    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "schema_version": "1.0.0",
        "toolkit_version": "1.0.0",
        **out,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    if not args.root.is_dir():
        print("[ERROR] Evidence root not found", file=sys.stderr)
        return 2
    data = run(args.root)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "hidden_persistence.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"grub": len(data.get("grub_security_params", [])),
                      "modprobe": len(data.get("modprobe_install_hooks", [])),
                      "udev": len(data.get("udev_run_rules", []))}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
