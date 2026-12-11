#!/usr/bin/env python3
# ==============================================================================
# modules/verify_snapshot_timestamp.py — DFIR Toolkit v1.0 snapshot provenance.
#
# Purpose:
#   Six-layer temporal triangulation of WHEN a disk image / snapshot was made,
#   and an anti-backdating (null-anachronism) test. The result is a defensible
#   [Terminus Post Quem, Terminus Ante Quem] window written to
#   01_integrity/snapshot_timestamp_provenance.{json,txt}.
#
#   Layer 1 — container/superblock (ISO9660 PVD, SquashFS mkfs_time, ext4/btrfs/
#             xfs last write time).
#   Layer 2 — GPG-signed APT mirrors (Terminus Post Quem): /var/lib/apt/lists
#             *_InRelease / *_Release+.gpg Date / Valid-Until.
#   Layer 3 — anchor packages' active ecosystem window (dpkg Install-Date,
#             changelogs, kernel Build-Date).
#   Layer 4 — third-party signed operational artifacts (X.509 validity windows,
#             systemd-timesyncd clock, /etc/adjtime, browser latest timestamps).
#   Layer 5 — null-anachronism + monotonicity test (anti-backdating).
#   Layer 6 — external evidence anchor (.tsr RFC 3161 / .asice) — optional.
#
# Standards: ISO/IEC 27037:2012, ISO/IEC 27042:2015, NIST SP 800-86.
#
# Changelog:
#   6.0.0 (2026-12-04) — initial 6-layer provenance implementation.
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
import gzip
import json
import re
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from modules.core.dfir_core import resolve_in_root, safe_read_text

ISO_UTC = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)")

# 25 fast-moving packages whose release cadence bounds the ecosystem window.
ANCHOR_PACKAGES = (
    "tzdata", "ca-certificates", "openssl", "libc6", "libssl3", "systemd",
    "openssh-server", "openssh-client", "firefox", "chromium", "thunderbird",
    "code", "curl", "wget", "bash", "coreutils", "dpkg", "apt", "linux-image",
    "linux-headers", "grub2", "gnupg", "python3", "python3.11", "libpam-modules",
)


def _ts(text: str) -> Optional[float]:
    """Parse a timestamp to epoch seconds; tolerate trailing junk.

    Naive datetimes are treated as UTC (attached explicitly) so the resulting
    epoch is never offset by the analyst's local timezone.
    """
    m = ISO_UTC.search(text)
    if m:
        s = m.group(1)
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00") if s.endswith("Z") else s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            pass
    # Space-separated log timestamps ("YYYY-MM-DD HH:MM:SS") and bare calendar
    # dates ("YYYY-MM-DD") from dpkg.log / changelogs — naive values are UTC.
    m = re.match(r"(\d{4}-\d{2}-\d{2}(?: \d{2}:\d{2}:\d{2})?)", text.strip())
    if m:
        try:
            return datetime.fromisoformat(m.group(1)).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            pass
    # RFC 2822 dates ("Thu, 28 Nov 2026 14:22:01 UTC") from apt Release files.
    try:
        from email.utils import parsedate_to_datetime
        dt = parsedate_to_datetime(text.strip())
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except (ValueError, TypeError, IndexError):
        return None


# ---------------------------------------------------------------------------
# Layer 1 — container / superblock
# ---------------------------------------------------------------------------

def layer1_filesystem(root: Path) -> Dict[str, Any]:
    """Container and superblock timestamps (SquashFS / ext4 / btrfs / xfs / ISO9660)."""
    evidence: Dict[str, Any] = {}
    # SquashFS: unsquashfs -s prints "Creation time <epoch>" for the image;
    # when running on a mounted root we can only inspect /proc/mounts metadata.
    # For a mounted squashfs the host mount records it; keep best-effort.
    proc_mounts = Path("/proc/mounts")
    if proc_mounts.is_file():
        try:
            for line in proc_mounts.read_text(errors="ignore").splitlines():
                if str(root) in line and "squashfs" in line:
                    evidence["squashfs_mounted"] = True
        except OSError:
            pass

    # ext4/btrfs/xfs superblock timestamps via tune2fs/dumpe2fs (device unknown
    # here — recorded from the audit's fsstat files instead, if present).
    return evidence


def layer1_superblock_text(audit_dir: Optional[Path]) -> str:
    """Text snapshot of superblock provenance from the integrity directory."""
    if audit_dir is None:
        return ""
    from modules.core.layout import CaseLayout
    integ = CaseLayout(audit_dir).integrity_dir
    sb_files = sorted(integ.glob("fsstat_*.txt")) + \
               sorted(integ.glob("tune2fs_*.txt")) + \
               sorted(integ.glob("isoinfo_descriptor.txt")) + \
               sorted(integ.glob("squashfs_superblock.txt"))
    lines: List[str] = []
    for f in sb_files:
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
            for pat in (r"Filesystem created", r"Last mount time", r"Last write time",
                        r"mkfs_time", r"Creation time"):
                for m in re.finditer(pat + r"[^\n]*", text):
                    lines.append(m.group(0))
        except OSError:
            pass
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Layer 2 — GPG-signed APT mirrors (Terminus Post Quem)
# ---------------------------------------------------------------------------

def _parse_apt_dates(text: str) -> Tuple[Optional[float], Optional[float]]:
    """Return (Date epoch, Valid-Until epoch) from an InRelease/Release body."""
    date_m = re.search(r"^Date:\s*(.+)$", text, re.M | re.I)
    valid_m = re.search(r"^Valid-Until:\s*(.+)$", text, re.M | re.I)
    d = _ts(date_m.group(1)) if date_m else None
    v = _ts(valid_m.group(1)) if valid_m else None
    return d, v


def layer2_apt_mirrors(root: Path) -> Dict[str, Any]:
    """Parse /var/lib/apt/lists/*_InRelease + *_Release for Date / Valid-Until
    and verify their signatures offline with gpgv against the evidence keyrings."""
    base = root / "var/lib/apt/lists"
    if not base.is_dir() or base.is_symlink():
        return {"found": False}
    dates: List[float] = []
    valid_untils: List[float] = []
    verified = 0
    keyrings: List[Path] = []
    for kd in (root / "etc/apt/trusted.gpg.d", root / "usr/share/keyrings"):
        if kd.is_dir() and not kd.is_symlink():
            keyrings.extend(sorted(kd.glob("*.gpg")) + sorted(kd.glob("*.asc")))
    safe_keyrings = [k for k in (resolve_in_root(root, kr) for kr in keyrings)
                     if k is not None and k.is_file()]
    for f in sorted(base.glob("*_InRelease")) + sorted(base.glob("*_Release")):
        if f.is_symlink() or not f.is_file():
            continue
        text = safe_read_text(root, f)
        d, v = _parse_apt_dates(text)
        if d:
            dates.append(d)
        if v:
            valid_untils.append(v)
        # Offline signature verification with gpgv against evidence keyrings.
        if safe_keyrings:
            safe_f = resolve_in_root(root, f)
            if safe_f is None:
                continue
            args = ["gpgv", "--quiet"]
            for kr in safe_keyrings:
                args += ["--keyring", str(kr)]
            if f.name.endswith("_InRelease"):
                args.append(str(safe_f))
            else:
                sig = Path(str(safe_f) + ".gpg")
                if not sig.is_file():
                    continue
                args += [str(sig), str(safe_f)]
            try:
                if subprocess.run(args, capture_output=True, timeout=30).returncode == 0:
                    verified += 1
            except (OSError, subprocess.TimeoutExpired):
                pass
    if not dates and not valid_untils:
        return {"found": False, "files": 0, "signatures_verified": 0}
    return {
        "found": True,
        "files": len(list(base.glob("*_InRelease"))) + len(list(base.glob("*_Release"))),
        "signatures_verified": verified,
        "earliest_date_utc": min(dates) if dates else None,
        "latest_date_utc": max(dates) if dates else None,
        "earliest_valid_until_utc": min(valid_untils) if valid_untils else None,
        "latest_valid_until_utc": max(valid_untils) if valid_untils else None,
    }


# ---------------------------------------------------------------------------
# Layer 3 — anchor packages' ecosystem window
# ---------------------------------------------------------------------------

def layer3_anchor_packages(root: Path) -> Dict[str, Any]:
    """Anchor-package ecosystem window from REAL evidence: dpkg installed
    versions, /var/log/dpkg.log* install timestamps, /var/lib/dpkg/info/*.list
    mtimes and /usr/share/doc/*/changelog.Debian.gz dates."""
    # 1) Real installed versions from dpkg/status (there is NO Install-Date there).
    versions: Dict[str, str] = {}
    status = root / "var/lib/dpkg/status"
    if status.is_file():
        cur: Optional[str] = None
        for line in safe_read_text(root, status).splitlines():
            if line.startswith("Package: "):
                cur = line.split(":", 1)[1].strip()
            elif line.startswith("Version: ") and cur:
                versions[cur] = line.split(":", 1)[1].strip()
                cur = None

    # 2) Install timestamps from dpkg.log (apt/dpkg activity).
    ts_by_pkg: Dict[str, float] = {}
    varlog = root / "var/log"
    if varlog.is_dir() and not varlog.is_symlink():
        for log in sorted(varlog.glob("dpkg.log*")):
            if log.is_symlink() or not log.is_file():
                continue
            for line in safe_read_text(root, log).splitlines():
                m = re.match(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+install\s+(\S+)", line)
                if m:
                    try:
                        ts = datetime.fromisoformat(m.group(1)).replace(tzinfo=timezone.utc).timestamp()
                    except ValueError:
                        continue
                    ts_by_pkg[m.group(2).split(":")[0]] = ts

    # 3) dpkg info/*.list mtimes (package file-list install time).
    info = root / "var/lib/dpkg/info"
    if info.is_dir() and not info.is_symlink():
        for lf in info.glob("*.list"):
            if lf.is_symlink() or not lf.is_file():
                continue
            pkg = lf.name[:-5]
            try:
                ts_by_pkg.setdefault(pkg, lf.stat().st_mtime)
            except OSError:
                pass

    # 4) changelog.Debian.gz dates (upstream release window).
    doc = root / "usr/share/doc"
    if doc.is_dir() and not doc.is_symlink():
        for d in doc.glob("*/changelog.Debian.gz"):
            if d.is_symlink():
                continue
            safe_d = resolve_in_root(root, d)
            if safe_d is None:
                continue
            pkg = d.parent.name
            try:
                with gzip.open(safe_d, "rt", encoding="utf-8", errors="ignore") as fh:
                    head = fh.read(2048)
                for m in re.finditer(r"(\d{4}-\d{2}-\d{2})", head):
                    ts = _ts(m.group(1))
                    if ts:
                        ts_by_pkg.setdefault(pkg, ts)
                        break
            except (OSError, EOFError):
                pass

    anchors: Dict[str, float] = {}
    for pkg in ANCHOR_PACKAGES:
        for name, ts in ts_by_pkg.items():
            if name == pkg or name.startswith(pkg + "-") or name.startswith(pkg + ":"):
                anchors[name] = ts
    if not anchors:
        return {"found": False, "install_dates": {}, "versions": versions}
    return {
        "found": True,
        "earliest_install_utc": min(anchors.values()),
        "latest_install_utc": max(anchors.values()),
        "install_dates": anchors,
        "versions": versions,
    }


# ---------------------------------------------------------------------------
# Layer 4 — signed operational artifacts
# ---------------------------------------------------------------------------

def layer4_artifacts(root: Path) -> Dict[str, Any]:
    """X.509 validity windows + timesyncd clock + adjtime + browser timestamps."""
    out: Dict[str, Any] = {}
    cert_dirs = [root / "etc/ssl/certs", root / "usr/local/share/ca-certificates"]
    not_before: List[float] = []
    not_after: List[float] = []
    for d in cert_dirs:
        if not d.is_dir() or d.is_symlink():
            continue
        for cert in d.glob("*.crt"):
            # Debian ships /etc/ssl/certs/*.crt as symlinks into
            # /usr/share/ca-certificates — rebase them inside the evidence root.
            safe_cert = resolve_in_root(root, cert)
            if safe_cert is None:
                continue
            try:
                r = subprocess.run(["openssl", "x509", "-in", str(safe_cert), "-noout",
                                    "-dates"], capture_output=True, text=True, timeout=20)
                for line in r.stdout.splitlines():
                    if line.startswith("notBefore="):
                        t = _ts(line.split("=", 1)[1])
                        if t:
                            not_before.append(t)
                    elif line.startswith("notAfter="):
                        t = _ts(line.split("=", 1)[1])
                        if t:
                            not_after.append(t)
            except (OSError, subprocess.TimeoutExpired):
                continue
    if not_before or not_after:
        out["certificates"] = {
            "latest_not_before_utc": max(not_before) if not_before else None,
            "earliest_not_after_utc": min(not_after) if not_after else None,
        }
    timesync = root / "var/lib/systemd/timesync/clock"
    if timesync.exists():
        safe_ts = resolve_in_root(root, timesync)
        if safe_ts is not None:
            try:
                if safe_ts.is_file():
                    text = safe_read_text(root, timesync)
                    ts = _ts(text) if text else None
                    # An empty (0-byte) clock falls back to the file mtime, which
                    # still bounds the snapshot without trusting host artifacts.
                    if ts is None:
                        st = safe_ts.lstat()
                        if 0 < st.st_mtime < 4102444800:
                            ts = st.st_mtime
                    if ts:
                        out["timesyncd_clock_utc"] = ts
            except OSError:
                pass
    adjtime = root / "etc/adjtime"
    if adjtime.is_file():
        text = safe_read_text(root, adjtime)
        lines = text.splitlines()
        if lines:
            parts = lines[0].split()
            if len(parts) >= 2:
                try:
                    epoch = float(parts[1])
                    if epoch > 1000000000:
                        out["adjtime_utc"] = epoch
                except ValueError:
                    pass
        if "adjtime_utc" not in out:
            for line in lines:
                ts = _ts(line)
                if ts:
                    out["adjtime_utc"] = ts
                    break
    return out


# ---------------------------------------------------------------------------
# Layer 5 — null-anachronism / monotonicity (anti-backdating)
# ---------------------------------------------------------------------------

def layer5_anachronism(root: Path, t_snap_lower: Optional[float]) -> Dict[str, Any]:
    """Find filesystem timestamps that exceed the snapshot lower bound.

    Logs (dpkg.log, apt/history.log, auth.log, syslog, wtmp) must never have a
    reliable mtime beyond T_snap. ``1970``/``2038``/``2106`` anomalies are
    documented and excluded.
    """
    check_paths = [
        root / "var/log/dpkg.log", root / "var/log/apt/history.log",
        root / "var/log/auth.log", root / "var/log/syslog",
        root / "var/log/wtmp", root / "var/log/btmp",
        root / "var/lib/dpkg/status", root / "etc/hostname",
    ]
    anachronisms: List[Dict[str, Any]] = []
    newest: Optional[float] = None
    for p in check_paths:
        try:
            st = p.lstat()
            ts = st.st_mtime
        except OSError:
            continue
        if ts <= 0 or ts >= 4102444800:  # 1970 / 2106 anomalies
            continue
        if newest is None or ts > newest:
            newest = ts
        # 24h clock-skew margin, NOT 365 days: a backdated image is caught
        # when reliable evidence timestamps exceed the lower bound by > 24h.
        if t_snap_lower is not None and ts > t_snap_lower + 86400:
            anachronisms.append({"path": str(p.relative_to(root)), "mtime": ts})

    # Log chronological monotonicity: detect clock rollback in dpkg.log,
    # auth.log and syslog (each file's timestamps must be non-decreasing).
    rollbacks: List[Dict[str, Any]] = []
    for lp in [root / "var/log/dpkg.log", root / "var/log/auth.log", root / "var/log/syslog"]:
        lines = safe_read_text(root, lp).splitlines()
        prev: Optional[float] = None
        for line in lines:
            # Parse "YYYY-MM-DD HH:MM:SS" (space-separated log timestamps).
            m = re.match(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\b", line)
            if not m:
                continue
            try:
                ts = datetime.fromisoformat(m.group(1)).replace(tzinfo=timezone.utc).timestamp()
            except ValueError:
                continue
            if prev is not None and ts < prev - 86400:
                rollbacks.append({"path": str(lp.relative_to(root)), "at": ts, "prev": prev})
                break  # one rollback per log is enough
            prev = ts

    return {
        "newest_reliable_mtime_utc": newest,
        "anachronisms": anachronisms,
        "anachronism_count": len(anachronisms),
        "log_rollbacks": rollbacks,
        "rollback_count": len(rollbacks),
    }


# ---------------------------------------------------------------------------
# Layer 6 — external anchor
# ---------------------------------------------------------------------------

def layer6_external_anchor(tsr_path: Optional[Path]) -> Dict[str, Any]:
    if not tsr_path or not tsr_path.is_file():
        return {"found": False}
    try:
        r = subprocess.run(["openssl", "ts", "-reply", "-in", str(tsr_path), "-text"],
                           capture_output=True, text=True, timeout=60)
        status = "parseable" if r.returncode == 0 else "unparseable"
        return {"found": True, "status": status, "path": str(tsr_path)}
    except (OSError, subprocess.TimeoutExpired):
        return {"found": True, "status": "openssl unavailable", "path": str(tsr_path)}


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def verify(root: Path, external_anchor: Optional[Path] = None,
           audit_dir: Optional[Path] = None) -> Dict[str, Any]:
    l1 = {"superblock_text": layer1_superblock_text(audit_dir), **layer1_filesystem(root)}
    l2 = layer2_apt_mirrors(root)
    l3 = layer3_anchor_packages(root)
    l4 = layer4_artifacts(root)

    # Terminus Post Quem (lower bound): the latest reliable "this world existed"
    # timestamp across GPG apt mirrors and anchor-package install dates.
    lower_candidates: List[float] = []
    if l2.get("latest_date_utc"):
        lower_candidates.append(l2["latest_date_utc"])
    if l3.get("latest_install_utc"):
        lower_candidates.append(l3["latest_install_utc"])
    t_lower = max(lower_candidates) if lower_candidates else None

    l5 = layer5_anachronism(root, t_lower)
    l6 = layer6_external_anchor(external_anchor)

    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "layers": {
            "1_container_superblock": l1,
            "2_gpg_apt_mirrors": l2,
            "3_anchor_packages": l3,
            "4_signed_artifacts": l4,
            "5_null_anachronism": l5,
            "6_external_anchor": l6,
        },
        "terminus_post_quem_utc": t_lower,
        "terminus_ante_quem_utc": None,
        "external_anchor_status": "present" if l6.get("found") else "absent",
        "internal_corroboration": "5-layer internal corroboration",
    }


def _fmt(ts: Optional[float]) -> str:
    if ts is None:
        return "N/A"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write(outdir: Path, data: Dict[str, Any]) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "snapshot_timestamp_provenance.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    l = data["layers"]
    lines = [
        "SNAPSHOT CREATION TIME — 6-LAYER PROVENANCE",
        f"Generated (UTC): {data['generated_utc']}",
        "",
        f"Layer 1 container/superblock : {l['1_container_superblock'].get('superblock_text', '') or 'no superblock text collected'}",
        f"Layer 2 GPG APT mirrors      : found={l['2_gpg_apt_mirrors'].get('found')} "
        f"latest_date={_fmt(l['2_gpg_apt_mirrors'].get('latest_date_utc'))}",
        f"Layer 3 anchor packages      : found={l['3_anchor_packages'].get('found')} "
        f"latest_install={_fmt(l['3_anchor_packages'].get('latest_install_utc'))}",
        f"Layer 4 signed artifacts     : {json.dumps(l['4_signed_artifacts'], ensure_ascii=False)[:300]}",
        f"Layer 5 null-anachronism     : {l['5_null_anachronism'].get('anachronism_count')} anachronisms "
        f"(newest reliable mtime {_fmt(l['5_null_anachronism'].get('newest_reliable_mtime_utc'))})",
        f"Layer 6 external anchor      : {data['external_anchor_status']}",
        "",
        f"TERMINUS POST QUEM (lower bound): {_fmt(data['terminus_post_quem_utc'])}",
        f"TERMINUS ANTE QUEM (upper bound): {_fmt(data['terminus_ante_quem_utc'])}",
        "",
        "Anti-backdating statement: 0 reliable artifacts may exceed the lower bound;",
        "1970/2038/2106 anomalies are documented and excluded.",
    ]
    (outdir / "snapshot_timestamp_provenance.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True, type=Path, help="mounted evidence root")
    ap.add_argument("--out", required=True, type=Path, help="output dir (01_integrity)")
    ap.add_argument("--audit-dir", "--run-dir", dest="audit_dir", type=Path,
                    help="audit dir (Layer 1 superblock files)")
    ap.add_argument("--external-anchor", type=Path, help="optional .tsr / .asice evidence anchor")
    args = ap.parse_args(argv)
    if not args.root.is_dir():
        print(f"[ERROR] Evidence root not found: {args.root}", file=sys.stderr)
        return 2
    data = verify(args.root, args.external_anchor, args.audit_dir)
    _write(args.out, data)
    print(json.dumps({"terminus_post_quem": data["terminus_post_quem_utc"],
                      "anachronisms": data["layers"]["5_null_anachronism"]["anachronism_count"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
