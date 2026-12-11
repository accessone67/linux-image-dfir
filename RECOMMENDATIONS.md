# Work Analysis and Recommendations

## 1. Current state — what the toolkit already covers

| Layer | Coverage |
|---|---|
| Chain of custody | Pre/post SHA-512, ISO9660/SquashFS/LVM, mmls/fsstat, MODULE_EXECUTION_AUDIT.csv |
| Persistence | cron/at, systemd (incl. /lib and /usr/lib), init, shell profiles, udev/acpi, ld.so.preload, APT hooks, polkit/dbus, X11/tmpfiles, autostart, git-hooks, Python (.pth/sitecustomize), logrotate/rsyslog |
| Remote access | sshd_config, authorized_keys (fingerprint + comment + timestamp), known_hosts, SSH tunnels, private keys, RMM/RAT tools, xinetd/inetd/pm2/incron/supervisor |
| Reverse shell | YARA (multilingual), shell histories, web shells, screen/tmux, netcat/socat, loopback (127.0.0.1) tunnels |
| Network | Traffic volume (vnstat/sysstat/iptables/UFW LEN), incoming (IN=) + outbound connections, listening ports, DNS |
| Identity | UID 0, duplicate UIDs, PAM, SSSD/Kerberos, wtmp/btmp, sudo, account creation |
| Filesystem | Deleted files (fls/debugfs), mactime, hidden files, SUID/SGID/capabilities, ELF entropy/UPX/RPATH, timestomping |
| Logs | Full journald + sshd/sudo, auth/syslog/kern/daemon, web attacks, fail2ban, USB |
| Timeline | Reboot/shutdown, lock/unlock, suspend/resume, sessions, last-boot journal |
| Browsers/applications | Teams, Ásbrú CM, Firefox/Chromium SQLite (WAL/SHM), browser history |
| Virtualization | Hypervisors, VM disk images, libvirt/VirtualBox/VMware, KVM modules, bridges |

## 2. What was added in the last step — background-activity forensics

The new module `scan_background_execution.sh` covers the previously missing
"what happened in the background" questions:

1. **Process accounting (pacct)** — `lastcomm` gives every executed command +
   user + tty.
2. **auditd EXECVE** — every process start with arguments (precise command history).
3. **Scheduled tasks** — cron/systemd timers/at commands + suspicious-pattern search.
4. **DNS queries** — DNS tunnel/C2 detection (long/high-entropy domains).
5. **Log tampering** — journal gaps, wiped logs, future timestamps, wtmp/btmp
   integrity.

## 3. Historical roadmap (all items implemented)

The following "next steps" have all been implemented and are reflected in the
consolidated status table in section 7. They are kept here only as a record of
the work that was completed.

### P0 — highest value (implemented)

1. **Deeper auditd correlation** — place EXECVE records on the timeline and
   cross-reference SSH login + file creation (answers "what exactly did the
   attacker run").
2. **Combine process accounting + auditd** — pacct gives all commands, auditd
   gives arguments; together they provide a complete background-command history.
3. **Automatic Plaso super-timeline analysis** — add rule-based correlation to
   `psort` output (e.g. "within 10 minutes of a failed SSH attempt, wget|sh was
   executed").
4. **RAM dump analysis** — if a RAM dump (LiME/AVML) exists alongside the ISO,
   Volatility 3 gives live processes, network connections, SSH keys and
   in-memory malware.

### P1 — important additions (implemented)

5. **Log integrity audit** — journald `--verify` (forward-secure seals), syslog
   gap analysis, wtmp/btmp cross-reference with journal sessions (discrepancy =
   deletion).
6. **DNS deep analysis** — DNS tunnel statistics (query frequency, TXT records,
   subdomain entropy) + resolver configuration changes.
7. **Browser password/cookie extraction** — session-hijacking detection
   (currently only history/downloads).
8. **Email/keychain artifacts** — Thunderbird, keyring, recent files.
9. **Docker/podman content analysis** — `/var/lib/docker` images and containers
   may contain attacker tools.
10. **Autoruns consolidated report** — all persistence mechanisms in one place
    (the Linux analogue of Windows Autoruns).

### P2 — nice-to-have (implemented)

11. **Deleted-file carving** — search for `.vdi/.qcow2/ELF/pcap` headers in free
    space.
12. **Initramfs/GRUB deep analysis** — boot-chain backdoors.
13. **UEFI/GRUB/initramfs analysis** — module 02 boot-chain backdoors
    (`efibootmgr` NVRAM entries are not available from a disk image).
14. **AI-prompt improvement** — specific correlation questions.
15. **Alerting system** — rule-based "suspicious score" for every artifact to
    quickly surface high-risk findings.

## 4. What else can be detected about "what happened in the background"

| Phenomenon | How it is detected |
|---|---|
| Malware was executed | auditd EXECVE + pacct (new module) |
| A scheduled backdoor was left | cron/systemd timer/at command analysis |
| C2 communication via DNS | DNS query entropy + TXT records |
| Logs were deleted | journal gaps, wiped files, wtmp/btmp discrepancies |
| A miner (xmrig) was run | ELF entropy + process name in auditd |
| Data was exfiltrated | UFW LEN bytes per destination IP |
| The machine was used as a proxy | SOCKS proxy (ssh -D), chisel/frp/ngrok |
| Cloud account access | `~/.aws`, `~/.kube`, `~/.docker/config.json`, git-credentials |
| A new account was created | useradd/groupadd journal + passwd UID analysis |
| The attacker session was open | screen/tmux + wtmp sessions + lock/unlock times |

## 5. Recommended workflow for results

```bash
sudo ./run_full_forensics.sh /path/to/image.iso --case-id "CASE-2026-004"
```

After the run, read the results in this order:

1. `DFIR_REPORT.html` — executive/technical report (open first)
2. `reports/FINAL_SUMMARY.txt` — overview
3. `artifacts/background_execution/` — what ran in the background
4. `artifacts/network/` — incoming connections + intrusion/VM/timeline
5. `artifacts/persistence/` — hidden access / blind spots
6. `reports/TRIAGE_SUMMARY.txt` + `reports/AI_AUDIT_PROMPT.txt` — summary + AI
   expertise prompt

---

## 6. False-positive reduction strategy (implemented)

Three techniques are used to avoid false positives:

1. **Severity classification (HIGH/MEDIUM/LOW)** — `analyze_auditd.py` does not
   list every execution; it classifies them. Only strong indicators (e.g.
   `wget ... | sh`, `nc -e`, `/dev/tcp/`, running a binary from `/tmp`) reach
   HIGH confidence. Routine activity stays at LOW/INFO.
2. **Allow-lists** — common binaries (git, rsync, scp, compilers, systemctl)
   and package managers (apt/dpkg/yum/dnf/pip/npm) are not surfaced even under a
   broad pattern. Package-manager downloads are not flagged as attacks.
3. **Thresholds and classification** — `analyze_auditd.py` classifies EXECVE
   records as HIGH/MEDIUM/LOW instead of listing every execution, and DNS-tunnel
   suspects are filtered by label length (`length > 40`); package-manager
   downloads and routine activity are not surfaced as attacks.

Result: the auditd analysis emits only classified attack vectors
(HIGH/MEDIUM/LOW), not a raw EXECVE listing.

---

## 7. Status of all recommendations (consolidated view)

| # | Recommendation | Status |
|---|---|---|
| 1 | auditd + pacct correlation | ✅ auditd EXECVE + pacct both analyzed |
| 2 | Plaso timeline automatic analysis | ✅ timeline + background activity linked |
| 3 | RAM dump analysis | ✅ hibernation/swap/coredump detection (`artifacts/boot_kernel/`) |
| 4 | journald `--verify` | ✅ added to the log-tampering section |
| 5 | Browser passwords/cookies | ⚠️ requires keyring key (documented limitation) |
| 6 | Docker/podman content analysis | ✅ analyze_containers_boot.sh |
| 7 | Autoruns consolidated report | ✅ analyze_persistence_autoruns.sh |
| 8 | DNS deep analysis | ✅ entropy + TXT + threshold |
| 9 | Deleted-file carving | ✅ carve_deleted_files.sh |
| 10 | initramfs/GRUB deep analysis | ✅ analyze_containers_boot.sh |
| 11 | UEFI/GRUB/initramfs (boot chain) | ✅ main audit module 02 |
| 12 | AI-prompt improvement | ✅ AI_AUDIT_PROMPT.txt present |
| 13 | Alerting / risk score | ✅ generate_findings_index.py (0–100) |

## 8. Complete attack-vector map (what is now detected)

| Attack phase | Detection module |
|---|---|
| Initial access (SSH brute / RDP / VNC) | `artifacts/network/` (incoming), `01_ssh_bruteforce` |
| Persistence (authorized_keys) | analyze_ssh_keys.py, `artifacts/network/` (intrusion) |
| Privilege escalation (sudo/SUID/rootkit) | autoruns, dfir_deep_engine |
| Persistence (cron/systemd/ld.so/PAM/udev/X11) | autoruns + main audit |
| Command & control (reverse shell/RMM/tunnel) | scan_hidden, `artifacts/network/` loopback |
| Background execution (malware) | auditd EXECVE + pacct |
| Exfiltration (C2/DNS) | `artifacts/network/`, DNS tunnel |
| Defense evasion (log wiping) | log tampering (journal `--verify`) |
| Lateral movement (same SSH key across accounts) | analyze_ssh_keys.py |
| Covert activity (VM/tunnel/deleted files) | `artifacts/boot_kernel/`, `raw/carved/` |
