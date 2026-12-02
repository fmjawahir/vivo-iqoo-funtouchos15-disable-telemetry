# Contributing to `vivo-iqoo-funtouchos15-disable-telemetry`

Thank you for helping improve this telemetry audit and non-root hardening guide for Vivo / iQOO devices. Because this project documents low-level Android / Funtouch OS internals and modifies system flags via ADB, contributions must follow strict **PII redaction**, **evidence labeling**, **safety**, and **cross-script parity** standards.

---

## Table of Contents

- [What Contributions Are Welcome](#what-contributions-are-welcome)
- [Mandatory PII Redaction Checklist](#mandatory-pii-redaction-checklist)
- [Read-Only Audit & Evidence Standards](#read-only-audit--evidence-standards)
- [Non-Negotiable Safety Rules](#non-negotiable-safety-rules)
- [Safe Read-Only Collection Commands](#safe-read-only-collection-commands)
- [Script & Documentation Parity Rules](#script--documentation-parity-rules)
- [Pull Request Checklist](#pull-request-checklist)
- [License](#license)

---

## What Contributions Are Welcome

- **Firmware & Regional Audit Diffs:** Read-only observations from other Funtouch OS 15 / OriginOS builds, Android versions, MediaTek vs. Qualcomm SoC models, or regional variants (`eu`, `in`, `ru`, `cn`, `id`, etc.).
- **Component-Level & VGC Protection Reports:** Verified results from testing Step 5.2 component disables (`pm disable <pkg>/<cmp>`) or identifying packages blocked by `/vgc/` (`mCoreAppsSet`, `mBlockDeleteSet`, `mNotUninstallableList`, `mBlockDisableComponent*`) on specific firmware releases.
- **Telemetry Domain Blocklist Updates:** New telemetry/analytics endpoints from `/oem/etc/domains/*` or APK assets, regional host variants, or false-positive reports (especially distinguishing pure telemetry hosts from hybrid OTA, Vivo Account/Cloud, and Vivo Push hosts documented in Section D of [README.md](README.md)).
- **Script & Documentation Fixes:** Bug fixes, portability improvements, or cleaner diagnostics in [scripts/disable-telemetry.sh](scripts/disable-telemetry.sh), [scripts/disable-telemetry.ps1](scripts/disable-telemetry.ps1), [scripts/revert-telemetry.sh](scripts/revert-telemetry.sh), [scripts/revert-telemetry.ps1](scripts/revert-telemetry.ps1), and [README.md](README.md).

---

## Mandatory PII Redaction Checklist

Before posting **any** issue attachment, log excerpt, `dumpsys` snippet, `settings` dump, or pull request data, **strip all personal and device-specific identifiers**:

- [ ] **ADB Serials:** `adb devices` output, `ro.serialno`, `ro.boot.serialno`, and `-s <SERIAL>` strings
- [ ] **Hardware & Device Identifiers:** IMEIs, MEIDs, UFSID (`ufsId`), `android_id`, `bluetooth_address`, `net.hostname`, `ro.boot.securebootkeyhash`, `sys.vivo.dota_info*`, `sys.vivo.gksnum`, `vendor.fingerprint.qrcode`, `nfc.auth.endata`
- [ ] **SIM, Carrier & Push Identifiers:** IMSI, `subscriberId`, phone numbers, `gsm.*` / `ril.*` / `persist.radio.sim*`, `com.vivo.pushservice.*client_id`, `com.vivo.pushservice.other`
- [ ] **Account & Device Names:** Email addresses, Vivo/Google account identifiers, `device_name`, `vivo_device_name`, `wifi_hotspot_default_name`
- [ ] **Network Identifiers:** Wi-Fi SSIDs, BSSIDs, MAC addresses, and local/public/gateway/DNS IP addresses
- [ ] **Personal Usage & App Lists:** Third-party user-installed package lists (`pm list packages -3` personal apps), raw `settings get system sdc_app_jump`, raw `settings get system scene_brightness_change_sdc`, `dumpsys content_capture` / `dumpsys autofill` session histories, `dumpsys usagestats` app timestamps, and `dumpsys dropbox` crash payloads

---

## Read-Only Audit & Evidence Standards

Every technical claim submitted in an issue or pull request **must explicitly separate and label** its evidence source:

1. **(a) Live Read-Only Baseline:** Directly observed via read-only `adb shell` inspection (`settings`, `getprop`, `dumpsys`, `pm list`, `ps -A`) on a stated device model and build string.
2. **(b) Static APK / Framework Bytecode & Config Proof:** Verified in decoded `AndroidManifest.xml`, Dalvik disassembly, `/system/framework/*.jar`, or `/oem/etc/domains/*`.
3. **(c) Live Mutation-Tested on Device:** Actually executed on hardware — include the exact command(s), firmware build, observed exit code/output, whether `VGC` blocked any call, and whether behavior persisted after a reboot.

> Do **not** present derived or static-only commands as live-tested on hardware unless you ran them and verified the outcome.

---

## Non-Negotiable Safety Rules

All pull requests modifying [README.md](README.md) or the helper scripts under `scripts/` must preserve these safety invariants:

- **Never auto-disable core `android.uid.system` (`uid=1000`) packages:** `com.vivo.sps`, `com.vivo.daemonService`, `com.vivo.pem`, `com.vivo.abe`, `com.vivo.aiengine`, and `com.android.bbklog`.
- **Never disable core Android/OEM packages at package level:** `com.google.android.gms`, `com.android.launcher3`, and `com.android.mms`.
- **Never auto-disable `com.facemoji.lite.vivo`:** Because it is the preinstalled default IME on Funtouch OS 15, scripts may only print a manual warning telling users to install and switch to another keyboard first.
- **Never disable `global:netstats_enabled` (`0`) automatically:** Disabling it can break Android's per-app Data Usage screen in Settings.
- **Fail gracefully on VGC-protected packages:** Package or component disables blocked by Vivo's `VivoPmsImpl->isNotUninstallable` / `VGC` lists must log a warning and continue rather than aborting mid-run.

---

## Safe Read-Only Collection Commands

Use the read-only commands below when gathering firmware diffs for a new Vivo/iQOO model or build, then sanitize every output against the [Mandatory PII Redaction Checklist](#mandatory-pii-redaction-checklist) before posting:

```sh
# 1. Build, SoC, overseas/COTA/VGC flags, & active users
adb shell getprop | grep -E "ro\.product\.model|ro\.build\.display|ro\.vivo\.|ro\.vgc\.|persist\.vivo\.|persist\.sys\.(vivolog|log|is_wlan_log)"
adb shell pm list users

# 2. Package inventory & pre-existing disabled/suspended state
adb shell pm list packages -f -s -u
adb shell pm list packages -d -u

# 3. Settings & device_config telemetry keys (inspect and redact before sharing!)
adb shell settings list system
adb shell settings list secure
adb shell settings list global
adb shell cmd device_config list

# 4. Live runtime telemetry subsystems
adb shell dumpsys epm
adb shell dumpsys content_capture
adb shell dumpsys adservices_manager
adb shell dumpsys jobscheduler
adb shell cmd deviceidle whitelist

# 5. Overseas / regional domain mappings (read-only)
adb shell ls -1 /oem/etc/domains/
adb shell head -n 5 /oem/etc/domains/*
```

> **Windows PowerShell tip:** Replace `grep -E` with `Select-String -Pattern` and inspect saved files locally (`backups/`, `backup_*.txt` — both already ignored in [.gitignore](.gitignore)) before uploading excerpts.

---

## Script & Documentation Parity Rules

Whenever you add, remove, or modify a command, package, component, setting, or CLI flag:

1. **Maintain 1:1 Parity Across All Five Artifacts:**
   - [README.md](README.md) (Quick Start flag table & Steps 0–8)
   - [scripts/disable-telemetry.sh](scripts/disable-telemetry.sh)
   - [scripts/disable-telemetry.ps1](scripts/disable-telemetry.ps1)
   - [scripts/revert-telemetry.sh](scripts/revert-telemetry.sh)
   - [scripts/revert-telemetry.ps1](scripts/revert-telemetry.ps1)
2. **Preserve CLI Flag Parity:**
   - Disable flags: `-s`/`--serial` (`-Serial`), `--tier-b` (`-TierB`), `--include-play-protect` (`-IncludePlayProtect`), `--components` (`-Components`), `--user-999` (`-User999`), `--private-dns` (`-PrivateDns`), `--no-backup` (`-NoBackup`), `--dry-run` (`-DryRun`), `-h`/`--help` (`-Help`/`-h`/`Get-Help`).
   - Revert flags: matching scope flags plus `--all` (`-All`) and `--restore-stock-optouts` (`-RestoreStockOptouts`), with `--private-dns` / `-PrivateDns` as a boolean switch to clear Private DNS.
3. **Preserve Revert & Dual-App Symmetry:**
   - Any new setting, `device_config` override, package, component, AppOps rule, listener revoke, or Doze change added to `disable-telemetry` must have an exact symmetric revert in `revert-telemetry` (using `settings delete` when the stock baseline was `null`, and preserving documented baseline notes such as `telecom_server_clip_board_data 0` and `device_config_sync_disabled`).
   - Any change affecting Dual-App (`User 999`) must stay gated under `--user-999` / `-User999` and check cleanly if User 999 is absent.
4. **Line Endings & Local Validation (Non-Mutating):**
   - Keep **LF (`\n`) line endings only** on `*.sh` files (zero `\r` bytes; enforced via [.gitattributes](.gitattributes)). Keep `*.ps1` scripts compatible with both Windows PowerShell 5.1 and PowerShell 7+.
   - Validate all modified scripts locally before opening a PR:

     ```sh
     # Bash syntax & CRLF check
     bash -n scripts/disable-telemetry.sh scripts/revert-telemetry.sh
     grep -n $'\r' scripts/*.sh && echo "ERROR: CRLF found" || echo "LF OK"

     # Non-mutating dry-run parity & negative checks
     ./scripts/disable-telemetry.sh -s DRYRUN_TEST_ONLY --dry-run
     ./scripts/disable-telemetry.sh -s DRYRUN_TEST_ONLY --dry-run --tier-b --include-play-protect --components --user-999 --private-dns example.dns.resolver
     ./scripts/revert-telemetry.sh -s DRYRUN_TEST_ONLY --dry-run --all --restore-stock-optouts
     ```

     ```powershell
     # PowerShell AST syntax check (PS 5.1 & PS 7+)
     foreach ($f in @('.\scripts\disable-telemetry.ps1', '.\scripts\revert-telemetry.ps1')) {
         $tokens = $null; $errors = $null
         [void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $f), [ref]$tokens, [ref]$errors)
         if ($errors.Count -gt 0) { throw "Parse errors in $f" }
     }

     # Non-mutating dry-run check (ensure identical command sequence to .sh)
     .\scripts\disable-telemetry.ps1 -Serial DRYRUN_TEST_ONLY -DryRun
     .\scripts\disable-telemetry.ps1 -Serial DRYRUN_TEST_ONLY -DryRun -TierB -IncludePlayProtect -Components -User999 -PrivateDns example.dns.resolver
     .\scripts\revert-telemetry.ps1 -Serial DRYRUN_TEST_ONLY -DryRun -All -RestoreStockOptouts
     ```

---

## Pull Request Checklist

- [ ] All logs, dumps, and examples are scrubbed per the [Mandatory PII Redaction Checklist](#mandatory-pii-redaction-checklist).
- [ ] Technical claims clearly specify whether they are read-only baseline, static bytecode/config proof, or live mutation-tested.
- [ ] Non-negotiable safety rules (`uid=1000` core packages, `gms`/`launcher3`/`mms`, `facemoji`, `netstats_enabled`) are respected.
- [ ] Any command or flag changes maintain 1:1 parity across `README.md`, `*.sh`, and `*.ps1` (including User 999 and revert symmetry).
- [ ] `*.sh` scripts use LF-only line endings and pass `bash -n`; `*.ps1` scripts pass `Parser::ParseFile`; `--dry-run` / `-DryRun` parity and negative validation (e.g., rejecting URLs in `--private-dns`) pass with zero backups created.
- [ ] No temporary files or `backups/` artifacts are committed (verified via `git status`).

---

## License

By submitting a contribution to this repository, you agree that your contribution will be licensed under the repository's [MIT License](LICENSE).
