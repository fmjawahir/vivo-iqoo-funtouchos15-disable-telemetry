# Vivo / iQOO Funtouch OS 15 Telemetry Audit & Non-Root Hardening Guide

[![Device](https://img.shields.io/badge/Model-iQOO%20Z7%205G%20(I2213)-blue)](#scope--device-baseline)
[![OS](https://img.shields.io/badge/OS-Funtouch%20OS%2015%20%2F%20Android%2015-green)](#scope--device-baseline)
[![Build](https://img.shields.io/badge/Build-PD2270BF__EX__A__15.2.14.0.W20-informational)](#scope--device-baseline)
[![Audit](https://img.shields.io/badge/Audit-Read--Only%20ADB%20%2B%20Bytecode-orange)](#methodology)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Technical reverse-engineering audit and non-root ADB hardening guide for **Vivo / iQOO Funtouch OS 15 (Android 15)**, grounded in a strictly read-only live inspection and static APK/framework bytecode disassembly on an **iQOO Z7 5G (`I2213`, overseas build `PD2270BF_EX_A_15.2.14.0.W20`)**.

> [!IMPORTANT]
> **Read-Only Audit & Evidence Separation Notice**
> - **Live Baseline (`adb shell`, `uid=2000`, read-only):** Reflects the state directly observed on the target `I2213` unit with UI opt-outs already toggled off (`user_experience_improve_plan=0`, `multi_cb=0`, `bug_report=0`, `AIE_STATE=0`), `device_config_sync_disabled=1`, `dropbox` disabled, and three standalone Vivo packages (`com.vivo.networkimprove`, `com.vivo.nps`, `com.vivo.feedback`) already disabled via `pm disable-user`.
> - **Static Bytecode & Config Proof:** Derived from pulled framework JARs (`services.jar`, `vivo-services.jar`, `vivo-framework.jar`, `framework-res.apk`), 54 pulled APKs/JARs, and all 73 JSON endpoint maps in `/oem/etc/domains/*`.
> - **Derived Hardening Playbook (Not Executed During Audit):** Because the inspection adhered to a strict zero-mutation rule, the ADB hardening commands in [Practical Non-Root Hardening Playbook](#practical-non-root-hardening-playbook) were **not** executed against the audited phone. They are derived directly from the verified framework guards, manifests, and runtime baseline. Test incrementally, back up your baseline settings first, and keep the [Rollback / Revert](#step-8-complete-revert--rollback-commands) commands handy.

> [!CAUTION]
> **Safety Disclaimer:** Do **not** blindly disable or freeze core `android.uid.system` (`uid=1000`) packages such as `com.vivo.sps`, `com.vivo.daemonService`, `com.vivo.pem`, or `com.vivo.abe`, and do **not** disable `com.google.android.gms`, `com.android.launcher3`, or `com.android.mms`. Framework services such as `GlobalAnimationService`, `VivoBringupManagerService`, power/thermal monitoring, and core launcher/SMS functionality depend on them. Always keep USB Debugging enabled while applying changes.

---

## Table of Contents

- [Scope & Device Baseline](#scope--device-baseline)
- [Architecture Overview: Why UI Opt-Outs Leave Telemetry Running](#architecture-overview-why-ui-opt-outs-leave-telemetry-running)
  - [Three-Tier Telemetry Architecture](#three-tier-telemetry-architecture)
  - [Six Root Causes Why Settings Toggles Alone Fail](#six-root-causes-why-settings-toggles-alone-fail)
- [Full Telemetry Breakdown by Category](#full-telemetry-breakdown-by-category)
  - [1. Diagnostic Data Collection](#1-diagnostic-data-collection)
  - [2. Activity History Tracking](#2-activity-history-tracking)
  - [3. Feedback Requests & Surveys](#3-feedback-requests--surveys)
  - [4. Usage Statistics & the `GET_USAGE_STATS` AppOps Loophole](#4-usage-statistics--the-get_usage_stats-appops-loophole)
  - [5. Error & Crash Reporting](#5-error--crash-reporting)
  - [6. Ads, Privacy Sandbox (`adservices.api`), Dual-App User `999`, & Partner Attribution](#6-ads-privacy-sandbox-adservicesapi-dual-app-user-999--partner-attribution)
- [What "Disable Telemetry" Blocks vs. Root-Only Limits](#what-disable-telemetry-blocks-vs-root-only-limits)
  - [Comparison Matrix: Baseline Opt-Out vs. Full Non-Root ADB Hardening](#comparison-matrix-baseline-opt-out-vs-full-non-root-adb-hardening)
  - [Hard Framework Limits Enforced Against `uid=2000` (Verified in `services.jar` / `vivo-services.jar`)](#hard-framework-limits-enforced-against-uid2000-verified-in-servicesjar--vivo-servicesjar)
- [Practical Non-Root Hardening Playbook](#practical-non-root-hardening-playbook)
  - [Quick Start (Automated Scripts)](#quick-start-automated-scripts)
  - [Step 0: Save Your Current Baseline](#step-0-save-your-current-baseline)
  - [Step 1: Settings Toggles & Default-Open Fixes (`settings put`)](#step-1-settings-toggles--default-open-fixes-settings-put)
  - [Step 2: `device_config` Overrides, Content Capture, & Augmented Autofill](#step-2-device_config-overrides-content-capture--augmented-autofill)
  - [Step 3: Disable Standalone Telemetry Packages (`pm disable-user --user 0`)](#step-3-disable-standalone-telemetry-packages-pm-disable-user---user-0)
  - [Step 4: Explicit `AppOps` Overrides (`GET_USAGE_STATS ignore`)](#step-4-explicit-appops-overrides-get_usage_stats-ignore)
  - [Step 5: Notification Listeners, Doze Allowlist Cleanup, & Optional Component Disables](#step-5-notification-listeners-doze-allowlist-cleanup--optional-component-disables)
  - [Step 6: Dual-App (`User 999`) Parity](#step-6-dual-app-user-999-parity)
  - [Step 7: Private DNS Sinkhole (Essential for `uid=1000` & Native Daemons)](#step-7-private-dns-sinkhole-essential-for-uid1000--native-daemons)
  - [Step 8: Complete Revert / Rollback Commands](#step-8-complete-revert--rollback-commands)
- [Complete Telemetry & Analytics Domain Blocklist](#complete-telemetry--analytics-domain-blocklist)
  - [A. Overseas Vivo Telemetry, Analytics, VCode & Log Hosts (`/oem/etc/domains/*` & DEX)](#a-overseas-vivo-telemetry-analytics-vcode--log-hosts-oemetcdomains--dex)
  - [B. Third-Party & SoC Telemetry / Ad Hosts](#b-third-party--soc-telemetry--ad-hosts)
  - [C. Multi-Region VCode & VivoAnalytics Fallback Hostnames (Optional Broad Coverage)](#c-multi-region-vcode--vivoanalytics-fallback-hostnames-optional-broad-coverage)
  - [D. Hybrid / Functional Hosts to Keep Unless You Accept Feature Loss](#d-hybrid--functional-hosts-to-keep-unless-you-accept-feature-loss)
  - [Plain-Text Blocklist (Private DNS / NextDNS / AdGuard / RethinkDNS / Pi-hole)](#plain-text-blocklist-private-dns--nextdns--adguard--rethinkdns--pi-hole)
- [Methodology](#methodology)
- [Limitations & Verification Gaps](#limitations--verification-gaps)
- [Contributing](#contributing)
- [License](#license)

---

## Scope & Device Baseline

| Property | Observed Baseline (`I2213`) |
| --- | --- |
| **Device / Model** | iQOO Z7 5G (`I2213` / `PD2270F_EX` / `PD2270BF_EX`) |
| **OS / SDK** | Funtouch OS 15 / Android 15 (SDK 35) |
| **Build / Security Patch** | `PD2270BF_EX_A_15.2.14.0.W20` (`AP3A.240905.015.A2`, `2026-05-01`) |
| **Kernel** | `5.4.281-qgki-g1dad92e70d67` |
| **Region / Variant Props** | `ro.vivo.product.overseas=yes`, `ro.vivo.oem.support=yes`, `ro.vivo.cota.enable=1`, `ro.vivo.vgc.activate=true` (`ro.vgc.software.version=vgc_V000_PD2270F_EXMA_15.2.1`) |
| **SoC Vendor Stack** | Qualcomm (zero MediaTek APKs installed; only dormant MTK manifest stubs in `VivoDaemonService`, `AIService`, `TeleService`) |
| **Active Users** | `User 0` (`Owner` / `SYSTEM`, running) and `User 999` (`App clone` / `DOUBLE_APP_PROFILE`, running with 11 packages) |
| **MDM / Restrictions** | Not MDM-managed (`Device managed: false`, `Enabled Device Admins: none`) |
| **Package Inventory** | `476` packages (`pm list packages -f -u`: `363` system, `113` 3rd-party; `465` enabled, `11` disabled, `0` uninstalled/hidden in User 0; `45` updated system apps in `/data/app/`; `38` APEX modules; `477` `dumpsys package` blocks incl. `trichromelibrary`) |
| **Unindexed Filesystem APKs** | `/system/res/vcode/VCodeImpl.apk` (`131,691` bytes; `pm path` empty) and `/vendor/app/QCC-TR-UI/QCC-TR-UI.apk` (`95,596` bytes; `pm path` empty) |
| **Pre-Existing Baseline Opt-Outs** | `system/global:user_experience_improve_plan=0`, `global:multi_cb=0`, `global:bug_report=0`, `global:AIE_STATE=0`, `global:device_config_sync_disabled=1` (`persistent`), `secure:dropbox:data_app_{anr,crash,wtf}=disabled`, `statsd` `0 Active Configs` / `0 bytes`; `com.vivo.networkimprove`, `com.vivo.nps`, `com.vivo.feedback` disabled (`enabled=3`, `lastDisabledCaller: shell:1000`, `seq=512..514`); `14` packages suspended by Digital Wellbeing timer (`suspended=true` via `com.google.android.apps.wellbeing`, not `shell pm suspend`) |

> **Why `lastDisabledCaller` reads `shell:1000` when disabling via ADB:**  
> Disassembly of `PackageManagerShellCommand->runSetEnabledSetting(I)I` in `/system/framework/services.jar` (`classes2.dex`) proves package-level `pm disable-user` passes `"shell:" + Process.myUid()`, whereas component-level `pm disable` passes `"shell"`. Because `PackageManagerShellCommand` runs inside `system_server` (`Process.myUid() == 1000`), disabling a package from `adb shell` (`uid=2000`) always logs `lastDisabledCaller: shell:1000` — not an independent Vivo `uid=1000` daemon.

---

## Architecture Overview: Why UI Opt-Outs Leave Telemetry Running

### Three-Tier Telemetry Architecture

On Funtouch OS 15 (`I2213`), telemetry does not live in a single toggleable app. Live process, Binder, and package inspection shows collection split across three privilege tiers:

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ TIER 1: Native Daemons, Kernel Threads & HALs (Immune to ADB `pm` / `appops`)│
│  • Vivo: vcode@1.0, vdtf@1.0, vmediametrics@1.0 (VivoAnalytics thread),       │
│    vivo_daemon, vivonrtservice, vivo_ssrminidump, vivo_subsystem_ramdump,    │
│    mobile_log_d, bbk_atrace, customcenter, vivoperfservice                   │
│  • Qualcomm: qccsyshal@1.2, qccvndhal@1.0, qcc-trd, servicetracker@1.2,      │
│    diag-router, cnss-daemon, dpmd (Fast Dormancy/TCM), sensors.logger, xtra  │
│  • AOSP: logd, statsd, tombstoned, traced, traced_probes                     │
└──────────────────────────────────────────────────────────────────────────────┘
                                       ▲
┌──────────────────────────────────────────────────────────────────────────────┐
│ TIER 2: Shared `android.uid.system` (`uid=1000`) Umbrella (39 Packages)      │
│  • com.vivo.sps (hosts com.vivo.epm), com.vivo.abe, com.vivo.pem,            │
│    com.vivo.daemonService (hosts com.vivo.fuelsummary), com.android.bbklog,  │
│    com.vivo.aiengine (runs VCodeJobService from VCodeImpl.apk),              │
│    com.vivo.appfilter, com.vivo.gamewatch, com.vivo.gamecube,                │
│    com.vivo.networkstate, com.vivo.crontab, com.vivo.multinlp, com.vos.as.vit│
│  • Inherits: PACKAGE_USAGE_STATS, READ_LOGS, LOADER_USAGE_STATS,             │
│    WRITE_SECURE_SETTINGS, READ_PRIVILEGED_PHONE_STATE, EXEMPTED JobScheduler │
│    buckets, Doze allowlists, mVivoBackgroundWhiteList, AppOps/NetPolicy immunity│
└──────────────────────────────────────────────────────────────────────────────┘
                                       ▲
┌──────────────────────────────────────────────────────────────────────────────┐
│ TIER 3: Standalone-UID Apps, Qualcomm Services, Google & 3rd-Party SDKs      │
│  • Vivo: logsystem (10154), pushservice (10194), cota (10126),               │
│    appstore (10092), browser (10096), magazine (10155), globalsearch (10142),│
│    launcher3 (10114), mms (10088), hiboard (10146), assistant (10180),       │
│    updater (10174), bbk.account (10109), bbk.cloud (10108), imanager (10150) │
│  • Qualcomm: com.qti.qcc (10258), devicestatisticsservice (10215/qti.phone), │
│    workloadclassifier (10264), com.qualcomm.location (10252)                 │
│  • Google/3P: adservices.api (10278), gms/gsf (10213, User 0 & 999),         │
│    google.android.as / as.oss (10205/10209), facemoji.lite.vivo (10183),     │
│    facebook.{system,appmanager,services}, microsoft.*, DeviceNative, GoDar   │
└──────────────────────────────────────────────────────────────────────────────┘
```

### Six Root Causes Why Settings Toggles Alone Fail

Even with **User Experience Improvement Plan** (`user_experience_improve_plan=0`), **Google Usage & Diagnostics** (`multi_cb=0`), and **Personalized Recommendations** off in Settings, live runtime state + bytecode disassembly prove six independent bypass mechanisms:

1. **Shared `VCodeImpl.apk` Engine Has Zero UEIP Gate:** `/system/res/vcode/VCodeImpl.apk` (loaded as Binder service `"vcode"` and via `VCodeJobService`) never reads `user_experience_improve_plan` or `vivo_recommended_status`. Its gate `Lcom/vivo/vcodeimpl/config/c;->a` checks only tracker enablement, fusing (`FuseManager.isFusing`), remote `forbid`, event whitelist, and network/Wi-Fi flags. Any caller omitting its own pre-check queues events into encrypted SQLCipher databases and uploads IMEI (`did`) and UFSID (`e`).
2. **Framework `SDCManager` Bypasses `UEIP=0`:** `SDCManager` in `vivo-framework.jar` gates only on `!RoBuild.isDemoMode()`, `RoBuild.isReportBuiredPoint()` (`return true`), and a 17-ID `EuropeEventIdList` for `IN`/`EU`, writing `F332|*` behavioral telemetry directly into `settings system` (`sdc_app_jump`, `scene_brightness_change_sdc`, etc.) even when `user_experience_improve_plan=0`.
3. **Callers & Embedded Third-Party SDKs Without UEIP Gates:**
   - `ABE` `UserExperienceScheduler` (`Lz5/a`) reports `A76|10013/10014/10075/10076` (UEIP/ad-privacy toggle changes themselves) regardless of `UEIP=0`.
   - `FuelSummary` (`LQ/a`) sends `"A300"` and `"A314|10080/10081"` with zero `user_experience_improve_plan` references in the entire APK.
   - `Mms.apk` (`com.android.mms`) **does** have `user_experience_improve_plan` gates in `VdataAppInSmart;->q()`, `Lkh/a;->g()`, `Lvb/a$a`, and `Lvb/c$a`, **but** `VivoDataReportJobService`'s dispatcher `Lae/a;->a(eventId)` only checks `q()`/`p()` when `eventId` is in `IVivoDataEvent.B`/`C` and **returns `1` (`true`) unconditionally** for unlisted events, while `ThirdParDotImpl->i` (`ThirdPartDotProvider`) bypasses `VdataAppInSmart->q()`.
   - `GlobalSearch` embeds **DeviceNative DNA** (`https://api.devicenative.com/v2/`), **GoDar** (`UserAppsQueryJobScheduler`), **AdMob**, and **VivoOverseasAd**; `BBKLauncher2` embeds **GoDar** and **VivoOverseasAd**; `VivoMagazine` embeds **Meta Audience Network** and **AdMob**; `QCC` and `DeviceStatisticsService` have zero Vivo UEIP strings.
4. **Default-to-Open Quirks When Keys Are `null` / Unprovisioned / Erroring:**
   - `Settings.apk` (`AdAndPrivacyFragment->getRecommendedStatus()`) treats `secure:vivo_recommended_status=null` (the live baseline on both User 0 and User 999) as `true` (`1`) and actively writes `"1"` to `Settings.Secure` if the screen is opened.
   - `COTA.apk` (`RecommendInstallService->g()`) reads `Secure.getInt("vivo_recommended_status", 1)` — evaluating to **`1` (`true`)** whenever `vivo_recommended_status` is `null` (whereas `Lj2/a->a/d` reads `System:user_experience_improve_plan` with default `-1`).
   - `VivoPushService.apk` (`Lv1/h;->h/i`) defaults UEIP **open (`1`)** if `!f()` (`device_provisioned != 1`), passes `1` as `Settings$System.getInt` fallback when `secure_status != 1`, defaults open on exception, and skips observer registration domestically (`Ls6/r;->a`). (On the live baseline, `device_provisioned=1` and `system:user_experience_improve_plan=0`, so `Lv1/h;->h` currently evaluates `0`, while `CrashHandler->dumpExceptionToServer` checks `System:user_experience_improve_plan == 1`.)
   - *Verified Bytecode Correction:* Earlier naive heuristics flagged `EPM` (`Lx/p;->b()`) and `VivoBrowser` (`b1;->G()`) as defaulting UEIP to `1`. Full Dalvik disassembly proves **both default to `0` (`false`)** when unset or throwing exceptions — though active `dumpsys epm` handlers inside `com.vivo.sps` still run regardless of `UEIP=0`.
5. **Settings/Property vs. Live Runtime Contradictions:**
   - `global:AIE_STATE=0`, yet `com.vivo.aiengine` (`PID 5096`, `uid=1000`, `PERSISTENT`) actively runs two periodic `VCodeJobService` jobs (`#1000/7357483`, `#1000/7357484`).
   - `device_config:content_capture/enable_contentcapture=false`, yet `dumpsys content_capture` reports `disabled: false` (`default-service-enabled=true`) with `AiAiContentCaptureService` permanently bound for User 0 and User 999.
   - `persist.vivo.nrtservice=false`, yet `init.svc.vivo_nrt_service=running` (`vivonrtservice`, `PID 1722`) and Binder `vivo_nrt_service` is registered.
   - `persist.sys.vivolog.state=off` and `/system/etc/bbklog-config.prop` `log.mobile.enabled = false`, yet `com.android.bbklog` (`PID 27478`, `uid=1000`) is running live with `BbkLogService` and `WakelockService`.
   - `secure:dropbox:data_app_{anr,crash,wtf}=disabled`, yet Vivo's parallel `dumpsys epm` (`isEpmSystemEnable=true`) actively enforces crash/ANR/LMK/Binder/IO/space exception handlers inside `com.vivo.sps`.
   - `device_config:adservices/protected_signals_enabled=false` coexists with aconfig `adservices/com.android.adservices.flags.protected_signals_enabled=true` and `16` scheduled `com.google.android.adservices.api` jobs.
6. **`GET_USAGE_STATS` AppOps Fallback Loophole:** Leaving `GET_USAGE_STATS` at `default` does not stop apps holding `android.permission.PACKAGE_USAGE_STATS` (`granted=true`); Android falls back to the granted manifest permission unless AppOps is explicitly set to `ignore` or `deny` (and `uid=1000` bypasses per-package AppOps altogether).

---

## Full Telemetry Breakdown by Category

### 1. Diagnostic Data Collection

| Component / Package | APK / Binary Path | UID / State Observed | Verified Behavior, Gates & Endpoints |
| --- | --- | --- | --- |
| **Vivo `VCodeImpl`** | `/system/res/vcode/VCodeImpl.apk` *(unindexed by `pm`)* | Loaded in `"vcode"` Binder & `com.vivo.aiengine` (`PID 5096`) | Zero `user_experience_improve_plan` / `vivo_recommended_status` strings. `config/c;->a` checks tracker/fusing/remote `forbid`/events/network; `CommonParamsUtils` (`k/a`) collects `did` (`SystemUtil.getImei`), `e` (`getUfsid`), `s1Time`/`s1Type`/`s2Time`/`s2Type`, device/ROM/app metadata. Stores in SQLCipher DBs (`VCodeSingleEvent.db`, `VCodeFileEvent.db`, `VCodeTraceEvent.db`) via JNI `SecUtils`; watches `/data/bbkcore/vcode/ctrl/config.json`; uploads gzipped with spoofed Firefox Desktop UA (`vcodeimpl/http/d`) to `asia-vcode-{api,or,od}.vivoglobal.com`. |
| **Framework `SDCManager`** | `vivo-framework.jar` | `system_server` (`1000`) | Routes via `VivoSensorOpsImpl` -> `EventTransfer.singleEvent("F332", ...)`; gates only on `!isDemoMode()`, `isReportBuiredPoint()` (`true`), and 17-ID `EuropeEventIdList` (`IN`/`EU`). Bypasses `UEIP=0`, actively writing `system:sdc_app_jump`, `system:scene_brightness_change_sdc`, `sdc_mode_used_time`, `sdc_switch_count`. |
| **Vivo `EPM` (`com.vivo.epm`)** | `/system/app/EPM/EPM.apk` | `1000` (`PERSISTENT`, `enabled=0`); hosted inside `com.vivo.sps` (`PID 3170`) | Exception Policy Manager (`IExceptionPolicyManager` Binder `epm`). `Lx/p;->b()` defaults UEIP to `0` (`false`) when unset/erroring, **but** `dumpsys epm` reports `isEpmSystemEnable=true` with handlers `[1]` `apkInstallFailedExp`, `[2]` `isEpmThirdCrashEnable`/`isANRMessageEnable`, `[10]` `Imp`, `[18]` `Binder`, `[33]` `LmkPolicy`, `[37]` `Asf`, `[2002]` `SchedPolicy`, `[3003]` `IOInfo`, `[3006]` `SpaceInfo` active (`[3]` Panic, `[6]` ActivityFirewall, `[16]` StorageInfo, `[3009]` TempInfo disabled). |
| **BBKLog (`com.android.bbklog`)** | `/system/app/BBKLOG/BBKLOG.apk` | `1000` (`enabled=0`); **running `PID 27478`** | Runs `BbkLogService`, `WakelockService`, `FeedBackDetectService`, and pending alarm `pull_serverConfig` despite `persist.sys.vivolog.state=off`. Loads `libbbklog_jni.so`, collects `AAID`/`OAID`/`VAID` via `IdentifierManager`, scans `/sdcard/.feedback/`, binds `com.vivo.pem.PemService` (`keepAliveInABE`), targets `asia-onelog.vivoglobal.com` and `asia-sysupgrade-api.vivoglobal.com/api4.do`. `dumpsys bbklog_service` fails with `FAILED_TRANSACTION`. |
| **LogSystem (`com.bbk.iqoo.logsystem`)** | `/system/app/LogSystem/LogSystem.apk` | `10154` (`PERSISTENT`, `enabled=0`); `PID 3742` | Hosts `ExceptionService` (2 conns), `LogUploadService` (`LOG_UPLOAD`), `LogAnalysisService`, `LgsFixModeService`, and 3 periodic `InspectorCheckService` jobs (`6h`/`8h`/`1d`). Holds `PACKAGE_USAGE_STATS`, `READ_PRIVILEGED_PHONE_STATE`, `READ_DROPBOX_DATA`; in `mVivoBackgroundWhiteList`. Domains: `asia-usrsys-api.vivoglobal.com`, `asia-{f,ro,w,err}-up.vivoglobal.com`. |
| **VivoDaemonService (`com.vivo.daemonService`)** | `/system/app/VivoDaemonService/VivoDaemonService.apk` *(+ overlay)* | `1000` (`PERSISTENT`, `CORE_APPS`, `enabled=0`); `PID 3666` | Hosts `DomainService` (`domaincfg.vivoglobal.com` when `ro.vivo.product.overseas=yes`), `CotaService`, `DsmDetectManagerService` (`tb_dsm_infos`), `UpdaterDaemonService`, `VtrustTriggerService` (1h alarm), `PAIHandlerService`, and `NetStateStatReceiver` (actively writing `system:st1=60749`, `st2=null`). |
| **NetworkImprove (`com.vivo.networkimprove`) & NetworkState (`com.vivo.networkstate`)** | `/system/app/NetworkImprove/NetworkImprove.apk` & `/system/app/NetworkState/NetworkState.apk` | `networkimprove`: `10156`, **`enabled=3`** (`shell:1000`); `networkstate`: `1000`, `enabled=0` | `networkimprove` has **0 pending alarms** (`NO_PENDING_NETWORKIMPROVE`; visible `dumpsys alarm` entries are cancelled/pre-disable history) despite `persist.vivo.phone.networkimproveplan=1`. `networkstate` (`uid=1000`) stays enabled (`drivetest` / modem log services). `NetworkImprove` endpoints include `moni-*-stsdk.vivo.com.cn`, `vhs.wwstat.com`, `vhs.vivo.com.cn`. |
| **Qualcomm `QCC` (`com.qti.qcc`)** | `/system/system_ext/app/QCC/QCC.apk` *(+ unindexed `/vendor/app/QCC-TR-UI/QCC-TR-UI.apk`)* | `10258` (`PERSISTENT`, `enabled=0`); `PID 3869` + `qcc-trd` (`2133`) | Qualcomm QDMA (`assets/collectorsMap.json`: `DIAG=1500`, `ALOG=1501`, `LOCATION=1502`, `CPU=1503`, `MICRODUMP=1504`). OMA-DM DME trees (`mgmtree.tre`, `QccReg.tre`, `res/xml/initial_config.xml`) set `CheckInFreq=604800`, `https://qcc.qualcomm.com/mdm/server:443`, collecting `IMEI`, `ChipsetSerial`, `Serial`, `TAC`, `ServingOperator`, `SimOperator`, `SPLevel`. Zero Vivo UEIP gate; in `mVivoBackgroundWhiteList`. |
| **`DeviceStatisticsService`** | `/system/product/app/DeviceStatisticsService/DeviceStatisticsService.apk` | `10215` (`PERSISTENT`, `android.uid.qtiphone`, `enabled=0`); inside `com.qti.phone` (`PID 3569`) | Connects to Qualcomm `IDeviceInfo` StableAIDL (`vendor.qti.hardware.radio.internal.deviceinfo.IDeviceInfo/deviceinfo`) + HIDL `V1_0`, forwarding battery, charging, power-save, screen interactive, and radio state events. Zero Vivo UEIP gate. |
| **Factory / After-Sales (`com.vos.as.vit`, `com.vos.user.vit`)** | `/system/app/asvit/asvit.apk`, `/system/app/uvit/uvit.apk` | `as.vit`: `1000`, `enabled=0`; `user.vit`: `10193`, `enabled=0` | Inactive at inspection time. `as.vit` contains `com.vivo.uplog.MainService` and `.aftool.AFtoolMainService`; `user.vit` holds `FACTORY_TEST`, `READ_PRIVILEGED_PHONE_STATE`, `WRITE_SECURE_SETTINGS`, `DELETE_PACKAGES`. |
| **Native HALs & Daemons (`ps -A`)** | Native binaries / vendor services | `running` (root/system/vendor UIDs) | `vendor.vivo.hardware.vcode@1.0-service` (`PID 1296`), `vdtf@1.0-service` (`1302`/`1836`), `vmediametrics@1.0-service` (`1313`, running `VivoAnalytics` thread), `biometrics.analysis@1.1-service` (`790`), `cameralog@1.0-service` (`1919`), `vivo_daemon` (`1835`), `vivonrtservice` (`1722`, active despite `persist.vivo.nrtservice=false`), `bbk_atrace` (`1839`), `mobile_log_d` (`1912`), `customcenter` (`1842`), `qccsyshal@1.2` (`1219`), `qccvndhal@1.0` (`1260`), `qcc-trd` (`2133`), `servicetracker@1.2` (`1270`), `diag-router` (`1592`), `sensors.logger` (`1666`), `xtra-daemon` (`2142`). *(Note: `/system_ext/etc/dpm/dpm.conf` configures Qualcomm Data Power Manager fast dormancy/TCM timers, not Diagnostic Policy Manager telemetry.)* |

*Related active diagnostic props observed:* `persist.vivo.rendering_big_data=true`, `persist.vivo.audio.feature.{audio_vcode.enable,vcodeEvent_needReport,anchor_log_upload.enable,mediametrics.anchor.enable,recordevent_vcode.enable,spkbvm_vcode.enable}=true` (whereas `persist.sys.audio.vapc.collectepmdata.enable=false`, `persist.vivo.qos.app.bigdata.support=false`, `speaker/callmute/micinfo_vcode.enable=false`), `global:com_vivo_secure_vcd_report_time` populated. Also note absent config paths verified on device: `/system/etc/*vcode*`, `/system/etc/*epm*`, `/system/etc/*dpm*`, `/vendor/etc/*qcc*`, `/vendor/etc/*dpm*` do not exist; domain routing uses `/oem/etc/domains/*` (`73` files) and hardcoded APK defaults.

### 2. Activity History Tracking

| Mechanism / Package | Exact APK Path | Key Findings, Bypass Mechanisms & Endpoints |
| --- | --- | --- |
| **`com.vivo.abe` (`AppBehaviorEngine`)** | `/system/app/AppBehaviorEngine/AppBehaviorEngine.apk` (`uid=1000`, `PERSISTENT`, `PID 3282`) | Central behavior/telemetry hub: `AppStatisticService`, `AppTopUsageService`, `UnifiedConfigService`, `SalesFetchService`, `ExIdentifierProvider` (`com.vivo.abe.exidentifier`, read by 20+ Vivo apps), `PrivacyAgreementProvider`, `PreloadIdContentProvider` (`com.vivo.attribution.provider`). **Bypasses `UEIP=0`:** `UserExperienceScheduler` (`Lz5/a`) reports `A76\|10013/10014/10075/10076` (UEIP & ad-privacy state transitions) regardless of opt-out. Runs 4 `EXEMPTED` jobs (`991`, `992`, `994`, `995`) + periodic `12h`/`24h` alarms (`ACTION_PERIOD`, `ACTION_TOPN`, `UPLOAD_APP_INFO`). Domains: `asia-romsp.vivoglobal.com`, `asia-rommc-api.vivoglobal.com`, `asia-st-romsp.vivoglobal.com`, `asia-st-sl.vivoglobal.com`, `asia-romsp-unifyconfig.vivoglobal.com`, `attr-asia.vivoglobal.com`, `asia-third-appstore.vivoglobal.com`. |
| **`SDC` Settings Tables & Interaction Counters** | Written by `vivo-framework.jar` (`SDCManager`) & Vivo system services | Actively populated in `settings system` despite `UEIP=0`: `sdc_app_jump` (`2,400` bytes storing 34 `source*target` app transition pairs), `scene_brightness_change_sdc` (`13,823` bytes storing 45 ring-buffer entries `0..44` with app transitions, lux, brightness, accelerometer, battery/thermal states), `brightness_travel`, `brightness_used_time`, `sdc_mode_used_time`, `sdc_switch_count`, `pcvb_ustats`, plus `getprop` counters `persist.vivo.sdc.*`, `persist.vivo.flow.enable.count`, `persist.sys.total_oriut`. |
| **`com.vivo.globalsearch`** | `/system/app/GlobalSearch/GlobalSearch.apk` (`10142`, `PID 6092`, `not_adbUninstall=1`) | **Bypasses Vivo UEIP via embedded SDKs:** **DeviceNative (DNA)** (`DNAUsageStatsLoader` queries `UsageStatsManager.queryUsageStats`/`queryAndAggregateUsageStats` -> `DNAStatSyncExecutor` POSTs to `https://api.devicenative.com/v2/`) and **GoDar** (`UserAppsQueryJobScheduler`), alongside `VCodeJobService`, **AdMob** (`googleads.g.doubleclick.net`), and **VivoOverseasAd** (`.vivoglobal.com/api/app/attribution`). Also has `PACKAGE_USAGE_STATS`, `READ_PRIVILEGED_PHONE_STATE`, and `57` alarm wakeups (`alarm_full_index_update`). |
| **`com.android.launcher3` (`BBKLauncher2`)** | `/system/app/BBKLauncher2/BBKLauncher2.apk` (`10114`, `PID 3904`, `not_adbUninstall=1`) | **Bypasses Vivo UEIP:** embeds **GoDar** (`UserAppsQueryJobScheduler$Companion$uploadUsageEvents$1`), **VivoOverseasAd** (`VivoContentProvider`), `VCodeJobService`, `PACKAGE_USAGE_STATS` (`granted=true`), `NotificationListener` (bound in `enabled_notification_listeners`), and active TCP `:443` sockets. Endpoints: `https://asia-gsearch.vivoglobal.com/desktop/init`, `https://asia-third-appstore.vivoglobal.com/{installed/recommend,third/1.0/float/config}`. |
| **`com.vivo.pushservice`** | `/data/app/.../com.vivo.pushservice.../base.apk` *(orig `/system/app/vivoPushEngine/vivoPushEngine.apk`, `10194`, `PERSISTENT`, `PID 3601`)* | `UEIPEventManager` (`Lv1/h;->h/i`) defaults open if `!device_provisioned` or on exception, and skips observer domestically (`Ls6/r;->a`); currently `0` on baseline because `device_provisioned=1` & `ueip=0`. **Crucially:** `com.vivo.pushservice/com.vivo.push.util.NotificationMonitor` is actively bound in `secure:enabled_notification_listeners` (reading incoming notifications across apps), exposes `FlowAnalysisProvider` (`com.vivo.push.provider.flow.analysis`), holds TCP `:8888` open, and logged **540 alarm wakeups** (`EIGHT_HOUR_REPEAT_ALARM`, `3h` filter). Domains: `asia-stp.vivoglobal.com`, `asia-p.vivoglobal.com`. |
| **`com.google.android.as` & `com.google.android.as.oss`** | `/data/app/.../com.google.android.as.../base.apk` *(orig `/system/product/priv-app/AndroidSystemIntelligence/`, `10205`, `PID 4933`)* & `PrivateComputeServices` (`10209`) | **Active despite `device_config:content_capture/enable_contentcapture=false`:** `AiAiContentCaptureService` (`bound=true connected=true`, 8 allowlisted apps, active view/session capture + `enableContentProtectionReceiver=true` keyword buffer) and `AiAiAugmentedAutofillService` (`State: Bound`, alongside GMS `AutofillService`) run on **both User 0 and User 999**. `device_personalization_services` enables `Logging__enable_aiai_clearcut_logging=true`, `PlatformLogging__enable_platform_logging=true`, `StatsLog__active_users_logger_enabled=true`, `AutofillVC__enable_clearcut_log=true`, `Overview__enable_pir_{clearcut,westworld}_logging=true`, `Brella__enable_federated_computation_in_pcs=true` (`log_sampling_percentage=100`), `PcsCommon__enable_heartbeat_job=true`. (`as` runs `14` jobs; `as.oss` runs `2` jobs.) |
| **`com.vivo.aiengine` & `com.vivo.ai.intellicore`** | `/system/app/AIEngine/AIEngine.apk` (`1000`, `PERSISTENT`, `PID 5096`) & `/system/app/AIService/AIService.apk` (`10102`, `:ir` `29495`) | Respect `user_experience_improve_plan == 1` (default `0`) in their own gates, **yet** despite `global:AIE_STATE=0`, `com.vivo.aiengine` schedules two `EXEMPTED` `VCodeJobService` jobs (`#1000/7357483` every `30m`, `#1000/7357484` every `1d`) loading un-gated `VCodeImpl.apk`. |
| **`com.vivo.hiboard`, `com.vivo.assistant`, `com.vivo.Tips`, `com.bbk.updater`** | `/system/app/{HiBoard,VivoAssistant,VivoTips,Updater}/` | Respect Vivo UEIP in primary gates (`hiboard` `AppId=49`, also declares Facebook AppId `290120934950187`; `updater` `ScreenActionRecorder` listens to `SCREEN_ON`/`SCREEN_OFF`/`USER_PRESENT` + embeds MSA OAID `com.bun.miitmdid`; `Tips` exposes `TipsActivityMonitorProvider`). `hiboard` (`14137`/`13189`), `assistant` (`5161`), and `updater` (`11363`/`7041`) run live (`hiboard_enabled=1` on u0/u999; `settings_side_dock_ai_scene=open`); `Tips` was Wellbeing-paused on baseline. |
| **Android `usagestats` Subsystem** | Framework `UsageStatsService` | Tracks **14 distinct event types** (`ACTIVITY_RESUMED`, `ACTIVITY_STOPPED`, `ACTIVITY_PAUSED`, `STANDBY_BUCKET_CHANGED`, `NOTIFICATION_INTERRUPTION`, `NOTIFICATION_SEEN`, `USER_INTERACTION`, `FOREGROUND_SERVICE_START/STOP`, `SHORTCUT_INVOCATION`, `SCREEN_INTERACTIVE/NON_INTERACTIVE`, `LOCUS_ID_SET`, `CONFIGURATION_CHANGE`) across `u0` (`10d/4w/6m/1y` files) and `u999` (`10d/3w/1m/1y` files). |
| **Clipboard, Keyboard & Theme Metadata** | `settings` & `VivoFacemojiIME` (`10183`) | `global:com_vivo_clipboard_remote=1` (`global:telecom_server_clip_board_data=0` at verification); `secure:launcher_wallpaper_burial_point_main`, `lock_wallpaper_burial_point_main`, `deskreport_wallpaper_data`; `com.facemoji.lite.vivo` (default IME) runs Firebase `SessionLifecycleService` and embeds AppsFlyer, FacebookContentProvider, MobileAds. |

*(Clarification: `com.vivo.livewallpaper.behavior*` live wallpapers read step counts from `com.vivo.assistant.StepProvider` for visual wallpaper animation and are not telemetry services.)*

### 3. Feedback Requests & Surveys

- **`com.vivo.feedback`** (`/system/app/Feedback/Feedback.apk`, `10137`): **Already disabled (`enabled=3`, `lastDisabledCaller: shell:1000`) and Wellbeing-suspended on baseline.** Internally, `IntelligentDetectionService` binds `com.android.bbklog.service.FeedBackDetectService` (`IDetectCallback`, `ILogDetectRemoter`) and resolves `VivoWebsite_feedback_key` -> `asia-feedback.vivoglobal.com` (`Ly2/l$b;->c` checks `"asia-feedback"`) for `feedback/app/v2/*` & `v3/*` uploads, plus bundles VCode fallback hosts.
- **`com.vivo.nps`** (`/system/app/Nps/Nps.apk` + `/oem/overlay/NpsOverlay/NpsOverlay.apk`, `10158`): **Already disabled (`enabled=3`, `lastDisabledCaller: shell:1000`) on baseline.** Uses VCode module `"A300"`, `app_id="1073"`, reads/writes `global:setupwizard_nps_status` (`null` on baseline), and integrates `SettingsTitleProvider`.
- **`com.iqoo.website`** (`/system/app/IqooWebsite/IqooWebsite.apk`, `10149`, `not_adbUninstall=1`): Wellbeing-paused on baseline; respects UEIP (`Ls6/h;->d`) and hosts `/v1.3/question/submitFeedback` and `/module_feedback/{complain,faq}` (`HotQuestionEntry` component already disabled).
- **`com.vivo.appstore`** (`/data/app/.../com.vivo.appstore.../base.apk`, orig `/system/priv-app/VivoAppStoreEX/`, `10092`): Hosts `app/feedback.do` alongside analytics/referrer tracking.
- **Active Feedback & Survey Flags on Baseline:**
  - `system:call_feedback=1` (User 0 & User 999 — post-call rating prompt).
  - `system:com.vivo.ewarranty.FREQUENCY=3`, `global:com.vivo.ewarranty.dialog.FREQUENCY=1`, `global:com.vivo.ewarranty.user.TYPE=0`.
  - `global:official_download_guide_switch=1`, `settings_rom_support_official_guide_dialog=1`, `three_intercepts_pic_show=1` (`three_intercepts_rom_support=null` — AppStore sideload interception prompts).
  - `device_config:device_personalization_services`: `PcsSurvey__enable_survey=true`, `Captions__enable_feedback=true`, `Captions__enable_survey=true`, `SmartNotification__enable_csv_feedback=true`.
- **Google Feedback & Surveys:** `com.google.android.feedback` (`/system/system_ext/priv-app/GoogleFeedback/GoogleFeedback.apk`, `10243`, holds `READ_LOGS`, `PACKAGE_USAGE_STATS`, `READ_PRIVILEGED_PHONE_STATE`) and `com.google.android.apps.paidtasks` (Google Opinion Rewards, `10309`).

### 4. Usage Statistics & the `GET_USAGE_STATS` AppOps Loophole

#### Bytecode Proof: Why `GET_USAGE_STATS: default` Does Not Block Access

In `dumpsys appops`, many telemetry packages (`com.google.android.gms`, `com.google.android.as`, `com.google.android.adservices.api`, `com.vivo.appstore`, `com.vivo.browser`, `com.vivo.pushservice`, `com.android.launcher3`, `com.qualcomm.qti.workloadclassifier`) display `GET_USAGE_STATS: default` with historical `rejectTime` timestamps — leading many users to assume access is denied.

Disassembly of `ActivityManagerService->hasUsageStatsPermission(String, int, int)` in `/system/framework/services.jar` proves otherwise:
1. It calls `AppOpsService.noteOperation(43, ...)` (`OP_GET_USAGE_STATS`).
2. When `AppOps` returns `MODE_DEFAULT (3)`, it **falls back** to `checkPermission("android.permission.PACKAGE_USAGE_STATS", pid, uid)`.
3. Because `dumpsys permissionmgr` shows `android.permission.PACKAGE_USAGE_STATS: granted=true, flags=[PROTECTION_GRANTED]` on **35+ packages/UIDs** (including `1000`, `appstore`, `browser`, `launcher3`, `globalsearch`, `pushservice`, `bbk.account`, `imanager`, `logsystem`, `feedback`, `iqoo.website`, `assistant`, `gms`, `adservices.api`, `google.android.as`, `wellbeing`, `vending`, `workloadclassifier`, `qualcomm.location`), **`default` permits full usage-stats collection**.
4. **Fix & Limit:** Standalone UIDs (`10000..19999`) **do** obey explicit `cmd appops set <pkg> GET_USAGE_STATS ignore` (or `deny`). Conversely, any **`uid=1000` package is immune** to `cmd appops set` because `AppOpsService->isOpAllowedForUid(uid)` short-circuits to `MODE_ALLOWED` for `appId == 0 || appId == 1000` whenever `Flags.runtimePermissionAppopsMappingEnabled()` is `true` (**verified `true`** in `device_config`).

#### Other Usage-Stats Collectors Observed

- **`statsd` (`com.google.android.os.statsd`):** Running daemon (`PID 1060`), **effectively inert on baseline** (`0 Active Configs`, `0 Config in icebox`, `0 bytes` in `/data/misc/stats-{service,data}`, `291/292` pushed atoms skipped, `0/170` pulled atoms pulled, `Pull thread wakeup count: 0`), consistent with `multi_cb=0` and `device_config_sync_disabled=1`.
- **`netstats`:** `global:netstats_enabled=1` with active polling (`FORCE_UPDATE: 8327`, `GLOBAL_ALERT: 2820`; `Top openSession callers` include `systemui`, `uid=1000`, `vending`, `updater`, `imanager`, `pushservice`).
- **Vivo Power/Process/Game/Battery Usage Engines:** `com.vivo.pem` (`1000`, `PID 3497`, `113` alarm wakeups), `com.vivo.sps` (`1000`, `PID 3170` + `:rms` `3962`, `RmsService`, `EventReceiverService`, `TimeBasedJobService`), `com.vivo.gamewatch` (`1000`, `PID 3799`, `Lg1/a;->a` checks UEIP for `"A297"`), `com.vivo.fuelsummary` (`1000`, `BatteryDaemonService` hosted inside `com.vivo.daemonService` `PID 3666`, **`LQ/a` sends `"A300"` / `"A314|10080/10081"` with zero UEIP check**), `com.vivo.appfilter` (`1000`), `com.vivo.imanager` (`10150`, `PID 30832`/`7666`).
- **Qualcomm & Google Usage Collectors:** `com.qualcomm.qti.workloadclassifier` (`10264`, `PERSISTENT`, `PID 5136`, holds `PACKAGE_USAGE_STATS`), `com.google.android.apps.wellbeing` (`10211`), `com.android.chrome` (`10220`, `UsageStatsBrowserServiceProvider`).

### 5. Error & Crash Reporting

- **Android Error Intent (`send_action_app_error`):** **Active** (`global:send_action_app_error=1` and `secure:send_action_app_error=1` in both User 0 and User 999).
- **DropBox vs. Parallel Vivo `EPM`:** `secure:dropbox:data_app_{anr,crash,wtf}=disabled` (User 0 & 999; `11` older/system entries in `dumpsys dropbox`), while Vivo's parallel `EPM` (`dumpsys epm`) stays fully enabled inside `com.vivo.sps` (`isEpmThirdCrashEnable=true`, `isANRMessageEnable=true`, `apkInstallFailedExp=true`, `isEpmBinderEnable=true`, `isLmkPolicyEnable=true`, etc.).
- **Crash Escalation & App-Embedded CrashCollector:** `CrashHandler` in `ABE` (`Lx2/c`) and `VivoPushService` checks `System:user_experience_improve_plan == 1` (default `0`), invokes `com.bbk.iqoo.logsystem/.app.service.LogUploadService`, and sets `System:Logsystem_crashed`. Separately, `com.vivo.ic.crashcollector.utils.FileProvider` (`asia-st-exappupgrade.vivoglobal.com`) is embedded across `appstore`, `browser`, `bbk.account`, `game`, `iqoo.website`, `unionpay`, and `yozo.vivo.office`.
- **Subsystem Crash/Log Hooks in System Apps:** `com.android.nfc` (`VCD_NFC_DaemonService`, `NfcFeedBackReceiver`, `NfcBbkLogReceiver`), `com.android.se` (`BbklogReceiver`), `com.android.phone` (`TelephonyDebugService`, `VivoTelephonyLocalLogService`), `com.android.VideoPlayer` (`READ_LOGS`, `CrashCollector`), `com.android.shell` (`BugreportStorageProvider`, `HeapDumpProvider`, `ProfcollectUploadReceiver`), `com.android.traceur`.
- **Native Crash/Trace Daemons & Play Protect ODAD:** `vivo_ssrminidump` (`1636`), `vivo_subsystem_ramdump` (`1637`), `tombstoned` (`832`), `incidentd`, `traced` / `traced_probes` (`persist.traced.enable=1`), `bbk_atrace` (`1839`); plus Play Protect APK upload (`global:upload_apk_enable=1`, `package_verifier_user_consent=1`, `secure:package_verifier_state=1`, `device_config:odad/full_killswitch=false`, `odad/westworld_logging=true`).

### 6. Ads, Privacy Sandbox (`adservices.api`), Dual-App User `999`, & Partner Attribution

- **Google Privacy Sandbox (`com.google.android.adservices.api`, `u0a278`, `PID 5987`):**
  - **16 active scheduled jobs** in `dumpsys jobscheduler`: `1` (`MaintenanceJobService`), `2` (`EpochJobService` 7d Topics), `3` (`EventReportingJobService` 4h), `4` (`DeleteExpiredJobService` 1d), `5` (`AttributionJobService`), `7` (`AggregateReportingJobService` 1h), `11`/`12`/`13`/`14`/`19` (`AdServicesJobService`), `16` (`DeleteUninstalledJobService` 1d), `20` (`AsyncRegistrationQueueJobService`), `23` (`CobaltJobService` 6h telemetry), `24` (`VerboseDebugReportingFallbackJobService` 1h), `25` (`DebugReportingFallbackJobService` 1h).
  - `device_config:adservices`: `adservice_enabled=true`, `adservice_system_service_enabled=true`, `global_kill_switch=false`, `adid_kill_switch=false`, `topics_kill_switch=false`, `fledge_*_kill_switch=false`, `fledge_auction_server_enabled=true`, `measurement_kill_switch=false`, `cobalt_logging_enabled=true`.
  - **Split `protected_signals_enabled` flag:** Legacy `adservices/protected_signals_enabled=false` coexists with aconfig `adservices/com.android.adservices.flags.protected_signals_enabled=true`. (Conversely, `appsetid_kill_switch=true`, `disable_sdk_sandbox=true`, and `on_device_personalization/{global,federated_compute}_kill_switch=true`.)
  - `dumpsys adservices_manager`: `com.google.android.adservices` v`373040040`, **`ShellCmd enabled: false`** (`cmd adservices_manager` outputs `No shell command implementation`), `31 entries` in `/data/system/adservices/0/consent/ConsentManagerStorageIdentifier.xml`, `0 entries` in `adservices.appconsent.xml`, `/data/system/adservices_topics.db` (v1).
- **Vivo Ads & Embedded Ad/Analytics SDKs:**
  - `COTA` (`RecommendInstallService->g` defaults `vivo_recommended_status=null` to **`1`**, 2 runnable `ActionJobService` jobs, `DsmService`) and `Settings` (`AdAndPrivacyFragment` defaults `null` to `1` and writes `"1"`).
  - `VivoMagazine` (`PID 4340` + WebView `5646`): embeds **Meta Audience Network** (`com.facebook.ads`), **Google AdMob** (`googleads.g.doubleclick.net`), and **VivoOverseasAd** (`-adlog.vivoglobal.com`, `.vivoglobal.com/api/app/attribution`).
  - `VivoBrowser` (`b1;->G()` defaults UEIP to `0`, Wellbeing-paused on baseline): embeds **Meta Audience Network** (`https://www.facebook.com/adnw_logging/`), **AdMob**, **VivoOverseasAd**, `CrashCollector`.
  - `VivoAppStore` (`PID 4174`): `global:appstore_has_bulk_insert_referrer_to_abe=1`, `com_vivo_appstore_folder_icon_config={"folderExposeSwitch":1,"folderExposeNum":2}`, `system:setting_vivo_store_enhance=1`, `secure:appstore_ex_channel_flag=1`, `ReferrerProvider`, `AppProcessObserverService`, `StoreNotificationListenerService`.
  - `com.android.mms` (`PID 8845` + `:smartsms` `6063`, 4 jobs): `ThirdPartDotProvider` (`content://vivo-dot-event/dot_event`), `MmsAdProvider` (`mms-smart-ad`), `VivoDataReportJobService` (unlisted-event UEIP bypass).
  - **Vivo `VivoAnalytics` (`stsdk`)**: Bundled in `HiBoard` (`49`), `BBKCloud` (`266`), `Nps` (`1073`), `BBKAccount` (`2070`), `NetworkImprove`, and native `vmediametrics`.
- **Dual-App Clone Profile (`User 999`):**
  - Runs concurrently with User 0 (`11` packages installed, including `com.google.android.gms`, `com.google.android.gsf`, `com.facebook.appmanager`).
  - Live runtime confirms `com.google.android.gms` (`u999_a213`, `PID 6707`, active `phenotype` connections), `AiAiContentCaptureService` & `AiAiAugmentedAutofillService` enabled (`true`), `send_action_app_error=1`, `call_feedback=1`, `hiboard_enabled=1`, `vivo_recommended_status=null` (open default), dual-profile `AppPermStatusJobService` (`#u999s1000/6020071`), and `usagestats` retention (`10d/3w/1m/1y`).
- **Preinstalled Partner Attribution & OEM Stubs:**
  - `com.facebook.system` (`/system/priv-app/facebook-installer`, `INSTALL_PACKAGES`/`DELETE_PACKAGES`), `com.facebook.appmanager` (User 0 & User 999, `AttributionProvider`, `OxPhoneIdProvider`, 27 components disabled), `com.facebook.services` (`enabled=1`, TCP `:443`, `AlarmBasedUploadService`, `LollipopUploadSafeService`, `ServicesAuditDataApiProvider`).
  - `com.microsoft.{appmanager,deviceintegrationservice,crossdeviceservicebroker}` (`SdkTelemetryReceiver`, `PhoneNotificationsListenerService`, `AISkillContentProvider`).
  - `android.autoinstalls.config.vivo.devices` (`PlayAutoInstallStub`), `com.google.android.partnersetup` (`RlzPingBroadcastReceiver`, `RlzProvider`; `PhoneStateReceiver` already disabled).
  - Build attribution properties (`getprop`): `adjust.preinstall.path` (`/data/yzfswj/another/adjust.preinstall`), `io.branch.preinstall.apps.path` (`/data/yzfswj/another/pre_install_apps.branch`), `ro.appsflyer.preinstall.path` (`data/yzfswj/another/pre_re_install.appflyer`), `ro.mytracker.preinstall.path` (`/data/yzfswj/another/pre-install.mytracker.txt`), `ro.channelid.ucbrowserintl` (`/system/etc/vivo_UCBrowser.dat`), `ro.com.baidu.searchbox` (`data/yzfswj/another/`), `ro.trackingId.com.lzd.appid` (`system/etc/lazadafile.txt`), `ro.facebook.partnerid`, `ro.com.google.clientidbase*` (`android-vivo` / `android-vivo-rvo2`), `ro.com.google.rlz_ap_whitelist=YF`, `ro.com.google.rlzbrandcode=VIVO`, `ro.vivo.ctcc.dm.name=com.vivo.devicereg`, `ro.vivo.unicom.dm.name=com.mobiletools.systemhelper`, `ro.vivo.op.dm=5`.

---

## What "Disable Telemetry" Blocks vs. Root-Only Limits

### Comparison Matrix: Baseline Opt-Out vs. Full Non-Root ADB Hardening

| Telemetry Pipeline | Light Opt-Out *(Observed Device Baseline: UI toggles off + `device_config_sync_disabled=1` + `pm disable-user` on `networkimprove`/`nps`/`feedback`)* | Full Non-Root ADB Hardening *(Derived Playbook: `settings`, `device_config`, standalone `pm disable-user` + cmp disables, `appops ignore`, listener revoke, Private DNS)* | Hard Root-Only Limits *(Proven in `services.jar` / `vivo-services.jar`)* |
| --- | --- | --- | --- |
| **`statsd` & DropBox** | **Blocked** (`0` active configs, `0` bytes; `dropbox:data_app_*=disabled`) | **Blocked** (kept locked with `device_config_sync_disabled=1` / `persistent`) | `statsd` daemon process itself stays running (`0` configs) |
| **`networkimprove`, `nps`, `feedback`** | **Blocked** (`enabled=3`, `0` pending alarms) | **Blocked** (plus `call_feedback=0`, `network_improve_plan=0`, `setupwizard_nps_status=0`) | Preload APKs remain on `/system` |
| **UEIP-Gated Vivo Callers** (`GameWatch`, `Updater`, `BBKAccount`, `BBKCloud`, `Tips`, `Assistant`, `Magazine`, `AppStore`, `ABE CrashHandler`, `PushService` UEIP, `COTA` `Lj2/a`) | **Partially Blocked** (`user_experience_improve_plan=0` honored in their own gates) | **Blocked / Reinforced** (`user_experience_improve_plan_secure_status=0`; standalone callers like `Tips`/`Magazine` package-disableable; `not_adbUninstall=1` callers allow component disables + DNS sinkhole) | `not_adbUninstall=1` blocks User 0 package disable on `BBKAccount`, `BBKCloud`, `Updater`, `AppStore`, `Assistant`, `GameWatch` |
| **Un-Gated `VCodeImpl.apk` Callers** (`AIEngine` `VCodeJobService`, `SDCManager` `F332`, `FuelSummary` `A300`/`A314`, `ABE` `Lz5/a`, `Mms` unlisted events) | **ACTIVE** (`AIEngine` `5096` & `daemonService` `3666` running `uid=1000`; `sdc_*` keys populated) | **Network Sinkholed Only** (Private DNS blocks `*-vcode-*.vivoglobal.com` uploads; `Mms` `VivoDataReportJobService` / `ThirdPartDotProvider` can be component-disabled) | **Cannot stop local capture** without root (`VCodeImpl.apk` unindexed; `aiengine`/`daemonService`/`abe` are `uid=1000`/`PERSISTENT`/`not_adbUninstall=1`) |
| **`EPM`, `BBKLOG`, `LogSystem`, `DaemonService`, `vivonrtservice`** | **ACTIVE** (`dumpsys epm` active in `sps` `3170`; `bbklog` PID `27478`; `logsystem` `3742`; `daemonService` `st1`; `vivonrtservice` `1722`) | **Partial** (`logsystem` standalone `10154` disableable unless VGC-listed; Private DNS sinkholes `asia-{onelog,usrsys-api,*-up}.vivoglobal.com`) | `daemonService` (`CORE_APPS` + `PERSISTENT`), `sps` (`PERSISTENT` + `not_adbUninstall=1`), `uid=1000` AppOps/NetPolicy immunity, native `vivonrtservice` |
| **`COTA` Recommendations (`com.vivo.cota`)** | **ACTIVE** (`vivo_recommended_status=null` defaults to **`1`** in `RecommendInstallService->g` & `Settings`) | **Blocked** (`vivo_recommended_status=0` flips default-open; `com.vivo.cota` is standalone `10126` & lacks manifest `not_adbUninstall=1`, though VGC may protect it; `RecommendInstallService` component-disableable; DNS sinkhole) | Exact VGC `mNotUninstallableList` / `mBlockDeleteSet` membership unreadable without root |
| **`GlobalSearch`, `BBKLauncher2`, `VivoMagazine`, `VivoPushService`** | **ACTIVE** (DNA `api.devicenative.com`, GoDar `UserAppsQueryJobScheduler`, AdMob, Meta, `NotificationMonitor` & `NotificationListener` active) | **Largely Blocked** (`magazine` disableable; `appops GET_USAGE_STATS ignore` blocks DNA/GoDar `UsageStatsManager`; `NotificationMonitor` revoked; component disables on `UserAppsQueryJobScheduler`, `DNADataOrchestrator`, `VCodeJobService`; Private DNS sinkhole) | `globalsearch` & `launcher3` block User 0 package disable via `not_adbUninstall=1`; `pushservice` blocked via `VIVO_NOT_UNINSTALLABLE_APP` |
| **Qualcomm `QCC` & `DeviceStatisticsService`** | **ACTIVE** (`QCC` `3869`, `qcc-trd` `2133`, `DeviceStatisticsService` `3569`) | **Partial** (`com.qti.qcc` `10258` & `workloadclassifier` `10264` standalone if not VGC-listed; DNS blocks `qcc.qualcomm.com`) | Native `qcc-trd` (`2133`), `qccsyshal@1.2`, `qccvndhal@1.0`, and `DeviceStatisticsService` inside `PERSISTENT` `com.qti.phone` |
| **Google Services (`adservices.api`, `as` `AiAi*`, `gms`, `send_action_app_error`, `upload_apk_enable`)** | **ACTIVE** (`16` `adservices` jobs, `AiAiContentCapture`/`AugmentedAutofill` bound u0/u999, `odad`/`dps` clearcut flags `true`, error/APK upload `1`) | **Largely Blocked** (`settings put`, `device_config`, `cmd content_capture`/`autofill`, `appops GET_USAGE_STATS ignore`, `pm disable-user` on `adservices.api`, `ondevicepersonalization`, `federatedcompute`, `google.android.as`, `feedback` across u0 & u999) | Keeping `gms` enabled for Play Services/push leaves GMS core analytics subject to GMS settings & DNS/firewall filtering |

### Hard Framework Limits Enforced Against `uid=2000` (Verified in `services.jar` / `vivo-services.jar`)

1. **Package Disable / Suspend / Uninstall (`VivoPmsImpl->isNotUninstallable`, `IS_ENG=false`):**
   For `callingUid == 2000` (`adb shell`) and `userId == 0`, `setEnabledSettingInternalLocked`, `SuspendPackageHelper->setPackagesSuspended`, and `DeletePackageHelper->deletePackageVersionedInternal` all return *"Cannot disable/suspend \<pkg\> no root permission"* / *"delete \<pkg\> not alllow!"* if **any** of the following applies:
   - `isVgcPreloadApps(pkg)` (`/vgc/` or `/cota/` code path when `persist.sys.adb.install.debug != 1`)
   - `mNotUninstallableList` (VGC `pm_not_uninstallable_sys_apps`), `mCoreAppsSet`, or `mBlockDeleteSet`
   - `VIVO_NOT_UNINSTALLABLE_APP` (hardcoded list including `com.android.settings`, `com.android.systemui`, `com.android.location.fused`, `com.vivo.customtool`, `com.vivo.cota`, `com.vivo.pushservice`, `com.vivo.daemonService`, `co.sitic.pp`, `com.rjio.slc`, `com.android.providers.telephony`, `com.android.carrierconfig`, `com.mediatek.ims`, `com.qti.dpmserviceapp`, `com.qualcomm.qti.cne`, `com.qualcomm.qti.telephonyservice`, `org.codeaurora.ims`, `com.shannon.*`)
   - `VivoPmsUtils->isNotSupportAdbUninstall(pkg)` (`mAdbUninstallBlackList`, default installer/permission controller, or manifest `<meta-data android:name="vivo.uninstall.compatibility.not_adbUninstall" android:value="1">`).
   - **Verified 19 APKs with `not_adbUninstall=1`:** `com.vivo.abe`, `com.vivo.pem`, `com.vivo.sps`, `com.vivo.gamewatch`, `com.vivo.ai.intellicore`, `com.vivo.appstore`, `com.vivo.assistantfunction`, `com.bbk.account`, `com.bbk.cloud`, `com.android.launcher3`, `com.vivo.globalsearch`, `com.vivo.hiboard`, `com.vivo.imanager`, `com.iqoo.website`, `com.android.mms`, `com.vivo.SmartKey`, `com.bbk.updater`, `com.vivo.assistant`, `com.vivo.vtouch`.
   - **`VivoCoreAppsGuard` Auto-Restore:** `checkAndRestoreCoreApps()` force-restores `CORE_APPS` (`android`, `com.android.systemui`, `com.vivo.daemonService`, `com.android.providers.settings`, `com.android.location.fused`, `com.android.devicelockcontroller`, `com.android.wifi.resources`, plus overseas GMS installer/permission/sandbox/resources and 2 ARSC-empty resource strings).
   - **Two Bypass Nuances in Bytecode:** (a) `isNotUninstallable` branches on `if-nez userId`, skipping `mNotUninstallableList`, `VIVO_NOT_UNINSTALLABLE_APP`, and `isNotSupportAdbUninstall` when `userId != 0` (e.g., User `999`; `mCoreAppsSet`/`mBlockDeleteSet` still apply); (b) component-level disables (`pm disable <pkg>/<cmp>`) bypass `isNotUninstallable` and check `VivoPmsImpl->blockDisableComponent` (`mBlockDisableComponentAll` / `mBlockDisableComponent`) instead.
2. **`AppOps` (`cmd appops set`):** `AppOpsService->isOpAllowedForUid(uid)` unconditionally returns `MODE_ALLOWED` for `appId == 0 || appId == 1000` when `runtimePermissionAppopsMappingEnabled()` is `true` (confirmed `true` on device). Per-package `cmd appops set` works **only on standalone UIDs (`10000..19999`)**.
3. **Network Policy (`cmd netpolicy`):** `NetworkPolicyManagerService->setUidPolicy` enforces `UserHandle.isApp(uid)` (`10000..19999`), throwing `IllegalArgumentException("cannot apply policy to UID 1000")` for `uid=1000`. Additionally, `isUidExemptFromBackgroundRestrictions(uid)` unconditionally returns `true` for UIDs in `mVivoBackgroundWhiteList` (`1000`, `1001`, `1027`, `1037`, `1068`, `1073`, `2000`, `10092` `appstore`, `10154` `logsystem`, `10194` `pushservice`, `10213` `gms`, `10258` `qcc`, `10278` `adservices.api`, etc.).
4. **Force-Stop, Doze (`deviceidle`), Standby Buckets, & Jobs:** `ProcessList->killPackageProcessesLSP()` skips `isPersistent()` processes on shell `force-stop`; `DeviceIdleController->removePowerSaveWhitelistAppInternal()` only removes `user` entries (`system`/`system-excidle` and `user,android,1000` cannot be stripped); `AppStandbyController->getAppMinBucket()` floors `appId < 10000` and allowlisted packages; `cmd jobscheduler cancel` only cancels one queued execution while running services reschedule.

---

## Practical Non-Root Hardening Playbook

> **Before starting:** All commands below are intended for `adb shell` (`uid=2000`, no root). Because they were **derived from the read-only firmware audit rather than mutated on the test unit**, verify each step carefully on your own device and save your baseline first. If multiple devices are attached to your PC, replace `adb` with `adb -s <YOUR_SERIAL>`.

### Quick Start (Automated Scripts)

If you prefer not to run Steps 0–8 manually, cross-platform helper scripts under `scripts/` mirror the exact commands documented below. Always preview with `--dry-run` / `-DryRun` first. By default, applying saves a timestamped baseline backup under `./backups/<timestamp>/`, leaves Play Protect APK scanning and `netstats_enabled=1` intact, never touches core `uid=1000`/`gms`/`launcher3`/`mms` packages, and skips `com.facemoji.lite.vivo` (printing a manual IME safety note instead).

#### Linux / macOS / Git Bash (`scripts/disable-telemetry.sh` & `scripts/revert-telemetry.sh`)

```sh
# 1. Dry-run preview (recommended first)
./scripts/disable-telemetry.sh --dry-run

# 2. Apply default hardening (automatic backup + Steps 1-5 safe defaults)
./scripts/disable-telemetry.sh

# 3. Full hardening with Tier B packages, component disables, User 999, & Private DNS
./scripts/disable-telemetry.sh --tier-b --components --user-999 --private-dns "<your-custom-dot-hostname>"

# 4. Revert everything (add --restore-stock-optouts to also re-enable UI/DropBox defaults)
./scripts/revert-telemetry.sh --all
```

#### Windows PowerShell 5.1 / 7+ (`scripts/disable-telemetry.ps1` & `scripts/revert-telemetry.ps1`)

```powershell
# 1. Dry-run preview (recommended first)
.\scripts\disable-telemetry.ps1 -DryRun

# 2. Apply default hardening (automatic backup + Steps 1-5 safe defaults)
.\scripts\disable-telemetry.ps1

# 3. Full hardening with Tier B packages, component disables, User 999, & Private DNS
.\scripts\disable-telemetry.ps1 -TierB -Components -User999 -PrivateDns "<your-custom-dot-hostname>"

# 4. Revert everything (add -RestoreStockOptouts to also re-enable UI/DropBox defaults)
.\scripts\revert-telemetry.ps1 -All
```

#### Script Flag Reference

| Purpose | `.sh` Flag | `.ps1` Parameter | Notes |
| --- | --- | --- | --- |
| Target specific device | `-s` / `--serial <id>` | `-Serial <id>` | Auto-detects if one device is attached; errors on `0` or `>1` |
| Preview without mutating | `--dry-run` | `-DryRun` | Prints every `adb` command without executing writes |
| Feature-dependent Tier B apps | `--tier-b` | `-TierB` | Includes `logsystem`, `cota`, `qti.qcc`, `workloadclassifier`, `as`/`as.oss`, `browser`, `game`, `vos.user.vit`, `microsoft.*` |
| Play Protect upload/verifier | `--include-play-protect` | `-IncludePlayProtect` | Disables `upload_apk_enable`, `package_verifier_*`, & `odad/full_killswitch` |
| Component-level disables | `--components` | `-Components` | Applies Step 5.2 disables on `not_adbUninstall=1` apps |
| App Clone (`User 999`) parity | `--user-999` | `-User999` | Applies Step 6 settings, `content_capture`/`autofill`, `gms` AppOps, & `facebook.appmanager` |
| Private DNS sinkhole | `--private-dns <host>` | `-PrivateDns <host>` | On `revert-telemetry`, pass `--private-dns` / `-PrivateDns` (switch) to clear DNS |
| Skip baseline backup | `--no-backup` | `-NoBackup` | `disable-telemetry` only; skips `./backups/<timestamp>/` dump |
| Revert all optional scopes | `--all` | `-All` | `revert-telemetry` only; includes Tier B, Play Protect, Components, User 999, & Private DNS |
| Re-enable baseline opt-outs | `--restore-stock-optouts` | `-RestoreStockOptouts` | `revert-telemetry` only; restores `user_experience_improve_plan`, `multi_cb`, `bug_report`, `AIE_STATE`, & `dropbox` |
| Usage help | `-h` / `--help` | `-Help` / `-h` / `Get-Help` | Prints usage summary and examples |

> **Manual Playbook (Steps 0–8):** The step-by-step commands below remain the canonical reference for every action performed by the scripts.

### Step 0: Save Your Current Baseline

Run these read-only commands first and save the output locally so you know your exact pre-change values:

```sh
adb shell settings list system > backup_system.txt
adb shell settings list secure > backup_secure.txt
adb shell settings list global > backup_global.txt
adb shell cmd device_config list > backup_device_config.txt
adb shell pm list packages -d > backup_disabled_pkgs.txt
adb shell cmd deviceidle whitelist > backup_deviceidle.txt
adb shell settings get secure enabled_notification_listeners > backup_notif_listeners.txt
```

### Step 1: Settings Toggles & Default-Open Fixes (`settings put`)

First, close the default-open traps (`vivo_recommended_status=null`, `user_experience_improve_plan_secure_status=null`, `network_improve_plan=null`) and disable active telemetry/error/feedback toggles:

```sh
# 1. Vivo UEIP, Recommendations (fixes null -> 1 trap in Settings & COTA), Network Improve, & NPS
adb shell settings put system user_experience_improve_plan 0
adb shell settings put global user_experience_improve_plan 0
adb shell settings put secure user_experience_improve_plan_secure_status 0
adb shell settings put secure vivo_recommended_status 0
adb shell settings put secure network_improve_plan 0
adb shell settings put global setupwizard_nps_status 0
adb shell settings put global AIE_STATE 0

# 2. Android Usage & Diagnostics, Bugreport, Error Reporting, & DropBox crash/ANR/WTF logs
adb shell settings put global multi_cb 0
adb shell settings put global bug_report 0
adb shell settings put global send_action_app_error 0
adb shell settings put secure send_action_app_error 0
adb shell settings put secure dropbox:data_app_anr disabled
adb shell settings put secure dropbox:data_app_crash disabled
adb shell settings put secure dropbox:data_app_wtf disabled

# 3. Play Protect APK upload & verifier consent
# Caution: setting these to 0 disables Play Protect APK upload/verification checks.
# Skip these three lines if you rely on Play Protect scanning sideloaded APKs.
adb shell settings put global upload_apk_enable 0
adb shell settings put global package_verifier_user_consent 0
adb shell settings put secure package_verifier_state 0

# 4. Feedback prompts, HiBoard, smart suggestions, clipboard sharing, & background scanning
adb shell settings put system call_feedback 0
adb shell settings put system hiboard_enabled 0
adb shell settings put system settings_suggestion_mms_show_smart 0
adb shell settings put system setting_vivo_store_enhance 0
adb shell settings put secure appstore_ex_channel_flag 0
adb shell settings put secure search_all_entrypoints_enabled 0
adb shell settings put secure show_zen_settings_suggestion 0
adb shell settings put secure content_capture_enabled 0
adb shell settings put secure autofill_field_classification 0
adb shell settings put global smart_replies_enabled 0
adb shell settings put global official_download_guide_switch 0
adb shell settings put global three_intercepts_rom_support 0
adb shell settings put global com_vivo_clipboard_remote 0
# Note: telecom_server_clip_board_data was observed as 0 at verification; set defensively
adb shell settings put global telecom_server_clip_board_data 0
adb shell settings put global wifi_scan_always_enabled 0
adb shell settings put global wifi_wakeup_enabled 0
adb shell settings put global obtain_paired_device_location 0
```

> *Optional caution on `netstats_enabled`:* You can inspect `settings get global netstats_enabled` (default `1`), but disabling `netstats_enabled` (`0`) can disable Android's per-app Data Usage reporting screen in Settings. Leave it at `1` unless you intentionally do not use Android data usage monitoring.

### Step 2: `device_config` Overrides, Content Capture, & Augmented Autofill

Lock remote Phenotype/`device_config` sync first so Google Play Services does not revert your overrides, then disable AdServices, ODAD Westworld logging, Android System Intelligence (ASI/PCS) logging, Content Capture, and Augmented Autofill:

```sh
# 1. Lock remote device_config sync persistently
adb shell settings put global device_config_sync_disabled 1
adb shell cmd device_config set_sync_disabled_for_tests persistent

# 2. Disable Privacy Sandbox / AdServices & Cobalt telemetry
# Note: `cmd adservices_manager` has ShellCmd enabled=false on this firmware; use device_config + pm disable-user.
adb shell cmd device_config put adservices adservice_enabled false
adb shell cmd device_config put adservices adservice_system_service_enabled false
adb shell cmd device_config put adservices global_kill_switch true
adb shell cmd device_config put adservices adid_kill_switch true
adb shell cmd device_config put adservices appsetid_kill_switch true
adb shell cmd device_config put adservices topics_kill_switch true
adb shell cmd device_config put adservices topics_on_device_classifier_kill_switch true
adb shell cmd device_config put adservices fledge_custom_audience_service_kill_switch true
adb shell cmd device_config put adservices fledge_select_ads_kill_switch true
adb shell cmd device_config put adservices fledge_on_device_auction_kill_switch true
adb shell cmd device_config put adservices fledge_auction_server_kill_switch true
adb shell cmd device_config put adservices fledge_auction_server_enabled false
adb shell cmd device_config put adservices fledge_background_fetch_enabled false
adb shell cmd device_config put adservices measurement_kill_switch true
adb shell cmd device_config put adservices measurement_job_attribution_kill_switch true
adb shell cmd device_config put adservices measurement_job_event_reporting_kill_switch true
adb shell cmd device_config put adservices measurement_job_aggregate_reporting_kill_switch true
adb shell cmd device_config put adservices cobalt_logging_enabled false
adb shell cmd device_config put adservices cobalt_operational_logging_enabled false
adb shell cmd device_config put adservices topics_cobalt_logging_enabled false
adb shell cmd device_config put adservices adservice_error_logging_enabled false
adb shell cmd device_config put adservices job_scheduling_logging_enabled false
adb shell cmd device_config put adservices background_jobs_logging_kill_switch true
adb shell cmd device_config put adservices com.android.adservices.flags.protected_signals_enabled false

# 3. Ensure On-Device Personalization & Federated Compute stay killed
adb shell cmd device_config put on_device_personalization global_kill_switch true
adb shell cmd device_config put on_device_personalization federated_compute_kill_switch true

# 4. Disable ODAD (On-Device App Detection) Westworld telemetry
# Note: full_killswitch=true disables ODAD scanning altogether; omit it if you only want to turn off Westworld logging.
adb shell cmd device_config put odad westworld_logging false
adb shell cmd device_config put odad moirai_additional_metrics_enabled false
adb shell cmd device_config put odad phl_enabled false
adb shell cmd device_config put odad full_killswitch true

# 5. Disable Android System Intelligence (ASI) & Private Compute Services (PCS) logging/surveys
adb shell cmd device_config put device_personalization_services Logging__enable_aiai_clearcut_logging false
adb shell cmd device_config put device_personalization_services PlatformLogging__enable_platform_logging false
adb shell cmd device_config put device_personalization_services PlatformLogging__enable_metric_wise_populations false
adb shell cmd device_config put device_personalization_services StatsLog__active_users_logger_enabled false
adb shell cmd device_config put device_personalization_services StatsLog__enable_new_logger_api false
adb shell cmd device_config put device_personalization_services AutofillVC__enable_clearcut_log false
adb shell cmd device_config put device_personalization_services Overview__enable_pir_clearcut_logging false
adb shell cmd device_config put device_personalization_services Overview__enable_pir_westworld_logging false
adb shell cmd device_config put device_personalization_services Captions__enable_clearcut_logging false
adb shell cmd device_config put device_personalization_services Captions__enable_feedback false
adb shell cmd device_config put device_personalization_services Captions__enable_survey false
adb shell cmd device_config put device_personalization_services PcsSurvey__enable_survey false
adb shell cmd device_config put device_personalization_services PcsCommon__enable_heartbeat_job false
adb shell cmd device_config put device_personalization_services Brella__enable_federated_computation_in_pcs false

# 6. Disable Content Capture, Content Protection receiver, & Augmented Autofill
adb shell cmd device_config put content_capture enable_contentcapture false
adb shell cmd device_config put content_capture enable_content_protection_receiver false
adb shell cmd content_capture set default-service-enabled 0 false
adb shell cmd autofill set default-augmented-service-enabled 0 false
```

### Step 3: Disable Standalone Telemetry Packages (`pm disable-user --user 0`)

Because `VivoPmsImpl->isNotUninstallable` blocks `uid=2000` User 0 disables on 19 manifest-marked `not_adbUninstall=1` APKs and `VIVO_NOT_UNINSTALLABLE_APP` packages (and `VGC` lists could not be verified without root), any VGC-protected package below may return `SecurityException: Cannot disable <pkg> no root permission`. In those cases, move to [Step 4](#step-4-explicit-appops-overrides-get_usage_stats-ignore), [Step 5](#step-5-notification-listeners-doze-allowlist-cleanup--optional-component-disables), and [Step 7 (Private DNS)](#step-7-private-dns-sinkhole-essential-for-uid1000--native-daemons).

#### Tier A — Low-Risk Standalone Telemetry, Ads & Partner Bloat

```sh
# Vivo telemetry/feedback/magazine/tips (first three already disabled on audited unit)
adb shell pm disable-user --user 0 com.vivo.networkimprove
adb shell pm disable-user --user 0 com.vivo.nps
adb shell pm disable-user --user 0 com.vivo.feedback
adb shell pm disable-user --user 0 com.vivo.magazine
adb shell pm disable-user --user 0 com.vivo.Tips

# Google AdServices, OnDevicePersonalization, FederatedCompute, SDK Sandbox, Feedback, Traceur, PartnerSetup
adb shell pm disable-user --user 0 com.google.android.adservices.api
adb shell pm disable-user --user 0 com.google.android.ondevicepersonalization.services
adb shell pm disable-user --user 0 com.google.android.federatedcompute
adb shell pm disable-user --user 0 com.google.android.sdksandbox
adb shell pm disable-user --user 0 com.google.android.feedback
adb shell pm disable-user --user 0 com.android.traceur
adb shell pm disable-user --user 0 com.google.android.partnersetup
adb shell pm disable-user --user 0 com.google.android.gms.location.history
adb shell pm disable-user --user 0 com.google.android.apps.paidtasks

# Preinstalled Meta / Facebook background installer & telemetry services (skip if needed by Meta apps)
adb shell pm disable-user --user 0 com.facebook.system
adb shell pm disable-user --user 0 com.facebook.appmanager
adb shell pm disable-user --user 0 com.facebook.services
```

#### Tier B — Feature-Dependent Standalone Packages (Evaluate Tradeoffs / Possible VGC Protection)

```sh
# LogSystem (disables Vivo log upload / InspectorCheckService; blocks attaching logs in Vivo diagnostics)
adb shell pm disable-user --user 0 com.bbk.iqoo.logsystem

# COTA (carrier/OTA customization & RecommendInstallService; lacks manifest not_adbUninstall=1, may still be VGC-protected)
adb shell pm disable-user --user 0 com.vivo.cota

# Qualcomm QCC & Workload Classifier (standalone UIDs 10258/10264; may be VGC-protected on some builds)
adb shell pm disable-user --user 0 com.qti.qcc
adb shell pm disable-user --user 0 com.qualcomm.qti.workloadclassifier

# Android System Intelligence & Private Compute Services (breaks Live Caption, Smart Text Selection, Now Playing, etc.)
adb shell pm disable-user --user 0 com.google.android.as
adb shell pm disable-user --user 0 com.google.android.as.oss

# Optional Vivo/Vendor OEM apps (skip any you actively use)
adb shell pm disable-user --user 0 com.vivo.browser
adb shell pm disable-user --user 0 com.vivo.game
adb shell pm disable-user --user 0 com.vos.user.vit
adb shell pm disable-user --user 0 com.microsoft.appmanager
adb shell pm disable-user --user 0 com.microsoft.deviceintegrationservice
adb shell pm disable-user --user 0 com.microsoftsdk.crossdeviceservicebroker

# IMPORTANT: Only disable com.facemoji.lite.vivo AFTER installing & enabling another keyboard (IME)!
# adb shell pm disable-user --user 0 com.facemoji.lite.vivo
```

> **Packages intentionally excluded from `pm disable-user --user 0`:**
> - **Blocked by framework (`uid=2000`):** `com.vivo.abe`, `com.vivo.pem`, `com.vivo.sps`, `com.vivo.gamewatch`, `com.vivo.daemonService`, `com.vivo.pushservice`, `com.vivo.appstore`, `com.vivo.globalsearch`, `com.android.launcher3`, `com.android.mms`, `com.vivo.hiboard`, `com.vivo.assistant`, `com.iqoo.website`, `com.bbk.account`, `com.bbk.cloud`, `com.bbk.updater`, `com.vivo.imanager`.
> - **Risky / System-critical (`uid=1000` or core):** `com.vivo.sps`, `com.vivo.daemonService`, `com.vivo.pem`, `com.vivo.abe`, `com.vivo.aiengine`, `com.android.bbklog`, `com.google.android.gms`.

### Step 4: Explicit `AppOps` Overrides (`GET_USAGE_STATS ignore`)

Because `MODE_DEFAULT` falls back to granted `PACKAGE_USAGE_STATS`, explicitly set `GET_USAGE_STATS ignore` on all standalone (`10000..19999`) packages that you keep enabled (especially `GlobalSearch` DNA, `BBKLauncher2` GoDar, `AppStore`, `VivoBrowser`, `VivoPushService`, `Google`, `GMS`, `ASI`, `Wellbeing`):

```sh
for pkg in \
  com.vivo.globalsearch \
  com.android.launcher3 \
  com.vivo.appstore \
  com.vivo.browser \
  com.vivo.pushservice \
  com.bbk.account \
  com.bbk.iqoo.logsystem \
  com.vivo.assistant \
  com.vivo.imanager \
  com.iqoo.website \
  com.vivo.game \
  com.google.android.gms \
  com.google.android.as \
  com.google.android.adservices.api \
  com.google.android.apps.wellbeing \
  com.google.android.googlequicksearchbox \
  com.android.vending \
  com.google.android.feedback \
  com.qualcomm.qti.workloadclassifier \
  com.qualcomm.location \
  com.android.chrome
do
  adb shell cmd appops set "$pkg" GET_USAGE_STATS ignore
done

# Optional: deny clipboard & device identifier reads on non-1000 packages where unneeded
adb shell cmd appops set com.google.android.as READ_CLIPBOARD ignore
adb shell cmd appops set com.vivo.imanager READ_CLIPBOARD ignore
adb shell cmd appops set com.facemoji.lite.vivo READ_CLIPBOARD ignore
adb shell cmd appops set com.google.android.feedback READ_DEVICE_IDENTIFIERS ignore
```

*(Note: Running `cmd appops set` on `uid=1000` packages such as `com.vivo.abe`, `com.vivo.sps`, or `com.vivo.pem` is ineffective because `AppOpsService->isOpAllowedForUid(1000)` returns `MODE_ALLOWED`.)*

### Step 5: Notification Listeners, Doze Allowlist Cleanup, & Optional Component Disables

#### 5.1 Revoke Vivo Push Notification Listener & Trim `deviceidle` User Allowlist

```sh
# Revoke Vivo Push NotificationMonitor (stops Vivo Push from reading all incoming notifications)
adb shell cmd notification disallow_listener com.vivo.pushservice/com.vivo.push.util.NotificationMonitor

# Optional: revoke Launcher3 NotificationListener (disables launcher unread notification dots)
# adb shell cmd notification disallow_listener com.android.launcher3/com.android.launcher3.notification.NotificationListener

# Remove user-tier Doze exemptions from Vivo/store/update/cloud packages
# (system / system-excidle entries such as gms and pushservice cannot be removed without root)
for pkg in \
  com.vivo.appstore \
  com.bbk.cloud \
  com.bbk.account \
  com.bbk.updater \
  com.vivo.imanager \
  com.vivo.cota \
  com.vivo.game
do
  adb shell cmd deviceidle whitelist -"$pkg"
done
```

#### 5.2 Optional Component-Level Disables (For `not_adbUninstall=1` Packages)

Framework disassembly shows `pm disable <pkg>/<cmp>` bypasses `isNotUninstallable` and only checks `VivoPmsImpl->blockDisableComponent`. Every component below was verified directly in the pulled `AndroidManifest.xml` files. Apply selectively if your firmware does not block them in VGC `mBlockDisableComponent*`, and note that app updates via Play Store/Vivo AppStore may re-enable components:

```sh
# GlobalSearch: disable GoDar UsageStats job, DeviceNative DNA, VCodeJobService, & VivoOverseasAd provider
adb shell pm disable com.vivo.globalsearch/com.gclub.global.android.lib_godar.repo.UserAppsQueryJobScheduler
adb shell pm disable com.vivo.globalsearch/com.devicenative.dna.DNADataOrchestrator
adb shell pm disable com.vivo.globalsearch/com.devicenative.dna.utils.DNAConfigBuilder
adb shell pm disable com.vivo.globalsearch/com.vivo.vcodeimpl.job.VCodeJobService
adb shell pm disable com.vivo.globalsearch/com.vivo.ad.overseas.analysis.db.VivoContentProvider

# BBKLauncher2: disable GoDar UsageStats job, VCodeJobService, & VivoOverseasAd provider
adb shell pm disable com.android.launcher3/com.gclub.global.android.lib_godar.repo.UserAppsQueryJobScheduler
adb shell pm disable com.android.launcher3/com.vivo.vcodeimpl.job.VCodeJobService
adb shell pm disable com.android.launcher3/com.vivo.ad.overseas.analysis.db.VivoContentProvider

# Mms: disable VivoDataReportJobService (unlisted-event UEIP bypass), ThirdPartDotProvider, & MmsAdProvider
adb shell pm disable com.android.mms/com.vivo.mms.vdata.smart.VivoDataReportJobService
adb shell pm disable com.android.mms/com.vivo.mms.provider.ThirdPartDotProvider
adb shell pm disable com.android.mms/com.vivo.mms.provider.MmsAdProvider

# Updater: disable ScreenActionRecorder (screen on/off/unlock tracker)
adb shell pm disable com.bbk.updater/com.bbk.updater.receiver.ScreenActionRecorder

# VivoAppStore: disable process observer, store notification listener, & referrer provider
adb shell pm disable com.vivo.appstore/com.vivo.appstore.service.AppProcessObserverService
adb shell pm disable com.vivo.appstore/com.vivo.appstore.notify.listener.StoreNotificationListenerService
adb shell pm disable com.vivo.appstore/com.vivo.appstore.referrer.ReferrerProvider

# HiBoard, VivoAssistant, & COTA: disable VCodeJobService / RecommendInstallService
adb shell pm disable com.vivo.hiboard/com.vivo.vcodeimpl.job.VCodeJobService
adb shell pm disable com.vivo.assistant/com.vivo.vcodeimpl.job.VCodeJobService
adb shell pm disable com.vivo.cota/com.vivo.cota.service.RecommendInstallService
adb shell pm disable com.vivo.cota/com.vivo.vcodeimpl.job.VCodeJobService
```

### Step 6: Dual-App (`User 999`) Parity

If **App Clone** (`User 999`) is active on your device, `gms`, `gsf`, `facebook.appmanager`, `AiAiContentCaptureService`, `AiAiAugmentedAutofillService`, `send_action_app_error`, `call_feedback`, `hiboard_enabled`, and `vivo_recommended_status=null` all run independently inside User 999:

```sh
adb shell settings put --user 999 secure vivo_recommended_status 0
adb shell settings put --user 999 secure user_experience_improve_plan_secure_status 0
adb shell settings put --user 999 secure send_action_app_error 0
adb shell settings put --user 999 system call_feedback 0
adb shell settings put --user 999 system hiboard_enabled 0
adb shell settings put --user 999 secure dropbox:data_app_anr disabled
adb shell settings put --user 999 secure dropbox:data_app_crash disabled
adb shell settings put --user 999 secure dropbox:data_app_wtf disabled

adb shell cmd content_capture set default-service-enabled 999 false
adb shell cmd autofill set default-augmented-service-enabled 999 false
adb shell cmd appops set --user 999 com.google.android.gms GET_USAGE_STATS ignore

# Optional if unused in cloned profile:
adb shell pm disable-user --user 999 com.facebook.appmanager
```

### Step 7: Private DNS Sinkhole (Essential for `uid=1000` & Native Daemons)

Because non-root ADB cannot stop local collection inside `VCodeImpl.apk`, `ABE`, `PEM`, `SPS`, `BBKLOG`, `VivoDaemonService`, or native `qcc-trd`, **DNS sinkholing is the single most effective non-root control for blocking telemetry exfiltration**.

On the audited baseline, `private_dns_mode=null` and `/system/etc/hosts` was stock (`127.0.0.1 localhost`). Configure either:
- **Private DNS (`Settings -> Network & internet -> Private DNS` or ADB)** pointing to a custom profile on NextDNS, Control D, or AdGuard DNS loaded with the [Domain Blocklist](#complete-telemetry--analytics-domain-blocklist) below:
  ```sh
  adb shell settings put global private_dns_mode hostname
  adb shell settings put global private_dns_specifier "<your-custom-dot-hostname>"
  ```
- **Or** an on-device VPN-based DNS/firewall filter (e.g., RethinkDNS) importing the plain-text domain list below (which also gives per-app visibility and blocks IP/SNI connections when configured as a local firewall).

### Step 8: Complete Revert / Rollback Commands

To restore stock behavior, run the corresponding rollback commands (using `settings delete` for keys that were `null` on stock):

```sh
# 1. Restore Settings (User 0; add `--user 999` for User 999 keys)
adb shell settings delete global private_dns_mode
adb shell settings delete global private_dns_specifier
adb shell settings delete secure vivo_recommended_status
adb shell settings delete secure user_experience_improve_plan_secure_status
adb shell settings delete secure network_improve_plan
adb shell settings delete global setupwizard_nps_status
adb shell settings delete secure content_capture_enabled
adb shell settings put global send_action_app_error 1
adb shell settings put secure send_action_app_error 1
adb shell settings put global upload_apk_enable 1
adb shell settings put global package_verifier_user_consent 1
adb shell settings put secure package_verifier_state 1
adb shell settings put system call_feedback 1
adb shell settings put system hiboard_enabled 1
adb shell settings put system settings_suggestion_mms_show_smart 1
adb shell settings put system setting_vivo_store_enhance 1
adb shell settings put secure appstore_ex_channel_flag 1
adb shell settings put secure search_all_entrypoints_enabled 1
adb shell settings put secure show_zen_settings_suggestion 1
adb shell settings put secure autofill_field_classification 1
adb shell settings put global smart_replies_enabled 1
adb shell settings put global official_download_guide_switch 1
adb shell settings delete global three_intercepts_rom_support
adb shell settings put global com_vivo_clipboard_remote 1
# Observed 0 at verification (change to 1 if it was 1 in your backup)
adb shell settings put global telecom_server_clip_board_data 0
adb shell settings put global wifi_scan_always_enabled 1
adb shell settings put global wifi_wakeup_enabled 1
adb shell settings put global obtain_paired_device_location 1

# User 999 Settings revert
adb shell settings delete --user 999 secure vivo_recommended_status
adb shell settings delete --user 999 secure user_experience_improve_plan_secure_status
adb shell settings put --user 999 secure send_action_app_error 1
adb shell settings put --user 999 system call_feedback 1
adb shell settings put --user 999 system hiboard_enabled 1

# Optional: only if you started from full stock and also want to restore baseline opt-outs:
# adb shell settings put system user_experience_improve_plan 1
# adb shell settings put global user_experience_improve_plan 1
# adb shell settings put global multi_cb 1
# adb shell settings put global bug_report 1
# adb shell settings put global AIE_STATE 1
# adb shell settings delete secure dropbox:data_app_anr
# adb shell settings delete secure dropbox:data_app_crash
# adb shell settings delete secure dropbox:data_app_wtf
# adb shell settings delete --user 999 secure dropbox:data_app_anr
# adb shell settings delete --user 999 secure dropbox:data_app_crash
# adb shell settings delete --user 999 secure dropbox:data_app_wtf

# 2. Restore device_config & ContentCapture / Autofill to observed baseline values
adb shell cmd device_config set_sync_disabled_for_tests none
# Omit the next line if device_config_sync_disabled was already 1 in your baseline
adb shell settings put global device_config_sync_disabled 0
adb shell cmd device_config put adservices adservice_enabled true
adb shell cmd device_config put adservices adservice_system_service_enabled true
adb shell cmd device_config put adservices global_kill_switch false
adb shell cmd device_config put adservices adid_kill_switch false
adb shell cmd device_config put adservices topics_kill_switch false
adb shell cmd device_config put adservices topics_on_device_classifier_kill_switch false
adb shell cmd device_config put adservices fledge_custom_audience_service_kill_switch false
adb shell cmd device_config put adservices fledge_select_ads_kill_switch false
adb shell cmd device_config put adservices fledge_on_device_auction_kill_switch false
adb shell cmd device_config put adservices fledge_auction_server_kill_switch false
adb shell cmd device_config put adservices fledge_auction_server_enabled true
adb shell cmd device_config put adservices fledge_background_fetch_enabled true
adb shell cmd device_config put adservices measurement_kill_switch false
adb shell cmd device_config put adservices measurement_job_attribution_kill_switch false
adb shell cmd device_config put adservices measurement_job_event_reporting_kill_switch false
adb shell cmd device_config put adservices measurement_job_aggregate_reporting_kill_switch false
adb shell cmd device_config put adservices cobalt_logging_enabled true
adb shell cmd device_config put adservices cobalt_operational_logging_enabled true
adb shell cmd device_config put adservices topics_cobalt_logging_enabled true
adb shell cmd device_config put adservices adservice_error_logging_enabled true
adb shell cmd device_config put adservices job_scheduling_logging_enabled true
adb shell cmd device_config put adservices background_jobs_logging_kill_switch false
adb shell cmd device_config put adservices com.android.adservices.flags.protected_signals_enabled true
adb shell cmd device_config put odad westworld_logging true
adb shell cmd device_config put odad moirai_additional_metrics_enabled true
adb shell cmd device_config put odad phl_enabled true
adb shell cmd device_config put odad full_killswitch false
adb shell cmd device_config put device_personalization_services Logging__enable_aiai_clearcut_logging true
adb shell cmd device_config put device_personalization_services PlatformLogging__enable_platform_logging true
adb shell cmd device_config put device_personalization_services PlatformLogging__enable_metric_wise_populations true
adb shell cmd device_config put device_personalization_services StatsLog__active_users_logger_enabled true
adb shell cmd device_config put device_personalization_services StatsLog__enable_new_logger_api true
adb shell cmd device_config put device_personalization_services AutofillVC__enable_clearcut_log true
adb shell cmd device_config put device_personalization_services Overview__enable_pir_clearcut_logging true
adb shell cmd device_config put device_personalization_services Overview__enable_pir_westworld_logging true
adb shell cmd device_config put device_personalization_services Captions__enable_clearcut_logging true
adb shell cmd device_config put device_personalization_services Captions__enable_feedback true
adb shell cmd device_config put device_personalization_services Captions__enable_survey true
adb shell cmd device_config put device_personalization_services PcsSurvey__enable_survey true
adb shell cmd device_config put device_personalization_services PcsCommon__enable_heartbeat_job true
adb shell cmd device_config put device_personalization_services Brella__enable_federated_computation_in_pcs true
adb shell cmd device_config put content_capture enable_content_protection_receiver true
adb shell cmd content_capture set default-service-enabled 0 true
adb shell cmd content_capture set default-service-enabled 999 true
adb shell cmd autofill set default-augmented-service-enabled 0 true
adb shell cmd autofill set default-augmented-service-enabled 999 true

# 3. Re-enable any packages disabled via `pm disable-user`
# Note: `com.vivo.networkimprove`, `com.vivo.nps`, and `com.vivo.feedback` were already
# disabled on the audited unit; omit them below if they were disabled in your backup.
for pkg in \
  com.vivo.networkimprove com.vivo.nps com.vivo.feedback com.vivo.magazine com.vivo.Tips \
  com.google.android.adservices.api com.google.android.ondevicepersonalization.services \
  com.google.android.federatedcompute com.google.android.sdksandbox com.google.android.feedback \
  com.android.traceur com.google.android.partnersetup com.google.android.gms.location.history \
  com.google.android.apps.paidtasks com.facebook.system com.facebook.appmanager com.facebook.services \
  com.bbk.iqoo.logsystem com.vivo.cota com.qti.qcc com.qualcomm.qti.workloadclassifier \
  com.google.android.as com.google.android.as.oss com.vivo.browser com.vivo.game \
  com.vos.user.vit com.microsoft.appmanager com.microsoft.deviceintegrationservice \
  com.microsoftsdk.crossdeviceservicebroker com.facemoji.lite.vivo
do
  adb shell pm enable --user 0 "$pkg"
done
adb shell pm enable --user 999 com.facebook.appmanager

# 4. Re-enable component disables (use `default-state` to return to manifest default)
for cmp in \
  com.vivo.globalsearch/com.gclub.global.android.lib_godar.repo.UserAppsQueryJobScheduler \
  com.vivo.globalsearch/com.devicenative.dna.DNADataOrchestrator \
  com.vivo.globalsearch/com.devicenative.dna.utils.DNAConfigBuilder \
  com.vivo.globalsearch/com.vivo.vcodeimpl.job.VCodeJobService \
  com.vivo.globalsearch/com.vivo.ad.overseas.analysis.db.VivoContentProvider \
  com.android.launcher3/com.gclub.global.android.lib_godar.repo.UserAppsQueryJobScheduler \
  com.android.launcher3/com.vivo.vcodeimpl.job.VCodeJobService \
  com.android.launcher3/com.vivo.ad.overseas.analysis.db.VivoContentProvider \
  com.android.mms/com.vivo.mms.vdata.smart.VivoDataReportJobService \
  com.android.mms/com.vivo.mms.provider.ThirdPartDotProvider \
  com.android.mms/com.vivo.mms.provider.MmsAdProvider \
  com.bbk.updater/com.bbk.updater.receiver.ScreenActionRecorder \
  com.vivo.appstore/com.vivo.appstore.service.AppProcessObserverService \
  com.vivo.appstore/com.vivo.appstore.notify.listener.StoreNotificationListenerService \
  com.vivo.appstore/com.vivo.appstore.referrer.ReferrerProvider \
  com.vivo.hiboard/com.vivo.vcodeimpl.job.VCodeJobService \
  com.vivo.assistant/com.vivo.vcodeimpl.job.VCodeJobService \
  com.vivo.cota/com.vivo.cota.service.RecommendInstallService \
  com.vivo.cota/com.vivo.vcodeimpl.job.VCodeJobService
do
  adb shell pm default-state "$cmp"
done

# 5. Restore AppOps, Notification Listener, & Doze Allowlist
for pkg in \
  com.vivo.globalsearch com.android.launcher3 com.vivo.appstore com.vivo.browser \
  com.vivo.pushservice com.bbk.account com.bbk.iqoo.logsystem com.vivo.assistant \
  com.vivo.imanager com.iqoo.website com.vivo.game com.google.android.gms \
  com.google.android.as com.google.android.adservices.api com.google.android.apps.wellbeing \
  com.google.android.googlequicksearchbox com.android.vending com.google.android.feedback \
  com.qualcomm.qti.workloadclassifier com.qualcomm.location com.android.chrome
do
  adb shell cmd appops set "$pkg" GET_USAGE_STATS default
done
adb shell cmd appops set --user 999 com.google.android.gms GET_USAGE_STATS default
adb shell cmd appops set com.google.android.as READ_CLIPBOARD allow
adb shell cmd appops set com.vivo.imanager READ_CLIPBOARD default
adb shell cmd appops set com.facemoji.lite.vivo READ_CLIPBOARD allow
adb shell cmd appops set com.google.android.feedback READ_DEVICE_IDENTIFIERS default

adb shell cmd notification allow_listener com.vivo.pushservice/com.vivo.push.util.NotificationMonitor
# Only if you also disabled Launcher3's listener in Step 5:
# adb shell cmd notification allow_listener com.android.launcher3/com.android.launcher3.notification.NotificationListener

for pkg in com.vivo.appstore com.bbk.cloud com.bbk.account com.bbk.updater com.vivo.imanager com.vivo.cota com.vivo.game; do
  adb shell cmd deviceidle whitelist +"$pkg"
done
```

---

## Complete Telemetry & Analytics Domain Blocklist

Every domain below was extracted directly from the 73 JSON files under `/oem/etc/domains/*` (`ro.vivo.product.overseas=yes`) or verified in DEX/assets of pulled APKs on `PD2270BF_EX_A_15.2.14.0.W20`.

### A. Overseas Vivo Telemetry, Analytics, VCode & Log Hosts (`/oem/etc/domains/*` & DEX)

- **VCode (`com.vivo.vcodeimpl`):** `asia-vcode-api.vivoglobal.com`, `asia-vcode-or.vivoglobal.com`, `asia-vcode-od.vivoglobal.com`
- **VivoAnalytics (`sdk_com.vivo.analytics` / `stsdk`):** `asia-stsdk.vivoglobal.com`, `asia-exstsdk.vivoglobal.com`, `asia-monitor-stsdk.vivoglobal.com`, `asia-pnrt-stsdk.vivoglobal.com`, `asia-prt-stsdk.vivoglobal.com`, `asia-onrt-stsdk.vivoglobal.com`, `asia-ort-stsdk.vivoglobal.com`, `asia-commonitor-stsdk.vivoglobal.com`, `asia-compnrt-stsdk.vivoglobal.com`, `asia-comprt-stsdk.vivoglobal.com`, `asia-comonrt-stsdk.vivoglobal.com`, `asia-comort-stsdk.vivoglobal.com`, `asia-api-stsdk.vivoglobal.com`, `asia-nrt-stsdk.vivoglobal.com`, `asia-rt-stsdk.vivoglobal.com`
- **LogSystem / OneLog / CrashCollector (`logsystem`, `bbklog`, `mymodel`, `vivotws`, `upgradelibrary`):** `asia-f-up.vivoglobal.com`, `asia-ro-up.vivoglobal.com`, `asia-w-up.vivoglobal.com`, `asia-err-up.vivoglobal.com`, `asia-onelog.vivoglobal.com`, `asia-st-exappupgrade.vivoglobal.com`, `asia-st-exappupgradecp.vivoglobal.com`, `asia-st-sysupgrade.vivoglobal.com` *(Updater DataCollectionEx)*
- **ABE / DomainSync / Attribution / Feedback / DSM (`com.vivo.abe`, `daemonService`, `feedback`, `website`, `cota`):** `asia-romsp.vivoglobal.com`, `asia-rommc-api.vivoglobal.com`, `asia-st-romsp.vivoglobal.com`, `asia-st-sl.vivoglobal.com`, `asia-romsp-unifyconfig.vivoglobal.com`, `attr-asia.vivoglobal.com`, `domaincfg.vivoglobal.com`, `asia-feedback.vivoglobal.com`, `asia-expstatisweb.vivo.com`, `asia-vem-dsm.vivoglobal.com`, `asia-ex-tdc.vivoglobal.com`, `asia-picanalysis.vivoglobal.com`
- **AppStore Analytics / Browser / Magazine / Launcher / Assistant / Theme:** `id-analyzer-appstore.vivoglobal.com`, `id-upload-appstore.vivoglobal.com`, `id-timer-appstore.vivoglobal.com`, `id-config-appstore.vivoglobal.com`, `asia-analyzer-appstore.vivoglobal.com`, `asia-upload-appstore.vivoglobal.com`, `asia-timer-appstore.vivoglobal.com`, `asia-config-appstore.vivoglobal.com`, `asia-os-config-appstore.vivoglobal.com`, `asia-third-appstore.vivoglobal.com`, `asia-browserplat.vivoglobal.com`, `browserplat.vivoglobal.com`, `asia-magazineunlock.vivoglobal.com`, `asia-theme-api.vivoglobal.com`, `asia-browser.vivoglobal.com`, `asia-vbw.vivoglobal.com`, `asia-exbrowsersearch-sug.vivoglobal.com`, `asia-exzhan.vivoglobal.com`, `asia-gsearch.vivoglobal.com`, `asia-tips.vivoglobal.com`, `asia-tipsstatic.vivoglobal.com`, `asia-assistant-ent.vivoglobal.com`, `asia-assistant-sports.vivoglobal.com`, `asia-vmd.vivoglobal.com`, `asia-demoapp.vivoglobal.com`

### B. Third-Party & SoC Telemetry / Ad Hosts

- **DeviceNative DNA (`GlobalSearch`):** `api.devicenative.com`
- **Qualcomm QCC OMA-DM (`com.qti.qcc`):** `qcc.qualcomm.com`
- **Google AdMob (`GlobalSearch`, `VivoMagazine`, `VivoBrowser`):** `googleads.g.doubleclick.net`
- **Meta Audience Network (`VivoBrowser`):** `https://www.facebook.com/adnw_logging/` *(do **not** block bare `www.facebook.com` at DNS level if you use Facebook; disable `AudienceNetworkContentProvider` or `com.vivo.browser` instead)*

### C. Multi-Region VCode & VivoAnalytics Fallback Hostnames (Optional Broad Coverage)

In addition to `asia-*`, pulled APKs embed regional/domestic fallback hosts (`{au,cl,co,de,eu,id,in,kz,ru,sca,tr,uk}-*.vivoglobal.com`, `.jovimobile.com`, `.vivo.com.cn`, `.vivo.xyz`, `vhs.wwstat.com`):
- **VCode Regional & Domestic:** `{au,cl,co,de,eu,in,kz,ru,tr,uk}-vcode-{api,or,od}.vivoglobal.com`, `br-vcode-{api,or,od}.jovimobile.com`, `vcode-{api,api-fnk,pd,pr,od,or}.vivo.com.cn`, `vcodevisual.vivo.xyz`
- **NetworkImprove / OneLog / Browser / Assistant / AppStore Fallbacks:** `moni-{onrt,ort,pnrt,prt}-stsdk.vivo.com.cn`, `monitor-stsdk.vivo.com.cn`, `str-modem-fenghuang-prd-bj.vivo.com.cn`, `vhs.wwstat.com`, `vhs.vivo.com.cn`, `httpdns.vivo.com.cn`, `ru-onelog.vivoglobal.com`, `{au,de,eu}-browser.vivoglobal.com`, `{au,de,eu}-vbw.vivoglobal.com`, `{de,id,in,ru}-third-appstore.vivoglobal.com`, `{in,ru}-vmd.vivoglobal.com`, `vmd.vivo.com.cn`, `{in,ru,tn}-assistant-ent.vivoglobal.com`, `{in,ru}-assistant-sports.vivoglobal.com`, `in-assistant-{movie,order,trip}.vivoglobal.com`, `{asia,au,co,eu}-privacysetting.vivoglobal.com`

### D. Hybrid / Functional Hosts to Keep Unless You Accept Feature Loss

- **OTA & Firmware Updates:** `asia-sysupgrade-api.vivoglobal.com` (`com.bbk.updater` OTA server; also hit by `bbklog` `/api4.do`), `asia-cota.vivoglobal.com` (`COTA` config), `asia-ex-sfs.vivoglobal.com` (`akota_rooturl_key`), `sa-widevine.vivoglobal.com` (Widevine DRM OTA)
- **Vivo Account / Cloud / Push Notifications:** `asia-usrsys-api.vivoglobal.com` (shared by `LogSystem` `logsystem_uip_key`, `BBKAccount`, and `BBKCloud`), `asia-usercenter-api.vivoglobal.com`, `asia-usercenter-api.iqoo.com`, `asia-usrsys-api.iqoo.com`, `id-passport.vivo.com`, `asia-passport.iqoo.com`, `asia-p.vivoglobal.com` / `asia-stp.vivoglobal.com` (Vivo Push; blocking breaks Vivo Push messages), `ru-p.vivoglobal.com`, `ru-stp.vivoglobal.com`
- **Vivo AppStore Core Downloads & TimeSync:** `id-{info,main,search,update,dl}-appstore.vivoglobal.com`, `asia-main-appstore.vivoglobal.com`, `asia-update-appstore.vivoglobal.com`, `asia-img-appstore.vivoglobal.com`, `asia-timesync.vivoglobal.com` (`system_server`)

### Plain-Text Blocklist (Private DNS / NextDNS / AdGuard / RethinkDNS / Pi-hole)

Copy-pasteable hostname blocklist for pure telemetry, logging, analytics, crash-upload, and ad endpoints observed on `PD2270BF_EX_A_15.2.14.0.W20` (excludes OTA, Vivo Account, and Vivo Push functional hosts):

```text
# === Vivo VCode (Asia + Regional/CN Fallbacks) ===
asia-vcode-api.vivoglobal.com
asia-vcode-od.vivoglobal.com
asia-vcode-or.vivoglobal.com
au-vcode-api.vivoglobal.com
au-vcode-od.vivoglobal.com
au-vcode-or.vivoglobal.com
br-vcode-api.jovimobile.com
br-vcode-od.jovimobile.com
br-vcode-or.jovimobile.com
cl-vcode-api.vivoglobal.com
cl-vcode-od.vivoglobal.com
cl-vcode-or.vivoglobal.com
co-vcode-api.vivoglobal.com
co-vcode-od.vivoglobal.com
co-vcode-or.vivoglobal.com
de-vcode-api.vivoglobal.com
de-vcode-od.vivoglobal.com
de-vcode-or.vivoglobal.com
eu-vcode-api.vivoglobal.com
eu-vcode-od.vivoglobal.com
eu-vcode-or.vivoglobal.com
in-vcode-api.vivoglobal.com
in-vcode-od.vivoglobal.com
in-vcode-or.vivoglobal.com
kz-vcode-api.vivoglobal.com
kz-vcode-od.vivoglobal.com
kz-vcode-or.vivoglobal.com
ru-vcode-api.vivoglobal.com
ru-vcode-od.vivoglobal.com
ru-vcode-or.vivoglobal.com
tr-vcode-api.vivoglobal.com
tr-vcode-od.vivoglobal.com
tr-vcode-or.vivoglobal.com
uk-vcode-api.vivoglobal.com
uk-vcode-od.vivoglobal.com
uk-vcode-or.vivoglobal.com
vcode-api.vivo.com.cn
vcode-api-fnk.vivo.com.cn
vcode-od.vivo.com.cn
vcode-or.vivo.com.cn
vcode-pd.vivo.com.cn
vcode-pr.vivo.com.cn
vcodevisual.vivo.xyz

# === VivoAnalytics (stsdk) ===
asia-stsdk.vivoglobal.com
asia-exstsdk.vivoglobal.com
asia-api-stsdk.vivoglobal.com
asia-nrt-stsdk.vivoglobal.com
asia-rt-stsdk.vivoglobal.com
asia-monitor-stsdk.vivoglobal.com
asia-onrt-stsdk.vivoglobal.com
asia-ort-stsdk.vivoglobal.com
asia-pnrt-stsdk.vivoglobal.com
asia-prt-stsdk.vivoglobal.com
asia-commonitor-stsdk.vivoglobal.com
asia-comonrt-stsdk.vivoglobal.com
asia-comort-stsdk.vivoglobal.com
asia-compnrt-stsdk.vivoglobal.com
asia-comprt-stsdk.vivoglobal.com
moni-onrt-stsdk.vivo.com.cn
moni-ort-stsdk.vivo.com.cn
moni-pnrt-stsdk.vivo.com.cn
moni-prt-stsdk.vivo.com.cn
monitor-stsdk.vivo.com.cn

# === Vivo LogSystem, OneLog, CrashCollector, NetworkImprove & ABE ===
asia-f-up.vivoglobal.com
asia-ro-up.vivoglobal.com
asia-w-up.vivoglobal.com
asia-err-up.vivoglobal.com
asia-onelog.vivoglobal.com
ru-onelog.vivoglobal.com
asia-st-exappupgrade.vivoglobal.com
asia-st-exappupgradecp.vivoglobal.com
asia-st-sysupgrade.vivoglobal.com
asia-romsp.vivoglobal.com
asia-rommc-api.vivoglobal.com
asia-st-romsp.vivoglobal.com
asia-st-sl.vivoglobal.com
asia-romsp-unifyconfig.vivoglobal.com
attr-asia.vivoglobal.com
domaincfg.vivoglobal.com
asia-feedback.vivoglobal.com
asia-expstatisweb.vivo.com
asia-vem-dsm.vivoglobal.com
asia-ex-tdc.vivoglobal.com
asia-picanalysis.vivoglobal.com
str-modem-fenghuang-prd-bj.vivo.com.cn
vhs.wwstat.com
vhs.vivo.com.cn
httpdns.vivo.com.cn

# === Vivo AppStore Analytics, Magazine, Browser, Search, Tips & Assistant ===
id-analyzer-appstore.vivoglobal.com
id-upload-appstore.vivoglobal.com
id-timer-appstore.vivoglobal.com
id-config-appstore.vivoglobal.com
asia-analyzer-appstore.vivoglobal.com
asia-upload-appstore.vivoglobal.com
asia-timer-appstore.vivoglobal.com
asia-config-appstore.vivoglobal.com
asia-os-config-appstore.vivoglobal.com
asia-third-appstore.vivoglobal.com
de-third-appstore.vivoglobal.com
id-third-appstore.vivoglobal.com
in-third-appstore.vivoglobal.com
ru-third-appstore.vivoglobal.com
asia-browserplat.vivoglobal.com
browserplat.vivoglobal.com
asia-magazineunlock.vivoglobal.com
asia-theme-api.vivoglobal.com
asia-browser.vivoglobal.com
au-browser.vivoglobal.com
de-browser.vivoglobal.com
eu-browser.vivoglobal.com
asia-vbw.vivoglobal.com
au-vbw.vivoglobal.com
de-vbw.vivoglobal.com
eu-vbw.vivoglobal.com
asia-exbrowsersearch-sug.vivoglobal.com
asia-exzhan.vivoglobal.com
asia-gsearch.vivoglobal.com
asia-tips.vivoglobal.com
asia-tipsstatic.vivoglobal.com
asia-assistant-ent.vivoglobal.com
asia-assistant-sports.vivoglobal.com
in-assistant-ent.vivoglobal.com
in-assistant-sports.vivoglobal.com
in-assistant-movie.vivoglobal.com
in-assistant-order.vivoglobal.com
in-assistant-trip.vivoglobal.com
ru-assistant-ent.vivoglobal.com
ru-assistant-sports.vivoglobal.com
tn-assistant-ent.vivoglobal.com
asia-vmd.vivoglobal.com
in-vmd.vivoglobal.com
ru-vmd.vivoglobal.com
vmd.vivo.com.cn
asia-demoapp.vivoglobal.com

# === Third-Party & SoC Telemetry / Ads ===
api.devicenative.com
qcc.qualcomm.com
googleads.g.doubleclick.net
```

---

## Methodology

This documentation was produced from a multi-pillar, strictly read-only audit on an unrooted (`uid=2000`) iQOO Z7 5G (`I2213`) running Funtouch OS 15 (`PD2270BF_EX_A_15.2.14.0.W20`):

1. **Package & Component Inventory:** `pm list packages -f -u/-s/-3/-e/-d`, `--user 999`, `--apex-only`, `dumpsys package` across all `477` blocks, and system APK filesystem scan (`356` APKs including unindexed `VCodeImpl.apk` and `QCC-TR-UI.apk`).
2. **Settings, Properties & Feature Flags:** `settings list system/secure/global`, `getprop` (`1,746` lines), `cmd device_config list` (`3,936` keys across `184` namespaces), `cmd stats print-stats`, `dumpsys epm`, `dumpsys dropbox`, `dumpsys adservices_manager`, `dumpsys content_capture`, `dumpsys autofill`, `dumpsys lock_settings`, `dumpsys user`.
3. **Live Runtime Inspection:** `ps -A` (`961` lines), `dumpsys activity services` (`533` records), `service list`, `dumpsys jobscheduler` (`490` blocks), `dumpsys alarm`, `dumpsys appops` (`77,906` lines), `dumpsys permissionmgr`, `dumpsys usagestats`, `dumpsys netpolicy`, `dumpsys netstats`, `dumpsys deviceidle`, `dumpsys connectivity`, `/proc/net/tcp6`, `/system/etc/bbklog-config.prop`, `/system_ext/etc/dpm/dpm.conf`, and `logcat -d`.
4. **Static APK, Manifest & Domain Inspection:** Decoded manifests, DEX strings, assets, and Dalvik bytecode across `54` pulled APKs/JARs and all `73` JSON configs in `/oem/etc/domains/*`.
5. **Independent Verification & Framework Disassembly:** Cross-checked all findings live on device and disassembled enforcement paths in `/system/framework/services.jar`, `/system/framework/vivo-services.jar`, `/system/framework/vivo-framework.jar`, and `/system/framework/framework-res.apk` (including `PackageManagerShellCommand`, `VivoPmsImpl`, `VivoCoreAppsGuard`, `AppOpsService`, `ActivityManagerService`, `NetworkPolicyManagerService`, `DeviceIdleController`, `AppStandbyController`, `EPM`, `VivoBrowser`, `Mms`, `VivoPushService`, `Settings`, and `COTA`).

---

## Limitations & Verification Gaps

1. **Unreadable VGC / UnifiedConfig Runtime Lists (`uid=2000`):** `/vgc/` returned empty to `ls` and `dumpsys vgc_service` returned empty output under non-root `shell`. Exact runtime membership of `VivoPmsImpl.mCoreAppsSet` (`pm_block_core_apps_list`), `mBlockDeleteSet` (`pm_block_delete_list`), `mNotUninstallableList` (`pm_not_uninstallable_sys_apps`), `mBlockDisableComponent*`, and `VivoPmsUtils.mAdbUninstallBlackList` (`sys_base_apk_list`) could not be dumped without root.
2. **Two Unresolved `VivoCoreAppsGuard` Resource Strings:** String resource IDs `0x0104027F` (`string/by_common`) and `0x0104030B` (`string/accessibility_controlScreen_title`) in `VivoCoreAppsGuard->addConfigPackage` extracted as empty values from `framework-res.apk` ARSC, leaving those two dynamic `CORE_APPS` entries unverified beyond hardcoded literals.
3. **Read-Only Non-Mutation Guarantee:** No `pm disable-user`, `pm disable`, `pm suspend`, `cmd appops set`, `cmd netpolicy`, `settings put`, or `device_config put` commands were executed on the inspected device; playbook effectiveness and framework limits are established from bytecode/manifest analysis and live read-only state rather than live mutation trials.
4. **Firmware & Regional Scope:** Findings apply specifically to `I2213` / overseas Funtouch OS 15 (`PD2270BF_EX_A_15.2.14.0.W20`, Qualcomm SoC). Domestic OriginOS builds, MediaTek Vivo/iQOO models, or later OTA releases may add, rename, or protect different packages and domains.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for full contribution guidelines, mandatory PII redaction requirements, read-only collection commands, and script/documentation parity checks.

Summary of welcome contributions:
- Read-only dumps or verification diffs from other Funtouch OS 15 / OriginOS builds or regional variants (`eu`, `in`, `ru`, `cn`, `id`)
- Tested feedback on component-level disables or VGC-protected packages for specific firmware versions
- Additions or false-positive reports for the telemetry domain blocklist
- Improvements to `scripts/disable-telemetry.{sh,ps1}` and `scripts/revert-telemetry.{sh,ps1}`

> Please **redact all personal identifiers** (ADB serial numbers, IMEIs, UFSIDs, Android IDs, email addresses, Wi-Fi SSIDs/MACs, IP addresses, personal third-party app lists, and raw `sdc_*` usage entries) before submitting logs or dumps.

---

## License

Licensed under the [MIT License](LICENSE) (`Copyright (c) 2026 fmjawahir`).
