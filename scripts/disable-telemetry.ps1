<#
.SYNOPSIS
Apply non-root ADB telemetry hardening for Vivo / iQOO Funtouch OS 15.

.DESCRIPTION
Automates the verified non-root ADB hardening playbook (Steps 0-7) from README.md:
- Step 0: Saves a timestamped baseline backup under ./backups/<timestamp>/ (unless -NoBackup).
- Step 1: Sets telemetry/feedback/default-open settings toggles.
- Step 2: Locks device_config sync and overrides AdServices, On-Device Personalization,
  ODAD, Android System Intelligence / PCS, Content Capture, and Augmented Autofill.
- Step 3: Disables Tier A standalone telemetry packages (and Tier B with -TierB).
- Step 4: Sets explicit AppOps overrides (GET_USAGE_STATS, READ_CLIPBOARD, READ_DEVICE_IDENTIFIERS).
- Step 5: Revokes Vivo Push NotificationMonitor, trims user Doze allowlist, and optionally
  disables verified telemetry components (-Components).
- Step 6: Hardens Dual-App User 999 when present (-User999).
- Step 7: Optionally configures Private DNS sinkhole (-PrivateDns <hostname>).

Safety guarantees:
- Never disables core uid=1000 packages (sps, daemonService, pem, abe, aiengine, bbklog),
  gms, launcher3, or mms at package level.
- Never disables com.facemoji.lite.vivo automatically (prints a manual IME notice).
- Never sets netstats_enabled=0.

.PARAMETER Serial
Target ADB device serial. Auto-detects if exactly one device is connected; errors if 0 or >1.

.PARAMETER TierB
Also disable Tier B feature-dependent standalone packages (logsystem, cota, qti.qcc,
workloadclassifier, google.android.as, google.android.as.oss, vivo.browser, vivo.game,
vos.user.vit, microsoft.*).

.PARAMETER IncludePlayProtect
Also disable Play Protect APK upload/verifier settings (upload_apk_enable,
package_verifier_user_consent, package_verifier_state) and set odad/full_killswitch=true.

.PARAMETER Components
Apply Step 5.2 component-level disables on protected packages (GlobalSearch, BBKLauncher2,
Mms, Updater, VivoAppStore, HiBoard, VivoAssistant, COTA).

.PARAMETER User999
Apply Step 6 Dual-App (User 999) parity hardening (skips gracefully if User 999 is absent).

.PARAMETER PrivateDns
Bare DoT hostname (e.g. abc123.dns.nextdns.io) to set private_dns_mode=hostname and
private_dns_specifier.

.PARAMETER NoBackup
Skip Step 0 baseline backup under ./backups/<timestamp>/.

.PARAMETER DryRun
Print exact adb commands without modifying the device.

.PARAMETER Help
Show a concise usage summary and exit.

.EXAMPLE
.\scripts\disable-telemetry.ps1 -DryRun

.EXAMPLE
.\scripts\disable-telemetry.ps1 -TierB -Components -User999 -PrivateDns "profile.dns.nextdns.io"
#>

[CmdletBinding()]
param(
    [Alias('s')]
    [string]$Serial = '',

    [switch]$TierB,
    [switch]$IncludePlayProtect,
    [switch]$Components,
    [switch]$User999,
    [string]$PrivateDns = '',
    [switch]$NoBackup,
    [switch]$DryRun,

    [Alias('h')]
    [switch]$Help
)

Set-StrictMode -Version Latest

$script:ExecCount = 0
$script:WarnCount = 0
$script:TargetSerial = ''

function Show-Usage {
    @"
Usage: disable-telemetry.ps1 [OPTIONS]

Apply non-root ADB telemetry hardening for Vivo / iQOO Funtouch OS 15.

Options:
  -Serial, -s <id>        Target ADB device serial (auto-detects single connected device)
  -TierB                  Disable Tier B feature-dependent standalone packages
                          (logsystem, cota, qti.qcc, workloadclassifier,
                           google.android.as{,.oss}, vivo.browser, vivo.game,
                           vos.user.vit, microsoft.*)
  -IncludePlayProtect     Also disable Play Protect APK upload/verifier settings and
                          set odad/full_killswitch=true (default keeps scanning enabled)
  -Components             Apply Step 5.2 component-level disables on protected apps
                          (GlobalSearch, BBKLauncher2, Mms, Updater, AppStore,
                           HiBoard, VivoAssistant, COTA)
  -User999                Apply Step 6 Dual-App (User 999) parity hardening
  -PrivateDns <host>      Set Private DNS mode=hostname and specifier=<host>
  -NoBackup               Skip Step 0 baseline backup under ./backups/<timestamp>/
  -DryRun                 Print exact adb commands without modifying the device
  -Help, -h               Show this help summary (or use Get-Help for full details)

Safety Notes:
  - Never disables core uid=1000 packages (sps, daemonService, pem, abe, aiengine,
    bbklog), gms, launcher3, or mms at package level.
  - Never disables com.facemoji.lite.vivo automatically (manual IME warning only).
  - Never sets netstats_enabled=0.
"@ | Write-Output
}

function Write-Info {
    param([string]$Message)
    Write-Output "[INFO] $Message"
}

function Write-WarnCounted {
    param([string]$Message)
    $script:WarnCount++
    [Console]::Error.WriteLine("[WARN] $Message")
}

function Stop-Fatal {
    param([string]$Message)
    [Console]::Error.WriteLine("[ERROR] $Message")
    exit 1
}

function Format-CommandLine {
    param([string[]]$Parts)
    $formatted = foreach ($p in $Parts) {
        if ($p -match '[\s"''\\]') {
            "'" + ($p -replace "'", "''") + "'"
        } else {
            $p
        }
    }
    return ($formatted -join ' ')
}

function Test-PrivateDnsHostname {
    param([string]$Hostname)
    if ([string]::IsNullOrWhiteSpace($Hostname)) {
        Stop-Fatal "-PrivateDns requires a non-empty DoT hostname."
    }
    if ($Hostname -match '://|/') {
        Stop-Fatal "Invalid Private DNS hostname '$Hostname': provide a bare DoT hostname (e.g. abc123.dns.nextdns.io), not a URL."
    }
    if ($Hostname -notmatch '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$' -or $Hostname -notlike '*.*' -or $Hostname -like '*..*') {
        Stop-Fatal "Invalid Private DNS hostname '$Hostname'."
    }
}

function Assert-AdbAvailable {
    $cmd = Get-Command adb -ErrorAction SilentlyContinue
    if ($null -eq $cmd) {
        Stop-Fatal "'adb' was not found in PATH. Install Android Platform Tools first."
    }
}

function Invoke-AdbCapture {
    param([string[]]$AdbArgs)
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = @(& adb @AdbArgs 2>&1 | ForEach-Object { "$_" })
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    $text = ($lines | ForEach-Object { $_.TrimEnd("`r") }) -join "`n"
    return [PSCustomObject]@{
        ExitCode = $code
        Output   = $text.Trim()
        Lines    = $lines
    }
}

function Resolve-TargetDevice {
    if (-not [string]::IsNullOrWhiteSpace($Serial)) {
        $script:TargetSerial = $Serial.Trim()
        if ($DryRun) {
            Write-Info "Dry-run mode using specified serial: $script:TargetSerial"
            return
        }
        Assert-AdbAvailable
        $res = Invoke-AdbCapture -AdbArgs @('-s', $script:TargetSerial, 'get-state')
        if ($res.ExitCode -ne 0 -or $res.Output -ne 'device') {
            $stateText = if ([string]::IsNullOrWhiteSpace($res.Output)) { 'none' } else { $res.Output }
            Stop-Fatal "Device '$script:TargetSerial' is not ready (adb get-state returned '$stateText'). Check USB debugging and authorization."
        }
        Write-Info "Using ADB device: $script:TargetSerial"
        return
    }

    Assert-AdbAvailable
    $res = Invoke-AdbCapture -AdbArgs @('devices')
    if ($res.ExitCode -ne 0) {
        Stop-Fatal "Failed to run 'adb devices': $($res.Output)"
    }

    $readySerials = New-Object System.Collections.Generic.List[string]
    $otherLines = New-Object System.Collections.Generic.List[string]

    foreach ($rawLine in $res.Lines) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line) -or $line -like 'List of devices attached*' -or $line -like '`* *') {
            continue
        }
        if ($line -match '^(\S+)\s+device$') {
            $readySerials.Add($Matches[1])
        } else {
            $otherLines.Add($line)
        }
    }

    if ($readySerials.Count -eq 0) {
        if ($otherLines.Count -gt 0) {
            Stop-Fatal "No authorized 'device' connected. Observed: $($otherLines -join '; '). Accept USB debugging prompt or pass -Serial <id>."
        }
        Stop-Fatal "No ADB devices connected. Connect your device with USB debugging enabled or pass -Serial <id>."
    }
    if ($readySerials.Count -gt 1) {
        Stop-Fatal "Multiple ADB devices connected ($($readySerials -join ', ')). Specify one with -Serial <id>."
    }

    $script:TargetSerial = $readySerials[0]
    Write-Info "Auto-detected ADB device: $script:TargetSerial"
}

function Invoke-AdbSoft {
    param([string[]]$ShellArgs)

    $fullArgs = @('-s', $script:TargetSerial) + $ShellArgs
    $script:ExecCount++

    if ($DryRun) {
        $cmdLine = Format-CommandLine (@('adb') + $fullArgs)
        Write-Output "[DRY-RUN] $cmdLine"
        return
    }

    $res = Invoke-AdbCapture -AdbArgs $fullArgs
    if ($res.ExitCode -ne 0 -or $res.Output -match '(?i)(SecurityException|IllegalArgumentException|Exception occurred|Unknown package|Error:|Failure)') {
        $cmdLine = Format-CommandLine (@('adb') + $fullArgs)
        $detail = if ([string]::IsNullOrWhiteSpace($res.Output)) { "exit code $($res.ExitCode)" } else { $res.Output }
        Write-WarnCounted "Command failed or blocked ($cmdLine): $detail"
    }
}

function Set-AndroidSetting {
    param([string]$Namespace, [string]$Key, [string]$Value)
    Invoke-AdbSoft @('shell', 'settings', 'put', $Namespace, $Key, $Value)
}

function Set-AndroidSettingUser {
    param([int]$UserId, [string]$Namespace, [string]$Key, [string]$Value)
    Invoke-AdbSoft @('shell', 'settings', 'put', '--user', "$UserId", $Namespace, $Key, $Value)
}

function Set-DeviceConfigFlag {
    param([string]$Namespace, [string]$Key, [string]$Value)
    Invoke-AdbSoft @('shell', 'cmd', 'device_config', 'put', $Namespace, $Key, $Value)
}

function Disable-PackageUser {
    param([int]$UserId, [string]$PackageName)
    Invoke-AdbSoft @('shell', 'pm', 'disable-user', '--user', "$UserId", $PackageName)
}

function Disable-Component {
    param([string]$ComponentName)
    Invoke-AdbSoft @('shell', 'pm', 'disable', $ComponentName)
}

function Save-BaselineFile {
    param([string]$DestPath, [string[]]$ShellArgs)
    $fullArgs = @('-s', $script:TargetSerial) + $ShellArgs
    if ($DryRun) {
        $cmdLine = Format-CommandLine (@('adb') + $fullArgs)
        Write-Output "[DRY-RUN] $cmdLine > $DestPath"
        return
    }

    $errFile = [System.IO.Path]::GetTempFileName()
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $stdoutLines = @(& adb @fullArgs 2> $errFile | ForEach-Object { "$_".TrimEnd("`r") })
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }

    $errText = ''
    if (Test-Path $errFile) {
        $errText = (Get-Content -Path $errFile -Raw -ErrorAction SilentlyContinue)
        Remove-Item -Path $errFile -Force -ErrorAction SilentlyContinue
    }

    if ($code -ne 0) {
        $cmdLine = Format-CommandLine (@('adb') + $fullArgs)
        Stop-Fatal "Backup command failed ($cmdLine): $errText"
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllLines($DestPath, [string[]]$stdoutLines, $utf8NoBom)
}

function Invoke-Step0Backup {
    if ($NoBackup) {
        Write-Info "Step 0: Skipping baseline backup (-NoBackup)."
        return
    }

    $ts = Get-Date -Format 'yyyyMMdd-HHmmss'
    $backupDir = Join-Path (Join-Path '.' 'backups') $ts
    Write-Info "Step 0: Saving baseline backup to $backupDir/"

    if (-not $DryRun) {
        try {
            [void](New-Item -ItemType Directory -Path $backupDir -Force)
        } catch {
            Stop-Fatal "Failed to create backup directory '$backupDir': $_"
        }
    }

    Save-BaselineFile (Join-Path $backupDir 'backup_system.txt') @('shell', 'settings', 'list', 'system')
    Save-BaselineFile (Join-Path $backupDir 'backup_secure.txt') @('shell', 'settings', 'list', 'secure')
    Save-BaselineFile (Join-Path $backupDir 'backup_global.txt') @('shell', 'settings', 'list', 'global')
    Save-BaselineFile (Join-Path $backupDir 'backup_device_config.txt') @('shell', 'cmd', 'device_config', 'list')
    Save-BaselineFile (Join-Path $backupDir 'backup_disabled_pkgs.txt') @('shell', 'pm', 'list', 'packages', '-d')
    Save-BaselineFile (Join-Path $backupDir 'backup_deviceidle.txt') @('shell', 'cmd', 'deviceidle', 'whitelist')
    Save-BaselineFile (Join-Path $backupDir 'backup_notif_listeners.txt') @('shell', 'settings', 'get', 'secure', 'enabled_notification_listeners')
}

function Invoke-Step1Settings {
    Write-Info "Step 1: Applying settings toggles and closing default-open traps..."

    # 1. Vivo UEIP, Recommendations, Network Improve, & NPS
    Set-AndroidSetting 'system' 'user_experience_improve_plan' '0'
    Set-AndroidSetting 'global' 'user_experience_improve_plan' '0'
    Set-AndroidSetting 'secure' 'user_experience_improve_plan_secure_status' '0'
    Set-AndroidSetting 'secure' 'vivo_recommended_status' '0'
    Set-AndroidSetting 'secure' 'network_improve_plan' '0'
    Set-AndroidSetting 'global' 'setupwizard_nps_status' '0'
    Set-AndroidSetting 'global' 'AIE_STATE' '0'

    # 2. Android Usage & Diagnostics, Bugreport, Error Reporting, & DropBox logs
    Set-AndroidSetting 'global' 'multi_cb' '0'
    Set-AndroidSetting 'global' 'bug_report' '0'
    Set-AndroidSetting 'global' 'send_action_app_error' '0'
    Set-AndroidSetting 'secure' 'send_action_app_error' '0'
    Set-AndroidSetting 'secure' 'dropbox:data_app_anr' 'disabled'
    Set-AndroidSetting 'secure' 'dropbox:data_app_crash' 'disabled'
    Set-AndroidSetting 'secure' 'dropbox:data_app_wtf' 'disabled'

    # 3. Play Protect APK upload & verifier consent (opt-in)
    if ($IncludePlayProtect) {
        Set-AndroidSetting 'global' 'upload_apk_enable' '0'
        Set-AndroidSetting 'global' 'package_verifier_user_consent' '0'
        Set-AndroidSetting 'secure' 'package_verifier_state' '0'
    } else {
        Write-Info "  Keeping Play Protect APK verification enabled (pass -IncludePlayProtect to disable)."
    }

    # 4. Feedback prompts, HiBoard, smart suggestions, clipboard sharing, & background scanning
    Set-AndroidSetting 'system' 'call_feedback' '0'
    Set-AndroidSetting 'system' 'hiboard_enabled' '0'
    Set-AndroidSetting 'system' 'settings_suggestion_mms_show_smart' '0'
    Set-AndroidSetting 'system' 'setting_vivo_store_enhance' '0'
    Set-AndroidSetting 'secure' 'appstore_ex_channel_flag' '0'
    Set-AndroidSetting 'secure' 'search_all_entrypoints_enabled' '0'
    Set-AndroidSetting 'secure' 'show_zen_settings_suggestion' '0'
    Set-AndroidSetting 'secure' 'content_capture_enabled' '0'
    Set-AndroidSetting 'secure' 'autofill_field_classification' '0'
    Set-AndroidSetting 'global' 'smart_replies_enabled' '0'
    Set-AndroidSetting 'global' 'official_download_guide_switch' '0'
    Set-AndroidSetting 'global' 'three_intercepts_rom_support' '0'
    Set-AndroidSetting 'global' 'com_vivo_clipboard_remote' '0'
    Set-AndroidSetting 'global' 'telecom_server_clip_board_data' '0'
    Set-AndroidSetting 'global' 'wifi_scan_always_enabled' '0'
    Set-AndroidSetting 'global' 'wifi_wakeup_enabled' '0'
    Set-AndroidSetting 'global' 'obtain_paired_device_location' '0'
}

function Invoke-Step2DeviceConfig {
    Write-Info "Step 2: Locking device_config sync and overriding AdServices, ODAD, ASI/PCS, Content Capture, & Autofill..."

    # 1. Lock remote device_config sync persistently
    Set-AndroidSetting 'global' 'device_config_sync_disabled' '1'
    Invoke-AdbSoft @('shell', 'cmd', 'device_config', 'set_sync_disabled_for_tests', 'persistent')

    # 2. Disable Privacy Sandbox / AdServices & Cobalt telemetry
    Set-DeviceConfigFlag 'adservices' 'adservice_enabled' 'false'
    Set-DeviceConfigFlag 'adservices' 'adservice_system_service_enabled' 'false'
    Set-DeviceConfigFlag 'adservices' 'global_kill_switch' 'true'
    Set-DeviceConfigFlag 'adservices' 'adid_kill_switch' 'true'
    Set-DeviceConfigFlag 'adservices' 'appsetid_kill_switch' 'true'
    Set-DeviceConfigFlag 'adservices' 'topics_kill_switch' 'true'
    Set-DeviceConfigFlag 'adservices' 'topics_on_device_classifier_kill_switch' 'true'
    Set-DeviceConfigFlag 'adservices' 'fledge_custom_audience_service_kill_switch' 'true'
    Set-DeviceConfigFlag 'adservices' 'fledge_select_ads_kill_switch' 'true'
    Set-DeviceConfigFlag 'adservices' 'fledge_on_device_auction_kill_switch' 'true'
    Set-DeviceConfigFlag 'adservices' 'fledge_auction_server_kill_switch' 'true'
    Set-DeviceConfigFlag 'adservices' 'fledge_auction_server_enabled' 'false'
    Set-DeviceConfigFlag 'adservices' 'fledge_background_fetch_enabled' 'false'
    Set-DeviceConfigFlag 'adservices' 'measurement_kill_switch' 'true'
    Set-DeviceConfigFlag 'adservices' 'measurement_job_attribution_kill_switch' 'true'
    Set-DeviceConfigFlag 'adservices' 'measurement_job_event_reporting_kill_switch' 'true'
    Set-DeviceConfigFlag 'adservices' 'measurement_job_aggregate_reporting_kill_switch' 'true'
    Set-DeviceConfigFlag 'adservices' 'cobalt_logging_enabled' 'false'
    Set-DeviceConfigFlag 'adservices' 'cobalt_operational_logging_enabled' 'false'
    Set-DeviceConfigFlag 'adservices' 'topics_cobalt_logging_enabled' 'false'
    Set-DeviceConfigFlag 'adservices' 'adservice_error_logging_enabled' 'false'
    Set-DeviceConfigFlag 'adservices' 'job_scheduling_logging_enabled' 'false'
    Set-DeviceConfigFlag 'adservices' 'background_jobs_logging_kill_switch' 'true'
    Set-DeviceConfigFlag 'adservices' 'com.android.adservices.flags.protected_signals_enabled' 'false'

    # 3. Ensure On-Device Personalization & Federated Compute stay killed
    Set-DeviceConfigFlag 'on_device_personalization' 'global_kill_switch' 'true'
    Set-DeviceConfigFlag 'on_device_personalization' 'federated_compute_kill_switch' 'true'

    # 4. Disable ODAD Westworld telemetry
    Set-DeviceConfigFlag 'odad' 'westworld_logging' 'false'
    Set-DeviceConfigFlag 'odad' 'moirai_additional_metrics_enabled' 'false'
    Set-DeviceConfigFlag 'odad' 'phl_enabled' 'false'
    if ($IncludePlayProtect) {
        Set-DeviceConfigFlag 'odad' 'full_killswitch' 'true'
    }

    # 5. Disable Android System Intelligence (ASI) & Private Compute Services (PCS) logging/surveys
    Set-DeviceConfigFlag 'device_personalization_services' 'Logging__enable_aiai_clearcut_logging' 'false'
    Set-DeviceConfigFlag 'device_personalization_services' 'PlatformLogging__enable_platform_logging' 'false'
    Set-DeviceConfigFlag 'device_personalization_services' 'PlatformLogging__enable_metric_wise_populations' 'false'
    Set-DeviceConfigFlag 'device_personalization_services' 'StatsLog__active_users_logger_enabled' 'false'
    Set-DeviceConfigFlag 'device_personalization_services' 'StatsLog__enable_new_logger_api' 'false'
    Set-DeviceConfigFlag 'device_personalization_services' 'AutofillVC__enable_clearcut_log' 'false'
    Set-DeviceConfigFlag 'device_personalization_services' 'Overview__enable_pir_clearcut_logging' 'false'
    Set-DeviceConfigFlag 'device_personalization_services' 'Overview__enable_pir_westworld_logging' 'false'
    Set-DeviceConfigFlag 'device_personalization_services' 'Captions__enable_clearcut_logging' 'false'
    Set-DeviceConfigFlag 'device_personalization_services' 'Captions__enable_feedback' 'false'
    Set-DeviceConfigFlag 'device_personalization_services' 'Captions__enable_survey' 'false'
    Set-DeviceConfigFlag 'device_personalization_services' 'PcsSurvey__enable_survey' 'false'
    Set-DeviceConfigFlag 'device_personalization_services' 'PcsCommon__enable_heartbeat_job' 'false'
    Set-DeviceConfigFlag 'device_personalization_services' 'Brella__enable_federated_computation_in_pcs' 'false'

    # 6. Disable Content Capture, Content Protection receiver, & Augmented Autofill
    Set-DeviceConfigFlag 'content_capture' 'enable_contentcapture' 'false'
    Set-DeviceConfigFlag 'content_capture' 'enable_content_protection_receiver' 'false'
    Invoke-AdbSoft @('shell', 'cmd', 'content_capture', 'set', 'default-service-enabled', '0', 'false')
    Invoke-AdbSoft @('shell', 'cmd', 'autofill', 'set', 'default-augmented-service-enabled', '0', 'false')
}

function Invoke-Step3Packages {
    Write-Info "Step 3: Disabling Tier A standalone telemetry packages..."

    $tierAPkgs = @(
        'com.vivo.networkimprove',
        'com.vivo.nps',
        'com.vivo.feedback',
        'com.vivo.magazine',
        'com.vivo.Tips',
        'com.google.android.adservices.api',
        'com.google.android.ondevicepersonalization.services',
        'com.google.android.federatedcompute',
        'com.google.android.sdksandbox',
        'com.google.android.feedback',
        'com.android.traceur',
        'com.google.android.partnersetup',
        'com.google.android.gms.location.history',
        'com.google.android.apps.paidtasks',
        'com.facebook.system',
        'com.facebook.appmanager',
        'com.facebook.services'
    )

    foreach ($pkg in $tierAPkgs) {
        Disable-PackageUser 0 $pkg
    }

    if ($TierB) {
        Write-Info "Step 3 (Tier B): Disabling feature-dependent standalone packages..."
        $tierBPkgs = @(
            'com.bbk.iqoo.logsystem',
            'com.vivo.cota',
            'com.qti.qcc',
            'com.qualcomm.qti.workloadclassifier',
            'com.google.android.as',
            'com.google.android.as.oss',
            'com.vivo.browser',
            'com.vivo.game',
            'com.vos.user.vit',
            'com.microsoft.appmanager',
            'com.microsoft.deviceintegrationservice',
            'com.microsoftsdk.crossdeviceservicebroker'
        )
        foreach ($pkg in $tierBPkgs) {
            Disable-PackageUser 0 $pkg
        }
        Write-Info "Manual IME warning: com.facemoji.lite.vivo is NOT disabled automatically. Install and enable another keyboard first, then run: adb shell pm disable-user --user 0 com.facemoji.lite.vivo"
    } else {
        Write-Info "  Skipping Tier B standalone packages (pass -TierB to include)."
    }
}

function Invoke-Step4AppOps {
    Write-Info "Step 4: Setting explicit AppOps overrides (GET_USAGE_STATS, READ_CLIPBOARD, READ_DEVICE_IDENTIFIERS)..."

    $usagePkgs = @(
        'com.vivo.globalsearch',
        'com.android.launcher3',
        'com.vivo.appstore',
        'com.vivo.browser',
        'com.vivo.pushservice',
        'com.bbk.account',
        'com.bbk.iqoo.logsystem',
        'com.vivo.assistant',
        'com.vivo.imanager',
        'com.iqoo.website',
        'com.vivo.game',
        'com.google.android.gms',
        'com.google.android.as',
        'com.google.android.adservices.api',
        'com.google.android.apps.wellbeing',
        'com.google.android.googlequicksearchbox',
        'com.android.vending',
        'com.google.android.feedback',
        'com.qualcomm.qti.workloadclassifier',
        'com.qualcomm.location',
        'com.android.chrome'
    )

    foreach ($pkg in $usagePkgs) {
        Invoke-AdbSoft @('shell', 'cmd', 'appops', 'set', $pkg, 'GET_USAGE_STATS', 'ignore')
    }

    Invoke-AdbSoft @('shell', 'cmd', 'appops', 'set', 'com.google.android.as', 'READ_CLIPBOARD', 'ignore')
    Invoke-AdbSoft @('shell', 'cmd', 'appops', 'set', 'com.vivo.imanager', 'READ_CLIPBOARD', 'ignore')
    Invoke-AdbSoft @('shell', 'cmd', 'appops', 'set', 'com.facemoji.lite.vivo', 'READ_CLIPBOARD', 'ignore')
    Invoke-AdbSoft @('shell', 'cmd', 'appops', 'set', 'com.google.android.feedback', 'READ_DEVICE_IDENTIFIERS', 'ignore')
}

function Invoke-Step5ListenersDozeComponents {
    Write-Info "Step 5.1: Revoking Vivo Push NotificationMonitor and trimming user Doze allowlist..."

    Invoke-AdbSoft @('shell', 'cmd', 'notification', 'disallow_listener', 'com.vivo.pushservice/com.vivo.push.util.NotificationMonitor')

    $dozePkgs = @(
        'com.vivo.appstore',
        'com.bbk.cloud',
        'com.bbk.account',
        'com.bbk.updater',
        'com.vivo.imanager',
        'com.vivo.cota',
        'com.vivo.game'
    )

    foreach ($pkg in $dozePkgs) {
        Invoke-AdbSoft @('shell', 'cmd', 'deviceidle', 'whitelist', "-$pkg")
    }

    if ($Components) {
        Write-Info "Step 5.2: Applying component-level disables..."
        $componentsList = @(
            'com.vivo.globalsearch/com.gclub.global.android.lib_godar.repo.UserAppsQueryJobScheduler',
            'com.vivo.globalsearch/com.devicenative.dna.DNADataOrchestrator',
            'com.vivo.globalsearch/com.devicenative.dna.utils.DNAConfigBuilder',
            'com.vivo.globalsearch/com.vivo.vcodeimpl.job.VCodeJobService',
            'com.vivo.globalsearch/com.vivo.ad.overseas.analysis.db.VivoContentProvider',
            'com.android.launcher3/com.gclub.global.android.lib_godar.repo.UserAppsQueryJobScheduler',
            'com.android.launcher3/com.vivo.vcodeimpl.job.VCodeJobService',
            'com.android.launcher3/com.vivo.ad.overseas.analysis.db.VivoContentProvider',
            'com.android.mms/com.vivo.mms.vdata.smart.VivoDataReportJobService',
            'com.android.mms/com.vivo.mms.provider.ThirdPartDotProvider',
            'com.android.mms/com.vivo.mms.provider.MmsAdProvider',
            'com.bbk.updater/com.bbk.updater.receiver.ScreenActionRecorder',
            'com.vivo.appstore/com.vivo.appstore.service.AppProcessObserverService',
            'com.vivo.appstore/com.vivo.appstore.notify.listener.StoreNotificationListenerService',
            'com.vivo.appstore/com.vivo.appstore.referrer.ReferrerProvider',
            'com.vivo.hiboard/com.vivo.vcodeimpl.job.VCodeJobService',
            'com.vivo.assistant/com.vivo.vcodeimpl.job.VCodeJobService',
            'com.vivo.cota/com.vivo.cota.service.RecommendInstallService',
            'com.vivo.cota/com.vivo.vcodeimpl.job.VCodeJobService'
        )
        foreach ($cmp in $componentsList) {
            Disable-Component $cmp
        }
    } else {
        Write-Info "  Skipping Step 5.2 component disables (pass -Components to include)."
    }
}

function Invoke-Step6User999 {
    if (-not $User999) {
        Write-Info "Step 6: Skipping Dual-App (User 999) parity (pass -User999 to include)."
        return
    }

    if (-not $DryRun) {
        $usersRes = Invoke-AdbCapture -AdbArgs @('-s', $script:TargetSerial, 'shell', 'pm', 'list', 'users')
        if ($usersRes.ExitCode -ne 0 -or $usersRes.Output -notmatch 'UserInfo\{999:') {
            Write-Info "Step 6: User 999 (App Clone) not present on device; skipping gracefully."
            return
        }
    } else {
        Write-Info "Step 6: Dry-run Dual-App (User 999) parity commands (skipped at runtime if User 999 is absent)..."
    }

    Write-Info "Step 6: Hardening Dual-App profile (User 999)..."
    Set-AndroidSettingUser 999 'secure' 'vivo_recommended_status' '0'
    Set-AndroidSettingUser 999 'secure' 'user_experience_improve_plan_secure_status' '0'
    Set-AndroidSettingUser 999 'secure' 'send_action_app_error' '0'
    Set-AndroidSettingUser 999 'system' 'call_feedback' '0'
    Set-AndroidSettingUser 999 'system' 'hiboard_enabled' '0'
    Set-AndroidSettingUser 999 'secure' 'dropbox:data_app_anr' 'disabled'
    Set-AndroidSettingUser 999 'secure' 'dropbox:data_app_crash' 'disabled'
    Set-AndroidSettingUser 999 'secure' 'dropbox:data_app_wtf' 'disabled'

    Invoke-AdbSoft @('shell', 'cmd', 'content_capture', 'set', 'default-service-enabled', '999', 'false')
    Invoke-AdbSoft @('shell', 'cmd', 'autofill', 'set', 'default-augmented-service-enabled', '999', 'false')
    Invoke-AdbSoft @('shell', 'cmd', 'appops', 'set', '--user', '999', 'com.google.android.gms', 'GET_USAGE_STATS', 'ignore')
    Disable-PackageUser 999 'com.facebook.appmanager'
}

function Invoke-Step7PrivateDns {
    if (-not $PSBoundParameters.ContainsKey('PrivateDns') -and [string]::IsNullOrEmpty($PrivateDns)) {
        Write-Info "Step 7: Private DNS unchanged (pass -PrivateDns <hostname> to configure DNS sinkholing)."
        return
    }

    Write-Info "Step 7: Configuring Private DNS sinkhole ($PrivateDns)..."
    Set-AndroidSetting 'global' 'private_dns_mode' 'hostname'
    Set-AndroidSetting 'global' 'private_dns_specifier' $PrivateDns
}

# --- Entry point ---
if ($Help) {
    Show-Usage
    exit 0
}

if ($PSBoundParameters.ContainsKey('PrivateDns')) {
    Test-PrivateDnsHostname $PrivateDns
}

Resolve-TargetDevice

Invoke-Step0Backup
Invoke-Step1Settings
Invoke-Step2DeviceConfig
Invoke-Step3Packages
Invoke-Step4AppOps
Invoke-Step5ListenersDozeComponents
Invoke-Step6User999
Invoke-Step7PrivateDns

Write-Info "Finished: $($script:ExecCount) adb command(s) processed, $($script:WarnCount) warning(s)."
if (-not $TierB) {
    Write-Info "Note: com.facemoji.lite.vivo (default IME) is never disabled automatically."
}
if ([string]::IsNullOrEmpty($PrivateDns)) {
    Write-Info "Recommendation: Pass -PrivateDns <hostname> (or configure Settings -> Private DNS) to sinkhole uid=1000 & native telemetry hosts."
}
