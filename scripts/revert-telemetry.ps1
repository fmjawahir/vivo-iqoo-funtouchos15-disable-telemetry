<#
.SYNOPSIS
Revert non-root ADB telemetry hardening for Vivo / iQOO Funtouch OS 15.

.DESCRIPTION
Automates the verified Step 8 rollback commands from README.md:
- Restores User 0 settings (using settings delete for keys that were null on stock).
- Restores device_config sync, AdServices, ODAD, Android System Intelligence / PCS,
  Content Capture, and Augmented Autofill flags.
- Re-enables Tier A packages (and Tier B / User 999 / components / Private DNS /
  stock opt-outs when requested).
- Restores AppOps defaults, Vivo Push NotificationMonitor, and Doze allowlist entries.

.PARAMETER Serial
Target ADB device serial. Auto-detects if exactly one device is connected; errors if 0 or >1.

.PARAMETER TierB
Also re-enable Tier B packages (including com.facemoji.lite.vivo if manually disabled).

.PARAMETER IncludePlayProtect
Also restore Play Protect upload/verifier settings (upload_apk_enable,
package_verifier_user_consent, package_verifier_state) and set odad/full_killswitch=false.

.PARAMETER Components
Reset Step 5.2 component disables using pm default-state.

.PARAMETER User999
Also revert Step 6 Dual-App (User 999) settings, AppOps, ContentCapture/Autofill,
and com.facebook.appmanager (skips gracefully if User 999 is absent).

.PARAMETER PrivateDns
Delete global private_dns_mode and private_dns_specifier.

.PARAMETER All
Enable -TierB, -IncludePlayProtect, -Components, -User999, and -PrivateDns together.

.PARAMETER RestoreStockOptouts
Also re-enable user_experience_improve_plan, multi_cb, bug_report, AIE_STATE, and
delete dropbox:data_app_{anr,crash,wtf} disables.

.PARAMETER DryRun
Print exact adb commands without modifying the device.

.PARAMETER Help
Show a concise usage summary and exit.

.EXAMPLE
.\scripts\revert-telemetry.ps1 -DryRun -All

.EXAMPLE
.\scripts\revert-telemetry.ps1 -All -RestoreStockOptouts
#>

[CmdletBinding()]
param(
    [Alias('s')]
    [string]$Serial = '',

    [switch]$TierB,
    [switch]$IncludePlayProtect,
    [switch]$Components,
    [switch]$User999,
    [switch]$PrivateDns,
    [switch]$All,
    [switch]$RestoreStockOptouts,
    [switch]$DryRun,

    [Alias('h')]
    [switch]$Help
)

Set-StrictMode -Version Latest

$script:ExecCount = 0
$script:WarnCount = 0
$script:TargetSerial = ''
$script:User999Present = $false

function Show-Usage {
    @"
Usage: revert-telemetry.ps1 [OPTIONS]

Revert non-root ADB telemetry hardening for Vivo / iQOO Funtouch OS 15 (Step 8).

Options:
  -Serial, -s <id>        Target ADB device serial (auto-detects single connected device)
  -TierB                  Also re-enable Tier B packages (plus facemoji if disabled)
  -IncludePlayProtect     Also restore Play Protect upload/verifier settings and
                          set odad/full_killswitch=false
  -Components             Reset Step 5.2 component disables via pm default-state
  -User999                Also revert Step 6 Dual-App (User 999) settings, AppOps,
                          ContentCapture/Autofill, and facebook.appmanager
  -PrivateDns             Delete global private_dns_mode and private_dns_specifier
  -All                    Enable -TierB, -IncludePlayProtect, -Components, -User999,
                          and -PrivateDns together
  -RestoreStockOptouts    Also re-enable user_experience_improve_plan, multi_cb,
                          bug_report, AIE_STATE, and delete dropbox disables
  -DryRun                 Print exact adb commands without modifying the device
  -Help, -h               Show this help summary (or use Get-Help for full details)

Notes:
  - Preserves Step 8 baseline guidance for telecom_server_clip_board_data (0),
    device_config_sync_disabled (0), and pre-disabled networkimprove/nps/feedback.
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

function Remove-AndroidSetting {
    param([string]$Namespace, [string]$Key)
    Invoke-AdbSoft @('shell', 'settings', 'delete', $Namespace, $Key)
}

function Set-AndroidSettingUser {
    param([int]$UserId, [string]$Namespace, [string]$Key, [string]$Value)
    Invoke-AdbSoft @('shell', 'settings', 'put', '--user', "$UserId", $Namespace, $Key, $Value)
}

function Remove-AndroidSettingUser {
    param([int]$UserId, [string]$Namespace, [string]$Key)
    Invoke-AdbSoft @('shell', 'settings', 'delete', '--user', "$UserId", $Namespace, $Key)
}

function Set-DeviceConfigFlag {
    param([string]$Namespace, [string]$Key, [string]$Value)
    Invoke-AdbSoft @('shell', 'cmd', 'device_config', 'put', $Namespace, $Key, $Value)
}

function Test-User999Present {
    if ($DryRun) {
        return $true
    }
    $usersRes = Invoke-AdbCapture -AdbArgs @('-s', $script:TargetSerial, 'shell', 'pm', 'list', 'users')
    return ($usersRes.ExitCode -eq 0 -and $usersRes.Output -match 'UserInfo\{999:')
}

function Invoke-RevertSettings {
    Write-Info "Step 8.1: Restoring User 0 settings..."

    if ($PrivateDns) {
        Remove-AndroidSetting 'global' 'private_dns_mode'
        Remove-AndroidSetting 'global' 'private_dns_specifier'
    } else {
        Write-Info "  Keeping Private DNS configuration unchanged (pass -PrivateDns or -All to reset)."
    }

    # Keys that were null on stock baseline
    Remove-AndroidSetting 'secure' 'vivo_recommended_status'
    Remove-AndroidSetting 'secure' 'user_experience_improve_plan_secure_status'
    Remove-AndroidSetting 'secure' 'network_improve_plan'
    Remove-AndroidSetting 'global' 'setupwizard_nps_status'
    Remove-AndroidSetting 'secure' 'content_capture_enabled'
    Remove-AndroidSetting 'global' 'three_intercepts_rom_support'

    Set-AndroidSetting 'global' 'send_action_app_error' '1'
    Set-AndroidSetting 'secure' 'send_action_app_error' '1'

    if ($IncludePlayProtect) {
        Set-AndroidSetting 'global' 'upload_apk_enable' '1'
        Set-AndroidSetting 'global' 'package_verifier_user_consent' '1'
        Set-AndroidSetting 'secure' 'package_verifier_state' '1'
    } else {
        Write-Info "  Skipping Play Protect settings revert (pass -IncludePlayProtect or -All to include)."
    }

    Set-AndroidSetting 'system' 'call_feedback' '1'
    Set-AndroidSetting 'system' 'hiboard_enabled' '1'
    Set-AndroidSetting 'system' 'settings_suggestion_mms_show_smart' '1'
    Set-AndroidSetting 'system' 'setting_vivo_store_enhance' '1'
    Set-AndroidSetting 'secure' 'appstore_ex_channel_flag' '1'
    Set-AndroidSetting 'secure' 'search_all_entrypoints_enabled' '1'
    Set-AndroidSetting 'secure' 'show_zen_settings_suggestion' '1'
    Set-AndroidSetting 'secure' 'autofill_field_classification' '1'
    Set-AndroidSetting 'global' 'smart_replies_enabled' '1'
    Set-AndroidSetting 'global' 'official_download_guide_switch' '1'
    Set-AndroidSetting 'global' 'com_vivo_clipboard_remote' '1'
    # Observed 0 at verification (change to 1 if it was 1 in your backup)
    Set-AndroidSetting 'global' 'telecom_server_clip_board_data' '0'
    Set-AndroidSetting 'global' 'wifi_scan_always_enabled' '1'
    Set-AndroidSetting 'global' 'wifi_wakeup_enabled' '1'
    Set-AndroidSetting 'global' 'obtain_paired_device_location' '1'

    if ($RestoreStockOptouts) {
        Write-Info "  Restoring stock UI opt-out flags (-RestoreStockOptouts)..."
        Set-AndroidSetting 'system' 'user_experience_improve_plan' '1'
        Set-AndroidSetting 'global' 'user_experience_improve_plan' '1'
        Set-AndroidSetting 'global' 'multi_cb' '1'
        Set-AndroidSetting 'global' 'bug_report' '1'
        Set-AndroidSetting 'global' 'AIE_STATE' '1'
        Remove-AndroidSetting 'secure' 'dropbox:data_app_anr'
        Remove-AndroidSetting 'secure' 'dropbox:data_app_crash'
        Remove-AndroidSetting 'secure' 'dropbox:data_app_wtf'
    }
}

function Invoke-RevertUser999Settings {
    if (-not $User999 -or -not $script:User999Present) {
        return
    }

    Write-Info "Step 8.1 (User 999): Restoring Dual-App settings..."
    Remove-AndroidSettingUser 999 'secure' 'vivo_recommended_status'
    Remove-AndroidSettingUser 999 'secure' 'user_experience_improve_plan_secure_status'
    Set-AndroidSettingUser 999 'secure' 'send_action_app_error' '1'
    Set-AndroidSettingUser 999 'system' 'call_feedback' '1'
    Set-AndroidSettingUser 999 'system' 'hiboard_enabled' '1'

    if ($RestoreStockOptouts) {
        Remove-AndroidSettingUser 999 'secure' 'dropbox:data_app_anr'
        Remove-AndroidSettingUser 999 'secure' 'dropbox:data_app_crash'
        Remove-AndroidSettingUser 999 'secure' 'dropbox:data_app_wtf'
    }
}

function Invoke-RevertDeviceConfig {
    Write-Info "Step 8.2: Restoring device_config, ContentCapture, & Autofill..."

    Invoke-AdbSoft @('shell', 'cmd', 'device_config', 'set_sync_disabled_for_tests', 'none')
    # Omit/re-enable if device_config_sync_disabled was already 1 in your backup
    Set-AndroidSetting 'global' 'device_config_sync_disabled' '0'

    Set-DeviceConfigFlag 'adservices' 'adservice_enabled' 'true'
    Set-DeviceConfigFlag 'adservices' 'adservice_system_service_enabled' 'true'
    Set-DeviceConfigFlag 'adservices' 'global_kill_switch' 'false'
    Set-DeviceConfigFlag 'adservices' 'adid_kill_switch' 'false'
    Set-DeviceConfigFlag 'adservices' 'topics_kill_switch' 'false'
    Set-DeviceConfigFlag 'adservices' 'topics_on_device_classifier_kill_switch' 'false'
    Set-DeviceConfigFlag 'adservices' 'fledge_custom_audience_service_kill_switch' 'false'
    Set-DeviceConfigFlag 'adservices' 'fledge_select_ads_kill_switch' 'false'
    Set-DeviceConfigFlag 'adservices' 'fledge_on_device_auction_kill_switch' 'false'
    Set-DeviceConfigFlag 'adservices' 'fledge_auction_server_kill_switch' 'false'
    Set-DeviceConfigFlag 'adservices' 'fledge_auction_server_enabled' 'true'
    Set-DeviceConfigFlag 'adservices' 'fledge_background_fetch_enabled' 'true'
    Set-DeviceConfigFlag 'adservices' 'measurement_kill_switch' 'false'
    Set-DeviceConfigFlag 'adservices' 'measurement_job_attribution_kill_switch' 'false'
    Set-DeviceConfigFlag 'adservices' 'measurement_job_event_reporting_kill_switch' 'false'
    Set-DeviceConfigFlag 'adservices' 'measurement_job_aggregate_reporting_kill_switch' 'false'
    Set-DeviceConfigFlag 'adservices' 'cobalt_logging_enabled' 'true'
    Set-DeviceConfigFlag 'adservices' 'cobalt_operational_logging_enabled' 'true'
    Set-DeviceConfigFlag 'adservices' 'topics_cobalt_logging_enabled' 'true'
    Set-DeviceConfigFlag 'adservices' 'adservice_error_logging_enabled' 'true'
    Set-DeviceConfigFlag 'adservices' 'job_scheduling_logging_enabled' 'true'
    Set-DeviceConfigFlag 'adservices' 'background_jobs_logging_kill_switch' 'false'
    Set-DeviceConfigFlag 'adservices' 'com.android.adservices.flags.protected_signals_enabled' 'true'

    Set-DeviceConfigFlag 'odad' 'westworld_logging' 'true'
    Set-DeviceConfigFlag 'odad' 'moirai_additional_metrics_enabled' 'true'
    Set-DeviceConfigFlag 'odad' 'phl_enabled' 'true'
    if ($IncludePlayProtect) {
        Set-DeviceConfigFlag 'odad' 'full_killswitch' 'false'
    }

    Set-DeviceConfigFlag 'device_personalization_services' 'Logging__enable_aiai_clearcut_logging' 'true'
    Set-DeviceConfigFlag 'device_personalization_services' 'PlatformLogging__enable_platform_logging' 'true'
    Set-DeviceConfigFlag 'device_personalization_services' 'PlatformLogging__enable_metric_wise_populations' 'true'
    Set-DeviceConfigFlag 'device_personalization_services' 'StatsLog__active_users_logger_enabled' 'true'
    Set-DeviceConfigFlag 'device_personalization_services' 'StatsLog__enable_new_logger_api' 'true'
    Set-DeviceConfigFlag 'device_personalization_services' 'AutofillVC__enable_clearcut_log' 'true'
    Set-DeviceConfigFlag 'device_personalization_services' 'Overview__enable_pir_clearcut_logging' 'true'
    Set-DeviceConfigFlag 'device_personalization_services' 'Overview__enable_pir_westworld_logging' 'true'
    Set-DeviceConfigFlag 'device_personalization_services' 'Captions__enable_clearcut_logging' 'true'
    Set-DeviceConfigFlag 'device_personalization_services' 'Captions__enable_feedback' 'true'
    Set-DeviceConfigFlag 'device_personalization_services' 'Captions__enable_survey' 'true'
    Set-DeviceConfigFlag 'device_personalization_services' 'PcsSurvey__enable_survey' 'true'
    Set-DeviceConfigFlag 'device_personalization_services' 'PcsCommon__enable_heartbeat_job' 'true'
    Set-DeviceConfigFlag 'device_personalization_services' 'Brella__enable_federated_computation_in_pcs' 'true'

    Set-DeviceConfigFlag 'content_capture' 'enable_content_protection_receiver' 'true'
    Invoke-AdbSoft @('shell', 'cmd', 'content_capture', 'set', 'default-service-enabled', '0', 'true')
    Invoke-AdbSoft @('shell', 'cmd', 'autofill', 'set', 'default-augmented-service-enabled', '0', 'true')

    if ($User999 -and $script:User999Present) {
        Invoke-AdbSoft @('shell', 'cmd', 'content_capture', 'set', 'default-service-enabled', '999', 'true')
        Invoke-AdbSoft @('shell', 'cmd', 'autofill', 'set', 'default-augmented-service-enabled', '999', 'true')
    }
}

function Invoke-RevertPackages {
    Write-Info "Step 8.3: Re-enabling Tier A packages..."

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
        Invoke-AdbSoft @('shell', 'pm', 'enable', '--user', '0', $pkg)
    }

    if ($TierB) {
        Write-Info "Step 8.3 (Tier B): Re-enabling Tier B packages..."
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
            'com.microsoftsdk.crossdeviceservicebroker',
            'com.facemoji.lite.vivo'
        )
        foreach ($pkg in $tierBPkgs) {
            Invoke-AdbSoft @('shell', 'pm', 'enable', '--user', '0', $pkg)
        }
    } else {
        Write-Info "  Skipping Tier B package re-enable (pass -TierB or -All to include)."
    }

    if ($User999 -and $script:User999Present) {
        Invoke-AdbSoft @('shell', 'pm', 'enable', '--user', '999', 'com.facebook.appmanager')
    }
}

function Invoke-RevertComponents {
    if (-not $Components) {
        Write-Info "Step 8.4: Skipping component state reset (pass -Components or -All to include)."
        return
    }

    Write-Info "Step 8.4: Resetting component disables via pm default-state..."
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
        Invoke-AdbSoft @('shell', 'pm', 'default-state', $cmp)
    }
}

function Invoke-RevertAppOpsListenersDoze {
    Write-Info "Step 8.5: Restoring AppOps, Notification Listener, & Doze Allowlist..."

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
        Invoke-AdbSoft @('shell', 'cmd', 'appops', 'set', $pkg, 'GET_USAGE_STATS', 'default')
    }

    if ($User999 -and $script:User999Present) {
        Invoke-AdbSoft @('shell', 'cmd', 'appops', 'set', '--user', '999', 'com.google.android.gms', 'GET_USAGE_STATS', 'default')
    }

    Invoke-AdbSoft @('shell', 'cmd', 'appops', 'set', 'com.google.android.as', 'READ_CLIPBOARD', 'allow')
    Invoke-AdbSoft @('shell', 'cmd', 'appops', 'set', 'com.vivo.imanager', 'READ_CLIPBOARD', 'default')
    Invoke-AdbSoft @('shell', 'cmd', 'appops', 'set', 'com.facemoji.lite.vivo', 'READ_CLIPBOARD', 'allow')
    Invoke-AdbSoft @('shell', 'cmd', 'appops', 'set', 'com.google.android.feedback', 'READ_DEVICE_IDENTIFIERS', 'default')

    Invoke-AdbSoft @('shell', 'cmd', 'notification', 'allow_listener', 'com.vivo.pushservice/com.vivo.push.util.NotificationMonitor')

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
        Invoke-AdbSoft @('shell', 'cmd', 'deviceidle', 'whitelist', "+$pkg")
    }
}

# --- Entry point ---
if ($Help) {
    Show-Usage
    exit 0
}

if ($All) {
    $TierB = [switch]$true
    $IncludePlayProtect = [switch]$true
    $Components = [switch]$true
    $User999 = [switch]$true
    $PrivateDns = [switch]$true
}

Resolve-TargetDevice

if ($User999) {
    $script:User999Present = Test-User999Present
    if ($script:User999Present) {
        if ($DryRun) {
            Write-Info "Dry-run mode: including User 999 revert commands (skipped at runtime if User 999 is absent)."
        }
    } else {
        Write-Info "User 999 (App Clone) not present on device; skipping User 999 revert steps gracefully."
    }
}

Invoke-RevertSettings
Invoke-RevertUser999Settings
Invoke-RevertDeviceConfig
Invoke-RevertPackages
Invoke-RevertComponents
Invoke-RevertAppOpsListenersDoze

Write-Info "Finished: $($script:ExecCount) adb command(s) processed, $($script:WarnCount) warning(s)."
Write-Info "Baseline Note 1: global:telecom_server_clip_board_data was restored to 0 (observed verification value; set to 1 if it was 1 in your backup)."
Write-Info "Baseline Note 2: global:device_config_sync_disabled was set to 0 (if it was already 1 in your pre-hardening backup, set it back to 1)."
Write-Info "Baseline Note 3: com.vivo.networkimprove, com.vivo.nps, and com.vivo.feedback were re-enabled; re-disable them if they were already disabled in your backup."
