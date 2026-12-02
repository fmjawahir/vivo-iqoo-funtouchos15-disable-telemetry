#!/usr/bin/env bash
# Non-root ADB telemetry revert script for Vivo / iQOO Funtouch OS 15.
# Derived from Step 8 rollback commands in README.md.

set -uo pipefail

SERIAL=""
INCLUDE_TIER_B=0
INCLUDE_PLAY_PROTECT=0
INCLUDE_COMPONENTS=0
INCLUDE_USER_999=0
REVERT_PRIVATE_DNS=0
REVERT_ALL=0
RESTORE_STOCK_OPTOUTS=0
DRY_RUN=0

EXEC_COUNT=0
WARN_COUNT=0

usage() {
  cat <<'EOF'
Usage: revert-telemetry.sh [OPTIONS]

Revert non-root ADB telemetry hardening for Vivo / iQOO Funtouch OS 15 (Step 8).

Options:
  -s, --serial <id>           Target ADB device serial (auto-detects if single device)
      --tier-b                Also re-enable Tier B packages (plus facemoji if disabled)
      --include-play-protect  Also restore Play Protect upload/verifier settings and
                              set odad/full_killswitch=false
      --components            Reset Step 5.2 component disables via pm default-state
      --user-999              Also revert Step 6 Dual-App (User 999) settings, AppOps,
                              ContentCapture/Autofill, and facebook.appmanager
      --private-dns           Delete global private_dns_mode and private_dns_specifier
      --all                   Enable --tier-b, --include-play-protect, --components,
                              --user-999, and --private-dns together
      --restore-stock-optouts Also re-enable user_experience_improve_plan, multi_cb,
                              bug_report, AIE_STATE, and delete dropbox disables
      --dry-run               Print exact adb commands without modifying the device
  -h, --help                  Show this help message and exit

Notes:
  - Preserves Step 8 baseline guidance for telecom_server_clip_board_data (0),
    device_config_sync_disabled (0), and pre-disabled networkimprove/nps/feedback.
EOF
}

log_info() {
  printf '[INFO] %s\n' "$1"
}

log_warn() {
  printf '[WARN] %s\n' "$1" >&2
  WARN_COUNT=$((WARN_COUNT + 1))
}

log_err() {
  printf '[ERROR] %s\n' "$1" >&2
}

die() {
  log_err "$1"
  exit 1
}

format_cmd() {
  local out=""
  local arg
  for arg in "$@"; do
    if [ -n "$out" ]; then
      out="$out "
    fi
    case "$arg" in
      *[[:space:]\"\'\\]*)
        out="${out}'${arg//\'/\'\\\'\'}'"
        ;;
      *)
        out="${out}${arg}"
        ;;
    esac
  done
  printf '%s' "$out"
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      -s|--serial)
        [ "$#" -ge 2 ] || die "Option $1 requires a device serial."
        SERIAL="$2"
        shift 2
        ;;
      --serial=*)
        SERIAL="${1#*=}"
        [ -n "$SERIAL" ] || die "--serial requires a non-empty value."
        shift
        ;;
      --tier-b)
        INCLUDE_TIER_B=1
        shift
        ;;
      --include-play-protect)
        INCLUDE_PLAY_PROTECT=1
        shift
        ;;
      --components)
        INCLUDE_COMPONENTS=1
        shift
        ;;
      --user-999)
        INCLUDE_USER_999=1
        shift
        ;;
      --private-dns)
        REVERT_PRIVATE_DNS=1
        shift
        ;;
      --all)
        REVERT_ALL=1
        shift
        ;;
      --restore-stock-optouts)
        RESTORE_STOCK_OPTOUTS=1
        shift
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "Unknown option: $1 (use --help for usage)"
        ;;
    esac
  done

  if [ "$REVERT_ALL" -eq 1 ]; then
    INCLUDE_TIER_B=1
    INCLUDE_PLAY_PROTECT=1
    INCLUDE_COMPONENTS=1
    INCLUDE_USER_999=1
    REVERT_PRIVATE_DNS=1
  fi
}

require_adb() {
  command -v adb >/dev/null 2>&1 || die "'adb' was not found in PATH. Install Android Platform Tools first."
}

resolve_device() {
  if [ -n "$SERIAL" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      log_info "Dry-run mode using specified serial: $SERIAL"
      return 0
    fi
    require_adb
    local state
    state="$(adb -s "$SERIAL" get-state 2>/dev/null | tr -d '\r' || true)"
    if [ "$state" != "device" ]; then
      die "Device '$SERIAL' is not ready (adb get-state returned '${state:-none}'). Check USB debugging and authorization."
    fi
    log_info "Using ADB device: $SERIAL"
    return 0
  fi

  require_adb
  local raw_devices
  raw_devices="$(adb devices 2>&1)" || die "Failed to run 'adb devices': $raw_devices"

  local ready_serials=()
  local other_lines=()
  local line dev status
  while IFS= read -r line; do
    line="${line%$'\r'}"
    case "$line" in
      ""|"List of devices attached"*|"*"*)
        continue
        ;;
    esac
    dev="${line%%[[:space:]]*}"
    status="${line#"$dev"}"
    status="${status#"${status%%[![:space:]]*}"}"
    if [ "$status" = "device" ]; then
      ready_serials+=("$dev")
    else
      other_lines+=("$line")
    fi
  done <<< "$raw_devices"

  local count="${#ready_serials[@]}"
  if [ "$count" -eq 0 ]; then
    if [ "${#other_lines[@]}" -gt 0 ]; then
      die "No authorized 'device' connected. Observed: ${other_lines[*]}. Accept USB debugging prompt or pass -s <serial>."
    fi
    die "No ADB devices connected. Connect your device with USB debugging enabled or pass -s <serial>."
  fi
  if [ "$count" -gt 1 ]; then
    die "Multiple ADB devices connected (${ready_serials[*]}). Specify one with -s <serial>."
  fi

  SERIAL="${ready_serials[0]}"
  log_info "Auto-detected ADB device: $SERIAL"
}

run_adb_soft() {
  local full_cmd=("adb" "-s" "$SERIAL" "$@")
  EXEC_COUNT=$((EXEC_COUNT + 1))

  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[DRY-RUN] %s\n' "$(format_cmd "${full_cmd[@]}")"
    return 0
  fi

  local out rc
  out="$("${full_cmd[@]}" 2>&1)"
  rc=$?
  out="${out//$'\r'/}"

  if [ "$rc" -ne 0 ] || printf '%s' "$out" | grep -Eqi '(SecurityException|IllegalArgumentException|Exception occurred|Unknown package|Error:|Failure)'; then
    log_warn "Command failed or blocked ($(format_cmd "${full_cmd[@]}")): ${out:-exit code $rc}"
    return 1
  fi
  return 0
}

put_setting() {
  local ns="$1"
  local key="$2"
  local val="$3"
  run_adb_soft shell settings put "$ns" "$key" "$val" || true
}

del_setting() {
  local ns="$1"
  local key="$2"
  run_adb_soft shell settings delete "$ns" "$key" || true
}

put_setting_user() {
  local user_id="$1"
  local ns="$2"
  local key="$3"
  local val="$4"
  run_adb_soft shell settings put --user "$user_id" "$ns" "$key" "$val" || true
}

del_setting_user() {
  local user_id="$1"
  local ns="$2"
  local key="$3"
  run_adb_soft shell settings delete --user "$user_id" "$ns" "$key" || true
}

put_devcfg() {
  local ns="$1"
  local key="$2"
  local val="$3"
  run_adb_soft shell cmd device_config put "$ns" "$key" "$val" || true
}

has_user_999() {
  if [ "$DRY_RUN" -eq 1 ]; then
    return 0
  fi
  local users_out
  users_out="$(adb -s "$SERIAL" shell pm list users 2>/dev/null | tr -d '\r' || true)"
  printf '%s\n' "$users_out" | grep -q 'UserInfo{999:'
}

revert_settings() {
  log_info "Step 8.1: Restoring User 0 settings..."

  if [ "$REVERT_PRIVATE_DNS" -eq 1 ]; then
    del_setting global private_dns_mode
    del_setting global private_dns_specifier
  else
    log_info "  Keeping Private DNS configuration unchanged (pass --private-dns or --all to reset)."
  fi

  # Keys that were null on stock baseline
  del_setting secure vivo_recommended_status
  del_setting secure user_experience_improve_plan_secure_status
  del_setting secure network_improve_plan
  del_setting global setupwizard_nps_status
  del_setting secure content_capture_enabled
  del_setting global three_intercepts_rom_support

  put_setting global send_action_app_error 1
  put_setting secure send_action_app_error 1

  if [ "$INCLUDE_PLAY_PROTECT" -eq 1 ]; then
    put_setting global upload_apk_enable 1
    put_setting global package_verifier_user_consent 1
    put_setting secure package_verifier_state 1
  else
    log_info "  Skipping Play Protect settings revert (pass --include-play-protect or --all to include)."
  fi

  put_setting system call_feedback 1
  put_setting system hiboard_enabled 1
  put_setting system settings_suggestion_mms_show_smart 1
  put_setting system setting_vivo_store_enhance 1
  put_setting secure appstore_ex_channel_flag 1
  put_setting secure search_all_entrypoints_enabled 1
  put_setting secure show_zen_settings_suggestion 1
  put_setting secure autofill_field_classification 1
  put_setting global smart_replies_enabled 1
  put_setting global official_download_guide_switch 1
  put_setting global com_vivo_clipboard_remote 1
  # Observed 0 at verification (change to 1 if it was 1 in your backup)
  put_setting global telecom_server_clip_board_data 0
  put_setting global wifi_scan_always_enabled 1
  put_setting global wifi_wakeup_enabled 1
  put_setting global obtain_paired_device_location 1

  if [ "$RESTORE_STOCK_OPTOUTS" -eq 1 ]; then
    log_info "  Restoring stock UI opt-out flags (--restore-stock-optouts)..."
    put_setting system user_experience_improve_plan 1
    put_setting global user_experience_improve_plan 1
    put_setting global multi_cb 1
    put_setting global bug_report 1
    put_setting global AIE_STATE 1
    del_setting secure dropbox:data_app_anr
    del_setting secure dropbox:data_app_crash
    del_setting secure dropbox:data_app_wtf
  fi
}

revert_user_999_settings() {
  if [ "$INCLUDE_USER_999" -eq 0 ] || [ "$USER_999_PRESENT" -eq 0 ]; then
    return 0
  fi

  log_info "Step 8.1 (User 999): Restoring Dual-App settings..."
  del_setting_user 999 secure vivo_recommended_status
  del_setting_user 999 secure user_experience_improve_plan_secure_status
  put_setting_user 999 secure send_action_app_error 1
  put_setting_user 999 system call_feedback 1
  put_setting_user 999 system hiboard_enabled 1

  if [ "$RESTORE_STOCK_OPTOUTS" -eq 1 ]; then
    del_setting_user 999 secure dropbox:data_app_anr
    del_setting_user 999 secure dropbox:data_app_crash
    del_setting_user 999 secure dropbox:data_app_wtf
  fi
}

revert_device_config() {
  log_info "Step 8.2: Restoring device_config, ContentCapture, & Autofill..."

  run_adb_soft shell cmd device_config set_sync_disabled_for_tests none || true
  # Omit/re-enable if device_config_sync_disabled was already 1 in your backup
  put_setting global device_config_sync_disabled 0

  put_devcfg adservices adservice_enabled true
  put_devcfg adservices adservice_system_service_enabled true
  put_devcfg adservices global_kill_switch false
  put_devcfg adservices adid_kill_switch false
  put_devcfg adservices topics_kill_switch false
  put_devcfg adservices topics_on_device_classifier_kill_switch false
  put_devcfg adservices fledge_custom_audience_service_kill_switch false
  put_devcfg adservices fledge_select_ads_kill_switch false
  put_devcfg adservices fledge_on_device_auction_kill_switch false
  put_devcfg adservices fledge_auction_server_kill_switch false
  put_devcfg adservices fledge_auction_server_enabled true
  put_devcfg adservices fledge_background_fetch_enabled true
  put_devcfg adservices measurement_kill_switch false
  put_devcfg adservices measurement_job_attribution_kill_switch false
  put_devcfg adservices measurement_job_event_reporting_kill_switch false
  put_devcfg adservices measurement_job_aggregate_reporting_kill_switch false
  put_devcfg adservices cobalt_logging_enabled true
  put_devcfg adservices cobalt_operational_logging_enabled true
  put_devcfg adservices topics_cobalt_logging_enabled true
  put_devcfg adservices adservice_error_logging_enabled true
  put_devcfg adservices job_scheduling_logging_enabled true
  put_devcfg adservices background_jobs_logging_kill_switch false
  put_devcfg adservices com.android.adservices.flags.protected_signals_enabled true

  put_devcfg odad westworld_logging true
  put_devcfg odad moirai_additional_metrics_enabled true
  put_devcfg odad phl_enabled true
  if [ "$INCLUDE_PLAY_PROTECT" -eq 1 ]; then
    put_devcfg odad full_killswitch false
  fi

  put_devcfg device_personalization_services Logging__enable_aiai_clearcut_logging true
  put_devcfg device_personalization_services PlatformLogging__enable_platform_logging true
  put_devcfg device_personalization_services PlatformLogging__enable_metric_wise_populations true
  put_devcfg device_personalization_services StatsLog__active_users_logger_enabled true
  put_devcfg device_personalization_services StatsLog__enable_new_logger_api true
  put_devcfg device_personalization_services AutofillVC__enable_clearcut_log true
  put_devcfg device_personalization_services Overview__enable_pir_clearcut_logging true
  put_devcfg device_personalization_services Overview__enable_pir_westworld_logging true
  put_devcfg device_personalization_services Captions__enable_clearcut_logging true
  put_devcfg device_personalization_services Captions__enable_feedback true
  put_devcfg device_personalization_services Captions__enable_survey true
  put_devcfg device_personalization_services PcsSurvey__enable_survey true
  put_devcfg device_personalization_services PcsCommon__enable_heartbeat_job true
  put_devcfg device_personalization_services Brella__enable_federated_computation_in_pcs true

  put_devcfg content_capture enable_content_protection_receiver true
  run_adb_soft shell cmd content_capture set default-service-enabled 0 true || true
  run_adb_soft shell cmd autofill set default-augmented-service-enabled 0 true || true

  if [ "$INCLUDE_USER_999" -eq 1 ] && [ "$USER_999_PRESENT" -eq 1 ]; then
    run_adb_soft shell cmd content_capture set default-service-enabled 999 true || true
    run_adb_soft shell cmd autofill set default-augmented-service-enabled 999 true || true
  fi
}

revert_packages() {
  log_info "Step 8.3: Re-enabling Tier A packages..."

  local tier_a_pkgs=(
    com.vivo.networkimprove
    com.vivo.nps
    com.vivo.feedback
    com.vivo.magazine
    com.vivo.Tips
    com.google.android.adservices.api
    com.google.android.ondevicepersonalization.services
    com.google.android.federatedcompute
    com.google.android.sdksandbox
    com.google.android.feedback
    com.android.traceur
    com.google.android.partnersetup
    com.google.android.gms.location.history
    com.google.android.apps.paidtasks
    com.facebook.system
    com.facebook.appmanager
    com.facebook.services
  )

  local pkg
  for pkg in "${tier_a_pkgs[@]}"; do
    run_adb_soft shell pm enable --user 0 "$pkg" || true
  done

  if [ "$INCLUDE_TIER_B" -eq 1 ]; then
    log_info "Step 8.3 (Tier B): Re-enabling Tier B packages..."
    local tier_b_pkgs=(
      com.bbk.iqoo.logsystem
      com.vivo.cota
      com.qti.qcc
      com.qualcomm.qti.workloadclassifier
      com.google.android.as
      com.google.android.as.oss
      com.vivo.browser
      com.vivo.game
      com.vos.user.vit
      com.microsoft.appmanager
      com.microsoft.deviceintegrationservice
      com.microsoftsdk.crossdeviceservicebroker
      com.facemoji.lite.vivo
    )
    for pkg in "${tier_b_pkgs[@]}"; do
      run_adb_soft shell pm enable --user 0 "$pkg" || true
    done
  else
    log_info "  Skipping Tier B package re-enable (pass --tier-b or --all to include)."
  fi

  if [ "$INCLUDE_USER_999" -eq 1 ] && [ "$USER_999_PRESENT" -eq 1 ]; then
    run_adb_soft shell pm enable --user 999 com.facebook.appmanager || true
  fi
}

revert_components() {
  if [ "$INCLUDE_COMPONENTS" -eq 0 ]; then
    log_info "Step 8.4: Skipping component state reset (pass --components or --all to include)."
    return 0
  fi

  log_info "Step 8.4: Resetting component disables via pm default-state..."
  local components=(
    com.vivo.globalsearch/com.gclub.global.android.lib_godar.repo.UserAppsQueryJobScheduler
    com.vivo.globalsearch/com.devicenative.dna.DNADataOrchestrator
    com.vivo.globalsearch/com.devicenative.dna.utils.DNAConfigBuilder
    com.vivo.globalsearch/com.vivo.vcodeimpl.job.VCodeJobService
    com.vivo.globalsearch/com.vivo.ad.overseas.analysis.db.VivoContentProvider
    com.android.launcher3/com.gclub.global.android.lib_godar.repo.UserAppsQueryJobScheduler
    com.android.launcher3/com.vivo.vcodeimpl.job.VCodeJobService
    com.android.launcher3/com.vivo.ad.overseas.analysis.db.VivoContentProvider
    com.android.mms/com.vivo.mms.vdata.smart.VivoDataReportJobService
    com.android.mms/com.vivo.mms.provider.ThirdPartDotProvider
    com.android.mms/com.vivo.mms.provider.MmsAdProvider
    com.bbk.updater/com.bbk.updater.receiver.ScreenActionRecorder
    com.vivo.appstore/com.vivo.appstore.service.AppProcessObserverService
    com.vivo.appstore/com.vivo.appstore.notify.listener.StoreNotificationListenerService
    com.vivo.appstore/com.vivo.appstore.referrer.ReferrerProvider
    com.vivo.hiboard/com.vivo.vcodeimpl.job.VCodeJobService
    com.vivo.assistant/com.vivo.vcodeimpl.job.VCodeJobService
    com.vivo.cota/com.vivo.cota.service.RecommendInstallService
    com.vivo.cota/com.vivo.vcodeimpl.job.VCodeJobService
  )

  local cmp
  for cmp in "${components[@]}"; do
    run_adb_soft shell pm default-state "$cmp" || true
  done
}

revert_appops_listeners_doze() {
  log_info "Step 8.5: Restoring AppOps, Notification Listener, & Doze Allowlist..."

  local usage_pkgs=(
    com.vivo.globalsearch
    com.android.launcher3
    com.vivo.appstore
    com.vivo.browser
    com.vivo.pushservice
    com.bbk.account
    com.bbk.iqoo.logsystem
    com.vivo.assistant
    com.vivo.imanager
    com.iqoo.website
    com.vivo.game
    com.google.android.gms
    com.google.android.as
    com.google.android.adservices.api
    com.google.android.apps.wellbeing
    com.google.android.googlequicksearchbox
    com.android.vending
    com.google.android.feedback
    com.qualcomm.qti.workloadclassifier
    com.qualcomm.location
    com.android.chrome
  )

  local pkg
  for pkg in "${usage_pkgs[@]}"; do
    run_adb_soft shell cmd appops set "$pkg" GET_USAGE_STATS default || true
  done

  if [ "$INCLUDE_USER_999" -eq 1 ] && [ "$USER_999_PRESENT" -eq 1 ]; then
    run_adb_soft shell cmd appops set --user 999 com.google.android.gms GET_USAGE_STATS default || true
  fi

  run_adb_soft shell cmd appops set com.google.android.as READ_CLIPBOARD allow || true
  run_adb_soft shell cmd appops set com.vivo.imanager READ_CLIPBOARD default || true
  run_adb_soft shell cmd appops set com.facemoji.lite.vivo READ_CLIPBOARD allow || true
  run_adb_soft shell cmd appops set com.google.android.feedback READ_DEVICE_IDENTIFIERS default || true

  run_adb_soft shell cmd notification allow_listener com.vivo.pushservice/com.vivo.push.util.NotificationMonitor || true

  local doze_pkgs=(
    com.vivo.appstore
    com.bbk.cloud
    com.bbk.account
    com.bbk.updater
    com.vivo.imanager
    com.vivo.cota
    com.vivo.game
  )

  for pkg in "${doze_pkgs[@]}"; do
    run_adb_soft shell cmd deviceidle whitelist "+$pkg" || true
  done
}

main() {
  parse_args "$@"
  resolve_device

  USER_999_PRESENT=0
  if [ "$INCLUDE_USER_999" -eq 1 ]; then
    if has_user_999; then
      USER_999_PRESENT=1
      if [ "$DRY_RUN" -eq 1 ]; then
        log_info "Dry-run mode: including User 999 revert commands (skipped at runtime if User 999 is absent)."
      fi
    else
      log_info "User 999 (App Clone) not present on device; skipping User 999 revert steps gracefully."
    fi
  fi

  revert_settings
  revert_user_999_settings
  revert_device_config
  revert_packages
  revert_components
  revert_appops_listeners_doze

  log_info "Finished: ${EXEC_COUNT} adb command(s) processed, ${WARN_COUNT} warning(s)."
  log_info "Baseline Note 1: global:telecom_server_clip_board_data was restored to 0 (observed verification value; set to 1 if it was 1 in your backup)."
  log_info "Baseline Note 2: global:device_config_sync_disabled was set to 0 (if it was already 1 in your pre-hardening backup, set it back to 1)."
  log_info "Baseline Note 3: com.vivo.networkimprove, com.vivo.nps, and com.vivo.feedback were re-enabled; re-disable them if they were already disabled in your backup."
}

main "$@"
