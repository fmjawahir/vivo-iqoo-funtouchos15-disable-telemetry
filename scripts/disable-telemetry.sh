#!/usr/bin/env bash
# Non-root ADB telemetry hardening script for Vivo / iQOO Funtouch OS 15.
# Derived from the verified read-only audit playbook in README.md (Steps 0-7).

set -uo pipefail

SERIAL=""
INCLUDE_TIER_B=0
INCLUDE_PLAY_PROTECT=0
INCLUDE_COMPONENTS=0
INCLUDE_USER_999=0
PRIVATE_DNS=""
NO_BACKUP=0
DRY_RUN=0

EXEC_COUNT=0
WARN_COUNT=0

usage() {
  cat <<'EOF'
Usage: disable-telemetry.sh [OPTIONS]

Apply non-root ADB telemetry hardening for Vivo / iQOO Funtouch OS 15.

Options:
  -s, --serial <id>           Target ADB device serial (auto-detects if single device)
      --tier-b                Disable Tier B feature-dependent standalone packages
                              (logsystem, cota, qti.qcc, workloadclassifier,
                               google.android.as{,.oss}, vivo.browser, vivo.game,
                               vos.user.vit, microsoft.*)
      --include-play-protect  Also disable Play Protect APK upload/verifier settings
                              and set odad/full_killswitch=true (default keeps scanning on)
      --components            Apply Step 5.2 component-level disables on protected apps
                              (GlobalSearch, BBKLauncher2, Mms, Updater, AppStore,
                               HiBoard, VivoAssistant, COTA)
      --user-999              Apply Step 6 Dual-App (User 999) parity hardening
      --private-dns <host>    Set Private DNS mode=hostname and specifier=<host>
      --no-backup             Skip Step 0 baseline backup under ./backups/<timestamp>/
      --dry-run               Print exact adb commands without modifying the device
  -h, --help                  Show this help message and exit

Safety Notes:
  - Never disables core uid=1000 packages (sps, daemonService, pem, abe, aiengine,
    bbklog), gms, launcher3, or mms at package level.
  - Never disables com.facemoji.lite.vivo automatically (manual IME warning only).
  - Never sets netstats_enabled=0.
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

validate_hostname() {
  local host="$1"
  if [ -z "$host" ]; then
    die "--private-dns requires a non-empty DoT hostname."
  fi
  if [[ "$host" == *"://"* || "$host" == *"/"* ]]; then
    die "Invalid Private DNS hostname '$host': provide a bare DoT hostname (e.g. abc123.dns.nextdns.io), not a URL."
  fi
  if [[ ! "$host" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ || "$host" != *"."* || "$host" == *".."* ]]; then
    die "Invalid Private DNS hostname '$host'."
  fi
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
        [ "$#" -ge 2 ] || die "Option --private-dns requires a hostname."
        PRIVATE_DNS="$2"
        validate_hostname "$PRIVATE_DNS"
        shift 2
        ;;
      --private-dns=*)
        PRIVATE_DNS="${1#*=}"
        validate_hostname "$PRIVATE_DNS"
        shift
        ;;
      --no-backup)
        NO_BACKUP=1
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

put_setting_user() {
  local user_id="$1"
  local ns="$2"
  local key="$3"
  local val="$4"
  run_adb_soft shell settings put --user "$user_id" "$ns" "$key" "$val" || true
}

put_devcfg() {
  local ns="$1"
  local key="$2"
  local val="$3"
  run_adb_soft shell cmd device_config put "$ns" "$key" "$val" || true
}

disable_pkg_user() {
  local user_id="$1"
  local pkg="$2"
  run_adb_soft shell pm disable-user --user "$user_id" "$pkg" || true
}

disable_component() {
  local cmp="$1"
  run_adb_soft shell pm disable "$cmp" || true
}

backup_to_file() {
  local dest="$1"
  shift
  local full_cmd=("adb" "-s" "$SERIAL" "$@")

  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[DRY-RUN] %s > %s\n' "$(format_cmd "${full_cmd[@]}")" "$dest"
    return 0
  fi

  if ! "${full_cmd[@]}" > "$dest" 2>"${dest}.err"; then
    local err_msg
    err_msg="$(cat "${dest}.err" 2>/dev/null || true)"
    rm -f "${dest}.err"
    die "Backup command failed ($(format_cmd "${full_cmd[@]}")): $err_msg"
  fi
  rm -f "${dest}.err"
}

step0_backup() {
  if [ "$NO_BACKUP" -eq 1 ]; then
    log_info "Step 0: Skipping baseline backup (--no-backup)."
    return 0
  fi

  local ts backup_dir
  ts="$(date +%Y%m%d-%H%M%S)"
  backup_dir="./backups/${ts}"
  log_info "Step 0: Saving baseline backup to ${backup_dir}/"

  if [ "$DRY_RUN" -eq 0 ]; then
    mkdir -p "$backup_dir" || die "Failed to create backup directory '$backup_dir'."
  fi

  backup_to_file "${backup_dir}/backup_system.txt" shell settings list system
  backup_to_file "${backup_dir}/backup_secure.txt" shell settings list secure
  backup_to_file "${backup_dir}/backup_global.txt" shell settings list global
  backup_to_file "${backup_dir}/backup_device_config.txt" shell cmd device_config list
  backup_to_file "${backup_dir}/backup_disabled_pkgs.txt" shell pm list packages -d
  backup_to_file "${backup_dir}/backup_deviceidle.txt" shell cmd deviceidle whitelist
  backup_to_file "${backup_dir}/backup_notif_listeners.txt" shell settings get secure enabled_notification_listeners
}

step1_settings() {
  log_info "Step 1: Applying settings toggles and closing default-open traps..."

  # 1. Vivo UEIP, Recommendations, Network Improve, & NPS
  put_setting system user_experience_improve_plan 0
  put_setting global user_experience_improve_plan 0
  put_setting secure user_experience_improve_plan_secure_status 0
  put_setting secure vivo_recommended_status 0
  put_setting secure network_improve_plan 0
  put_setting global setupwizard_nps_status 0
  put_setting global AIE_STATE 0

  # 2. Android Usage & Diagnostics, Bugreport, Error Reporting, & DropBox logs
  put_setting global multi_cb 0
  put_setting global bug_report 0
  put_setting global send_action_app_error 0
  put_setting secure send_action_app_error 0
  put_setting secure dropbox:data_app_anr disabled
  put_setting secure dropbox:data_app_crash disabled
  put_setting secure dropbox:data_app_wtf disabled

  # 3. Play Protect APK upload & verifier consent (opt-in)
  if [ "$INCLUDE_PLAY_PROTECT" -eq 1 ]; then
    put_setting global upload_apk_enable 0
    put_setting global package_verifier_user_consent 0
    put_setting secure package_verifier_state 0
  else
    log_info "  Keeping Play Protect APK verification enabled (pass --include-play-protect to disable)."
  fi

  # 4. Feedback prompts, HiBoard, smart suggestions, clipboard sharing, & background scanning
  put_setting system call_feedback 0
  put_setting system hiboard_enabled 0
  put_setting system settings_suggestion_mms_show_smart 0
  put_setting system setting_vivo_store_enhance 0
  put_setting secure appstore_ex_channel_flag 0
  put_setting secure search_all_entrypoints_enabled 0
  put_setting secure show_zen_settings_suggestion 0
  put_setting secure content_capture_enabled 0
  put_setting secure autofill_field_classification 0
  put_setting global smart_replies_enabled 0
  put_setting global official_download_guide_switch 0
  put_setting global three_intercepts_rom_support 0
  put_setting global com_vivo_clipboard_remote 0
  put_setting global telecom_server_clip_board_data 0
  put_setting global wifi_scan_always_enabled 0
  put_setting global wifi_wakeup_enabled 0
  put_setting global obtain_paired_device_location 0
}

step2_device_config() {
  log_info "Step 2: Locking device_config sync and overriding AdServices, ODAD, ASI/PCS, Content Capture, & Autofill..."

  # 1. Lock remote device_config sync persistently
  put_setting global device_config_sync_disabled 1
  run_adb_soft shell cmd device_config set_sync_disabled_for_tests persistent || true

  # 2. Disable Privacy Sandbox / AdServices & Cobalt telemetry
  put_devcfg adservices adservice_enabled false
  put_devcfg adservices adservice_system_service_enabled false
  put_devcfg adservices global_kill_switch true
  put_devcfg adservices adid_kill_switch true
  put_devcfg adservices appsetid_kill_switch true
  put_devcfg adservices topics_kill_switch true
  put_devcfg adservices topics_on_device_classifier_kill_switch true
  put_devcfg adservices fledge_custom_audience_service_kill_switch true
  put_devcfg adservices fledge_select_ads_kill_switch true
  put_devcfg adservices fledge_on_device_auction_kill_switch true
  put_devcfg adservices fledge_auction_server_kill_switch true
  put_devcfg adservices fledge_auction_server_enabled false
  put_devcfg adservices fledge_background_fetch_enabled false
  put_devcfg adservices measurement_kill_switch true
  put_devcfg adservices measurement_job_attribution_kill_switch true
  put_devcfg adservices measurement_job_event_reporting_kill_switch true
  put_devcfg adservices measurement_job_aggregate_reporting_kill_switch true
  put_devcfg adservices cobalt_logging_enabled false
  put_devcfg adservices cobalt_operational_logging_enabled false
  put_devcfg adservices topics_cobalt_logging_enabled false
  put_devcfg adservices adservice_error_logging_enabled false
  put_devcfg adservices job_scheduling_logging_enabled false
  put_devcfg adservices background_jobs_logging_kill_switch true
  put_devcfg adservices com.android.adservices.flags.protected_signals_enabled false

  # 3. Ensure On-Device Personalization & Federated Compute stay killed
  put_devcfg on_device_personalization global_kill_switch true
  put_devcfg on_device_personalization federated_compute_kill_switch true

  # 4. Disable ODAD Westworld telemetry
  put_devcfg odad westworld_logging false
  put_devcfg odad moirai_additional_metrics_enabled false
  put_devcfg odad phl_enabled false
  if [ "$INCLUDE_PLAY_PROTECT" -eq 1 ]; then
    put_devcfg odad full_killswitch true
  fi

  # 5. Disable Android System Intelligence (ASI) & Private Compute Services (PCS) logging/surveys
  put_devcfg device_personalization_services Logging__enable_aiai_clearcut_logging false
  put_devcfg device_personalization_services PlatformLogging__enable_platform_logging false
  put_devcfg device_personalization_services PlatformLogging__enable_metric_wise_populations false
  put_devcfg device_personalization_services StatsLog__active_users_logger_enabled false
  put_devcfg device_personalization_services StatsLog__enable_new_logger_api false
  put_devcfg device_personalization_services AutofillVC__enable_clearcut_log false
  put_devcfg device_personalization_services Overview__enable_pir_clearcut_logging false
  put_devcfg device_personalization_services Overview__enable_pir_westworld_logging false
  put_devcfg device_personalization_services Captions__enable_clearcut_logging false
  put_devcfg device_personalization_services Captions__enable_feedback false
  put_devcfg device_personalization_services Captions__enable_survey false
  put_devcfg device_personalization_services PcsSurvey__enable_survey false
  put_devcfg device_personalization_services PcsCommon__enable_heartbeat_job false
  put_devcfg device_personalization_services Brella__enable_federated_computation_in_pcs false

  # 6. Disable Content Capture, Content Protection receiver, & Augmented Autofill
  put_devcfg content_capture enable_contentcapture false
  put_devcfg content_capture enable_content_protection_receiver false
  run_adb_soft shell cmd content_capture set default-service-enabled 0 false || true
  run_adb_soft shell cmd autofill set default-augmented-service-enabled 0 false || true
}

step3_packages() {
  log_info "Step 3: Disabling Tier A standalone telemetry packages..."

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
    disable_pkg_user 0 "$pkg"
  done

  if [ "$INCLUDE_TIER_B" -eq 1 ]; then
    log_info "Step 3 (Tier B): Disabling feature-dependent standalone packages..."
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
    )
    for pkg in "${tier_b_pkgs[@]}"; do
      disable_pkg_user 0 "$pkg"
    done
    log_info "Manual IME warning: com.facemoji.lite.vivo is NOT disabled automatically. Install and enable another keyboard first, then run: adb shell pm disable-user --user 0 com.facemoji.lite.vivo"
  else
    log_info "  Skipping Tier B standalone packages (pass --tier-b to include)."
  fi
}

step4_appops() {
  log_info "Step 4: Setting explicit AppOps overrides (GET_USAGE_STATS, READ_CLIPBOARD, READ_DEVICE_IDENTIFIERS)..."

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
    run_adb_soft shell cmd appops set "$pkg" GET_USAGE_STATS ignore || true
  done

  run_adb_soft shell cmd appops set com.google.android.as READ_CLIPBOARD ignore || true
  run_adb_soft shell cmd appops set com.vivo.imanager READ_CLIPBOARD ignore || true
  run_adb_soft shell cmd appops set com.facemoji.lite.vivo READ_CLIPBOARD ignore || true
  run_adb_soft shell cmd appops set com.google.android.feedback READ_DEVICE_IDENTIFIERS ignore || true
}

step5_listeners_doze_components() {
  log_info "Step 5.1: Revoking Vivo Push NotificationMonitor and trimming user Doze allowlist..."

  run_adb_soft shell cmd notification disallow_listener com.vivo.pushservice/com.vivo.push.util.NotificationMonitor || true

  local doze_pkgs=(
    com.vivo.appstore
    com.bbk.cloud
    com.bbk.account
    com.bbk.updater
    com.vivo.imanager
    com.vivo.cota
    com.vivo.game
  )

  local pkg
  for pkg in "${doze_pkgs[@]}"; do
    run_adb_soft shell cmd deviceidle whitelist "-$pkg" || true
  done

  if [ "$INCLUDE_COMPONENTS" -eq 1 ]; then
    log_info "Step 5.2: Applying component-level disables..."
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
      disable_component "$cmp"
    done
  else
    log_info "  Skipping Step 5.2 component disables (pass --components to include)."
  fi
}

step6_user_999() {
  if [ "$INCLUDE_USER_999" -eq 0 ]; then
    log_info "Step 6: Skipping Dual-App (User 999) parity (pass --user-999 to include)."
    return 0
  fi

  if [ "$DRY_RUN" -eq 0 ]; then
    local users_out
    users_out="$(adb -s "$SERIAL" shell pm list users 2>/dev/null | tr -d '\r' || true)"
    if ! printf '%s\n' "$users_out" | grep -q 'UserInfo{999:'; then
      log_info "Step 6: User 999 (App Clone) not present on device; skipping gracefully."
      return 0
    fi
  else
    log_info "Step 6: Dry-run Dual-App (User 999) parity commands (skipped at runtime if User 999 is absent)..."
  fi

  log_info "Step 6: Hardening Dual-App profile (User 999)..."
  put_setting_user 999 secure vivo_recommended_status 0
  put_setting_user 999 secure user_experience_improve_plan_secure_status 0
  put_setting_user 999 secure send_action_app_error 0
  put_setting_user 999 system call_feedback 0
  put_setting_user 999 system hiboard_enabled 0
  put_setting_user 999 secure dropbox:data_app_anr disabled
  put_setting_user 999 secure dropbox:data_app_crash disabled
  put_setting_user 999 secure dropbox:data_app_wtf disabled

  run_adb_soft shell cmd content_capture set default-service-enabled 999 false || true
  run_adb_soft shell cmd autofill set default-augmented-service-enabled 999 false || true
  run_adb_soft shell cmd appops set --user 999 com.google.android.gms GET_USAGE_STATS ignore || true
  disable_pkg_user 999 com.facebook.appmanager
}

step7_private_dns() {
  if [ -z "$PRIVATE_DNS" ]; then
    log_info "Step 7: Private DNS unchanged (pass --private-dns <hostname> to configure DNS sinkholing)."
    return 0
  fi

  log_info "Step 7: Configuring Private DNS sinkhole ($PRIVATE_DNS)..."
  put_setting global private_dns_mode hostname
  put_setting global private_dns_specifier "$PRIVATE_DNS"
}

main() {
  parse_args "$@"
  resolve_device

  step0_backup
  step1_settings
  step2_device_config
  step3_packages
  step4_appops
  step5_listeners_doze_components
  step6_user_999
  step7_private_dns

  log_info "Finished: ${EXEC_COUNT} adb command(s) processed, ${WARN_COUNT} warning(s)."
  if [ "$INCLUDE_TIER_B" -eq 0 ]; then
    log_info "Note: com.facemoji.lite.vivo (default IME) is never disabled automatically."
  fi
  if [ -z "$PRIVATE_DNS" ]; then
    log_info "Recommendation: Pass --private-dns <hostname> (or configure Settings -> Private DNS) to sinkhole uid=1000 & native telemetry hosts."
  fi
}

main "$@"
