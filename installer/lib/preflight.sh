#!/usr/bin/env bash

BEARNET_MINIMUM_UNIX_TIME=1795996800
BEARNET_RECOMMENDED_DISK_KB=2097152
BEARNET_RECOMMENDED_MEMORY_KB=1048576

preflight_root() {
    local uid=''
    if ! uid="$(id -u)"; then
        log_error "Ошибка: не удалось проверить привилегии root. Запустите установщик через sudo."
        return 22
    fi
    if [[ $uid != 0 ]]; then
        log_error "Ошибка: требуются привилегии root. Запустите установщик через sudo."
        return 22
    fi
}

preflight_systemd() {
    local run_dir=${BEARNET_SYSTEMD_RUN_DIR:-/run/systemd/system}
    if [[ ! -d $run_dir ]] || ! command -v systemctl >/dev/null 2>&1; then
        log_error "Ошибка: systemd не обнаружен. Запустите установщик в поддерживаемой системе с init-системой systemd."
        return 22
    fi
}

preflight_clock() {
    local now=''
    if ! now="$(date +%s)" || [[ ! $now =~ ^[0-9]+$ || ${#now} -gt 10 ]]; then
        log_error "Ошибка: не удалось проверить системное время. Настройте часы и синхронизацию времени."
        return 22
    fi
    now=$((10#$now))
    if ((now < BEARNET_MINIMUM_UNIX_TIME)); then
        log_error "Ошибка: системное время старше базовой даты установщика 2026-11-30. Настройте часы и синхронизацию времени."
        return 22
    fi
}

preflight_disk() {
    local disk_path=${BEARNET_DISK_PATH:-/}
    local available_kb=''
    if ! available_kb="$(df -Pk "$disk_path" | awk 'NR == 2 {print $4}')"; then
        log_error "Ошибка: не удалось проверить свободное место на диске."
        return 22
    fi
    if [[ ! $available_kb =~ ^[0-9]+$ || ${#available_kb} -gt 18 ]]; then
        log_error "Ошибка: некорректный результат проверки свободного места на диске."
        return 22
    fi
    available_kb=$((10#$available_kb))
    if ((available_kb < BEARNET_RECOMMENDED_DISK_KB)); then
        log_info "Предупреждение: на диске свободно ${available_kb} КиБ; рекомендуется не менее ${BEARNET_RECOMMENDED_DISK_KB} КиБ."
    fi
}

preflight_memory() {
    local meminfo=${BEARNET_MEMINFO_FILE:-/proc/meminfo}
    local memory_kb=''
    if [[ ! -r $meminfo ]]; then
        log_error "Ошибка: не удалось прочитать сведения об оперативной памяти."
        return 22
    fi
    if ! memory_kb="$(awk '/^MemTotal:/ {print $2; exit}' "$meminfo")"; then
        log_error "Ошибка: не удалось проверить объём оперативной памяти."
        return 22
    fi
    if [[ ! $memory_kb =~ ^[0-9]+$ || ${#memory_kb} -gt 18 ]]; then
        log_error "Ошибка: некорректные сведения об оперативной памяти."
        return 22
    fi
    memory_kb=$((10#$memory_kb))
    if ((memory_kb < BEARNET_RECOMMENDED_MEMORY_KB)); then
        log_info "Предупреждение: доступно ${memory_kb} КиБ памяти; рекомендуется не менее ${BEARNET_RECOMMENDED_MEMORY_KB} КиБ."
    fi
}

preflight_resources() {
    preflight_systemd || return $?
    preflight_clock || return $?
    preflight_disk || return $?
    preflight_memory || return $?
}
