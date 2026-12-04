#!/usr/bin/env bash

state_validate_key() {
    local key=$1
    [[ $key =~ ^[a-z0-9][a-z0-9._-]*$ && $key != *..* ]]
}

state_path() {
    local key=$1
    if ! state_validate_key "$key"; then
        printf 'Ошибка: недопустимый ключ состояния.\n' >&2
        return 2
    fi
    printf '%s/state/%s' "$BEARNET_STATE_ROOT" "$key"
}

state_get() {
    local key=${1-}
    local path
    path="$(state_path "$key")"
    if [[ ! -f $path ]]; then
        return 1
    fi
    cat -- "$path"
}

state_set() {
    if [[ $# -ne 2 ]]; then
        printf 'Ошибка: state_set требует ключ и значение.\n' >&2
        return 2
    fi
    local key=$1
    local value=$2
    local path
    path="$(state_path "$key")"
    local directory
    directory="${path%/*}"
    mkdir -p -- "$directory"
    chmod 700 "$BEARNET_STATE_ROOT" "$directory"
    local temporary
    temporary="$(mktemp "$directory/.${key}.tmp.XXXXXX")"
    register_cleanup_file "$temporary"
    chmod 600 "$temporary"
    printf '%s' "$value" > "$temporary"
    mv -f -- "$temporary" "$path"
}

run_stage() {
    if [[ $# -ne 1 || ! $1 =~ ^[a-z0-9][a-z0-9_]*$ ]]; then
        printf 'Ошибка: недопустимое имя этапа.\n' >&2
        return 2
    fi
    local name=$1
    local function_name="stage_$name"
    if ! declare -F "$function_name" >/dev/null; then
        log_error "[stage=$name] Ошибка: этап не зарегистрирован."
        return 2
    fi
    local current=''
    if current="$(state_get "stage.$name" 2>/dev/null)"; then
        if [[ $current == completed ]]; then
            log_info "[stage=$name] Этап уже выполнен; пропуск."
            return 0
        fi
    fi
    log_info "[stage=$name] Этап начат."
    local stage_status=0
    "$function_name"
    stage_status=$?
    if [[ $stage_status -ne 0 ]]; then
        return "$stage_status"
    fi
    state_set "stage.$name" completed
    log_info "[stage=$name] Этап завершён."
}
