#!/usr/bin/env bash

ui_missing_answer() {
    printf 'Ошибка: не получен ответ; неинтерактивный ввод требует явного значения.\n' >&2
    return 2
}

ask_string() {
    local prompt=${1-}
    local default_value=''
    local has_default=0
    if [[ $# -gt 1 ]]; then
        default_value=$2
        has_default=1
    fi
    local answer=''
    printf '%s' "$prompt" >&2
    if ! IFS= read -r answer; then
        if [[ -z $answer ]]; then
            if [[ $has_default -eq 1 ]]; then
                printf '%s\n' "$default_value"
                return 0
            fi
            ui_missing_answer
            return $?
        fi
    fi
    if [[ -z $answer && $has_default -eq 1 ]]; then
        answer=$default_value
    fi
    printf '%s\n' "$answer"
}

ask_secret() {
    local prompt=${1-}
    local answer=''
    if [[ -t 0 ]]; then
        if ! IFS= read -r -s -p "$prompt" answer; then
            printf '\n' >&2
            if [[ -z $answer ]]; then
                ui_missing_answer
                return $?
            fi
        fi
        printf '\n' >&2
    else
        printf '%s' "$prompt" >&2
        if ! IFS= read -r answer; then
            if [[ -z $answer ]]; then
                ui_missing_answer
                return $?
            fi
        fi
    fi
    if [[ -z $answer ]]; then
        printf 'Ошибка: секретное значение не может быть пустым.\n' >&2
        return 2
    fi
    printf '%s\n' "$answer"
}

ask_yes_no() {
    local prompt=${1-}
    local default_value=''
    local has_default=0
    if [[ $# -gt 1 ]]; then
        default_value=$2
        has_default=1
    fi
    local answer=''
    printf '%s' "$prompt" >&2
    if ! IFS= read -r answer; then
        if [[ -z $answer ]]; then
            if [[ $has_default -eq 1 ]]; then
                answer=$default_value
            else
                ui_missing_answer
                return $?
            fi
        fi
    elif [[ -z $answer && $has_default -eq 1 ]]; then
        answer=$default_value
    fi
    case $answer in
        д|Д|да|Да|дА|ДА|[yY]|[yY][eE][sS])
            return 0
            ;;
        н|Н|нет|Нет|нЕт|неТ|НЕт|НеТ|нЕТ|НЕТ|[nN]|[nN][oO])
            return 1
            ;;
        *)
            printf 'Ошибка: ответьте «да» или «нет».\n' >&2
            return 2
            ;;
    esac
}

ask_port() {
    local prompt=${1-}
    local default_value=''
    local has_default=0
    if [[ $# -gt 1 ]]; then
        default_value=$2
        has_default=1
    fi
    local answer=''
    printf '%s' "$prompt" >&2
    if ! IFS= read -r answer; then
        if [[ -z $answer ]]; then
            if [[ $has_default -eq 1 ]]; then
                answer=$default_value
            else
                ui_missing_answer
                return $?
            fi
        fi
    elif [[ -z $answer && $has_default -eq 1 ]]; then
        answer=$default_value
    fi
    if [[ ! $answer =~ ^[0-9]+$ || ${#answer} -gt 5 ]]; then
        printf 'Ошибка: порт должен быть целым числом от 1 до 65535.\n' >&2
        return 2
    fi
    local port=$((10#$answer))
    if ((port < 1 || port > 65535)); then
        printf 'Ошибка: порт должен быть целым числом от 1 до 65535.\n' >&2
        return 2
    fi
    printf '%s\n' "$port"
}
