#!/usr/bin/env bash

redact_structured_stream() {
    sed -E \
        -e '/-----BEGIN .*PRIVATE KEY-----/,/-----END .*PRIVATE KEY-----/c\[REDACTED PRIVATE KEY]' \
        -e 's/("Authorization"[[:space:]]*:[[:space:]]*"(Bearer[[:space:]]+)?)[^"]*"/\1[REDACTED]"/Ig' \
        -e 's/(Authorization[[:space:]]*:[[:space:]]*)(Bearer[[:space:]]+)?.*/\1\2[REDACTED]/Ig' \
        -e 's/((password|passwd|passphrase|totp[_-]?secret|totp|private[_-]?key|api[_-]?key|token|secret)"?[[:space:]]*[:=][[:space:]]*)("(\\.|[^"\\])*")/\1[REDACTED]/Ig' \
        -e "s/((password|passwd|passphrase|totp[_-]?secret|totp|private[_-]?key|api[_-]?key|token|secret)'?[[:space:]]*[:=][[:space:]]*)'[^']*'/\\1[REDACTED]/Ig" \
        -e "s/((password|passwd|passphrase|totp[_-]?secret|totp|private[_-]?key|api[_-]?key|token|secret)[\"']?[[:space:]]*[:=][[:space:]]*)[^,[:space:]]+/\\1[REDACTED]/Ig" \
        -e 's/([?&]secret=)[^&[:space:]]+/\1[REDACTED]/Ig'
}

redact_stream() {
    local secret_fd=''
    if [[ $# -gt 0 ]]; then
        if [[ $# -ne 1 || ! $1 =~ ^[0-9]+$ ]]; then
            printf 'Ошибка: redact_stream ожидает номер файлового дескриптора.\n' >&2
            return 2
        fi
        secret_fd=$1
    fi
    local sentinel=$'\001'
    local content
    content="$({ redact_structured_stream; printf '%s' "$sentinel"; })"
    content=${content%"$sentinel"}
    if [[ -n $secret_fd ]]; then
        local secret
        while IFS= read -r -d '' -u "$secret_fd" secret; do
            if [[ -n $secret ]]; then
                content=${content//"$secret"/[REDACTED]}
            fi
        done
        if [[ -n $secret ]]; then
            printf 'Ошибка: последнее секретное значение должно заканчиваться NUL.\n' >&2
            return 2
        fi
    fi
    printf '%s' "$content"
}
