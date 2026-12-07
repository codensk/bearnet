#!/usr/bin/env bash

verify_no_domain() {
    local fingerprint served
    fingerprint=$(openssl x509 -in /etc/bearnet/bearnet-self-signed.pem -outform DER | sha256sum)
    fingerprint=${fingerprint%% *}
    grep -Fq "BEARNET_CERTIFICATE_SHA256=$fingerprint" "$PRIVATE/install-output.log"
    grep -Fxq "Веб-панель доступна по адресу https://$VM_PUBLIC_ADDRESS:9443/" "$PRIVATE/install-output.log"
    grep -Fq 'bearnetctl confirm-bootstrap' "$PRIVATE/install-output.log"
    grep -Fxq "certificate_sha256 = \"$fingerprint\"" /etc/bearnet/control.toml
    served=$(timeout 10s openssl s_client -connect "$VM_PUBLIC_ADDRESS:9443" \
        -servername localhost -verify_hostname localhost -verify_return_error \
        -CAfile /etc/bearnet/bearnet-self-signed.pem </dev/null 2>/dev/null |
        openssl x509 -outform DER | sha256sum)
    [[ ${served%% *} == "$fingerprint" ]]
    printf 'VM_STAGE=no-domain-fingerprint-ok\n'
}

verify_rerun() {
    sha256sum /root/bearnet-bootstrap /etc/bearnet/{control.toml,Caddyfile,bearnet-self-signed.pem} \
        /opt/bearnet/bin/bearnet-* >"$PRIVATE/before-rerun.sha256"
    nft -s list table inet bearnet >"$PRIVATE/nft-before"
    # EOF ensures a successful rerun never needs the initial interactive answers.
    # shellcheck disable=SC2016
    run_bounded_stage reinstall "${VM_INSTALL_BUDGET:-480}" \
        /bin/bash -c 'exec /bin/bash /mnt/bearnet/installer/install.sh >"$1/reinstall.log" 2>&1' \
        _ "$PRIVATE" </dev/null
    sha256sum --check "$PRIVATE/before-rerun.sha256" >/dev/null
    nft -s list table inet bearnet >"$PRIVATE/nft-after"
    cmp -s "$PRIVATE/nft-before" "$PRIVATE/nft-after"
    assert_services
    printf 'VM_STAGE=rerun-ok\n'
}
