#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd -- "$SCRIPT_DIR/../.." && pwd)
export BEARNET_E2E_SOURCE_ONLY=1
# shellcheck source=tests/e2e/udp-vpn.sh
source "$SCRIPT_DIR/udp-vpn.sh"
# shellcheck source=tests/e2e/https-vpn.sh
source "$SCRIPT_DIR/https-vpn.sh"
unset BEARNET_E2E_SOURCE_ONLY

CLIENT_NS=bn9-client-$$
SERVER_NS=bn9-server-$$
INTERNET_NS=bn9-internet-$$
CLIENT_OUTER=bn9c-out
SERVER_OUTER=bn9s-out
SERVER_INNER=bn9s-net
INTERNET_INNER=bn9i-net
CLIENT_TUN=bn9ctun
SERVER_TUN=bn9stun
SERVER_PORT=51820
HTTPS_PORT=443
ADMIN_HTTPS_PORT=9443
CONTROL_PORT=18444
HTTP_PORT=8080
IPERF_PORT=5201
CLIENT_OUTER_IPV4=10.100.0.1
SERVER_OUTER_IPV4=10.100.0.2
SERVER_INNER_IPV4=10.200.0.1
INTERNET_IPV4=10.200.0.2
CLIENT_TUN_IPV4=10.10.0.2
SERVER_TUN_IPV4=10.10.0.1
INTERNET_IPV6=fd00:200::2
CLIENT_TUN_IPV6=fd00:10::2
SERVER_TUN_IPV6=fd00:10::1
MTU=1280
CLI_BIN=${BEARNET_CLI_BIN:-$ROOT_DIR/target/release/bearnet-cli}
SERVER_BIN=${BEARNET_SERVER_BIN:-$ROOT_DIR/target/release/bearnet-server}
CONTROL_BIN=${BEARNET_CONTROL_BIN:-$ROOT_DIR/target/release/bearnet-control}
WORK_DIR=$(mktemp -d /tmp/bearnet-control-panel-e2e.XXXXXX)
SCENARIO_DIR=$WORK_DIR/node
RUNTIME_DIR=$SCENARIO_DIR
FIXTURE_BIN=$WORK_DIR/fixture-target/debug/bearnet-e2e-decoy
PIDS=()
ADMIN_ORIGIN=https://localhost:$ADMIN_HTTPS_PORT
COOKIES=$SCENARIO_DIR/admin.cookies
ARCHIVE_PASSPHRASE='root-control-panel-unique-archive-passphrase'
ADMIN_PASSWORD='root-control-panel-admin-password'
TOTP_SECRET=
TOTP_CODE=
TOTP_STEP=0
LAST_REAUTH_STEP=0
CSRF=
USER_ID=
PROFILE_ID=
CLIENT_PROFILE=$SCENARIO_DIR/old-profile.bearnet
CONTROL_CONFIG=$SCENARIO_DIR/control.toml
SERVER_CONFIG=$SCENARIO_DIR/server.toml
CONTROL_PID=
CLIENT_PID=
SERVER_PID=
FIXTURE_PID=
CADDY_PID=
OUTER_CAPTURE_PID=
TOKEN=
PRIVATE_PATH="/relay-$(</proc/sys/kernel/random/uuid)"
CLIENT_PRIVATE=
CLIENT_PUBLIC=
SERVER_PUBLIC=
SERVER_PRIVATE=
SERVICE_TOKEN=
EXPECTED_USAGE=
DIVERGENT_ADMIN_PORT=19445
DIVERGENT_UDP_PORT=52820

log() {
    printf '[control-panel-e2e] %s\n' "$*"
}

cleanup() {
    local status=$?
    trap - EXIT INT TERM
    stop_node || true
    reset_scenario || status=1
    assert_no_owned_processes || status=1
    if [[ -n $WORK_DIR && $WORK_DIR == /tmp/bearnet-control-panel-e2e.* ]]; then
        rm -rf -- "$WORK_DIR" || status=1
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

api_curl() {
    in_ns "$SERVER_NS" curl -q --noproxy '*' --silent --show-error \
        --cacert "$FRONTEND_CERT" "$@"
}

json_field() {
    python3 - "$1" "$2" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as handle:
    value = json.load(handle)
for key in sys.argv[2].split("."):
    value = value[key]
print(value)
PY
}

write_json() {
    python3 - "$1" "$2" <<'PY'
import json, sys
path, payload = sys.argv[1], json.loads(sys.argv[2])
with open(path, "w", encoding="utf-8") as handle:
    json.dump(payload, handle)
PY
    chmod 0600 "$1"
}

totp_code() {
    python3 - "$TOTP_SECRET" <<'PY'
import base64, hashlib, hmac, struct, sys, time
secret = base64.b32decode(sys.argv[1])
step = int(time.time() // 30)
digest = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
offset = digest[-1] & 15
binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7fffffff
print(f"{binary % 1000000:06d}")
PY
}

wait_fresh_totp() {
    local previous=$1 current
    for _ in {1..40}; do
        current=$(($(date +%s) / 30))
        if ((current > previous)); then
            TOTP_STEP=$current
            TOTP_CODE=$(totp_code)
            return 0
        fi
        sleep 1
    done
    netns_error "timed out waiting for a fresh TOTP step"
    return 1
}

fresh_reauth() {
    wait_fresh_totp "$LAST_REAUTH_STEP"
    LAST_REAUTH_STEP=$TOTP_STEP
}

api_session() {
    local status
    status=$(api_curl -b "$COOKIES" -o "$SCENARIO_DIR/session.json" -w '%{http_code}' \
        "$ADMIN_ORIGIN/api/v1/auth/session")
    [[ $status == 200 ]] || return 1
    CSRF=$(json_field "$SCENARIO_DIR/session.json" csrf_token)
}

api_get() {
    local route=$1 output=$2
    api_curl -b "$COOKIES" -o "$output" -w '%{http_code}' "$ADMIN_ORIGIN$route"
}

api_mutation() {
    local method=$1 route=$2 body=$3 output=$4
    api_curl -b "$COOKIES" -X "$method" \
        -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" \
        --data-binary "@$body" -o "$output" -w '%{http_code}' "$ADMIN_ORIGIN$route"
}

bootstrap_admin() {
    local status
    status=$(api_curl -X POST -H 'Content-Type: application/json' \
        --data-binary '{"username":"Admin"}' -o "$SCENARIO_DIR/bootstrap.json" -w '%{http_code}' \
        "$ADMIN_ORIGIN/api/v1/auth/bootstrap/begin")
    [[ $status == 201 ]] || { netns_error "bootstrap begin returned $status: $(<"$SCENARIO_DIR/bootstrap.json")"; return 1; }
    TOTP_SECRET=$(json_field "$SCENARIO_DIR/bootstrap.json" totp_secret)
    TOTP_CODE=$(totp_code)
    python3 - "$SCENARIO_DIR/bootstrap.json" "$SCENARIO_DIR/confirm.json" "$TOTP_CODE" "$ADMIN_PASSWORD" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as handle:
    begin = json.load(handle)
with open(sys.argv[2], "w", encoding="utf-8") as handle:
    json.dump({"bootstrap_token": begin["bootstrap_token"], "password": begin["password"],
               "new_password": sys.argv[4], "totp": sys.argv[3]}, handle)
PY
    chmod 0600 "$SCENARIO_DIR/confirm.json"
    status=$(api_curl -X POST -H 'Content-Type: application/json' \
        --data-binary "@$SCENARIO_DIR/confirm.json" -o "$SCENARIO_DIR/confirm-response.json" -w '%{http_code}' \
        "$ADMIN_ORIGIN/api/v1/auth/bootstrap/confirm")
    [[ $status == 204 ]] || { netns_error "bootstrap confirm returned $status"; return 1; }
    wait_fresh_totp "$(($(date +%s) / 30))"
    LAST_REAUTH_STEP=$TOTP_STEP
}

login_admin() {
    python3 - "$SCENARIO_DIR/login.json" "$ADMIN_PASSWORD" "$TOTP_CODE" <<'PY'
import json, sys
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump({"username": "Admin", "password": sys.argv[2], "totp": sys.argv[3]}, handle)
PY
    chmod 0600 "$SCENARIO_DIR/login.json"
    local status
    status=$(api_curl -c "$COOKIES" -b "$COOKIES" -X POST -H 'Content-Type: application/json' \
        --data-binary "@$SCENARIO_DIR/login.json" -o "$SCENARIO_DIR/login-response.json" -w '%{http_code}' \
        "$ADMIN_ORIGIN/api/v1/auth/login")
    [[ $status == 200 ]] || { netns_error "admin login returned $status"; return 1; }
    api_session
    rm -f "$SCENARIO_DIR/login.json"
}

start_control() {
    setsid ip netns exec "$SERVER_NS" "$CONTROL_BIN" --config "$CONTROL_CONFIG" \
        >>"$SCENARIO_DIR/control.log" 2>&1 &
    CONTROL_PID=$!
    PIDS+=("$CONTROL_PID")
    if ! wait_for_tcp "$SERVER_NS" "$CONTROL_PORT"; then
        netns_error "Control did not start on loopback port $CONTROL_PORT"
        cat "$SCENARIO_DIR/control.log" >&2
        return 1
    fi
}

stop_node() {
    local pid
    if [[ -n $OUTER_CAPTURE_PID ]]; then
        stop_capture "$OUTER_CAPTURE_PID" "$SCENARIO_DIR/tcpdump-outer.log" || true
    fi
    for pid in "$CLIENT_PID" "$SERVER_PID" "$FIXTURE_PID" "$CADDY_PID" "$CONTROL_PID"; do
        if [[ -n $pid ]]; then
            stop_process "$pid" TERM || true
        fi
    done
}

write_control_config() {
    cat >"$CONTROL_CONFIG" <<EOF
version = 1
database_path = "$SCENARIO_DIR/control.db"
runtime_path = "$SCENARIO_DIR/runtime.json"
service_token = "$SERVICE_TOKEN"
server_identity_private_key = "$SERVER_PRIVATE"
maintenance_socket = "$SCENARIO_DIR/helper.sock"
server_config_path = "$SERVER_CONFIG"
certificate_sha256 = "$CERTIFICATE_PIN"

[settings]
admin_port = $CONTROL_PORT
domain = "$SERVER_OUTER_IPV4"
panel_url = "https://$SERVER_OUTER_IPV4:$CONTROL_PORT"
vpn_url = "https://$SERVER_OUTER_IPV4"
decoy_url = "https://localhost:$DECOY_PORT"
public_udp_endpoint = "$SERVER_OUTER_IPV4:$SERVER_PORT"
direct_udp_listen = "$SERVER_OUTER_IPV4:$SERVER_PORT"
relay_listen = "127.0.0.1:$RELAY_PORT"
gateway_listen = "127.0.0.1:$GATEWAY_PORT"
gateway_upstream = "127.0.0.1:$RELAY_PORT"
dns_servers = ["1.1.1.1", "2606:4700:4700::1111"]
mtu = $MTU
retention_days = 30
websocket_path = "$PRIVATE_PATH"
EOF
    chmod 0600 "$CONTROL_CONFIG"
}

write_static_server_config() {
    SERVER_PRIVATE=$(python3 - "$CONTROL_CONFIG" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as handle:
    config = tomllib.load(handle)
print(config["server_identity_private_key"])
PY
)
    SERVICE_TOKEN=$(python3 - "$CONTROL_CONFIG" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as handle:
    config = tomllib.load(handle)
print(config["service_token"])
PY
)
    cat >"$SERVER_CONFIG" <<EOF
version = 1
listen_addr = "$SERVER_OUTER_IPV4:$SERVER_PORT"
tun_name = "$SERVER_TUN"
queue_capacity = 256
shard_count = 2
cookie_policy = "require-cookie"
[server]
identity_private_key = "$SERVER_PRIVATE"
[control]
endpoint = "http://127.0.0.1:$CONTROL_PORT"
service_token = "$SERVICE_TOKEN"
[[profiles]]
id = "$PROFILE_ID"
public_key = "$CLIENT_PUBLIC"
tunnel_ips = ["$CLIENT_TUN_IPV4", "$CLIENT_TUN_IPV6"]
EOF
    chmod 0600 "$SERVER_CONFIG"
    unset SERVER_PRIVATE SERVICE_TOKEN
}

issue_profile() {
    local profile_name=${1:-Control panel restore}
    write_json "$SCENARIO_DIR/user-request.json" "{\"name\":\"$profile_name\",\"expires_at\":null,\"quota_bytes\":1000000000,\"max_sessions\":2}"
    local status
    status=$(api_mutation POST /api/v1/users "$SCENARIO_DIR/user-request.json" "$SCENARIO_DIR/user.json")
    [[ $status == 201 ]] || { netns_error "create user returned $status"; return 1; }
    USER_ID=$(json_field "$SCENARIO_DIR/user.json" id)
    write_json "$SCENARIO_DIR/profile-request.json" "{\"user_id\":\"$USER_ID\"}"
    status=$(api_mutation POST /api/v1/profiles "$SCENARIO_DIR/profile-request.json" "$SCENARIO_DIR/issued.json")
    [[ $status == 201 ]] || { netns_error "issue profile returned $status"; return 1; }
    PROFILE_ID=$(json_field "$SCENARIO_DIR/issued.json" profile.id)
    CLIENT_PUBLIC=$(json_field "$SCENARIO_DIR/issued.json" profile.public_key)
    json_field "$SCENARIO_DIR/issued.json" download.contents >"$CLIENT_PROFILE"
    chmod 0600 "$CLIENT_PROFILE"
    local -a tunnel_ips
    readarray -t tunnel_ips < <(python3 - "$CLIENT_PROFILE" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as handle:
    for address in json.load(handle)["tunnel_ips"]:
        print(address)
PY
)
    [[ ${#tunnel_ips[@]} -eq 2 ]]
    CLIENT_TUN_IPV4=${tunnel_ips[0]}
    CLIENT_TUN_IPV6=${tunnel_ips[1]}
    [[ $(json_field "$CLIENT_PROFILE" certificate_sha256) == "$CERTIFICATE_PIN" ]] || {
        netns_error "untouched issued profile omitted or changed the configured certificate pin"
        return 1
    }
    [[ $(json_field "$CLIENT_PROFILE" https_endpoint) == "https://$SERVER_OUTER_IPV4" ]] || {
        netns_error "untouched issued profile has an unexpected HTTPS endpoint"
        return 1
    }
    [[ $(json_field "$CLIENT_PROFILE" udp_endpoint) == "$SERVER_OUTER_IPV4:$SERVER_PORT" ]] || {
        netns_error "issued profile has an unexpected UDP endpoint"
        return 1
    }
    [[ $(json_field "$CLIENT_PROFILE" websocket_path) == "$PRIVATE_PATH" ]] || {
        netns_error "issued profile has an unexpected WebSocket path"
        return 1
    }
    [[ $(json_field "$CLIENT_PROFILE" mtu) == "$MTU" ]] || {
        netns_error "issued profile has an unexpected MTU"
        return 1
    }
    CLIENT_PRIVATE=$(json_field "$CLIENT_PROFILE" identity_private_key)
    TOKEN=$(json_field "$CLIENT_PROFILE" https_credential)
    local profile_server_public
    profile_server_public=$(json_field "$CLIENT_PROFILE" server_public_key)
    [[ $profile_server_public == "$SERVER_PUBLIC" ]] || {
        netns_error "issued profile has an unexpected server identity"
        return 1
    }
}

assert_static_active_divergence() {
    python3 - "$CONTROL_CONFIG" "$SCENARIO_DIR/control.db" "$CONTROL_PORT" "$SERVER_PORT" \
        "$DIVERGENT_ADMIN_PORT" "$DIVERGENT_UDP_PORT" <<'PY'
import json, sqlite3, sys, tomllib
config_path, database_path, active_admin, active_udp, static_admin, static_udp = sys.argv[1:]
with open(config_path, "rb") as handle:
    static = tomllib.load(handle)["settings"]
with sqlite3.connect(database_path) as connection:
    row = connection.execute(
        "SELECT settings_json FROM settings_revisions WHERE state = 'active'"
    ).fetchone()
active = json.loads(row[0])
assert static["admin_port"] == int(static_admin)
assert static["direct_udp_listen"].rsplit(":", 1)[1] == static_udp
assert active["admin_port"] == int(active_admin)
assert active["direct_udp_listen"].rsplit(":", 1)[1] == active_udp
assert active["public_udp_endpoint"].rsplit(":", 1)[1] == active_udp
print("STATIC_ACTIVE_SETTINGS_DIVERGENCE=PASS")
PY
}

diverge_static_control_settings() {
    python3 - "$CONTROL_CONFIG" "$SERVER_OUTER_IPV4" "$CONTROL_PORT" "$SERVER_PORT" \
        "$DIVERGENT_ADMIN_PORT" "$DIVERGENT_UDP_PORT" <<'PY'
import sys
path, server_ip, active_admin, active_udp, static_admin, static_udp = sys.argv[1:]
with open(path, encoding="utf-8") as handle:
    text = handle.read()
text = text.replace(f"admin_port = {active_admin}", f"admin_port = {static_admin}", 1)
text = text.replace(
    f'panel_url = "https://{server_ip}:{active_admin}"',
    f'panel_url = "https://{server_ip}:{static_admin}"',
    1,
)
text = text.replace(
    f'public_udp_endpoint = "{server_ip}:{active_udp}"',
    f'public_udp_endpoint = "{server_ip}:{static_udp}"',
    1,
)
text = text.replace(
    f'direct_udp_listen = "{server_ip}:{active_udp}"',
    f'direct_udp_listen = "{server_ip}:{static_udp}"',
    1,
)
with open(path, "w", encoding="utf-8") as handle:
    handle.write(text)
PY
    chmod 0600 "$CONTROL_CONFIG"
    assert_static_active_divergence
}

export_archive() {
    fresh_reauth
    python3 - "$SCENARIO_DIR/export.json" "$ADMIN_PASSWORD" "$TOTP_CODE" "$ARCHIVE_PASSPHRASE" <<'PY'
import json, sys
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump({"password": sys.argv[2], "totp": sys.argv[3], "passphrase": sys.argv[4]}, handle)
PY
    chmod 0600 "$SCENARIO_DIR/export.json"
    local status
    status=$(api_curl -b "$COOKIES" -X POST -H 'Content-Type: application/json' \
        -H "X-CSRF-Token: $CSRF" --data-binary "@$SCENARIO_DIR/export.json" \
        -o "$SCENARIO_DIR/archive.age" -w '%{http_code}' "$ADMIN_ORIGIN/api/v1/backup")
    rm -f "$SCENARIO_DIR/export.json"
    [[ $status == 200 ]] || { netns_error "backup export returned $status"; return 1; }
    BEARNET_VERIFY_PASSPHRASE=$ARCHIVE_PASSPHRASE \
    BEARNET_VERIFY_PRIVATE=$CLIENT_PRIVATE BEARNET_VERIFY_CREDENTIAL=$TOKEN \
        cargo run --quiet --manifest-path "$ROOT_DIR/Cargo.toml" -p bearnet-control \
        --example verify-age-archive -- "$SCENARIO_DIR/archive.age" \
        >"$SCENARIO_DIR/age-verify.log" 2>&1
    grep -q '^BEARNET_AGE_ARCHIVE_OK version=1 entries=4' "$SCENARIO_DIR/age-verify.log" || {
        netns_error "independent age verification failed"
        return 1
    }
}

restore_archive() {
    local archive=$1 passphrase=$2 expected_status=$3 expected_code=$4
    cat >"$SCENARIO_DIR/restore.curl" <<EOF
form = "password=$ADMIN_PASSWORD"
form = "totp=$TOTP_CODE"
form = "passphrase=$passphrase"
form = "archive=@$archive;type=application/age"
EOF
    chmod 0600 "$SCENARIO_DIR/restore.curl"
    local status
    status=$(api_curl -b "$COOKIES" -X POST -H "X-CSRF-Token: $CSRF" \
        --config "$SCENARIO_DIR/restore.curl" -o "$SCENARIO_DIR/restore-response.json" -w '%{http_code}' \
        "$ADMIN_ORIGIN/api/v1/backup/restore")
    rm -f "$SCENARIO_DIR/restore.curl"
    [[ $status == "$expected_status" ]] || {
        netns_error "restore returned $status instead of $expected_status"
        return 1
    }
    if [[ -n $expected_code ]]; then
        [[ $(json_field "$SCENARIO_DIR/restore-response.json" code) == "$expected_code" ]] || {
            netns_error "restore returned an unexpected error code"
            return 1
        }
    fi
}

wait_for_accounting_to_settle() {
    local previous=-1 current stable=0
    for _ in {1..300}; do
        current=$(session_used_bytes)
        if [[ $current == "$previous" ]]; then
            stable=$((stable + 1))
        else
            stable=0
        fi
        if ((stable >= 100 && current > 0)); then
            EXPECTED_USAGE=$current
            return 0
        fi
        previous=$current
        sleep 0.1
    done
    netns_error "session accounting did not settle before backup"
    return 1
}

user_used_bytes() {
    api_get "/api/v1/users/$USER_ID" "$SCENARIO_DIR/user-current.json" >/dev/null
    json_field "$SCENARIO_DIR/user-current.json" used_bytes
}

session_used_bytes() {
    sqlite3 "$SCENARIO_DIR/control.db" \
        "SELECT coalesce(sum(ip_bytes_in + ip_bytes_out), 0) FROM control_sessions"
}

prove_old_profile() {
    start_capture "$CLIENT_NS" "$CLIENT_OUTER" "$SCENARIO_DIR/outer.pcap" \
        "$SCENARIO_DIR/tcpdump-outer.log" 'ip or ip6'
    OUTER_CAPTURE_PID=$CAPTURE_PID
    PIDS+=("$OUTER_CAPTURE_PID")
    ensure_tun_name_available "$CLIENT_TUN" "$CLIENT_NS"
    start_client udp-only
    wait_for_tunnel_http
    timeout 10 ip netns exec "$CLIENT_NS" ping -4 -c 2 -W 2 "$INTERNET_IPV4" >/dev/null
    timeout 10 ip netns exec "$CLIENT_NS" ping -6 -c 2 -W 2 "$INTERNET_IPV6" >/dev/null
    assert_http_exchange "http://$INTERNET_IPV4:$HTTP_PORT/"
    stop_process "$CLIENT_PID" TERM
    ensure_tun_name_available "$CLIENT_TUN" "$CLIENT_NS"
    start_client https-only
    wait_for_tunnel_http
    assert_https_exchange "http://$INTERNET_IPV4:$HTTP_PORT/"
    assert_https_exchange "http://[$INTERNET_IPV6]:$HTTP_PORT/"
    assert_private_material_not_served
    stop_capture "$OUTER_CAPTURE_PID" "$SCENARIO_DIR/tcpdump-outer.log"
    stop_process "$CLIENT_PID" TERM
    OUTER_CAPTURE_PID=
}

assert_public_privacy() {
    api_get /api/v1/profiles "$SCENARIO_DIR/public-profiles.json" >/dev/null
    api_get '/api/v1/audit?page=1&page_size=100' "$SCENARIO_DIR/public-audit.json" >/dev/null
    api_get '/api/v1/sessions?page=1&page_size=100' "$SCENARIO_DIR/public-sessions.json" >/dev/null
    local file
    for file in "$SCENARIO_DIR/public-profiles.json" "$SCENARIO_DIR/public-audit.json" \
        "$SCENARIO_DIR/public-sessions.json" "$SCENARIO_DIR/runtime.json"; do
        if grep -Fqe "$CLIENT_PRIVATE" "$file" || grep -Fqe "$TOKEN" "$file" || \
            grep -Eqe 'source_ip|source_addr|destination_ip|dns_query' "$file"; then
            netns_error "public restored data exposes profile-private or network-history material"
            return 1
        fi
    done
    [[ $(api_get "/api/v1/profiles/$PROFILE_ID/download" "$SCENARIO_DIR/private-recovery.json") == 410 ]] || {
        netns_error "profile private material became retrievable after restore"
        return 1
    }
}

render_server_config_from_runtime() {
    python3 - "$CONTROL_CONFIG" "$SCENARIO_DIR/runtime.json" "$SERVER_CONFIG" \
        "$CONTROL_PORT" "$SERVER_PORT" "$SERVER_TUN" <<'PY'
import json, sys, tomllib
control_path, runtime_path, output_path, control_port, server_port, tun_name = sys.argv[1:]
with open(control_path, "rb") as handle:
    control = tomllib.load(handle)
with open(runtime_path, encoding="utf-8") as handle:
    runtime = json.load(handle)
profiles = "".join(
    f'[[profiles]]\nid = "{profile["id"]}"\npublic_key = "{profile["public_key"]}"\n'
    f'tunnel_ips = [{", ".join(json.dumps(address) for address in profile["tunnel_ips"])}]\n\n'
    for profile in runtime["profiles"]
)
with open(output_path, "w", encoding="utf-8") as handle:
    handle.write(f'''version = 1
listen_addr = "{control["settings"]["direct_udp_listen"]}"
tun_name = "{tun_name}"
queue_capacity = 256
shard_count = 2
cookie_policy = "require-cookie"

[server]
identity_private_key = "{control["server_identity_private_key"]}"

[control]
endpoint = "http://127.0.0.1:{control_port}"
service_token = "{control["service_token"]}"

{profiles}''')
PY
    chmod 0600 "$SERVER_CONFIG"
}

apply_post_settings_revision() {
    log "committing a typed-fixture settings revision before the external full-node restart"
    stop_node
    CONTROL_PORT=$DIVERGENT_ADMIN_PORT
    SERVER_PORT=$DIVERGENT_UDP_PORT
    export BEARNET_ADMIN_PORT=$CONTROL_PORT
    MTU=1400
    PRIVATE_PATH="/relay-settings-$(</proc/sys/kernel/random/uuid)"
    ip netns exec "$SERVER_NS" cargo run --quiet --manifest-path "$ROOT_DIR/Cargo.toml" \
        -p bearnet-control --example apply-settings-fixture -- \
        "$CONTROL_CONFIG" "$CONTROL_PORT" "$SERVER_PORT" "$MTU" "$PRIVATE_PATH" \
        >"$SCENARIO_DIR/settings-apply.log" 2>&1
    grep -q '^SETTINGS_REVISION_RESTART_REQUIRED revision=[0-9][0-9]* shutdown=true$' \
        "$SCENARIO_DIR/settings-apply.log"
    SERVER_PRIVATE=$(python3 - "$CONTROL_CONFIG" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as handle:
    print(tomllib.load(handle)["server_identity_private_key"])
PY
)
    SERVICE_TOKEN=$(python3 - "$CONTROL_CONFIG" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as handle:
    print(tomllib.load(handle)["service_token"])
PY
)
    write_control_config
    RENDER_OUTPUT=$(env BEARNET_DOMAIN= BEARNET_HTTPS_PORT="$HTTPS_PORT" \
        BEARNET_GATEWAY_ADDR="http://127.0.0.1:$GATEWAY_PORT" \
        BEARNET_WEBSOCKET_PATH="$PRIVATE_PATH" \
        BEARNET_DECOY_URL="https://localhost:$DECOY_PORT" \
        BEARNET_ADMIN_PORT="$CONTROL_PORT" "$ROOT_DIR/scripts/render-caddyfile.sh" \
        "$SCENARIO_DIR/frontend/Caddyfile")
    [[ $RENDER_OUTPUT == "BEARNET_CERTIFICATE_SHA256=$CERTIFICATE_PIN" ]]
    cat >>"$SCENARIO_DIR/frontend/Caddyfile" <<EOF

https://:$ADMIN_HTTPS_PORT {
    tls "$FRONTEND_CERT" "$SCENARIO_DIR/frontend/bearnet-self-signed.key" {
        protocols tls1.3 tls1.3
    }
    import bearnet_admin
}
EOF
    start_control
    if ! start_frontend; then
        netns_error "post-settings frontend startup failed"
        for log_file in control fixture caddy; do
            cat "$SCENARIO_DIR/$log_file.log" >&2
        done
        return 1
    fi
    api_session
    issue_profile "Post-settings restart"
    stop_process "$FIXTURE_PID" TERM
    stop_process "$CADDY_PID" TERM
    start_frontend
    render_server_config_from_runtime
    ensure_tun_name_available "$SERVER_TUN" "$SERVER_NS"
    start_server
    log "proving the post-restart profile over the new UDP listener and WebSocket path"
    prove_old_profile
    log "validating the post-settings dependent configuration through backup export"
    export_archive
    assert_public_privacy
    assert_process_logs_redacted
    log "PASS: post-settings full restart, active listeners, profile values and backup validation"
}

preflight
for binary in "$CLI_BIN" "$SERVER_BIN" "$CONTROL_BIN"; do
    [[ -x $binary ]] || { netns_error "build the release node and control binaries first: $binary"; exit 1; }
done
for command_name in caddy cargo setsid; do
    command -v "$command_name" >/dev/null 2>&1 || { netns_error "required command is missing: $command_name"; exit 1; }
done
umask 077
mkdir -p "$SCENARIO_DIR/http"
chmod 0755 "$SCENARIO_DIR/http"
printf 'bearnet-tunnel-ok\n' >"$SCENARIO_DIR/http/index.html"
build_fixture
mode=https-only
setup_topology
DECOY_PORT=$(free_port "$SERVER_NS")
PLAIN_PORT=$(free_port "$SERVER_NS")
GATEWAY_PORT=$(free_port "$SERVER_NS")
RELAY_PORT=$(free_port "$SERVER_NS")
generate_identity server
SERVER_PRIVATE=$(raw_key "$SCENARIO_DIR/server-private.der")
SERVER_PUBLIC=$(raw_key "$SCENARIO_DIR/server-public.der")
SERVICE_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
export BEARNET_ADMIN_PORT=$CONTROL_PORT
mkdir -p "$SCENARIO_DIR/frontend/caddy"
cp "$ROOT_DIR"/deploy/caddy/*.snippet "$SCENARIO_DIR/frontend/caddy/"
FRONTEND_CERT=$SCENARIO_DIR/frontend/bearnet-self-signed.pem
DECOY_CERT=$SCENARIO_DIR/decoy-cert.pem
openssl req -x509 -newkey rsa:2048 -sha256 -days 1 -nodes \
    -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:$SERVER_OUTER_IPV4" \
    -keyout "$SCENARIO_DIR/frontend/bearnet-self-signed.key" \
    -out "$FRONTEND_CERT" >/dev/null 2>&1
RENDER_OUTPUT=$(env BEARNET_DOMAIN= BEARNET_HTTPS_PORT="$HTTPS_PORT" \
    BEARNET_GATEWAY_ADDR="http://127.0.0.1:$GATEWAY_PORT" \
    BEARNET_WEBSOCKET_PATH="$PRIVATE_PATH" \
    BEARNET_DECOY_URL="https://localhost:$DECOY_PORT" \
    BEARNET_ADMIN_PORT="$CONTROL_PORT" "$ROOT_DIR/scripts/render-caddyfile.sh" \
    "$SCENARIO_DIR/frontend/Caddyfile")
[[ $RENDER_OUTPUT =~ ^BEARNET_CERTIFICATE_SHA256=[0-9a-f]{64}$ ]]
CERTIFICATE_PIN=${RENDER_OUTPUT#*=}
EXPECTED_CERTIFICATE_PIN=$(openssl x509 -in "$FRONTEND_CERT" -outform DER 2>/dev/null | \
    openssl dgst -sha256 -hex 2>/dev/null | awk '{print $NF}')
[[ $CERTIFICATE_PIN == "$EXPECTED_CERTIFICATE_PIN" ]]
write_control_config
cat >>"$SCENARIO_DIR/frontend/Caddyfile" <<EOF

https://:$ADMIN_HTTPS_PORT {
    tls "$FRONTEND_CERT" "$SCENARIO_DIR/frontend/bearnet-self-signed.key" {
        protocols tls1.3 tls1.3
    }
    import bearnet_admin
}
EOF
start_control
start_frontend
bootstrap_admin
login_admin
issue_profile
stop_process "$FIXTURE_PID" TERM
stop_process "$CADDY_PID" TERM
start_frontend
write_static_server_config
ensure_tun_name_available "$SERVER_TUN" "$SERVER_NS"
start_server
log "proving the issued profile over direct UDP and WebSocket before backup"
prove_old_profile
wait_for_accounting_to_settle
[[ -n $EXPECTED_USAGE && $EXPECTED_USAGE -gt 0 ]] || {
    netns_error "real tunnel traffic did not update the aggregate user quota"
    exit 1
}
log "introducing static-only settings divergence without changing active DB listeners"
diverge_static_control_settings
log "exporting and independently verifying the age archive"
export_archive
ARCHIVED_SERVER_SHA256=$(sha256sum "$SERVER_CONFIG" | awk '{print $1}')
python3 - "$SERVER_CONFIG" <<'PY'
import sys, tomllib
path = sys.argv[1]
with open(path, "rb") as handle:
    config = tomllib.load(handle)
private = config["server"]["identity_private_key"]
token = config["control"]["service_token"]
with open(path, encoding="utf-8") as handle:
    text = handle.read()
text = text.replace(f'identity_private_key = "{private}"', f'identity_private_key = "{"24" * 32}"')
text = text.replace(f'service_token = "{token}"', 'service_token = "deliberately-different-service-token"')
with open(path, "w", encoding="utf-8") as handle:
    handle.write(text)
PY
chmod 0600 "$SERVER_CONFIG"
[[ $(sha256sum "$SERVER_CONFIG" | awk '{print $1}') != "$ARCHIVED_SERVER_SHA256" ]] || {
    netns_error "failed to install deliberately different dependent identity/token"
    exit 1
}
log "checking same-step replay, wrong passphrase, and tamper rejection"
restore_archive "$SCENARIO_DIR/archive.age" "$ARCHIVE_PASSPHRASE" 401 invalid_reauthentication
fresh_reauth
restore_archive "$SCENARIO_DIR/archive.age" 'definitely-wrong-archive-passphrase' 400 backup_authentication_failed
fresh_reauth
cp "$SCENARIO_DIR/archive.age" "$SCENARIO_DIR/tampered.age"
python3 - "$SCENARIO_DIR/tampered.age" <<'PY'
import sys
path = sys.argv[1]
data = bytearray(open(path, "rb").read())
data[-20] ^= 1
open(path, "wb").write(data)
PY
restore_archive "$SCENARIO_DIR/tampered.age" "$ARCHIVE_PASSPHRASE" 400 backup_authentication_failed
fresh_reauth
restore_archive "$SCENARIO_DIR/archive.age" "$ARCHIVE_PASSPHRASE" 200 ''
[[ $(json_field "$SCENARIO_DIR/restore-response.json" restart_required) == True ]]
[[ $(sha256sum "$SERVER_CONFIG" | awk '{print $1}') == "$ARCHIVED_SERVER_SHA256" ]] || {
    netns_error "restore did not replace the deliberately different dependent config"
    exit 1
}
log "stopping the complete node after the restore response"
stop_node
start_control
start_frontend
[[ $(api_curl -b "$COOKIES" -o "$SCENARIO_DIR/revoked-session.json" -w '%{http_code}' \
    "$ADMIN_ORIGIN/api/v1/auth/session") == 401 ]] || {
    netns_error "restored admin session was not revoked"
    exit 1
}
start_server
assert_static_active_divergence
log "checking replay rejection after restart and performing a fresh login"
python3 - "$SCENARIO_DIR/replay-request.json" "$ADMIN_PASSWORD" "$TOTP_CODE" <<'PY'
import json, sys
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump({"username": "Admin", "password": sys.argv[2], "totp": sys.argv[3]}, handle)
PY
chmod 0600 "$SCENARIO_DIR/replay-request.json"
login_status=$(api_curl -c "$COOKIES" -b "$COOKIES" -X POST -H 'Content-Type: application/json' \
    --data-binary "@$SCENARIO_DIR/replay-request.json" -o "$SCENARIO_DIR/replay-login.json" -w '%{http_code}' \
    "$ADMIN_ORIGIN/api/v1/auth/login")
rm -f "$SCENARIO_DIR/replay-request.json"
[[ $login_status == 401 ]] || { netns_error "old TOTP unexpectedly succeeded after restore"; exit 1; }
fresh_reauth
login_admin
actual_usage=$(session_used_bytes)
log "session accounting expected=$EXPECTED_USAGE actual=$actual_usage"
[[ $actual_usage == "$EXPECTED_USAGE" ]] || {
    netns_error "session accounting changed across restore"
    exit 1
}
[[ $(user_used_bytes) == "$EXPECTED_USAGE" ]] || {
    netns_error "aggregate quota cache differs from restored session accounting"
    exit 1
}
log "proving the same old profile and server identity over UDP and WebSocket after restart"
prove_old_profile
assert_public_privacy
assert_process_logs_redacted
if grep -Fqe "$ADMIN_PASSWORD" "$SCENARIO_DIR/control.log" || grep -Fqe "$ARCHIVE_PASSPHRASE" "$SCENARIO_DIR/control.log" || \
    grep -Fqe "$CLIENT_PRIVATE" "$SCENARIO_DIR/control.log" || grep -Fqe "$TOKEN" "$SCENARIO_DIR/control.log"; then
    netns_error "a secret appeared in the control process log"
    exit 1
fi
log "PASS: real age export/restore/restart, replay boundary, UDP+HTTPS profiles, quota, identity and privacy"
apply_post_settings_revision
