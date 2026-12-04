# Caddy HTTPS decoy frontend

## Configuration contract

`scripts/render-caddyfile.sh <output>` validates the following environment and renders a Caddyfile. The output file and the `caddy/` snippet directory must be kept together. The rendered configuration is mode 0600 because it contains the private gateway path.

| Variable | Meaning | Default |
| --- | --- | --- |
| `BEARNET_DOMAIN` | DNS name for automatic ACME; empty selects no-domain mode | Empty |
| `BEARNET_HTTPS_PORT` | Public HTTPS listener | `443` |
| `BEARNET_GATEWAY_ADDR` | Existing Task 2 plaintext HTTP gateway on numeric IPv4 `127/8` or IPv6 `[::1]`, with optional `http://` | Required |
| `BEARNET_WEBSOCKET_PATH` | Exact private gateway path, without a query or fragment | Required |
| `BEARNET_DECOY_URL` | HTTPS origin only; paths, queries, fragments, userinfo, and plaintext HTTP are rejected | Required |
| `BEARNET_ADMIN_PORT` | Existing loopback control backend port | `8443` |
| `BEARNET_ADMIN_HTTPS_PORT` | Separate public TLS listener for the admin panel; empty preserves legacy decoy-only rendering | Empty |
| `BEARNET_BIND_ADDRESSES` | `0.0.0.0`, `::`, or both; the renderer forces the corresponding Go `tcp4`/`tcp6` network | Empty (both) |
| `BEARNET_ACME_CA` / `BEARNET_ACME_CA_ROOT` | Optional ACME directory and trusted root for a private or local test CA | Public Caddy defaults |

The HTTPS and admin ports must differ. Keep the production listener on TCP/443. Caddy handles only TLS 1.3, does not redirect or serve an application over open HTTP, and disables its access logs. Automatic ACME requires public DNS for the selected domain and reachable ACME challenge ports. Challenge traffic is not an HTTP application fallback.

For no-domain mode, the renderer creates `bearnet-self-signed.pem` and `bearnet-self-signed.key` beside the output with mode 0600, then prints `BEARNET_CERTIFICATE_SHA256=<64 lowercase hex>`. This is the SHA-256 digest of the DER leaf certificate expected by the HTTPS client. Existing certificate files are reused so rerendering does not change client pins. Back up the pair securely; deleting or replacing it requires distributing the new fingerprint. The private key is never printed.

`installer/lib/caddy.sh` provides `render_and_validate_caddy <output>`. It renders in a sibling staging directory, runs real `caddy validate`, and for domain mode starts candidate Caddy until a publicly or explicitly trusted ACME certificate passes hostname verification. Only then are snippets, self-signed files and the Caddyfile moved to their final paths. Validation and ACME failures remove the candidate and preserve the previous Caddyfile and certificate pair. The later service unit must use the same Caddy data directory for renewal.

Example invocation:

```bash
export BEARNET_DOMAIN=example.com
export BEARNET_HTTPS_PORT=443
export BEARNET_GATEWAY_ADDR=http://127.0.0.1:18081
export BEARNET_WEBSOCKET_PATH=/replace-with-a-private-path
export BEARNET_DECOY_URL=https://decoy.example
export BEARNET_ADMIN_PORT=8443
export BEARNET_ADMIN_HTTPS_PORT=9443
export BEARNET_BIND_ADDRESSES='0.0.0.0 ::'
scripts/render-caddyfile.sh /etc/bearnet-frontend/Caddyfile
caddy validate --config /etc/bearnet-frontend/Caddyfile
```

Copy `deploy/caddy/*.snippet` to `/etc/bearnet-frontend/caddy/` first. Run Caddy with the resulting Caddyfile; no plaintext HTTP listener or separate production service is installed by these scripts.

## Routing and privacy

Only the exact `BEARNET_WEBSOCKET_PATH` is sent to `BEARNET_GATEWAY_ADDR`. The existing gateway performs method, upgrade, subprotocol, nonce, and bearer-credential validation. Every invalid request uses its ordinary decoy fallback; other paths go directly to the decoy. Caddy uses HTTP/1.1 to the gateway and does not rewrite `Cache-Control`, `Pragma`, or `Expires` on gateway-routed responses. Fallback responses retain the decoy's actual cache headers and stable safe-header equivalence with both direct-decoy and random-path responses; a `101` protocol switch is inherently non-cacheable.

The decoy proxy preserves the request method and target, streams request and response bodies without configured buffering, does not follow redirects, and uses the upstream Host and TLS SNI. It removes `Authorization` and `Proxy-Authorization` before contacting the decoy. Caddy's reverse proxy removes standard and connection-nominated hop-by-hop headers. Only the future admin route retains the no-store response policy described below.

Access logs are discarded rather than recording private paths or credentials. Caddy's application logger deletes the complete request-header map and response Set-Cookie fields and replaces every request URI, so gateway and decoy upstream errors retain useful diagnostics without Referer or other headers leaking private paths or profile queries. Do not enable Caddy `log_credentials`, debug request dumps, or TLS secret logging. The frontend never disables upstream TLS verification and does not forge certificates, use domain fronting, or bypass target restrictions.

`admin.snippet` defines loopback admin routing and the no-store/no-access-log contract. When `BEARNET_ADMIN_HTTPS_PORT` is set, the renderer invokes it on that separate TLS-protected port, never on a decoy path. The public admin port is distinct from the loopback control backend in `BEARNET_ADMIN_PORT`.

## Decoy suitability preflight

Run `scripts/check-decoy.sh <url>` before selecting an origin. Curl always receives `-q` first in both root and resource checks, so a user's `.curlrc` cannot enable insecure TLS or redirect following. The root HTTPS GET is bounded to five seconds and 16 MiB in a private temporary directory; redirects are not followed, environment proxies are not used, and normal TLS verification is mandatory.

For an HTML root, Python 3's standard-library parser reads at most 2 MiB and checks at most 10 unique same-origin script, link, and image references. Each resource receives its own bounded HTTPS GET and must return a usable 2xx response. External, anchor, data, mailto, and credentialed references are not fetched. Resource failures exit `12` without printing their URLs.

- `0`: suitable response, including relative redirects and ordinary hop-by-hop/chunked behavior.
- `10`: DNS resolution or TLS validation failed.
- `11`: an absolute HTTP(S), scheme-relative, or backslash-based network-path redirect would move a browser away from the frontend origin.
- `12`: invalid configuration, timeout, rejected response, unconditional `304`, unsolicited protocol upgrade, failed main resource, or another unsafe/unsupported proxy response.

The check does not bypass authentication, robots rules, geographic restrictions, or other target controls. A target returning an authorization error is unsuitable. Relative redirects are left unchanged so the browser remains on the public frontend; absolute redirect targets are never followed.

## Verification

```bash
bats tests/decoy/check-decoy.bats
caddy validate --config tests/decoy/Caddyfile.test
tests/decoy/smoke.sh
```

The smoke test uses local fixtures and the real gateway library. It checks browser traffic, decoy-equivalent invalid gateway behavior, a binary WebSocket echo through the gateway's UDP relay, large and delayed responses, Host/SNI, TLS 1.3, certificate pinning data, hop-by-hop removal, and secret/path absence from Caddy logs. All fixture processes and files are removed on exit.
