import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { lstat, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer, connect } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';

export interface RuntimeSnapshot {
  revision: number;
  profiles: Array<{ id: string; user_id: string; public_key: string; credential_hash: string }>;
}

export interface E2EHarness {
  origin: string;
  openSession: (profileId: string, transport: 'udp' | 'https') => Promise<string>;
  heartbeat: (sessionId: string, incoming: number, outgoing: number) => Promise<void>;
  closeSession: (sessionId: string, incoming?: number, outgoing?: number) => Promise<void>;
  readRuntime: () => Promise<RuntimeSnapshot>;
  bumpSettingsRevision: () => Promise<number>;
  restartBackend: () => Promise<void>;
  stop: () => Promise<void>;
}

function reservePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.unref();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') {
        server.close();
        reject(new Error('Could not reserve a loopback port'));
        return;
      }
      server.close((error) => error ? reject(error) : resolve(address.port));
    });
  });
}

function probePort(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = connect({ host: '127.0.0.1', port });
    socket.once('connect', () => {
      socket.destroy();
      resolve(true);
    });
    socket.once('error', () => resolve(false));
    socket.setTimeout(500, () => {
      socket.destroy();
      resolve(false);
    });
  });
}

async function waitForPort(port: number, child: ChildProcess, logs: () => string): Promise<void> {
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`Test service exited before readiness: ${logs()}`);
    if (await probePort(port)) return;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`Test service did not listen on ${port}: ${logs()}`);
}

function observe(child: ChildProcess, limit = 32_000): () => string {
  let output = '';
  const append = (chunk: Buffer) => {
    output = (output + chunk.toString('utf8')).slice(-limit);
  };
  child.stdout?.on('data', append);
  child.stderr?.on('data', append);
  child.on('error', (error) => append(Buffer.from(error.message)));
  return () => output;
}

async function terminate(child: ChildProcess | undefined): Promise<void> {
  if (!child || !child.pid || child.exitCode !== null || child.signalCode !== null) return;
  const exited = new Promise<void>((resolve) => child.once('exit', () => resolve()));
  child.kill('SIGTERM');
  const timeout = new Promise<void>((resolve) => setTimeout(resolve, 3_000));
  await Promise.race([exited, timeout]);
  if (child.exitCode === null && child.signalCode === null) {
    child.kill('SIGKILL');
    await exited;
  }
}

export async function startE2EHarness(): Promise<E2EHarness> {
  const maintenanceSocket = '/run/bearnet/helper.sock';
  try {
    await lstat(maintenanceSocket);
    throw new Error('Run the browser tests on a machine without the BearNet maintenance helper');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  }
  const directory = await mkdtemp(path.join(tmpdir(), 'bearnet-control-panel-e2e-'));
  let backend: ChildProcess | undefined;
  let caddy: ChildProcess | undefined;
  let backendLogs = () => '';
  let caddyLogs = () => '';
  try {
    const backendPort = await reservePort();
    const udpPort = await reservePort();
    const relayPort = await reservePort();
    const gatewayPort = await reservePort();
    const origin = process.env.BEARNET_E2E_ORIGIN ?? 'https://127.0.0.1:39443';
    const httpsPort = Number(new URL(origin).port || 443);
    const certificate = path.join(directory, 'test-certificate.pem');
    const key = path.join(directory, 'test-certificate-key.pem');
    const openssl = spawnSync('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-days', '1', '-nodes',
      '-subj', '/CN=BearNet isolated E2E',
      '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
      '-keyout', key, '-out', certificate,
    ], { stdio: 'pipe' });
    if (openssl.status !== 0) throw new Error('Could not generate the isolated test certificate');

    const configPath = path.join(directory, 'control.toml');
    const runtimePath = path.join(directory, 'runtime.json');
    const serviceToken = randomBytes(32).toString('hex');
    const config = `version = 1
database_path = ${JSON.stringify(path.join(directory, 'control.db'))}
runtime_path = ${JSON.stringify(runtimePath)}
service_token = ${JSON.stringify(serviceToken)}
server_identity_private_key = "${'11'.repeat(32)}"
maintenance_socket = ${JSON.stringify(maintenanceSocket)}

[settings]
admin_port = ${backendPort}
domain = "vpn.example"
panel_url = "https://vpn.example:${backendPort}"
vpn_url = "https://vpn.example"
decoy_url = "https://decoy.example/news"
public_udp_endpoint = "192.0.2.20:${udpPort}"
direct_udp_listen = "127.0.0.1:${udpPort}"
relay_listen = "127.0.0.1:${relayPort}"
gateway_listen = "127.0.0.1:${gatewayPort}"
gateway_upstream = "127.0.0.1:${relayPort}"
dns_servers = ["1.1.1.1", "2606:4700:4700::1111"]
mtu = 1420
retention_days = 30
websocket_path = "/private-relay"
`;
    await writeFile(configPath, config, { mode: 0o600 });

    const binary = process.env.BEARNET_CONTROL_BIN ?? path.resolve('../target/release/bearnet-control');
    const launchBackend = async () => {
      backend = spawn(binary, ['--config', configPath], {
        cwd: directory,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, RUST_LOG: 'info' },
      });
      backendLogs = observe(backend);
      await waitForPort(backendPort, backend, () => backendLogs());
    };
    await launchBackend();

    const caddyfile = `{
\tadmin off
\tauto_https disable_redirects
\tlog {
\t\toutput discard
\t}
}

https://127.0.0.1:${httpsPort} {
\ttls ${JSON.stringify(certificate)} ${JSON.stringify(key)}
\tlog {
\t\toutput discard
\t}

\t@bearnet_api path /api/*
\thandle @bearnet_api {
\t\treverse_proxy http://127.0.0.1:${backendPort} {
\t\t\tlb_retries 0
\t\t\theader_up -Proxy-Authorization
\t\t\theader_up X-Forwarded-Proto https
\t\t\theader_up X-BearNet-Client-IP {remote_host}
\t\t\theader_down Cache-Control no-store
\t\t\theader_down Pragma no-cache
\t\t\theader_down -Expires
\t\t\ttransport http {
\t\t\t\tversions 1.1
\t\t\t\tdial_timeout 3s
\t\t\t\tresponse_header_timeout 10s
\t\t\t\tnetwork_proxy none
\t\t\t}
\t\t}
\t}

\thandle {
\t\troot * ${JSON.stringify(path.resolve('dist'))}
\t\ttry_files {path} /index.html
\t\tfile_server
\t}

\t@bearnet_static not path /api/*
\theader @bearnet_static {
\t\tCache-Control "no-store"
\t\tContent-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
\t\tStrict-Transport-Security "max-age=300"
\t\tX-Content-Type-Options "nosniff"
\t\tX-Frame-Options "DENY"
\t\tReferrer-Policy "no-referrer"
\t\tPermissions-Policy "camera=(), microphone=(), geolocation=()"
\t\tCross-Origin-Opener-Policy "same-origin-allow-popups"
\t\tCross-Origin-Resource-Policy "same-origin"
\t}
}
`;
    const caddyfilePath = path.join(directory, 'Caddyfile');
    await writeFile(caddyfilePath, caddyfile, { mode: 0o600 });
    caddy = spawn(process.env.BEARNET_E2E_CADDY_BIN ?? 'caddy', ['run', '--config', caddyfilePath, '--adapter', 'caddyfile'], {
      cwd: directory,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, XDG_DATA_HOME: path.join(directory, 'caddy-data'), XDG_CONFIG_HOME: path.join(directory, 'caddy-config') },
    });
    caddyLogs = observe(caddy);
    await waitForPort(httpsPort, caddy, () => caddyLogs());

    const internal = async <T>(route: string, body: unknown): Promise<T> => {
      const response = await fetch(`http://127.0.0.1:${backendPort}${route}`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${serviceToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (!response.ok) throw new Error(`Internal accounting request failed with HTTP ${response.status}`);
      if (response.status === 204) return undefined as T;
      return response.json() as Promise<T>;
    };

    return {
      origin,
      openSession: async (profileId, transport) => {
        const decision = await internal<{ decision?: string; control_session_id?: string; reason?: string }>('/internal/v1/sessions/open', {
          profile_id: profileId, request_id: randomUUID(), transport,
        });
        if (decision.decision !== 'allowed' || typeof decision.control_session_id !== 'string') {
          throw new Error(`Session was not allowed: ${decision.reason ?? 'invalid decision'}`);
        }
        return decision.control_session_id;
      },
      heartbeat: async (sessionId, incoming, outgoing) => {
        await internal(`/internal/v1/sessions/${sessionId}/heartbeat`, {
          request_id: randomUUID(), ip_bytes_in_delta: incoming, ip_bytes_out_delta: outgoing,
        });
      },
      closeSession: async (sessionId, incoming = 0, outgoing = 0) => {
        await internal(`/internal/v1/sessions/${sessionId}/close`, {
          request_id: randomUUID(), ip_bytes_in_delta: incoming, ip_bytes_out_delta: outgoing,
        });
      },
      readRuntime: async () => JSON.parse(await readFile(runtimePath, 'utf8')) as RuntimeSnapshot,
      bumpSettingsRevision: async () => {
        const script = [
          'import sqlite3, sys',
          'db = sqlite3.connect(sys.argv[1])',
          'with db:',
          '  current = db.execute("SELECT revision, settings_json FROM settings_revisions WHERE state = \'active\'").fetchone()',
          '  if current is None: raise RuntimeError("no active settings revision")',
          '  revision, settings_json = current',
          '  db.execute("UPDATE settings_revisions SET state = \'superseded\' WHERE revision = ?", (revision,))',
          '  next_revision = db.execute("SELECT max(revision) + 1 FROM settings_revisions").fetchone()[0]',
          '  db.execute("INSERT INTO settings_revisions (revision, state, settings_json, created_at) VALUES (?, \'active\', ?, ?)", (next_revision, settings_json, "2026-01-01T00:00:00Z"))',
          '  print(next_revision)',
        ].join('\n');
        const result = spawnSync('python3', ['-c', script, path.join(directory, 'control.db')], { stdio: 'pipe' });
        if (result.status !== 0) throw new Error(`Unable to create an isolated settings revision conflict: ${result.stderr.toString('utf8')}`);
        return Number(result.stdout.toString('utf8').trim());
      },
      restartBackend: async () => {
        await terminate(backend);
        await launchBackend();
      },
      stop: async () => {
        await terminate(caddy);
        await terminate(backend);
        await rm(directory, { recursive: true, force: true });
      },
    };
  } catch (error) {
    await terminate(caddy);
    await terminate(backend);
    await rm(directory, { recursive: true, force: true });
    throw new Error(`Unable to start BearNet E2E harness: ${error instanceof Error ? error.message : String(error)}\n${backendLogs()}\n${caddyLogs()}`);
  }
}
