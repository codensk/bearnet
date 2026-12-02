export interface SessionInfo {
  username: string;
  csrf_token: string;
  expires_at: string;
}

export interface BootstrapBegin {
  bootstrap_token: string;
  username: string;
  password: string;
  totp_secret: string;
  totp_uri: string;
  expires_at: string;
}

export interface LoginRequest {
  username: string;
  password: string;
  totp: string;
}

export interface BootstrapConfirmRequest {
  bootstrap_token: string;
  password: string;
  new_password: string;
  totp: string;
}

export interface User {
  id: string;
  name: string;
  enabled: boolean;
  expires_at: string | null;
  quota_bytes: number | null;
  used_bytes: number;
  max_sessions: number;
  created_at: string;
}

export interface UserInput {
  name: string;
  expires_at: string | null;
  quota_bytes: number | null;
  max_sessions: number;
}

export interface UserPage {
  users: User[];
  total: number;
  page: number;
  page_size: number;
}

export interface Profile {
  id: string;
  user_id: string;
  public_key: string;
  tunnel_ips: string[];
  created_at: string;
  revoked_at: string | null;
}

export interface ProfilePage {
  profiles: Profile[];
  total: number;
  page: number;
  page_size: number;
}

export interface IssuedProfile {
  profile: Profile;
  download: {
    filename: string;
    contents: string;
  };
}

export type MetricRange = '1h' | '24h' | '7d' | '30d';

export interface MetricsSummary {
  active_sessions: number;
  udp_sessions: number;
  https_sessions: number;
  bits_per_second_in: number;
  bits_per_second_out: number;
  cpu_percent: number | null;
  memory_bytes: number | null;
  reconnects: number;
  handshake_errors: number;
}

export interface MetricsBucket {
  timestamp: string;
  bytes_in: number;
  bytes_out: number;
  bits_per_second_in: number;
  bits_per_second_out: number;
  reconnects: number;
  handshake_errors: number;
}

export interface MetricsTimeseries {
  bucket_seconds: number;
  points: MetricsBucket[];
}

export interface SessionRecord {
  profile_id: string;
  started_at: string;
  ended_at: string;
  transport: string;
  bytes_in: number;
  bytes_out: number;
  termination: string;
}

export interface SessionHistory {
  sessions: SessionRecord[];
  total: number;
}
