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
