ALTER TABLE profiles ADD COLUMN public_key BLOB CHECK (
    public_key IS NULL OR length(public_key) = 32
);
ALTER TABLE profiles ADD COLUMN credential_hash BLOB CHECK (
    credential_hash IS NULL OR length(credential_hash) = 32
);
ALTER TABLE profiles ADD COLUMN tunnel_ipv4 TEXT;
ALTER TABLE profiles ADD COLUMN tunnel_ipv6 TEXT;
ALTER TABLE profiles ADD COLUMN transport_mode TEXT CHECK (
    transport_mode IS NULL OR transport_mode IN ('auto', 'udp-only', 'https-only')
);
ALTER TABLE profiles ADD COLUMN padding INTEGER CHECK (
    padding IS NULL OR (padding >= 0 AND padding <= 1024)
);
ALTER TABLE profiles ADD COLUMN created_at TEXT;
ALTER TABLE profiles ADD COLUMN revoked_at TEXT;

CREATE UNIQUE INDEX profiles_active_public_key
ON profiles(public_key)
WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX profiles_active_credential_hash
ON profiles(credential_hash)
WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX profiles_active_tunnel_ipv4
ON profiles(tunnel_ipv4)
WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX profiles_active_tunnel_ipv6
ON profiles(tunnel_ipv6)
WHERE revoked_at IS NULL;
CREATE INDEX profiles_user_id ON profiles(user_id, created_at, id);

CREATE TABLE control_state (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL CHECK (value >= 0)
) STRICT;
