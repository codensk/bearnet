use crate::audit::{insert_event, AuditAction, AuditMetadata};
use crate::{
    db::{
        conversion_error, create_user_in, delete_user_in, disable_user_in, format_timestamp,
        parse_timestamp, query_user, reset_user_quota_in, update_user_in,
    },
    error::{Error, Result},
    ipam::IpamConfig,
    models::{NewUser, Profile, ProfileTransportMode, User, UserId},
    profile_file::ProfileFile,
    runtime::{RuntimeProfile, RuntimeSnapshot},
    ControlDb,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use bearnet_protocol::{IdentityKeyPair, PaddingPolicy, ProfileId, PublicKey};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(test)]
use crate::runtime::RuntimeFaults;

const MIN_MTU: u32 = 1_280;
const MAX_MTU: u32 = 65_517;
const MAX_PADDING: u16 = 1_024;
const SELECT_STORED_PROFILE: &str = "SELECT \
    p.id, p.user_id, p.public_key, p.tunnel_ipv4, p.tunnel_ipv6, p.created_at, \
    p.revoked_at, p.transport_mode, p.padding, u.expires_at \
    FROM profiles p JOIN users u ON u.id = p.user_id";

#[derive(Clone)]
pub struct HttpsProfileConfig {
    pub endpoint: String,
    pub websocket_path: String,
    pub certificate_sha256: Option<[u8; 32]>,
}

impl fmt::Debug for HttpsProfileConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpsProfileConfig")
            .field("endpoint", &"[redacted]")
            .field("websocket_path", &"[redacted]")
            .field("certificate_sha256", &self.certificate_sha256)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct ProfileServiceConfig {
    pub server_public_key: PublicKey,
    pub udp_endpoint: String,
    pub https: Option<HttpsProfileConfig>,
    pub ipam: IpamConfig,
    pub mtu: u32,
    pub transport_mode: ProfileTransportMode,
    pub padding: PaddingPolicy,
    pub runtime_path: PathBuf,
}

impl ProfileServiceConfig {
    pub fn new(
        server_public_key: PublicKey,
        udp_endpoint: impl Into<String>,
        runtime_path: PathBuf,
    ) -> Self {
        Self {
            server_public_key,
            udp_endpoint: udp_endpoint.into(),
            https: None,
            ipam: IpamConfig::default(),
            mtu: 1_420,
            transport_mode: ProfileTransportMode::UdpOnly,
            padding: PaddingPolicy::Disabled,
            runtime_path,
        }
    }

    fn validate(&self) -> Result<()> {
        let udp_endpoint = self
            .udp_endpoint
            .parse::<SocketAddr>()
            .map_err(|_| Error::InvalidProfileConfig("udp_endpoint"))?;
        if udp_endpoint.port() == 0 {
            return Err(Error::InvalidProfileConfig("udp_endpoint"));
        }
        if !(MIN_MTU..=MAX_MTU).contains(&self.mtu) {
            return Err(Error::InvalidProfileConfig("mtu"));
        }
        if padding_field(self.padding).is_some_and(|padding| padding > MAX_PADDING) {
            return Err(Error::InvalidProfileConfig("padding"));
        }
        if self.transport_mode != ProfileTransportMode::UdpOnly && self.https.is_none() {
            return Err(Error::InvalidProfileConfig("https"));
        }
        if let Some(https) = &self.https {
            let endpoint = Url::parse(&https.endpoint)
                .map_err(|_| Error::InvalidProfileConfig("https_endpoint"))?;
            if endpoint.scheme() != "https"
                || endpoint.host_str().is_none()
                || endpoint.cannot_be_a_base()
                || !endpoint.username().is_empty()
                || endpoint.password().is_some()
            {
                return Err(Error::InvalidProfileConfig("https_endpoint"));
            }
            if !https.websocket_path.starts_with('/') || https.websocket_path.contains(['?', '#']) {
                return Err(Error::InvalidProfileConfig("websocket_path"));
            }
        }
        if self.runtime_path.file_name().is_none() {
            return Err(Error::InvalidProfileConfig("runtime_path"));
        }
        Ok(())
    }
}

pub struct IssuedProfile {
    pub profile: Profile,
    pub download: crate::ProfileDownload,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfilePage {
    pub profiles: Vec<Profile>,
    pub total: u64,
}

impl fmt::Debug for IssuedProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IssuedProfile")
            .field("profile", &self.profile)
            .field("download", &self.download)
            .finish()
    }
}

pub struct ProfileService {
    db: Arc<ControlDb>,
    config: ProfileServiceConfig,
    #[cfg(test)]
    faults: RuntimeFaults,
}

struct IdentityMaterial {
    identity: IdentityKeyPair,
    private_hex: Zeroizing<String>,
    credential: Zeroizing<String>,
    credential_hash: [u8; 32],
}

#[derive(Clone)]
struct StoredProfile {
    profile: Profile,
    transport_mode: ProfileTransportMode,
    padding: PaddingPolicy,
    user_expires_at: Option<DateTime<Utc>>,
}

impl ProfileService {
    pub fn new(db: Arc<ControlDb>, config: ProfileServiceConfig) -> Result<Self> {
        #[cfg(not(test))]
        return Self::new_inner(db, config);
        #[cfg(test)]
        return Self::new_inner(db, config, RuntimeFaults::default());
    }

    #[cfg(test)]
    fn new_with_faults(
        db: Arc<ControlDb>,
        config: ProfileServiceConfig,
        faults: RuntimeFaults,
    ) -> Result<Self> {
        Self::new_inner(db, config, faults)
    }

    fn new_inner(
        db: Arc<ControlDb>,
        config: ProfileServiceConfig,
        #[cfg(test)] faults: RuntimeFaults,
    ) -> Result<Self> {
        config.validate()?;
        let service = Self {
            db,
            config,
            #[cfg(test)]
            faults,
        };
        service.initialize_outbox()?;
        service.reconcile()?;
        Ok(service)
    }

    fn initialize_outbox(&self) -> Result<()> {
        let file_revision = RuntimeSnapshot::load(&self.config.runtime_path)
            .ok()
            .map(|snapshot| snapshot.revision);
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let desired_revision = current_revision(&transaction)?;
        let outbox_revision = stored_outbox(&transaction)?.map(|snapshot| snapshot.revision);
        let maximum_revision = desired_revision
            .max(outbox_revision.unwrap_or(0))
            .max(file_revision.unwrap_or(0));
        if outbox_revision != Some(desired_revision)
            || file_revision.is_some_and(|revision| revision > desired_revision)
        {
            let revision = if maximum_revision > desired_revision {
                maximum_revision
                    .checked_add(1)
                    .ok_or(Error::IntegerOverflow {
                        field: "runtime_revision",
                    })?
            } else {
                desired_revision
            };
            let snapshot = runtime_snapshot(&transaction, revision)?;
            store_outbox(&transaction, &snapshot)?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn reconcile(&self) -> Result<()> {
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let snapshot = stored_outbox(&transaction)?.ok_or(Error::InvalidRuntimeSnapshot)?;
        if snapshot.revision != current_revision(&transaction)? {
            return Err(Error::InvalidRuntimeSnapshot);
        }
        let published = published_revision(&transaction)?;
        let on_disk = RuntimeSnapshot::load(&self.config.runtime_path).ok();
        if published != Some(snapshot.revision) || on_disk.as_ref() != Some(&snapshot) {
            #[cfg(not(test))]
            snapshot.write_atomic(&self.config.runtime_path)?;
            #[cfg(test)]
            snapshot.write_atomic_with_faults(&self.config.runtime_path, &self.faults)?;
        }
        store_published_revision(&transaction, snapshot.revision)?;
        transaction.commit()?;
        Ok(())
    }

    fn commit(&self, transaction: Transaction<'_>) -> Result<()> {
        #[cfg(test)]
        if self.faults.commit.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Error::RuntimeIo(std::io::Error::other(
                "injected commit fault",
            )));
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn create(&self, user_id: UserId) -> Result<IssuedProfile> {
        self.create_inner(user_id, None)
    }

    pub fn create_audited(&self, actor: &str, user_id: UserId) -> Result<IssuedProfile> {
        self.create_inner(user_id, Some(actor))
    }

    fn create_inner(&self, user_id: UserId, actor: Option<&str>) -> Result<IssuedProfile> {
        let material = IdentityMaterial::generate()?;
        let now = current_timestamp();
        let id = ProfileId(Uuid::new_v4());
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let user = query_user(&transaction, user_id)?;
        let tunnel_ips = self.config.ipam.allocate(&transaction)?;
        let profile = Profile {
            id,
            user_id,
            public_key: material.identity.public_key(),
            tunnel_ips,
            created_at: now,
            revoked_at: None,
        };
        transaction.execute(
            "INSERT INTO profiles (\
                id, user_id, public_key, credential_hash, tunnel_ipv4, tunnel_ipv6, \
                transport_mode, padding, created_at, revoked_at\
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)",
            params![
                id.0.to_string(),
                user_id.0.to_string(),
                material.identity.public_key().as_bytes().as_slice(),
                material.credential_hash.as_slice(),
                profile.tunnel_ips[0].to_string(),
                profile.tunnel_ips[1].to_string(),
                self.config.transport_mode.as_str(),
                padding_field(self.config.padding).map(i64::from),
                format_timestamp(now),
            ],
        )?;
        transaction.execute(
            "INSERT INTO profile_usage (profile_id, used_bytes) VALUES (?1, 0)",
            params![id.0.to_string()],
        )?;
        let download = self.render_download(
            &profile,
            self.config.transport_mode,
            self.config.padding,
            user.expires_at,
            &material,
        )?;
        record_outbox(&transaction)?;
        if let Some(actor) = actor {
            insert_event(
                &transaction,
                actor,
                AuditAction::ProfileCreate,
                Some(id.0),
                AuditMetadata::None,
            )?;
        }
        self.commit(transaction)?;
        drop(connection);
        self.reconcile()?;
        Ok(IssuedProfile { profile, download })
    }

    pub fn reissue(&self, id: ProfileId) -> Result<IssuedProfile> {
        self.reissue_inner(id, None)
    }

    pub fn reissue_audited(&self, actor: &str, id: ProfileId) -> Result<IssuedProfile> {
        self.reissue_inner(id, Some(actor))
    }

    fn reissue_inner(&self, id: ProfileId, actor: Option<&str>) -> Result<IssuedProfile> {
        let material = IdentityMaterial::generate()?;
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut stored = stored_profile(&transaction, id)?;
        if stored.profile.revoked_at.is_some() {
            return Err(Error::ProfileRevoked);
        }
        let user = query_user(&transaction, stored.profile.user_id)?;
        stored.profile.public_key = material.identity.public_key();
        stored.user_expires_at = user.expires_at;
        transaction.execute(
            "UPDATE profiles SET public_key = ?2, credential_hash = ?3 WHERE id = ?1",
            params![
                id.0.to_string(),
                material.identity.public_key().as_bytes().as_slice(),
                material.credential_hash.as_slice(),
            ],
        )?;
        let download = self.render_download(
            &stored.profile,
            stored.transport_mode,
            stored.padding,
            stored.user_expires_at,
            &material,
        )?;
        record_outbox(&transaction)?;
        if let Some(actor) = actor {
            insert_event(
                &transaction,
                actor,
                AuditAction::ProfileReissue,
                Some(id.0),
                AuditMetadata::None,
            )?;
        }
        self.commit(transaction)?;
        drop(connection);
        self.reconcile()?;
        Ok(IssuedProfile {
            profile: stored.profile,
            download,
        })
    }

    pub fn revoke(&self, id: ProfileId) -> Result<Profile> {
        self.revoke_inner(id, None)
    }

    pub fn revoke_audited(&self, actor: &str, id: ProfileId) -> Result<Profile> {
        self.revoke_inner(id, Some(actor))
    }

    fn revoke_inner(&self, id: ProfileId, actor: Option<&str>) -> Result<Profile> {
        let now = current_timestamp();
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut stored = stored_profile(&transaction, id)?;
        if stored.profile.revoked_at.is_some() {
            return Err(Error::ProfileRevoked);
        }
        transaction.execute(
            "UPDATE profiles SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL",
            params![id.0.to_string(), format_timestamp(now)],
        )?;
        stored.profile.revoked_at = Some(now);
        record_outbox(&transaction)?;
        if let Some(actor) = actor {
            insert_event(
                &transaction,
                actor,
                AuditAction::ProfileRevoke,
                Some(id.0),
                AuditMetadata::None,
            )?;
        }
        self.commit(transaction)?;
        drop(connection);
        self.reconcile()?;
        Ok(stored.profile)
    }

    pub fn create_user(&self, new_user: NewUser) -> Result<User> {
        self.create_user_inner(None, new_user)
    }

    pub fn create_user_audited(&self, actor: &str, new_user: NewUser) -> Result<User> {
        self.create_user_inner(Some(actor), new_user)
    }

    fn create_user_inner(&self, actor: Option<&str>, new_user: NewUser) -> Result<User> {
        self.publish_user_change(
            actor,
            AuditAction::UserCreate,
            AuditMetadata::None,
            |transaction| {
                let user = create_user_in(transaction, new_user)?;
                let id = user.id;
                Ok((user, id))
            },
        )
    }

    pub fn update_user(&self, id: UserId, new_user: NewUser) -> Result<User> {
        self.update_user_inner(None, id, new_user)
    }

    pub fn update_user_audited(&self, actor: &str, id: UserId, new_user: NewUser) -> Result<User> {
        self.update_user_inner(Some(actor), id, new_user)
    }

    fn update_user_inner(
        &self,
        actor: Option<&str>,
        id: UserId,
        new_user: NewUser,
    ) -> Result<User> {
        self.publish_user_change(
            actor,
            AuditAction::UserUpdate,
            AuditMetadata::ChangedFields(&["name", "expires_at", "quota_bytes", "max_sessions"]),
            |transaction| {
                let user = update_user_in(transaction, id, new_user)?;
                Ok((user, id))
            },
        )
    }

    pub fn disable_user(&self, id: UserId) -> Result<()> {
        self.disable_user_inner(None, id)
    }

    pub fn disable_user_audited(&self, actor: &str, id: UserId) -> Result<()> {
        self.disable_user_inner(Some(actor), id)
    }

    fn disable_user_inner(&self, actor: Option<&str>, id: UserId) -> Result<()> {
        self.publish_user_change(
            actor,
            AuditAction::UserDisable,
            AuditMetadata::None,
            |transaction| {
                disable_user_in(transaction, id)?;
                Ok(((), id))
            },
        )
    }

    pub fn delete_user(&self, id: UserId) -> Result<()> {
        self.delete_user_inner(None, id)
    }

    pub fn delete_user_audited(&self, actor: &str, id: UserId) -> Result<()> {
        self.delete_user_inner(Some(actor), id)
    }

    fn delete_user_inner(&self, actor: Option<&str>, id: UserId) -> Result<()> {
        self.publish_user_change(
            actor,
            AuditAction::UserDelete,
            AuditMetadata::None,
            |transaction| {
                delete_user_in(transaction, id)?;
                Ok(((), id))
            },
        )
    }

    pub fn reset_user_quota(&self, id: UserId) -> Result<()> {
        self.reset_user_quota_inner(None, id)
    }

    pub fn reset_user_quota_audited(&self, actor: &str, id: UserId) -> Result<()> {
        self.reset_user_quota_inner(Some(actor), id)
    }

    fn reset_user_quota_inner(&self, actor: Option<&str>, id: UserId) -> Result<()> {
        self.publish_user_change(
            actor,
            AuditAction::UserResetQuota,
            AuditMetadata::None,
            |transaction| {
                reset_user_quota_in(transaction, id)?;
                Ok(((), id))
            },
        )
    }

    fn publish_user_change<T>(
        &self,
        actor: Option<&str>,
        action: AuditAction,
        metadata: AuditMetadata,
        change: impl FnOnce(&Transaction<'_>) -> Result<(T, UserId)>,
    ) -> Result<T> {
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (result, id) = change(&transaction)?;
        record_outbox(&transaction)?;
        if let Some(actor) = actor {
            insert_event(&transaction, actor, action, Some(id.0), metadata)?;
        }
        self.commit(transaction)?;
        drop(connection);
        self.reconcile()?;
        Ok(result)
    }

    pub fn get(&self, id: ProfileId) -> Result<Profile> {
        let connection = self.db.lock_connection()?;
        Ok(stored_profile(&connection, id)?.profile)
    }

    pub fn list_page(
        &self,
        user_id: Option<UserId>,
        page: u32,
        page_size: u32,
    ) -> Result<ProfilePage> {
        if page == 0 || page_size == 0 || page_size > 100 {
            return Err(Error::InvalidPagination);
        }
        let offset = u64::from(page - 1)
            .checked_mul(u64::from(page_size))
            .ok_or(Error::InvalidPagination)?;
        let offset = i64::try_from(offset).map_err(|_| Error::InvalidPagination)?;
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction()?;
        if let Some(user_id) = user_id {
            query_user(&transaction, user_id)?;
        }
        let total = if let Some(user_id) = user_id {
            transaction.query_row(
                "SELECT count(*) FROM profiles WHERE user_id = ?1",
                [user_id.0.to_string()],
                |row| row.get::<_, i64>(0),
            )?
        } else {
            transaction.query_row("SELECT count(*) FROM profiles", [], |row| row.get(0))?
        };
        let sql = format!(
            "{SELECT_STORED_PROFILE} \
             WHERE p.public_key IS NOT NULL AND p.tunnel_ipv4 IS NOT NULL \
             AND p.tunnel_ipv6 IS NOT NULL AND p.created_at IS NOT NULL \
             AND p.transport_mode IS NOT NULL"
        );
        let profiles = if let Some(user_id) = user_id {
            transaction
                .prepare(&format!(
                    "{sql} AND p.user_id = ?1 ORDER BY p.created_at, p.id LIMIT ?2 OFFSET ?3"
                ))?
                .query_map(
                    params![user_id.0.to_string(), page_size, offset],
                    StoredProfile::from_row,
                )?
                .map(|row| Ok(row?.profile))
                .collect::<Result<Vec<_>>>()?
        } else {
            transaction
                .prepare(&format!(
                    "{sql} ORDER BY p.created_at, p.id LIMIT ?1 OFFSET ?2"
                ))?
                .query_map(params![page_size, offset], StoredProfile::from_row)?
                .map(|row| Ok(row?.profile))
                .collect::<Result<Vec<_>>>()?
        };
        let total = u64::try_from(total).map_err(|_| Error::IntegerOverflow {
            field: "profile_total",
        })?;
        Ok(ProfilePage { profiles, total })
    }

    pub fn list(&self, user_id: UserId) -> Result<Vec<Profile>> {
        let mut connection = self.db.lock_connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        query_user(&transaction, user_id)?;
        let mut statement = transaction.prepare(&format!(
            "{SELECT_STORED_PROFILE} \
             WHERE p.user_id = ?1 AND p.public_key IS NOT NULL \
             AND p.tunnel_ipv4 IS NOT NULL AND p.tunnel_ipv6 IS NOT NULL \
             AND p.created_at IS NOT NULL AND p.transport_mode IS NOT NULL \
             ORDER BY p.created_at, p.id"
        ))?;
        let profiles = statement
            .query_map(params![user_id.0.to_string()], StoredProfile::from_row)?
            .map(|row| Ok(row?.profile))
            .collect::<Result<Vec<_>>>()?;
        drop(statement);
        transaction.commit()?;
        Ok(profiles)
    }

    fn render_download(
        &self,
        profile: &Profile,
        transport_mode: ProfileTransportMode,
        padding: PaddingPolicy,
        expires_at: Option<DateTime<Utc>>,
        material: &IdentityMaterial,
    ) -> Result<crate::ProfileDownload> {
        let server_public_key = hex::encode(self.config.server_public_key.as_bytes());
        let https = self.config.https.as_ref();
        ProfileFile {
            format_version: 1,
            profile_id: profile.id.0,
            identity_private_key: material.private_hex.as_str(),
            server_public_key: &server_public_key,
            udp_endpoint: &self.config.udp_endpoint,
            https_endpoint: https.map(|https| https.endpoint.as_str()),
            websocket_path: https.map(|https| https.websocket_path.as_str()),
            https_credential: https.map(|_| material.credential.as_str()),
            certificate_sha256: https.and_then(|https| https.certificate_sha256.map(hex::encode)),
            tunnel_ips: &profile.tunnel_ips,
            mtu: self.config.mtu,
            transport_mode: Some(transport_mode.as_str()),
            padding: padding_field(padding),
            expires_at,
        }
        .render()
    }
}

impl IdentityMaterial {
    fn generate() -> Result<Self> {
        let mut private = Zeroizing::new([0_u8; 32]);
        getrandom::fill(private.as_mut_slice()).map_err(|_| Error::ProfileCryptography)?;
        let identity = IdentityKeyPair::from_private(private.as_slice().to_vec())
            .map_err(|_| Error::ProfileCryptography)?;
        let private_hex = Zeroizing::new(hex::encode(private.as_slice()));
        let mut credential_bytes = Zeroizing::new([0_u8; 32]);
        getrandom::fill(credential_bytes.as_mut_slice()).map_err(|_| Error::ProfileCryptography)?;
        let credential = Zeroizing::new(STANDARD.encode(credential_bytes.as_slice()));
        let credential_hash = Sha256::digest(credential.as_bytes()).into();
        Ok(Self {
            identity,
            private_hex,
            credential,
            credential_hash,
        })
    }
}

impl StoredProfile {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        let id = parse_uuid(&row.get::<_, String>(0)?, 0)?;
        let user_id = parse_uuid(&row.get::<_, String>(1)?, 1)?;
        let public_key: [u8; 32] = row
            .get::<_, Vec<u8>>(2)?
            .try_into()
            .map_err(|_| conversion_error(2, rusqlite::types::Type::Blob, InvalidStoredProfile))?;
        let tunnel_ipv4 = parse_ip(&row.get::<_, String>(3)?, 3)?;
        let tunnel_ipv6 = parse_ip(&row.get::<_, String>(4)?, 4)?;
        let created_at = parse_timestamp(&row.get::<_, String>(5)?, 5)?;
        let revoked_at = row
            .get::<_, Option<String>>(6)?
            .map(|value| parse_timestamp(&value, 6))
            .transpose()?;
        let transport_mode = ProfileTransportMode::parse(&row.get::<_, String>(7)?, 7)?;
        let padding = row
            .get::<_, Option<i64>>(8)?
            .map(|padding| {
                u16::try_from(padding)
                    .map_err(|error| conversion_error(8, rusqlite::types::Type::Integer, error))
            })
            .transpose()?
            .map_or(PaddingPolicy::Disabled, |max_padding| {
                PaddingPolicy::Randomized { max_padding }
            });
        let user_expires_at = row
            .get::<_, Option<String>>(9)?
            .map(|value| parse_timestamp(&value, 9))
            .transpose()?;
        Ok(Self {
            profile: Profile {
                id: ProfileId(id),
                user_id: UserId(user_id),
                public_key: PublicKey::from_bytes(public_key),
                tunnel_ips: vec![tunnel_ipv4, tunnel_ipv6],
                created_at,
                revoked_at,
            },
            transport_mode,
            padding,
            user_expires_at,
        })
    }
}

fn stored_profile(connection: &Connection, id: ProfileId) -> Result<StoredProfile> {
    let stored = connection
        .query_row(
            &format!(
                "{SELECT_STORED_PROFILE} WHERE p.id = ?1 AND p.public_key IS NOT NULL \
                 AND p.tunnel_ipv4 IS NOT NULL AND p.tunnel_ipv6 IS NOT NULL \
                 AND p.created_at IS NOT NULL AND p.transport_mode IS NOT NULL"
            ),
            params![id.0.to_string()],
            StoredProfile::from_row,
        )
        .optional()?;
    if let Some(stored) = stored {
        return Ok(stored);
    }
    let revoked = connection
        .query_row(
            "SELECT revoked_at FROM profiles WHERE id = ?1",
            params![id.0.to_string()],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten();
    if revoked.is_some() {
        Err(Error::ProfileRevoked)
    } else {
        Err(Error::ProfileNotFound)
    }
}

fn record_outbox(transaction: &Transaction<'_>) -> Result<()> {
    let revision = current_revision(transaction)?
        .checked_add(1)
        .ok_or(Error::IntegerOverflow {
            field: "runtime_revision",
        })?;
    let snapshot = runtime_snapshot(transaction, revision)?;
    store_outbox(transaction, &snapshot)
}

fn store_outbox(transaction: &Transaction<'_>, snapshot: &RuntimeSnapshot) -> Result<()> {
    snapshot.validate()?;
    let revision = i64::try_from(snapshot.revision).map_err(|_| Error::IntegerOverflow {
        field: "runtime_revision",
    })?;
    let serialized = serde_json::to_string(snapshot).map_err(|_| Error::ProfileSerialization)?;
    transaction.execute(
        "INSERT INTO control_state (key, value) VALUES ('runtime_revision', ?1) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![revision],
    )?;
    transaction.execute(
        "INSERT INTO runtime_outbox (id, revision, snapshot) VALUES (1, ?1, ?2) \
         ON CONFLICT(id) DO UPDATE SET revision = excluded.revision, snapshot = excluded.snapshot",
        params![revision, serialized],
    )?;
    Ok(())
}

fn stored_outbox(connection: &Connection) -> Result<Option<RuntimeSnapshot>> {
    let stored = connection
        .query_row(
            "SELECT revision, snapshot FROM runtime_outbox WHERE id = 1",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?;
    stored
        .map(|(revision, serialized)| {
            let revision = u64::try_from(revision).map_err(|_| Error::InvalidRuntimeSnapshot)?;
            let snapshot: RuntimeSnapshot =
                serde_json::from_str(&serialized).map_err(|_| Error::InvalidRuntimeSnapshot)?;
            snapshot.validate()?;
            if snapshot.revision != revision {
                return Err(Error::InvalidRuntimeSnapshot);
            }
            Ok(snapshot)
        })
        .transpose()
}

fn published_revision(connection: &Connection) -> Result<Option<u64>> {
    connection
        .query_row(
            "SELECT value FROM control_state WHERE key = 'runtime_published_revision'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .map(u64::try_from)
        .transpose()
        .map_err(|_| Error::InvalidRuntimeSnapshot)
}

fn store_published_revision(transaction: &Transaction<'_>, revision: u64) -> Result<()> {
    let revision = i64::try_from(revision).map_err(|_| Error::IntegerOverflow {
        field: "runtime_revision",
    })?;
    transaction.execute(
        "INSERT INTO control_state (key, value) VALUES ('runtime_published_revision', ?1) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![revision],
    )?;
    Ok(())
}

fn current_revision(connection: &Connection) -> Result<u64> {
    let revision = connection
        .query_row(
            "SELECT value FROM control_state WHERE key = 'runtime_revision'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .unwrap_or(0);
    u64::try_from(revision).map_err(|_| Error::InvalidRuntimeSnapshot)
}

pub(crate) fn runtime_snapshot(connection: &Connection, revision: u64) -> Result<RuntimeSnapshot> {
    let mut statement = connection.prepare(
        "SELECT p.id, p.user_id, p.public_key, p.credential_hash, p.tunnel_ipv4, \
                p.tunnel_ipv6, u.expires_at, u.quota_bytes, u.used_bytes, u.max_sessions, p.padding \
         FROM profiles p JOIN users u ON u.id = p.user_id \
         WHERE p.revoked_at IS NULL AND u.enabled = 1 \
           AND p.public_key IS NOT NULL AND p.credential_hash IS NOT NULL \
           AND p.tunnel_ipv4 IS NOT NULL AND p.tunnel_ipv6 IS NOT NULL \
         ORDER BY p.created_at, p.id",
    )?;
    let profiles = statement
        .query_map([], runtime_profile_from_row)?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(RuntimeSnapshot { revision, profiles })
}

fn runtime_profile_from_row(row: &Row<'_>) -> rusqlite::Result<RuntimeProfile> {
    let id = parse_uuid(&row.get::<_, String>(0)?, 0)?;
    let user_id = parse_uuid(&row.get::<_, String>(1)?, 1)?;
    let public_key = hex::encode(row.get::<_, Vec<u8>>(2)?);
    let credential_hash = hex::encode(row.get::<_, Vec<u8>>(3)?);
    let tunnel_ips = vec![
        parse_ip(&row.get::<_, String>(4)?, 4)?,
        parse_ip(&row.get::<_, String>(5)?, 5)?,
    ];
    let expires_at = row
        .get::<_, Option<String>>(6)?
        .map(|value| parse_timestamp(&value, 6))
        .transpose()?;
    let quota_bytes = row
        .get::<_, Option<i64>>(7)?
        .map(|quota| {
            u64::try_from(quota)
                .map_err(|error| conversion_error(7, rusqlite::types::Type::Integer, error))
        })
        .transpose()?;
    let used_bytes = u64::try_from(row.get::<_, i64>(8)?)
        .map_err(|error| conversion_error(8, rusqlite::types::Type::Integer, error))?;
    let max_sessions = u32::try_from(row.get::<_, i64>(9)?)
        .map_err(|error| conversion_error(9, rusqlite::types::Type::Integer, error))?;
    let padding = row
        .get::<_, Option<i64>>(10)?
        .map(|padding| {
            u16::try_from(padding)
                .map_err(|error| conversion_error(10, rusqlite::types::Type::Integer, error))
        })
        .transpose()?;
    Ok(RuntimeProfile {
        id,
        user_id,
        public_key,
        credential_hash,
        tunnel_ips,
        expires_at,
        quota_bytes,
        used_bytes,
        max_sessions,
        padding,
    })
}

fn parse_uuid(value: &str, column: usize) -> rusqlite::Result<Uuid> {
    Uuid::parse_str(value)
        .map_err(|error| conversion_error(column, rusqlite::types::Type::Text, error))
}

fn parse_ip(value: &str, column: usize) -> rusqlite::Result<IpAddr> {
    value
        .parse()
        .map_err(|error| conversion_error(column, rusqlite::types::Type::Text, error))
}

fn current_timestamp() -> DateTime<Utc> {
    DateTime::from_timestamp_micros(Utc::now().timestamp_micros())
        .expect("current timestamp is representable")
}

fn padding_field(padding: PaddingPolicy) -> Option<u16> {
    match padding {
        PaddingPolicy::Disabled => None,
        PaddingPolicy::Randomized { max_padding } => Some(max_padding),
    }
}

#[derive(Debug)]
struct InvalidStoredProfile;

impl fmt::Display for InvalidStoredProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("stored profile public key is invalid")
    }
}

impl std::error::Error for InvalidStoredProfile {}

#[cfg(test)]
mod publication_tests {
    use super::*;
    use crate::{runtime::RuntimeFaults, NewUser};
    use std::sync::atomic::Ordering;
    use tempfile::{tempdir, TempDir};

    struct FaultFixture {
        _directory: TempDir,
        db: Arc<ControlDb>,
        database_path: PathBuf,
        runtime_path: PathBuf,
        user_id: UserId,
        service: ProfileService,
        faults: RuntimeFaults,
    }

    impl FaultFixture {
        fn new() -> Self {
            let directory = tempdir().unwrap();
            let database_path = directory.path().join("control.db");
            let runtime_path = directory.path().join("runtime.json");
            let db = Arc::new(ControlDb::open(&database_path).unwrap());
            db.migrate().unwrap();
            let user_id = db
                .create_user(NewUser {
                    name: "Fault injection".to_owned(),
                    expires_at: None,
                    quota_bytes: None,
                    max_sessions: 1,
                })
                .unwrap()
                .id;
            let faults = RuntimeFaults::default();
            let service = ProfileService::new_with_faults(
                Arc::clone(&db),
                test_config(runtime_path.clone()),
                faults.clone(),
            )
            .unwrap();
            Self {
                _directory: directory,
                db,
                database_path,
                runtime_path,
                user_id,
                service,
                faults,
            }
        }

        fn outbox(&self) -> RuntimeSnapshot {
            outbox(&self.database_path)
        }

        fn file(&self) -> RuntimeSnapshot {
            RuntimeSnapshot::load(&self.runtime_path).unwrap()
        }
    }

    fn test_config(runtime_path: PathBuf) -> ProfileServiceConfig {
        ProfileServiceConfig::new(
            IdentityKeyPair::from_private(vec![0x19; 32])
                .unwrap()
                .public_key(),
            "192.0.2.19:51820",
            runtime_path,
        )
    }

    fn outbox(path: &std::path::Path) -> RuntimeSnapshot {
        let connection = Connection::open(path).unwrap();
        let (revision, snapshot): (i64, String) = connection
            .query_row(
                "SELECT revision, snapshot FROM runtime_outbox WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let snapshot: RuntimeSnapshot = serde_json::from_str(&snapshot).unwrap();
        assert_eq!(u64::try_from(revision).unwrap(), snapshot.revision);
        snapshot
    }

    fn published_revision(path: &std::path::Path) -> u64 {
        let connection = Connection::open(path).unwrap();
        connection
            .query_row(
                "SELECT value FROM control_state WHERE key = 'runtime_published_revision'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .unwrap()
            .map_or(0, |revision| u64::try_from(revision).unwrap())
    }

    #[test]
    fn rename_failure_retains_committed_outbox_until_reconcile() {
        let fixture = FaultFixture::new();
        fixture.faults.rename.store(true, Ordering::SeqCst);

        assert!(fixture.service.create(fixture.user_id).is_err());

        assert_eq!(fixture.file().revision, 0);
        assert_eq!(fixture.outbox().revision, 1);
        assert_eq!(published_revision(&fixture.database_path), 0);
        let profile = fixture.service.list(fixture.user_id).unwrap()[0].clone();
        fixture.faults.rename.store(false, Ordering::SeqCst);
        fixture.service.reconcile().unwrap();
        assert_eq!(fixture.file(), fixture.outbox());
        assert_eq!(published_revision(&fixture.database_path), 1);

        fixture.service.reissue(profile.id).unwrap();
        assert_eq!(fixture.file().revision, 2);
        assert_eq!(fixture.outbox().revision, 2);
    }

    #[test]
    fn directory_sync_failure_cannot_diverge_from_committed_outbox() {
        let fixture = FaultFixture::new();
        fixture.faults.directory_sync.store(true, Ordering::SeqCst);

        assert!(fixture.service.create(fixture.user_id).is_err());

        assert_eq!(fixture.file().revision, 1);
        assert_eq!(fixture.outbox().revision, 1);
        assert_eq!(fixture.file(), fixture.outbox());
        assert_eq!(published_revision(&fixture.database_path), 0);
        fixture.faults.directory_sync.store(false, Ordering::SeqCst);
        fixture.service.reconcile().unwrap();
        assert_eq!(published_revision(&fixture.database_path), 1);
        let profile = fixture.service.list(fixture.user_id).unwrap()[0].clone();

        fixture.service.reissue(profile.id).unwrap();
        assert_eq!(fixture.file().revision, 2);
        assert_eq!(fixture.outbox().revision, 2);
    }

    #[test]
    fn commit_failure_publishes_nothing_before_a_safe_retry() {
        let fixture = FaultFixture::new();
        fixture.faults.commit.store(true, Ordering::SeqCst);

        assert!(fixture.service.create(fixture.user_id).is_err());

        assert_eq!(fixture.file().revision, 0);
        assert_eq!(fixture.outbox().revision, 0);
        assert!(fixture.service.list(fixture.user_id).unwrap().is_empty());
        assert_eq!(published_revision(&fixture.database_path), 0);
        fixture.faults.commit.store(false, Ordering::SeqCst);

        fixture.service.create(fixture.user_id).unwrap();
        assert_eq!(fixture.file().revision, 1);
        assert_eq!(fixture.outbox().revision, 1);
        assert_eq!(published_revision(&fixture.database_path), 1);
    }

    #[test]
    fn restart_republishes_pending_committed_state_before_new_writes() {
        let fixture = FaultFixture::new();
        fixture.faults.rename.store(true, Ordering::SeqCst);
        assert!(fixture.service.create(fixture.user_id).is_err());
        assert_eq!(fixture.file().revision, 0);
        assert_eq!(fixture.outbox().revision, 1);
        let profile = fixture.service.list(fixture.user_id).unwrap()[0].clone();
        let FaultFixture {
            _directory,
            db,
            database_path,
            runtime_path,
            user_id,
            service,
            faults,
        } = fixture;
        drop(service);
        faults.rename.store(false, Ordering::SeqCst);

        let reopened = ProfileService::new(db, test_config(runtime_path.clone())).unwrap();

        assert_eq!(RuntimeSnapshot::load(&runtime_path).unwrap().revision, 1);
        assert_eq!(outbox(&database_path).revision, 1);
        assert_eq!(published_revision(&database_path), 1);
        reopened.reissue(profile.id).unwrap();
        assert_eq!(RuntimeSnapshot::load(runtime_path).unwrap().revision, 2);
        assert_eq!(reopened.list(user_id).unwrap().len(), 1);
        drop(_directory);
    }
}
