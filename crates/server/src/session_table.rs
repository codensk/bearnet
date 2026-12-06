use bearnet_control_client::{
    AuthorizationDecision, ControlClient, ControlSessionId, DenyReason, Heartbeat, OpenSession,
    SessionQuota, SessionTransport,
};
use bearnet_protocol::{
    HandshakeOutput, ProfileId, QuotaUsage, Session, SessionError, SessionId, SessionLimits,
};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    hash::{Hash, Hasher},
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, RwLock,
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::{Mutex, RwLock as AsyncRwLock},
    task::JoinSet,
};
use uuid::Uuid;

const PENDING_FIRST_HANDSHAKE_TTL: std::time::Duration = std::time::Duration::from_secs(15);

#[derive(Clone)]
pub struct SessionTable {
    inner: Arc<Inner>,
}

struct Inner {
    shards: Vec<Shard>,
    profiles: RwLock<HashMap<ProfileId, Arc<SessionEntry>>>,
    lifecycle: Mutex<()>,
    client: Option<ControlClient>,
    transport: SessionTransport,
}

struct Shard {
    active: AsyncRwLock<HashMap<SessionId, Arc<SessionEntry>>>,
    pending: AsyncRwLock<HashMap<SessionId, Arc<SessionEntry>>>,
    routes: AsyncRwLock<HashMap<IpAddr, Arc<SessionEntry>>>,
}

pub struct SessionEntry {
    pub(crate) home_shard: usize,
    pub(crate) state: Mutex<SessionState>,
    control: Option<Arc<ControlSession>>,
}

struct ControlSession {
    id: ControlSessionId,
    client: ControlClient,
    ip_bytes_in: AtomicU64,
    ip_bytes_out: AtomicU64,
    blocked: AtomicBool,
    quota: RwLock<Option<(SessionQuota, Instant)>>,
    sync: Mutex<ControlSync>,
}

#[derive(Default)]
struct ControlSync {
    confirmed_in: u64,
    confirmed_out: u64,
    pending: Option<Heartbeat>,
    finished: bool,
}

impl SessionEntry {
    pub(crate) fn quota(&self, now: Instant) -> Option<QuotaUsage> {
        let control = self.control.as_ref()?;
        if control.blocked.load(Ordering::Acquire) {
            return None;
        }
        let (quota, sampled_at) = (*control.quota.read().ok()?)?;
        (now.saturating_duration_since(sampled_at) < Duration::from_secs(15)).then_some(
            QuotaUsage {
                limit_bytes: quota.limit_bytes,
                used_bytes: quota.used_bytes,
            },
        )
    }

    pub(crate) fn control_blocked(&self) -> bool {
        self.control
            .as_ref()
            .is_some_and(|control| control.blocked.load(Ordering::Acquire))
    }

    pub(crate) fn record_ip_in(&self, bytes: u64) {
        if let Some(control) = &self.control {
            let _ =
                control
                    .ip_bytes_in
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                        Some(current.saturating_add(bytes))
                    });
        }
    }

    pub(crate) fn record_ip_out(&self, bytes: u64) {
        if let Some(control) = &self.control {
            let _ =
                control
                    .ip_bytes_out
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                        Some(current.saturating_add(bytes))
                    });
        }
    }
}

pub(crate) struct SessionState {
    pub session: Session,
    pub peer: SocketAddr,
    pub response_source: Option<IpAddr>,
    pub transport: SessionTransport,
    pub tunnel_ips: Vec<IpAddr>,
    pub limits: SessionLimits,
    pub aliases: HashMap<SessionId, Alias>,
    pub active: bool,
    pub revoked: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct Alias {
    pub pending: bool,
    pub expires_at: Option<Instant>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionTableError {
    ProfilePending,
    SessionCollision,
    Disabled,
    Expired,
    QuotaExceeded,
    SessionLimit,
    Revoked,
    ControlUnavailable,
    Session(SessionError),
}

impl fmt::Display for SessionTableError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProfilePending => formatter.write_str("profile already has a pending handshake"),
            Self::SessionCollision => formatter.write_str("session identifier is already in use"),
            Self::Disabled => formatter.write_str("user is disabled"),
            Self::Expired => formatter.write_str("user has expired"),
            Self::QuotaExceeded => formatter.write_str("user quota is exhausted"),
            Self::SessionLimit => formatter.write_str("user session limit is reached"),
            Self::Revoked => formatter.write_str("profile session is revoked"),
            Self::ControlUnavailable => {
                formatter.write_str("control plane is temporarily unavailable")
            }
            Self::Session(error) => write!(formatter, "cannot install session: {error}"),
        }
    }
}

impl std::error::Error for SessionTableError {}

impl From<SessionError> for SessionTableError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}

impl From<DenyReason> for SessionTableError {
    fn from(reason: DenyReason) -> Self {
        match reason {
            DenyReason::Disabled => Self::Disabled,
            DenyReason::Expired => Self::Expired,
            DenyReason::QuotaExceeded => Self::QuotaExceeded,
            DenyReason::SessionLimit => Self::SessionLimit,
            DenyReason::Revoked => Self::Revoked,
        }
    }
}

impl SessionTable {
    pub fn new(shard_count: std::num::NonZeroUsize) -> Self {
        Self::new_inner(shard_count, None, SessionTransport::Udp)
    }

    pub fn with_control(shard_count: std::num::NonZeroUsize, client: ControlClient) -> Self {
        Self::new_inner(shard_count, Some(client), SessionTransport::Udp)
    }

    pub(crate) fn with_control_and_transport(
        shard_count: std::num::NonZeroUsize,
        client: ControlClient,
        transport: SessionTransport,
    ) -> Self {
        Self::new_inner(shard_count, Some(client), transport)
    }

    fn new_inner(
        shard_count: std::num::NonZeroUsize,
        client: Option<ControlClient>,
        transport: SessionTransport,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                shards: (0..shard_count.get())
                    .map(|_| Shard {
                        active: AsyncRwLock::new(HashMap::new()),
                        pending: AsyncRwLock::new(HashMap::new()),
                        routes: AsyncRwLock::new(HashMap::new()),
                    })
                    .collect(),
                profiles: RwLock::new(HashMap::new()),
                lifecycle: Mutex::new(()),
                client,
                transport,
            }),
        }
    }

    pub fn shard_count(&self) -> usize {
        self.inner.shards.len()
    }

    pub(crate) fn control_client(&self) -> Option<ControlClient> {
        self.inner.client.clone()
    }

    pub fn shard_index(&self, session_id: SessionId) -> usize {
        session_id.0 as usize % self.shard_count()
    }

    pub fn address_shard_index(&self, address: IpAddr) -> usize {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        address.hash(&mut hasher);
        hasher.finish() as usize % self.shard_count()
    }

    pub async fn insert_pending(
        &self,
        output: HandshakeOutput,
        peer: SocketAddr,
        tunnel_ips: Vec<IpAddr>,
        limits: SessionLimits,
        now: Instant,
    ) -> Result<SessionId, SessionTableError> {
        self.accept(output, peer, tunnel_ips, limits, now).await
    }

    pub(crate) async fn accept(
        &self,
        output: HandshakeOutput,
        peer: SocketAddr,
        tunnel_ips: Vec<IpAddr>,
        limits: SessionLimits,
        now: Instant,
    ) -> Result<SessionId, SessionTableError> {
        self.accept_with_transport(
            output,
            peer,
            tunnel_ips,
            limits,
            now,
            (self.inner.transport, None),
        )
        .await
    }

    pub(crate) async fn accept_with_transport(
        &self,
        output: HandshakeOutput,
        peer: SocketAddr,
        tunnel_ips: Vec<IpAddr>,
        limits: SessionLimits,
        now: Instant,
        (transport, response_source): (SessionTransport, Option<IpAddr>),
    ) -> Result<SessionId, SessionTableError> {
        let _control = self.inner.lifecycle.lock().await;
        let session_id = output.session_id;
        let profile_id = output.profile_id;
        if self.lookup(session_id).await.is_some() {
            return Err(SessionTableError::SessionCollision);
        }
        let existing = self
            .inner
            .profiles
            .read()
            .expect("profile registry lock poisoned")
            .get(&profile_id)
            .cloned();
        if let Some(entry) = existing {
            let mut state = entry.state.lock().await;
            if state.revoked {
                return Err(SessionTableError::Revoked);
            }
            if !state.active {
                return Err(SessionTableError::ProfilePending);
            }
            state.session.rotate(output, now)?;
            state.transport = transport;
            state.response_source = response_source;
            state.aliases.insert(
                session_id,
                Alias {
                    pending: true,
                    expires_at: None,
                },
            );
            drop(state);
            self.shard(session_id)
                .pending
                .write()
                .await
                .insert(session_id, entry);
            return Ok(session_id);
        }

        let session = Session::with_limits(output, limits, now)?;
        let control = match &self.inner.client {
            Some(client) => {
                let decision = client
                    .open(OpenSession {
                        profile_id,
                        request_id: Uuid::new_v4(),
                        transport,
                    })
                    .await
                    .map_err(|_| SessionTableError::ControlUnavailable)?;
                match decision {
                    AuthorizationDecision::Allowed {
                        control_session_id,
                        quota,
                        ..
                    } => Some(Arc::new(ControlSession {
                        id: control_session_id,
                        client: client.clone(),
                        ip_bytes_in: AtomicU64::new(0),
                        ip_bytes_out: AtomicU64::new(0),
                        blocked: AtomicBool::new(false),
                        quota: RwLock::new(quota.map(|quota| (quota, Instant::now()))),
                        sync: Mutex::new(ControlSync::default()),
                    })),
                    AuthorizationDecision::Denied { reason } => {
                        return Err(SessionTableError::from(reason));
                    }
                }
            }
            None => None,
        };
        if control.is_some() {
            crate::report_handshake_transition(
                crate::HandshakeTransition::ControlSessionOpened,
                transport,
            );
        }
        let entry = Arc::new(SessionEntry {
            home_shard: self.shard_index(session_id),
            state: Mutex::new(SessionState {
                session,
                peer,
                response_source,
                transport,
                tunnel_ips,
                limits,
                aliases: HashMap::from([(
                    session_id,
                    Alias {
                        pending: true,
                        expires_at: now.checked_add(PENDING_FIRST_HANDSHAKE_TTL),
                    },
                )]),
                active: false,
                revoked: false,
            }),
            control,
        });
        self.shard(session_id)
            .pending
            .write()
            .await
            .insert(session_id, Arc::clone(&entry));
        self.inner
            .profiles
            .write()
            .expect("profile registry lock poisoned")
            .insert(profile_id, entry);
        Ok(session_id)
    }

    pub(crate) fn profile_shard(&self, profile_id: ProfileId) -> Option<usize> {
        self.inner
            .profiles
            .read()
            .expect("profile registry lock poisoned")
            .get(&profile_id)
            .map(|entry| entry.home_shard)
    }

    pub async fn lookup(&self, session_id: SessionId) -> Option<Arc<SessionEntry>> {
        let shard = self.shard(session_id);
        if let Some(entry) = shard.active.read().await.get(&session_id).cloned() {
            return Some(entry);
        }
        shard.pending.read().await.get(&session_id).cloned()
    }

    pub async fn route(&self, destination: IpAddr) -> Option<Arc<SessionEntry>> {
        self.inner.shards[self.address_shard_index(destination)]
            .routes
            .read()
            .await
            .get(&destination)
            .cloned()
    }

    pub(crate) async fn activate(
        &self,
        entry: &Arc<SessionEntry>,
        state: &mut SessionState,
        proved: SessionId,
        previous: SessionId,
        now: Instant,
    ) -> bool {
        if state.revoked || !state.session.is_active() {
            return false;
        }
        let Some(alias) = state.aliases.get_mut(&proved) else {
            return false;
        };
        if !alias.pending {
            return true;
        }
        alias.pending = false;
        alias.expires_at = None;
        state.active = true;

        let shard = self.shard(proved);
        let mut pending = shard.pending.write().await;
        if pending
            .get(&proved)
            .is_some_and(|current| Arc::ptr_eq(current, entry))
        {
            pending.remove(&proved);
        }
        drop(pending);
        shard.active.write().await.insert(proved, Arc::clone(entry));

        if previous != proved {
            let mut discarded = Vec::new();
            for (id, alias) in state.aliases.iter_mut() {
                if alias.expires_at.is_some() && *id != previous {
                    discarded.push(*id);
                }
            }
            for id in discarded {
                state.aliases.remove(&id);
                self.remove_active_alias(id, entry).await;
            }
            if let Some(old) = state.aliases.get_mut(&previous) {
                old.expires_at = now.checked_add(state.limits.old_key_grace);
            }
        }

        for address in &state.tunnel_ips {
            self.inner.shards[self.address_shard_index(*address)]
                .routes
                .write()
                .await
                .insert(*address, Arc::clone(entry));
        }
        true
    }

    pub(crate) async fn expire_old_aliases(
        &self,
        entry: &Arc<SessionEntry>,
        state: &mut SessionState,
        now: Instant,
    ) {
        let expired = state
            .aliases
            .iter()
            .filter_map(|(id, alias)| {
                alias
                    .expires_at
                    .is_some_and(|expires| now.checked_duration_since(expires).is_some())
                    .then_some(*id)
            })
            .collect::<Vec<_>>();
        for id in expired {
            state.aliases.remove(&id);
            self.remove_active_alias(id, entry).await;
        }
    }

    async fn remove_active_alias(&self, id: SessionId, entry: &Arc<SessionEntry>) {
        let mut active = self.shard(id).active.write().await;
        if active
            .get(&id)
            .is_some_and(|current| Arc::ptr_eq(current, entry))
        {
            active.remove(&id);
        }
    }

    pub(crate) fn entries(&self) -> Vec<Arc<SessionEntry>> {
        self.inner
            .profiles
            .read()
            .expect("profile registry lock poisoned")
            .values()
            .cloned()
            .collect()
    }

    pub async fn active_session_id(&self, profile_id: ProfileId) -> Option<SessionId> {
        let entry = self
            .inner
            .profiles
            .read()
            .expect("profile registry lock poisoned")
            .get(&profile_id)
            .cloned()?;
        let state = entry.state.lock().await;
        (state.active && !state.revoked).then(|| state.session.session_id())
    }

    pub async fn active_count(&self) -> usize {
        let entries = self.entries();
        let mut count = 0;
        for entry in entries {
            let state = entry.state.lock().await;
            if state.active && !state.revoked {
                count += 1;
            }
        }
        count
    }

    pub async fn pending_count(&self) -> usize {
        let mut count = 0;
        for shard in &self.inner.shards {
            count += shard.pending.read().await.len();
        }
        count
    }

    pub async fn sync_control(&self) {
        let mut tasks = JoinSet::new();
        for entry in self.entries() {
            if entry.control.is_some() {
                tasks.spawn(Self::sync_entry(self.clone(), entry));
            }
        }
        while tasks.join_next().await.is_some() {}
    }

    async fn sync_entry(table: SessionTable, entry: Arc<SessionEntry>) {
        let Some(control) = entry.control.clone() else {
            return;
        };
        let mut sync = control.sync.lock().await;
        if sync.finished {
            return;
        }
        let request = sync.pending.clone().unwrap_or_else(|| Heartbeat {
            control_session_id: control.id,
            request_id: Uuid::new_v4(),
            ip_bytes_in_delta: control
                .ip_bytes_in
                .load(Ordering::Relaxed)
                .saturating_sub(sync.confirmed_in),
            ip_bytes_out_delta: control
                .ip_bytes_out
                .load(Ordering::Relaxed)
                .saturating_sub(sync.confirmed_out),
        });
        sync.pending = Some(request.clone());
        match control.client.heartbeat(request.clone()).await {
            Ok(AuthorizationDecision::Allowed { quota, .. }) => {
                sync.confirmed_in = sync.confirmed_in.saturating_add(request.ip_bytes_in_delta);
                sync.confirmed_out = sync
                    .confirmed_out
                    .saturating_add(request.ip_bytes_out_delta);
                sync.pending = None;
                *control.quota.write().unwrap() = quota.map(|quota| (quota, Instant::now()));
                control.blocked.store(false, Ordering::Release);
            }
            Ok(AuthorizationDecision::Denied { .. }) => {
                sync.finished = true;
                sync.pending = None;
                control.blocked.store(true, Ordering::Release);
                drop(sync);
                table.remove_denied(entry).await;
            }
            Err(_) => {
                control.blocked.store(true, Ordering::Release);
            }
        }
    }

    async fn close_control(entry: &Arc<SessionEntry>) {
        let Some(control) = &entry.control else {
            return;
        };
        let mut sync = control.sync.lock().await;
        if sync.finished {
            return;
        }
        if let Some(pending) = sync.pending.clone() {
            match control.client.heartbeat(pending.clone()).await {
                Ok(AuthorizationDecision::Allowed { .. }) => {
                    sync.confirmed_in = sync.confirmed_in.saturating_add(pending.ip_bytes_in_delta);
                    sync.confirmed_out = sync
                        .confirmed_out
                        .saturating_add(pending.ip_bytes_out_delta);
                    sync.pending = None;
                }
                Ok(AuthorizationDecision::Denied { .. }) => {
                    sync.finished = true;
                    sync.pending = None;
                    control.blocked.store(true, Ordering::Release);
                    return;
                }
                Err(_) => {
                    control.blocked.store(true, Ordering::Release);
                    return;
                }
            }
        }
        let request = Heartbeat {
            control_session_id: control.id,
            request_id: Uuid::new_v4(),
            ip_bytes_in_delta: control
                .ip_bytes_in
                .load(Ordering::Relaxed)
                .saturating_sub(sync.confirmed_in),
            ip_bytes_out_delta: control
                .ip_bytes_out
                .load(Ordering::Relaxed)
                .saturating_sub(sync.confirmed_out),
        };
        if control.client.close(request).await.is_ok() {
            sync.finished = true;
        } else {
            control.blocked.store(true, Ordering::Release);
        }
    }

    async fn remove_denied(&self, entry: Arc<SessionEntry>) {
        let _lifecycle = self.inner.lifecycle.lock().await;
        let profile_id = entry.state.lock().await.session.profile_id();
        let registered = self
            .inner
            .profiles
            .read()
            .expect("profile registry lock poisoned")
            .get(&profile_id)
            .is_some_and(|current| Arc::ptr_eq(current, &entry));
        if registered {
            self.inner
                .profiles
                .write()
                .expect("profile registry lock poisoned")
                .remove(&profile_id);
            self.remove_entry(entry).await;
        }
    }

    pub async fn remove_profile(&self, profile_id: ProfileId) -> bool {
        let _control = self.inner.lifecycle.lock().await;
        let entry = self
            .inner
            .profiles
            .write()
            .expect("profile registry lock poisoned")
            .remove(&profile_id);
        let Some(entry) = entry else {
            return false;
        };
        self.remove_entry(Arc::clone(&entry)).await;
        Self::close_control(&entry).await;
        true
    }

    pub(crate) async fn remove_if_closed(&self, entry: &Arc<SessionEntry>) -> bool {
        let _control = self.inner.lifecycle.lock().await;
        let profile_id = {
            let state = entry.state.lock().await;
            if !state.session.is_closed() {
                return false;
            }
            state.session.profile_id()
        };
        let registered = self
            .inner
            .profiles
            .read()
            .expect("profile registry lock poisoned")
            .get(&profile_id)
            .is_some_and(|current| Arc::ptr_eq(current, entry));
        if !registered {
            return false;
        }
        self.inner
            .profiles
            .write()
            .expect("profile registry lock poisoned")
            .remove(&profile_id);
        self.remove_entry(Arc::clone(entry)).await;
        Self::close_control(entry).await;
        true
    }

    async fn remove_entry(&self, entry: Arc<SessionEntry>) {
        let (aliases, tunnel_ips) = {
            let mut state = entry.state.lock().await;
            state.revoked = true;
            state.session.close();
            (
                state.aliases.keys().copied().collect::<HashSet<_>>(),
                state.tunnel_ips.clone(),
            )
        };
        for id in aliases {
            let shard = self.shard(id);
            let mut active = shard.active.write().await;
            if active
                .get(&id)
                .is_some_and(|current| Arc::ptr_eq(current, &entry))
            {
                active.remove(&id);
            }
            drop(active);
            let mut pending = shard.pending.write().await;
            if pending
                .get(&id)
                .is_some_and(|current| Arc::ptr_eq(current, &entry))
            {
                pending.remove(&id);
            }
        }
        for address in tunnel_ips {
            let mut routes = self.inner.shards[self.address_shard_index(address)]
                .routes
                .write()
                .await;
            if routes
                .get(&address)
                .is_some_and(|current| Arc::ptr_eq(current, &entry))
            {
                routes.remove(&address);
            }
        }
    }

    pub async fn close_all(&self) {
        let profiles = self
            .inner
            .profiles
            .read()
            .expect("profile registry lock poisoned")
            .keys()
            .copied()
            .collect::<Vec<_>>();
        for profile_id in profiles {
            self.remove_profile(profile_id).await;
        }
    }

    fn shard(&self, session_id: SessionId) -> &Shard {
        &self.inner.shards[self.shard_index(session_id)]
    }
}
