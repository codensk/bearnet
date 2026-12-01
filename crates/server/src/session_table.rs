use bearnet_protocol::{
    HandshakeOutput, ProfileId, Session, SessionError, SessionId, SessionLimits,
};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    hash::{Hash, Hasher},
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
    time::Instant,
};
use tokio::sync::{Mutex, RwLock as AsyncRwLock};

const PENDING_FIRST_HANDSHAKE_TTL: std::time::Duration = std::time::Duration::from_secs(15);

#[derive(Clone)]
pub struct SessionTable {
    inner: Arc<Inner>,
}

struct Inner {
    shards: Vec<Shard>,
    profiles: RwLock<HashMap<ProfileId, Arc<SessionEntry>>>,
    control: Mutex<()>,
}

struct Shard {
    active: AsyncRwLock<HashMap<SessionId, Arc<SessionEntry>>>,
    pending: AsyncRwLock<HashMap<SessionId, Arc<SessionEntry>>>,
    routes: AsyncRwLock<HashMap<IpAddr, Arc<SessionEntry>>>,
}

pub struct SessionEntry {
    pub(crate) home_shard: usize,
    pub(crate) state: Mutex<SessionState>,
}

pub(crate) struct SessionState {
    pub session: Session,
    pub peer: SocketAddr,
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
    Revoked,
    Session(SessionError),
}

impl fmt::Display for SessionTableError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProfilePending => formatter.write_str("profile already has a pending handshake"),
            Self::SessionCollision => formatter.write_str("session identifier is already in use"),
            Self::Revoked => formatter.write_str("profile session is revoked"),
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

impl SessionTable {
    pub fn new(shard_count: std::num::NonZeroUsize) -> Self {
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
                control: Mutex::new(()),
            }),
        }
    }

    pub fn shard_count(&self) -> usize {
        self.inner.shards.len()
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
        let _control = self.inner.control.lock().await;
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
        let entry = Arc::new(SessionEntry {
            home_shard: self.shard_index(session_id),
            state: Mutex::new(SessionState {
                session,
                peer,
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

    pub async fn remove_profile(&self, profile_id: ProfileId) -> bool {
        let _control = self.inner.control.lock().await;
        let entry = self
            .inner
            .profiles
            .write()
            .expect("profile registry lock poisoned")
            .remove(&profile_id);
        let Some(entry) = entry else {
            return false;
        };
        self.remove_entry(entry).await;
        true
    }

    pub(crate) async fn remove_if_closed(&self, entry: &Arc<SessionEntry>) -> bool {
        let _control = self.inner.control.lock().await;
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
