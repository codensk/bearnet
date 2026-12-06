mod audit;
mod auth;
mod authorization;
mod backup;
mod db;
mod error;
mod ipam;
pub mod maintenance;
pub mod metrics;
mod models;
mod password;
mod profile_file;
mod profiles;
pub mod retention;
mod runtime;
pub mod scheduler;
pub mod settings;
mod settings_renderer;
mod totp;

pub use http::production_router;

pub mod http;
pub mod internal_api;

pub use audit::{
    AuditEvent, AuditPage, AuditService, MaintenanceJournal, MaintenanceRecoveryMetadata,
};
pub use auth::{
    AdminAuthService, AdminReauth, AdminSession, BootstrapBegin, BootstrapBeginRequest,
    BootstrapConfirmRequest, LoginRequest, SessionInfo,
};
pub use authorization::AuthorizationService;
pub use backup::{AgeEncryptedArchive, BackupService, RestoreFault, RestoreReport};
pub use bearnet_control_client::{
    AuthorizationDecision, ControlSessionId, DataPlaneEventCounters, DenyReason, Heartbeat,
    OpenSession, SessionTransport, UserId,
};
pub use db::{ControlDb, UserPage};
pub use error::{Error, Result};
pub use ipam::IpamConfig;
pub use maintenance::{
    MaintenanceOperationKind, MaintenanceOperationReceipt, MaintenanceReceiptOutcome,
    MaintenanceService, MaintenanceState, MaintenanceStatus,
};
pub use metrics::{
    EventCounters, HostMetrics, HostMetricsSource, MetricRange, MetricsBucket, MetricsService,
    MetricsSummary, MetricsTimeseries, SessionHistory, SessionRecord, SystemHostMetrics,
};
pub use models::{NewUser, Profile, ProfileTransportMode, User};
pub use profile_file::ProfileDownload;
pub use profiles::{
    HttpsProfileConfig, IssuedProfile, ProfilePage, ProfileService, ProfileServiceConfig,
};
pub use retention::{RetentionReport, RetentionService, DEFAULT_RETENTION_DAYS};
pub use runtime::{RuntimeProfile, RuntimeSnapshot};
pub use scheduler::{spawn_schedulers, RetentionTask, RollupTask, SchedulerHandles};
pub use settings::{
    AvailablePorts, ControlConfig, MaintenanceSettingsHelper, PortChecker, PortProtocol,
    SettingsHelper, SettingsInput, SettingsService, SettingsView, SystemPortChecker,
    UnavailableSettingsHelper, ValidatedSettings,
};
pub use settings_renderer::SettingsRenderer;
