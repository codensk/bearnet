use crate::{MetricsService, Result, RetentionReport, RetentionService, SettingsService};
use chrono::Utc;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

pub trait RollupTask: Send + Sync + 'static {
    fn rollup(&self) -> Result<()>;
}

pub trait RetentionTask: Send + Sync + 'static {
    fn run_once(&self) -> Result<RetentionReport>;
}

impl RollupTask for MetricsService {
    fn rollup(&self) -> Result<()> {
        MetricsService::rollup(self, Utc::now())
    }
}

impl RetentionTask for SettingsService {
    fn run_once(&self) -> Result<RetentionReport> {
        let days = self.current()?.settings.retention_days;
        RetentionService::new(self.db(), days)?.run_once(Utc::now())
    }
}

pub struct SchedulerHandles {
    pub metrics: JoinHandle<()>,
    pub retention: JoinHandle<()>,
}

pub fn spawn_schedulers<R, C>(
    metrics: Arc<R>,
    retention: Arc<C>,
    shutdown: CancellationToken,
) -> SchedulerHandles
where
    R: RollupTask,
    C: RetentionTask,
{
    SchedulerHandles {
        metrics: tokio::spawn(metrics_loop(metrics, shutdown.clone())),
        retention: tokio::spawn(retention_loop(retention, shutdown)),
    }
}

async fn metrics_loop<R: RollupTask>(metrics: Arc<R>, shutdown: CancellationToken) {
    run_rollup(metrics.as_ref());
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    interval.tick().await;
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = interval.tick() => run_rollup(metrics.as_ref()),
        }
    }
}

fn run_rollup<R: RollupTask>(metrics: &R) {
    if metrics.rollup().is_err() {
        tracing::warn!("metrics rollup failed; the next scheduled pass will retry");
    }
}

async fn retention_loop<C: RetentionTask>(retention: Arc<C>, shutdown: CancellationToken) {
    retention_pass(retention.as_ref(), &shutdown).await;
    let mut interval = tokio::time::interval(Duration::from_secs(3600));
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    interval.tick().await;
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = interval.tick() => retention_pass(retention.as_ref(), &shutdown).await,
        }
    }
}

async fn retention_pass<C: RetentionTask>(retention: &C, shutdown: &CancellationToken) {
    loop {
        if shutdown.is_cancelled() {
            return;
        }
        match retention.run_once() {
            Ok(report) if report.has_more => {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tokio::task::yield_now() => {}
                }
            }
            Ok(_) => return,
            Err(_) => {
                tracing::warn!("retention pass failed; the next scheduled pass will retry");
                return;
            }
        }
    }
}
