//! Everything the daemon does on its own. Logs counts and ids, never content.

use std::{future::Future, sync::Arc, time::Duration};

use core_api::AppState;
use core_connectors::{DropFolderConfig, DropFolderWatcher, IngestSink};
use core_mcp::McpHost;
use core_store::SqliteStore;
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{sleep, timeout},
};
use tracing::{debug, info, warn};

use crate::integrations::McpServer;

/// How long running work may take to finish after the request to stop.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// Captures are kept for hours. This only has to be well within that.
const CONSOLIDATION_PERIOD: Duration = Duration::from_secs(15 * 60);
/// Most batches consolidated in one go, so that a huge import does not take the machine for long.
const MAX_CONSOLIDATION_BATCHES: usize = 20;
const TOOL_REFRESH_PERIOD: Duration = Duration::from_secs(60 * 60);
const TOOL_RETRY_PERIOD: Duration = Duration::from_secs(60);

pub struct Background {
    stop: watch::Sender<bool>,
    tasks: JoinSet<()>,
    mcp_servers: Vec<McpServer>,
}

pub struct Periods {
    pub tick: Duration,
    pub drop_folder_scan: Duration,
}

impl Background {
    /// `mcp_servers` must already be registered with the host of `state`.
    pub fn spawn(
        state: &AppState,
        store: &Arc<SqliteStore>,
        drop_folders: Vec<DropFolderConfig>,
        mcp_servers: Vec<McpServer>,
        periods: &Periods,
    ) -> anyhow::Result<Self> {
        let (stop, stopped) = watch::channel(false);
        let mut tasks = JoinSet::new();

        // Apart from each other, because a job can take minutes.
        let scheduler = state.clone();
        tasks.spawn(every(stopped.clone(), periods.tick, move || {
            run_due_jobs(scheduler.clone())
        }));
        let heartbeat = state.clone();
        tasks.spawn(every(stopped.clone(), periods.tick, move || {
            check_rules(heartbeat.clone())
        }));
        let consolidator = state.clone();
        tasks.spawn(every(stopped.clone(), CONSOLIDATION_PERIOD, move || {
            consolidate(consolidator.clone())
        }));

        let sink = Arc::new(IngestSink::new(Arc::clone(store)));
        for folder in drop_folders.into_iter().filter(|f| f.source.enabled) {
            let watcher = Arc::new(DropFolderWatcher::new(folder, Arc::clone(&sink))?);
            let period = periods.drop_folder_scan;
            tasks.spawn(every(stopped.clone(), period, move || {
                scan(Arc::clone(&watcher))
            }));
        }

        for server in &mcp_servers {
            let (host, id) = (state.mcp().clone(), server.id().to_owned());
            tasks.spawn(keep_tools_fresh(stopped.clone(), host, id));
        }
        Ok(Self {
            stop,
            tasks,
            mcp_servers,
        })
    }

    /// Lets running work finish for a moment, then ends it. A job that is cut off does not run again
    /// for the same time.
    pub async fn shutdown(mut self) {
        self.stop.send_replace(true);
        let finished = timeout(SHUTDOWN_TIMEOUT, async {
            while self.tasks.join_next().await.is_some() {}
        })
        .await;
        if finished.is_err() {
            warn!("background work did not finish in time");
            self.tasks.shutdown().await;
        }
        for server in &self.mcp_servers {
            server.shutdown().await;
        }
    }
}

/// Calls `work` now and then `period` after each time it has finished, until `stop` is set.
async fn every<F: Future<Output = ()>>(
    mut stop: watch::Receiver<bool>,
    period: Duration,
    work: impl Fn() -> F,
) {
    loop {
        work().await;
        if stopped_within(&mut stop, period).await {
            return;
        }
    }
}

async fn stopped_within(stop: &mut watch::Receiver<bool>, period: Duration) -> bool {
    tokio::select! {
        // An error means that the other end is gone.
        _ = stop.wait_for(|stop| *stop) => true,
        () = sleep(period) => false,
    }
}

async fn run_due_jobs(state: AppState) {
    match state.scheduler().tick_with_idle(state.is_idle()).await {
        Ok(report) => {
            for run in &report.runs_recorded {
                info!(job = %run.job_id, outcome = ?run.outcome, "scheduled job ran");
            }
            for (job, _) in &report.errors {
                warn!(%job, "scheduled job had an error");
            }
        }
        Err(_) => warn!("the scheduler could not check for due jobs"),
    }
}

async fn check_rules(state: AppState) {
    match state.heartbeat().tick().await {
        Ok(report) => {
            if !report.emitted_insights.is_empty() {
                info!(count = report.emitted_insights.len(), "new insights");
            }
            for (rule, _) in &report.rule_errors {
                warn!(%rule, "heartbeat rule failed");
            }
        }
        Err(_) => warn!("heartbeat failed"),
    }
}

async fn consolidate(state: AppState) {
    for _ in 0..MAX_CONSOLIDATION_BATCHES {
        match state.consolidator().consolidate_once().await {
            Ok(report) if report.captures_marked_consolidated == 0 => return,
            Ok(report) => debug!(count = report.captures_processed, "captures consolidated"),
            Err(_) => return warn!("captures could not be consolidated"),
        }
    }
}

async fn scan(watcher: Arc<DropFolderWatcher<SqliteStore>>) {
    let source = &watcher.config().source.slug;
    match watcher.scan_once().await {
        Ok(stats) => {
            if stats.items_ingested > 0 {
                info!(%source, count = stats.items_ingested, "drop folder items added");
            }
            if !stats.errors.is_empty() {
                // The texts contain file names.
                warn!(%source, count = stats.errors.len(), "drop folder items could not be read");
            }
        }
        Err(_) => warn!(%source, "drop folder could not be read"),
    }
}

/// Servers can take a while to start, and may offer other tools after an update.
async fn keep_tools_fresh(mut stop: watch::Receiver<bool>, host: McpHost, server: String) {
    loop {
        let refreshed = tokio::select! {
            refreshed = host.refresh_tools(&server) => refreshed,
            _ = stop.wait_for(|stop| *stop) => return,
        };
        let period = match refreshed {
            Ok(count) => {
                debug!(%server, count, "MCP tools listed");
                TOOL_REFRESH_PERIOD
            }
            Err(err) => {
                warn!(%server, error = %err, "MCP server is not available");
                TOOL_RETRY_PERIOD
            }
        };
        if stopped_within(&mut stop, period).await {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn repeated_work_stops_when_told_to() {
        let (stop, stopped) = watch::channel(false);
        let count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&count);
        let task = tokio::spawn(every(stopped, Duration::from_millis(1), move || {
            counter.fetch_add(1, Ordering::Relaxed);
            async {}
        }));
        while count.load(Ordering::Relaxed) < 3 {
            tokio::task::yield_now().await;
        }
        stop.send_replace(true);
        timeout(Duration::from_secs(5), task)
            .await
            .expect("stops")
            .expect("no panic");
    }
}
