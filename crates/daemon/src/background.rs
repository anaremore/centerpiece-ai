//! Everything the daemon does on its own. Logs counts and ids, never content.

use std::{future::Future, sync::Arc, time::Duration};

use core_api::AppState;
use core_connectors::{
    CaldavConfig, CaldavPoller, ConnectorError, DropFolderConfig, DropFolderWatcher, ImapConfig,
    ImapPoller, IngestSink, IngestStats, JmapSessionConfig, JmapSessionPoller, LocalRepoConfig,
    LocalRepoIndexer, SimplefinConfig, SimplefinPoller,
};
use core_mcp::McpHost;
use core_store::SqliteStore;
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{sleep, timeout},
};
use tracing::{debug, info, warn};

use crate::integrations::{McpServer, ScheduledPull};

/// How long running work may take to finish after the request to stop.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// Captures are kept for hours. This only has to be well within that.
const CONSOLIDATION_PERIOD: Duration = Duration::from_secs(15 * 60);
/// Most batches consolidated in one go, so that a huge import does not take the machine for long.
const MAX_CONSOLIDATION_BATCHES: usize = 20;
/// How often idle chat threads are looked at for sleep-time distillation (Issue #55). A thread is
/// distilled once it has been idle for `ThreadDistillConfig::thread_distill_idle_secs`.
const THREAD_DISTILL_PERIOD: Duration = Duration::from_secs(60);
/// How often memories (Issue #41), open tasks and unexpired vault captures (Issue #100) without a
/// local embedding are embedded, and how many batches of `core_api::EMBED_BACKFILL_BATCH` (each
/// kind) one run may embed.
const EMBED_BACKFILL_PERIOD: Duration = Duration::from_secs(5 * 60);
const EMBED_BACKFILL_MAX_BATCHES: usize = 8;
/// How often the idle-time contradiction judge may run (Issue #80): its own 5-minute budget.
const CONTRADICTION_JUDGE_PERIOD: Duration = Duration::from_secs(5 * 60);
/// Issue #101 (`ADR-062`): longest the scheduler loop sleeps before it looks again. It sleeps
/// less when a job is due sooner, and wakes at once when a job is saved, so a 20-minute timer
/// fires within about a second of its time without polling.
const SCHEDULER_MAX_SLEEP: Duration = Duration::from_secs(30);
/// Shortest sleep, so a job whose run keeps failing to advance cannot spin the loop.
const SCHEDULER_MIN_SLEEP: Duration = Duration::from_millis(500);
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

pub struct PullPollers {
    pub caldav: Vec<ScheduledPull<CaldavConfig>>,
    pub simplefin: Vec<ScheduledPull<SimplefinConfig>>,
    pub jmap: Vec<ScheduledPull<JmapSessionConfig>>,
    pub imap: Vec<ScheduledPull<ImapConfig>>,
}

enum PullPoller {
    Caldav(CaldavPoller<SqliteStore>),
    Simplefin(SimplefinPoller<SqliteStore>),
    Jmap(JmapSessionPoller<SqliteStore>),
    Imap(ImapPoller<SqliteStore>),
}

impl PullPoller {
    async fn poll(&self) -> Result<IngestStats, ConnectorError> {
        match self {
            Self::Caldav(poller) => poller.poll().await,
            Self::Simplefin(poller) => poller.poll().await,
            Self::Jmap(poller) => poller.poll().await,
            Self::Imap(poller) => poller.poll().await,
        }
    }
}

impl Background {
    /// `mcp_servers` must already be registered with the host of `state`.
    pub fn spawn(
        state: &AppState,
        sink: Arc<IngestSink<SqliteStore>>,
        drop_folders: Vec<DropFolderConfig>,
        local_repos: Vec<ScheduledPull<LocalRepoConfig>>,
        pull_pollers: PullPollers,
        mcp_servers: Vec<McpServer>,
        periods: &Periods,
    ) -> anyhow::Result<Self> {
        let (stop, stopped) = watch::channel(false);
        let mut tasks = JoinSet::new();

        // Apart from each other, because a job can take minutes. Issue #101: the scheduler sleeps
        // until its next due job (at most `periods.tick`, capped at `SCHEDULER_MAX_SLEEP`) and
        // wakes when a job is saved.
        tasks.spawn(scheduler_loop(
            stopped.clone(),
            state.clone(),
            periods.tick.min(SCHEDULER_MAX_SLEEP),
        ));
        let heartbeat = state.clone();
        tasks.spawn(every(stopped.clone(), periods.tick, move || {
            check_rules(heartbeat.clone())
        }));
        let consolidator = state.clone();
        tasks.spawn(every(stopped.clone(), CONSOLIDATION_PERIOD, move || {
            consolidate(consolidator.clone())
        }));
        // Issue #55 (`ADR-033`): off the chat hot path, in its own task.
        let distiller = state.clone();
        tasks.spawn(every(stopped.clone(), THREAD_DISTILL_PERIOD, move || {
            distill_threads(distiller.clone())
        }));
        // Issue #41: memories from connectors and consolidation are embedded on the loopback
        // Ollama server, a bounded batch at a time; nothing happens without a local model. Issue
        // #100 (`ADR-061`): the same pass, under the same single-flight lock with independent
        // per-kind failure budgets, embeds open tasks and connector captures (mail, calendar, notes, ...).
        let embeddings = state.clone();
        tasks.spawn(every(stopped.clone(), EMBED_BACKFILL_PERIOD, move || {
            embed_memories(embeddings.clone())
        }));

        // Issue #80 (`ADR-050`): local model only, while idle, at most 20 pairs per run.
        if state.contradiction_judge().config().enabled {
            let judge = state.clone();
            tasks.spawn(every(stopped.clone(), CONTRADICTION_JUDGE_PERIOD, move || {
                judge_contradictions(judge.clone())
            }));
        }

        for folder in drop_folders.into_iter().filter(|f| f.source.enabled) {
            let watcher = Arc::new(DropFolderWatcher::new(folder, Arc::clone(&sink))?);
            let period = periods.drop_folder_scan;
            tasks.spawn(every(stopped.clone(), period, move || {
                scan(Arc::clone(&watcher))
            }));
        }

        // Issue #76: read-only local folders and git checkouts, each on its own period.
        for item in local_repos.into_iter().filter(|r| r.config.source.enabled) {
            let indexer = Arc::new(LocalRepoIndexer::new(item.config, Arc::clone(&sink))?);
            tasks.spawn(every(stopped.clone(), Duration::from_secs(item.poll_secs), move || {
                index_repo(Arc::clone(&indexer))
            }));
        }

        for item in pull_pollers.caldav.into_iter().filter(|c| c.config.source.enabled) {
            let slug = item.config.source.slug.clone();
            let poller = PullPoller::Caldav(CaldavPoller::new(item.config, Arc::clone(&sink))?);
            tasks.spawn(poll_loop(
                stopped.clone(),
                slug,
                Duration::from_secs(item.poll_secs),
                poller,
            ));
        }
        for item in pull_pollers
            .simplefin
            .into_iter()
            .filter(|c| c.config.source.enabled)
        {
            let slug = item.config.source.slug.clone();
            let poller =
                PullPoller::Simplefin(SimplefinPoller::new(item.config, Arc::clone(&sink))?);
            tasks.spawn(poll_loop(
                stopped.clone(),
                slug,
                Duration::from_secs(item.poll_secs),
                poller,
            ));
        }
        for item in pull_pollers.jmap.into_iter().filter(|c| c.config.source.enabled) {
            let slug = item.config.source.slug.clone();
            let poller = PullPoller::Jmap(JmapSessionPoller::new(item.config, Arc::clone(&sink))?);
            tasks.spawn(poll_loop(
                stopped.clone(),
                slug,
                Duration::from_secs(item.poll_secs),
                poller,
            ));
        }
        for item in pull_pollers.imap.into_iter().filter(|c| c.config.source.enabled) {
            let slug = item.config.source.slug.clone();
            let poller = PullPoller::Imap(ImapPoller::new(item.config, Arc::clone(&sink))?);
            tasks.spawn(poll_loop(
                stopped.clone(),
                slug,
                Duration::from_secs(item.poll_secs),
                poller,
            ));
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

/// How long to sleep from `now` until `next_due`: never past `max`, never under
/// [`SCHEDULER_MIN_SLEEP`], and `max` when nothing is scheduled.
fn scheduler_sleep(
    now: chrono::DateTime<chrono::Utc>,
    next_due: Option<chrono::DateTime<chrono::Utc>>,
    max: Duration,
) -> Duration {
    let Some(next_due) = next_due else {
        return max;
    };
    let until = (next_due - now).to_std().unwrap_or(Duration::ZERO);
    until.clamp(SCHEDULER_MIN_SLEEP, max.max(SCHEDULER_MIN_SLEEP))
}

/// Issue #101: runs due jobs, then sleeps until the next one is due (or `max`), or until a job is
/// saved, or until `stop` is set. Wall-clock time is re-read after every wake, so a sleep that a
/// suspended laptop overslept is caught up at once, and the engine's misfire policy keeps that to
/// at most one run per job.
async fn scheduler_loop(mut stop: watch::Receiver<bool>, state: AppState, max: Duration) {
    let wake = state.scheduler().wake_handle();
    loop {
        // Registered before the tick, so a job saved while it runs is not missed.
        let woken = wake.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        run_due_jobs(state.clone()).await;
        let next_due = match state.scheduler().next_due_at().await {
            Ok(next) => next,
            Err(_) => {
                warn!("the scheduler could not read its next due time");
                None
            }
        };
        let period = scheduler_sleep(chrono::Utc::now(), next_due, max);
        tokio::select! {
            _ = stop.wait_for(|stop| *stop) => return,
            () = sleep(period) => {}
            () = &mut woken => {}
        }
    }
}

async fn run_due_jobs(state: AppState) {
    match state.scheduler().tick_with_idle(state.is_idle()).await {
        Ok(report) => {
            for run in &report.runs_recorded {
                info!(
                    job = %run.job_id,
                    outcome = ?run.outcome,
                    delivery_outcome = ?run.delivery_outcome,
                    "scheduled job ran"
                );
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
            Ok(report) if report.captures_marked_consolidated == 0 => break,
            Ok(report) => debug!(count = report.captures_processed, "captures consolidated"),
            Err(_) => {
                warn!("captures could not be consolidated");
                break;
            }
        }
    }
    // New Stage-3 memories are embedded locally in the background (Issue #41).
    state.memory_embeddings().nudge();
}

async fn distill_threads(state: AppState) {
    match state.thread_distiller().distill_idle_threads_once().await {
        Ok(report) if !report.distilled.is_empty() => {
            debug!(count = report.distilled.len(), "chat threads distilled");
        }
        Ok(_) => {}
        Err(_) => warn!("chat threads could not be distilled"),
    }
}

async fn judge_contradictions(state: AppState) {
    let idle = state.clone();
    let is_idle = move || idle.is_idle();
    match state.contradiction_judge().judge_once(&is_idle).await {
        Ok(report) if !report.flagged.is_empty() => {
            info!(count = report.flagged.len(), "possible memory conflicts found");
        }
        Ok(_) => {}
        Err(_) => warn!("the contradiction judge could not run"),
    }
}

async fn embed_memories(state: AppState) {
    state.memory_embeddings().backfill(EMBED_BACKFILL_MAX_BATCHES).await;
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

async fn index_repo(indexer: Arc<LocalRepoIndexer<SqliteStore>>) {
    let source = &indexer.config().source.slug;
    match indexer.scan_once().await {
        Ok(stats) => {
            if stats.items_ingested > 0 {
                info!(%source, count = stats.items_ingested, "local folder files indexed");
            }
            if !stats.errors.is_empty() {
                // The texts contain file names.
                warn!(%source, count = stats.errors.len(), "local folder files could not be read");
            }
        }
        Err(_) => warn!(%source, "local folder could not be read"),
    }
}

async fn poll_loop(
    mut stop: watch::Receiver<bool>,
    slug: String,
    period: Duration,
    poller: PullPoller,
) {
    loop {
        let outcome = tokio::select! {
            res = poller.poll() => res,
            _ = stop.wait_for(|stop| *stop) => return,
        };
        match outcome {
            Ok(stats) => {
                if stats.items_ingested > 0 {
                    info!(
                        source = %slug,
                        ingested = stats.items_ingested,
                        error_count = stats.errors.len(),
                        "pull connector synced"
                    );
                } else if !stats.errors.is_empty() {
                    warn!(
                        source = %slug,
                        ingested = stats.items_ingested,
                        error_count = stats.errors.len(),
                        "pull connector synced with item errors"
                    );
                } else {
                    debug!(
                        source = %slug,
                        ingested = stats.items_ingested,
                        error_count = stats.errors.len(),
                        "pull connector synced"
                    );
                }
            }
            Err(err) => {
                // Never log error payloads that may contain remote content or credentials.
                warn!(source = %slug, reason = core_api::poll_error_kind(&err), "pull connector poll failed");
            }
        }
        if stopped_within(&mut stop, period).await {
            return;
        }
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

    /// Issue #101: the loop sleeps until the next due job, within its bounds.
    #[test]
    fn the_scheduler_sleeps_until_the_next_due_job_within_bounds() {
        let now = chrono::Utc::now();
        let max = Duration::from_secs(30);
        assert_eq!(scheduler_sleep(now, None, max), max);
        assert_eq!(
            scheduler_sleep(now, Some(now + chrono::Duration::seconds(7)), max),
            Duration::from_secs(7)
        );
        assert_eq!(
            scheduler_sleep(now, Some(now + chrono::Duration::hours(3)), max),
            max
        );
        // Overdue (a laptop that slept): look again almost at once, without spinning.
        assert_eq!(
            scheduler_sleep(now, Some(now - chrono::Duration::hours(3)), max),
            SCHEDULER_MIN_SLEEP
        );
    }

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
