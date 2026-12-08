//! The chat turns running now (Issue #21), the user's Stop (Issue #67) and a thread delete,
//! which end them.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex as StdMutex, PoisonError,
    },
    time::Duration as StdDuration,
};

use axum::response::sse::Event;
use tokio::sync::{mpsc, watch, Notify};
use uuid::Uuid;

use super::stream::error_event;

/// Runs `turn` until it ends, is stopped or its thread is deleted. A delete drops it at its next
/// await and ends the stream with `thread_deleted`. An explicit stop (Issue #67) lets the turn see
/// it, store what it has and end, for up to [`STOP_GRACE`]; then it is dropped like a delete, and
/// the stream ends with `cancelled`.
pub(super) async fn run_cancellable(
    guard: TurnGuard,
    events: mpsc::Sender<Event>,
    turn: impl std::future::Future<Output = ()>,
) {
    let mut stop = guard.cancelled.clone();
    // The answer's relay watches the same switch, to store what it has when stopped.
    let turn = TURN_STOP.scope(guard.cancelled.clone(), turn);
    tokio::pin!(turn);
    let first = tokio::select! {
        biased;
        stop = stop_requested(&mut stop, TurnStop::Cancelled) => stop,
        () = &mut turn => return,
    };
    if first == TurnStop::Cancelled {
        tokio::select! {
            biased;
            _ = stop_requested(&mut stop, TurnStop::Deleted) => {}
            ended = tokio::time::timeout(STOP_GRACE, &mut turn) => {
                if ended.is_err() {
                    let _ = events.send(error_event("cancelled", "Stopped.")).await;
                }
                return;
            }
        }
    }
    let _ = events
        .send(error_event("thread_deleted", "This chat was deleted."))
        .await;
}

tokio::task_local! {
    /// The stop switch of the cancellable turn this task runs (Issue #67).
    static TURN_STOP: watch::Receiver<TurnStop>;
}

/// Waits until the turn of this task, if it is a cancellable one, is explicitly stopped or its
/// thread deleted.
pub(super) async fn turn_stopped() {
    match TURN_STOP.try_with(Clone::clone) {
        Ok(mut stop) => {
            stop_requested(&mut stop, TurnStop::Cancelled).await;
        }
        Err(_) => std::future::pending().await,
    }
}

/// Waits until the turn is asked to stop at least as hard as `at_least`, and returns how. Never
/// ends if the registry dropped the switch, which it does not while the turn's guard lives.
async fn stop_requested(stop: &mut watch::Receiver<TurnStop>, at_least: TurnStop) -> TurnStop {
    // The `Ref` is not `Send`: it is read and dropped before any further await.
    let raised = stop.wait_for(|stop| *stop >= at_least).await.map(|stop| *stop);
    match raised {
        Ok(stop) => stop,
        Err(_) => std::future::pending().await,
    }
}

/// Issue #67: how long an answer whose client left without stopping it is still read and then
/// stored, for the client to find when it reconnects.
pub(super) const DRAIN_GRACE: StdDuration = StdDuration::from_secs(60);
/// Issue #67: how long an explicitly stopped turn has to store what it has before it is dropped.
const STOP_GRACE: StdDuration = StdDuration::from_secs(2);

/// How hard a running turn has been asked to stop. Only ever rises.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum TurnStop {
    #[default]
    Running,
    /// The user stopped it (Issue #67): what it has is stored, then it ends.
    Cancelled,
    /// Its thread is being deleted (Issue #21): it ends at its next await, storing nothing more.
    Deleted,
}

/// A running turn: its id in the registry and the switch that stops it.
type RunningTurn = (u64, watch::Sender<TurnStop>);

/// The chat turns running now, by thread, each with a switch that stops it.
#[derive(Default)]
pub struct ActiveTurns {
    running: StdMutex<HashMap<Uuid, Vec<RunningTurn>>>,
    next_id: AtomicU64,
    /// Woken whenever a turn ends.
    ended: Notify,
}

/// Keeps a turn registered while it runs; dropping it unregisters the turn.
pub struct TurnGuard {
    turns: Arc<ActiveTurns>,
    thread_id: Uuid,
    id: u64,
    pub(super) cancelled: watch::Receiver<TurnStop>,
}

impl ActiveTurns {
    /// Registers a turn of `thread_id` that is about to start.
    pub fn start(turns: &Arc<Self>, thread_id: Uuid) -> TurnGuard {
        let id = turns.next_id.fetch_add(1, Ordering::Relaxed);
        let (stop, cancelled) = watch::channel(TurnStop::Running);
        turns
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(thread_id)
            .or_default()
            .push((id, stop));
        TurnGuard {
            turns: Arc::clone(turns),
            thread_id,
            id,
            cancelled,
        }
    }

    /// Asks every running turn of `thread_id` to stop, keeping what it has answered (the user's
    /// Stop, Issue #67), and returns how many there were.
    pub fn cancel(&self, thread_id: Uuid) -> usize {
        self.stop(thread_id, TurnStop::Cancelled)
    }

    /// Raises the stop of every running turn of `thread_id` to `how`; returns how many there were.
    fn stop(&self, thread_id: Uuid, how: TurnStop) -> usize {
        let running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        running.get(&thread_id).map_or(0, |turns| {
            for (_, stop) in turns {
                stop.send_if_modified(|stop| {
                    let raised = how > *stop;
                    if raised {
                        *stop = how;
                    }
                    raised
                });
            }
            turns.len()
        })
    }

    /// Whether a turn of `thread_id` is still running.
    pub fn is_running(&self, thread_id: Uuid) -> bool {
        self.running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&thread_id)
    }

    /// Stops the running turns of `thread_id` for a delete, storing nothing more, and waits up to
    /// `wait` for them to end. Returns how many were asked to stop.
    pub async fn cancel_and_wait(&self, thread_id: Uuid, wait: StdDuration) -> usize {
        let cancelled = self.stop(thread_id, TurnStop::Deleted);
        if cancelled == 0 {
            return 0;
        }
        let _ = tokio::time::timeout(wait, async {
            loop {
                let ended = self.ended.notified();
                tokio::pin!(ended);
                ended.as_mut().enable();
                if !self.is_running(thread_id) {
                    return;
                }
                ended.await;
            }
        })
        .await;
        cancelled
    }
}

impl Drop for TurnGuard {
    fn drop(&mut self) {
        {
            let mut running = self
                .turns
                .running
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(turns) = running.get_mut(&self.thread_id) {
                turns.retain(|(id, _)| *id != self.id);
                if turns.is_empty() {
                    running.remove(&self.thread_id);
                }
            }
        }
        self.turns.ended.notify_waiters();
    }
}
