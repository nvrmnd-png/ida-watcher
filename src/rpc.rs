//! Discord Rich Presence client wrapper: connection lifecycle, throttled updates, and
//! auto-reconnect with backoff. All Discord IPC errors are absorbed here — callers only
//! ever see whether a session is currently reflected in Discord or not.

use crate::config;
use crate::detector::IdaSession;
use crate::logger::is_debug;
use discord_rich_presence::activity::{Activity, Assets, Button, Timestamps};
use discord_rich_presence::{DiscordIpc, DiscordIpcClient};
use std::time::{Duration, Instant};

#[derive(Clone, PartialEq, Eq, Debug)]
struct PushedState {
    binary_name: Option<String>,
    target: String,
}

/// Owns the Discord IPC connection and decides when to push presence updates.
pub struct RpcManager {
    client: DiscordIpcClient,
    connected: bool,
    backoff_idx: usize,
    next_attempt_at: Instant,
    last_state: Option<PushedState>,
    last_push_at: Instant,
}

impl RpcManager {
    pub fn new() -> Self {
        Self {
            client: DiscordIpcClient::new(config::CLIENT_ID),
            connected: false,
            backoff_idx: 0,
            next_attempt_at: Instant::now(),
            last_state: None,
            // Ensure the very first successful connection immediately pushes an update.
            last_push_at: Instant::now() - config::HEARTBEAT_INTERVAL,
        }
    }

    /// Ensures the IPC connection is established, respecting the reconnect backoff window.
    /// Returns `true` if connected after this call.
    fn ensure_connected(&mut self) -> bool {
        if self.connected {
            return true;
        }
        if Instant::now() < self.next_attempt_at {
            return false;
        }

        match self.client.connect() {
            Ok(()) => {
                if is_debug() {
                    println!("connected to discord");
                }
                self.connected = true;
                self.backoff_idx = 0;
                true
            }
            Err(err) => {
                let wait = backoff_duration(self.backoff_idx);
                self.backoff_idx =
                    (self.backoff_idx + 1).min(config::RECONNECT_BACKOFF_SECS.len() - 1);
                self.next_attempt_at = Instant::now() + wait;
                eprintln!("discord connect failed: {err}, retrying in {}s", wait.as_secs());
                false
            }
        }
    }

    /// Pushes an activity update for `session` if the state changed since the last push,
    /// or if the heartbeat interval has elapsed (whichever comes first).
    pub fn update(&mut self, session: &IdaSession) {
        if !self.ensure_connected() {
            return;
        }

        let state = PushedState {
            binary_name: session.binary_name.clone(),
            target: session.target.clone(),
        };

        let changed = self.last_state.as_ref() != Some(&state);
        let heartbeat_due = self.last_push_at.elapsed() >= config::HEARTBEAT_INTERVAL;

        if !changed && !heartbeat_due {
            return;
        }

        let state_text = format!("Reversing {}", session.target);

        match self.client.set_activity(build_activity(session, &state_text)) {
            Ok(()) => {
                if is_debug() {
                    println!("presence updated: {:?} {state_text}", session.binary_name);
                }
                self.last_state = Some(state);
                self.last_push_at = Instant::now();
            }
            Err(err) => {
                eprintln!("discord update failed: {err}");
                self.mark_disconnected();
            }
        }
    }

    /// Clears the current activity and drops the connection. Called once IDA is no longer running.
    pub fn clear(&mut self) {
        if self.connected {
            if let Err(err) = self.client.clear_activity()
                && is_debug()
            {
                println!("clear activity failed: {err}");
            }
            if let Err(err) = self.client.close()
                && is_debug()
            {
                println!("close connection failed: {err}");
            }
        }
        self.mark_disconnected();
        self.last_state = None;
    }

    fn mark_disconnected(&mut self) {
        self.connected = false;
        self.next_attempt_at = Instant::now();
        self.backoff_idx = 0;
    }
}

impl Default for RpcManager {
    fn default() -> Self {
        Self::new()
    }
}

fn backoff_duration(idx: usize) -> Duration {
    let secs = config::RECONNECT_BACKOFF_SECS
        .get(idx)
        .copied()
        .unwrap_or_else(|| *config::RECONNECT_BACKOFF_SECS.last().expect("non-empty backoff schedule"));
    Duration::from_secs(secs)
}

fn build_activity<'a>(session: &'a IdaSession, state: &'a str) -> Activity<'a> {
    let assets = Assets::new()
        .large_image(config::LARGE_IMAGE_KEY)
        .small_image(config::SMALL_IMAGE_KEY)
        .small_text(config::SMALL_IMAGE_TEXT);

    let timestamps = Timestamps::new().start(unix_seconds_to_millis(session.start_time));

    let buttons = vec![
        Button::new(config::BUTTON_DOCS_LABEL, config::BUTTON_DOCS_URL),
        Button::new(config::BUTTON_GITHUB_LABEL, config::BUTTON_GITHUB_URL),
    ];

    let details = session.binary_name.as_deref().unwrap_or("IDA");

    Activity::new()
        .details(details)
        .state(state)
        .assets(assets)
        .timestamps(timestamps)
        .buttons(buttons)
}

fn unix_seconds_to_millis(secs: u64) -> i64 {
    (secs as i64).saturating_mul(1000)
}
