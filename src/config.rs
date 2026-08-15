//! Static configuration: Discord application identity, asset keys, and timing constants.

use std::time::Duration;

/// Discord Application (Client) ID for this Rich Presence integration.
pub const CLIENT_ID: &str = "1537895001583915018";

/// Large image asset key uploaded in the Discord Developer Portal (Rich Presence Art Assets).
pub const LARGE_IMAGE_KEY: &str = "ida_logo";

/// Small image asset key uploaded in the Discord Developer Portal (Rich Presence Art Assets).
pub const SMALL_IMAGE_KEY: &str = "ida_icon";

/// Static tooltip text shown when hovering the small image.
pub const SMALL_IMAGE_TEXT: &str = "Reversing";

/// First Rich Presence button: links to IDA documentation.
pub const BUTTON_DOCS_LABEL: &str = "IDA Docs";
pub const BUTTON_DOCS_URL: &str = "https://hex-rays.com/products/ida/support/idadoc/";

/// Second Rich Presence button: links to this project's repository.
pub const BUTTON_GITHUB_LABEL: &str = "GitHub";
pub const BUTTON_GITHUB_URL: &str = "https://github.com/nyzor/ida-watcher";

/// How often the detector re-scans running processes and open files.
pub const POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Maximum time between Discord updates even if nothing changed (keep-alive refresh).
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// Reconnect backoff schedule (seconds): grows on each consecutive failure, capped at the last value.
pub const RECONNECT_BACKOFF_SECS: &[u64] = &[2, 5, 10, 30];

/// Process names (case-insensitive, `.exe` suffix ignored) recognized as an IDA instance.
pub const IDA_PROCESS_NAMES: &[&str] = &[
    "ida", "ida64", "idat", "idat64", "idaq", "idaq64", "idafree", "idafree64",
];

/// File extensions (without the dot) that indicate an open IDA database.
pub const DB_FILE_EXTENSIONS: &[&str] = &["i64", "id0", "idb"];
