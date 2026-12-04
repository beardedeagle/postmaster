//! Independent cleanup watchdog for opt-in file materialization.

mod client;
mod daemon;
mod model;
mod platform;
mod store;
#[cfg(target_os = "linux")]
mod systemd;
mod wire;

pub(crate) use client::{Managed, request_cleanup, require_legacy};
pub(crate) use daemon::run;

use serde::{Deserialize, Serialize};

use model::Admission;

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Hello {
        digest: [u8; 32],
    },
    Begin {
        admission: Admission,
        digest: [u8; 32],
    },
    Ready {
        admission: Admission,
        generation: u64,
        monitor: u32,
    },
    Abort {
        admission: Admission,
        generation: u64,
    },
    Cleanup {
        digest: [u8; 32],
    },
}

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Reply {
    Hello { epoch: [u8; 16], revision: u64 },
    Grant { generation: u64 },
    Armed,
    Closed,
    Busy,
    Rejected { message: String },
}
