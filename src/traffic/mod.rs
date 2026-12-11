//! Traffic analysis: a session that the user starts explicitly. Unlike the
//! discovery capture, it sees every IP packet of the adapter, so it keeps
//! only the first bytes of each frame and, from them, counters.

pub mod alerts;
pub mod blacklist;
pub mod lookup;
pub mod packet;
pub mod pcapfile;
pub mod process;
pub mod services;
pub mod session;
pub mod stats;
