//! What every query-log adapter shares: the rules (buckets, coverage, retention pacing,
//! filters) and the data the writer carries. Adapters only run the SQL around them.

pub mod buckets;
pub mod coverage;
pub(crate) mod entry;
pub mod filter;
pub(crate) mod intake;
pub(crate) mod minute_rollup;
pub mod retention;
pub mod stats;
