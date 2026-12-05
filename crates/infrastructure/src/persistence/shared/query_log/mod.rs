//! What every query-log adapter shares: the rules (buckets, coverage, the flush, the
//! rollup and retention loops, the page SQL and filters, the stats arithmetic) and the
//! data the writer carries. Adapters only run the SQL around them.

pub(crate) mod batch;
pub mod buckets;
pub mod coverage;
pub(crate) mod entry;
pub mod filter;
pub(crate) mod hour_rollup;
pub(crate) mod intake;
pub(crate) mod minute_rollup;
pub(crate) mod page;
pub mod retention;
pub mod stats;
