//! Pure offline in-memory mock provider for Keeper Manifest.
//!
//! Intentionally decoupled from `km-provider` and all Keeper SDK / networking crates
//! so `km-mcp` can run full offline planning, dry-run simulation, and tests with zero
//! credential, crypto, or network dependencies.

pub mod mock;
pub mod mock_families;

pub use mock::{MockProvider, plan_generic_mock_document};
pub use mock_families::MockFamilyStore;
