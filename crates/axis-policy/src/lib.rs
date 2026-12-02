#![forbid(unsafe_code)]

pub mod diff;
pub mod effective_policy;
pub mod evaluator;
pub mod gate;
pub mod loader;
pub mod risk_signals;
pub mod types;
pub mod validator;

pub use axis_contract::ActivePolicyMetadata;
pub type ActivePolicy = axis_contract::ActivePolicy<loader::Policy>;
