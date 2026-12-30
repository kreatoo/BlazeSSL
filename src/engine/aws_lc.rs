//! AWS-LC, through `aws-lc-rs`.

pub use rustls::crypto::aws_lc_rs::{
    default_provider as provider, ALL_CIPHER_SUITES as CIPHER_SUITES, ALL_KX_GROUPS as GROUPS,
};
