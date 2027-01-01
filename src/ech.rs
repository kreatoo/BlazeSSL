//! Encrypted Client Hello (ECH), for clients. `store` is the data of an `OSSL_ECHSTORE`, and `client`
//! is the connection side. The server side is not in this library: see `docs/manual/compatibility.md`.

pub mod client;
#[cfg(test)]
mod reject_test;
pub mod store;
