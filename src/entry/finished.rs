//! `SSL_get_finished` and `SSL_get_peer_finished`: the `verify_data` of the `Finished` messages that
//! were sent and received.
//!
//! OpenSSL keeps them in the handshake state, so they stay after the handshake until `SSL_clear`.
//! They are copied from the snapshot of the connection, which the application can read in its
//! callbacks, as for the randoms.

use super::*;
use crate::connection::{FinishedData, Randoms};

fn copy_finished(
    ssl: *const SSL,
    buf: *mut c_void,
    count: usize,
    pick: fn(&Randoms) -> FinishedData,
) -> usize {
    // OpenSSL gives 0 for a NULL `SSL`, without an error.
    let Some(ssl) = clone_arc(ssl) else {
        return 0;
    };
    let finished = pick(&ssl.get().randoms);
    let data = finished.as_slice();
    let count = count.min(data.len());
    // OpenSSL crashes for a NULL `buf` with a length, which we do not. We copy nothing then.
    if count > 0 && !buf.is_null() {
        let out = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), count) };
        out.copy_from_slice(&data[..count]);
    }
    data.len()
}

entry! {
    pub fn _SSL_get_finished(ssl: *const SSL, buf: *mut c_void, count: usize) -> usize {
        copy_finished(ssl, buf, count, |randoms| randoms.sent_finished)
    }
}

entry! {
    pub fn _SSL_get_peer_finished(ssl: *const SSL, buf: *mut c_void, count: usize) -> usize {
        copy_finished(ssl, buf, count, |randoms| randoms.received_finished)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finished_data_keeps_what_it_is_given() {
        let data = FinishedData::from_slice(&[1, 2, 3]);
        assert_eq!(data.as_slice(), &[1, 2, 3]);
        assert!(FinishedData::default().as_slice().is_empty());
        // A message's verify_data is at most 64 bytes, and nothing longer is kept.
        assert_eq!(FinishedData::from_slice(&[7; 64]).as_slice().len(), 64);
        assert!(FinishedData::from_slice(&[7; 65]).as_slice().is_empty());
    }
}
