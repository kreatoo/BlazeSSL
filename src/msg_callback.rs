//! Calls the application's message callback with the events of a connection.
//!
//! rustls keeps the events, as `MessageEvent` values, in the order that OpenSSL calls the callback.
//! `Io` hands them over when it is dropped, after the connection and the `BIO` are back in the `SSL`.
//! So the application is never called while the `SSL` is borrowed, and it may call the library on
//! the same `SSL`.

use core::ffi::{c_int, c_void};
use rustls::{CipherSuite, ContentType, MessageEvent};

use crate::ffi::clone_arc;

use crate::entry::{SSL_CTX_msg_cb_func, SSL};
use crate::not_thread_safe::NotThreadSafe;
use crate::Ssl;

/// Whether the reference is OpenSSL before 3.5, which the build decides. OpenSSL 3.0 does not report
/// a TLS 1.3 middlebox change_cipher_spec that it reads to the message callback, and it calls the
/// padding callback for each record while it is set. OpenSSL 3.5 and 4.0 do neither differently, so
/// the build says which one it follows.
#[cfg(blazessl_openssl_before_3_5)]
pub(crate) const OPENSSL_BEFORE_3_5: bool = true;

/// See the other definition.
#[cfg(not(blazessl_openssl_before_3_5))]
pub(crate) const OPENSSL_BEFORE_3_5: bool = false;

/// The application's record padding callback, with the `SSL` and argument that OpenSSL passes it.
///
/// rustls calls it while it makes a TLS 1.3 record, during an operation on that `SSL`. The `SSL` is
/// not borrowed then. The connection is busy, so the callback can ask for the version and the
/// cipher suite: the hook puts the suite into the `SSL` first. Peer certificates and other state
/// of the connection are not known then, so the getters for them return NULL, as in
/// `compatibility.md`. A call that needs the connection otherwise fails as it does in other
/// callbacks.
pub(crate) struct PaddingHook {
    ssl: *mut SSL,
    callback: unsafe extern "C" fn(*mut SSL, c_int, usize, *mut c_void) -> usize,
    arg: *mut c_void,
}

// safety: the hook is held by the connection of its own `SSL`, and it is called only by that
// connection, during an operation on the `SSL`, on the thread that runs the operation.
unsafe impl Send for PaddingHook {}

impl PaddingHook {
    pub(crate) fn new(
        ssl: *mut SSL,
        callback: unsafe extern "C" fn(*mut SSL, c_int, usize, *mut c_void) -> usize,
        arg: *mut c_void,
    ) -> Self {
        Self { ssl, callback, arg }
    }

    /// The padding for a record of `typ`, whose length is `len`. As in OpenSSL, `len` includes the
    /// content type byte.
    fn pad(&mut self, typ: ContentType, len: usize, suite: Option<CipherSuite>) -> usize {
        if let Some(ssl) = clone_arc(self.ssl.cast_const()) {
            ssl.get_mut().suite_snapshot = suite;
        }
        // safety: the callback is the application's, and it gets the arguments that OpenSSL gives.
        unsafe { (self.callback)(self.ssl, c_int::from(u8::from(typ)), len, self.arg) }
    }

    /// The hook as the padding callback of a connection.
    pub(crate) fn into_callback(
        mut self,
    ) -> Box<dyn FnMut(ContentType, usize, Option<CipherSuite>) -> usize + Send> {
        Box::new(move |typ, len, suite| self.pad(typ, len, suite))
    }
}

/// Call the message callback of `ssl` for the events that are queued, in order, one at a time.
///
/// Only one call drains the queue. A call made by the callback adds its events to the queue, and
/// the drain that is running then passes them after the events before them. Nothing is borrowed.
pub(crate) fn drain(ssl: &NotThreadSafe<Ssl>) {
    {
        let mut inner = ssl.get_mut();
        if inner.msg_draining {
            return;
        }
        inner.msg_draining = true;
    }
    let pointer = ssl.get().pointer;
    loop {
        // the queue is borrowed only to take the next event
        let next = ssl.get_mut().msg_events.pop_front();
        let Some(event) = next else {
            break;
        };
        deliver_one(pointer, event, || {
            let inner = ssl.get();
            (inner.msg_callback, inner.msg_callback_arg)
        });
    }
    ssl.get_mut().msg_draining = false;
}

/// Call the callback with one event. `current` gives the callback and its argument just before the
/// call, because OpenSSL reads `s->msg_callback` at each call. The event is skipped when there is
/// no callback then.
fn deliver_one(
    pointer: *mut SSL,
    event: MessageEvent,
    current: impl FnOnce() -> (SSL_CTX_msg_cb_func, *mut c_void),
) {
    let (callback, arg) = current();
    let Some(callback) = callback else {
        return;
    };
    let bytes = event.bytes;
    // safety: the callback is the application's, and it gets the arguments that OpenSSL gives.
    // The buffer lives until the call returns.
    unsafe {
        callback(
            c_int::from(event.write),
            c_int::from(event.version),
            c_int::from(event.content_type),
            bytes.as_ptr().cast(),
            bytes.len(),
            pointer,
            arg,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::RefCell;
    use core::ptr;

    /// What the test callback was called with: write_p, version, content type, bytes, length.
    type Call = (c_int, c_int, c_int, Vec<u8>, usize);

    thread_local! {
        static CALLS: RefCell<Vec<Call>> = const { RefCell::new(Vec::new()) };
        static PADDING: RefCell<Vec<(c_int, usize)>> = const { RefCell::new(Vec::new()) };
    }

    unsafe extern "C" fn record(
        write_p: c_int,
        version: c_int,
        content_type: c_int,
        buf: *const c_void,
        len: usize,
        _ssl: *mut SSL,
        _arg: *mut c_void,
    ) {
        // safety: deliver_one passes a buffer of `len` bytes that lives for the call
        let bytes = unsafe { core::slice::from_raw_parts(buf.cast::<u8>(), len) }.to_vec();
        CALLS.with(|calls| {
            calls
                .borrow_mut()
                .push((write_p, version, content_type, bytes, len));
        });
    }

    unsafe extern "C" fn pad(_ssl: *mut SSL, typ: c_int, len: usize, _arg: *mut c_void) -> usize {
        PADDING.with(|calls| calls.borrow_mut().push((typ, len)));
        len * 2
    }

    /// Deliver each event in order, as `drain` does, with the callback given by `current`.
    fn deliver_with(
        pointer: *mut SSL,
        events: Vec<MessageEvent>,
        mut current: impl FnMut() -> (SSL_CTX_msg_cb_func, *mut c_void),
    ) {
        for event in events {
            deliver_one(pointer, event, &mut current);
        }
    }

    fn callback() -> SSL_CTX_msg_cb_func {
        Some(record)
    }

    fn events() -> Vec<MessageEvent> {
        vec![
            MessageEvent {
                write: true,
                version: 0x0304,
                content_type: 22,
                bytes: vec![1, 0, 0, 0],
            },
            MessageEvent {
                write: false,
                version: 0x0303,
                content_type: 256,
                bytes: vec![23, 3, 3, 0, 5],
            },
        ]
    }

    fn take_calls() -> Vec<Call> {
        CALLS.with(|calls| std::mem::take(&mut *calls.borrow_mut()))
    }

    #[test]
    fn events_are_passed_in_order() {
        take_calls();
        deliver_with(ptr::null_mut(), events(), || (callback(), ptr::null_mut()));
        assert_eq!(
            take_calls(),
            vec![
                (1, 0x0304, 22, vec![1, 0, 0, 0], 4),
                (0, 0x0303, 256, vec![23, 3, 3, 0, 5], 5),
            ]
        );
    }

    #[test]
    fn an_event_without_a_callback_is_skipped() {
        take_calls();
        let mut calls = 0;
        deliver_with(ptr::null_mut(), events(), || {
            calls += 1;
            // no callback for the first event, and one for the second
            let current: SSL_CTX_msg_cb_func = if calls == 1 { None } else { callback() };
            (current, ptr::null_mut())
        });
        assert_eq!(take_calls().len(), 1);
    }

    #[test]
    fn nothing_is_passed_for_no_events() {
        take_calls();
        deliver_with(ptr::null_mut(), Vec::new(), || {
            (callback(), ptr::null_mut())
        });
        assert!(take_calls().is_empty());
    }

    #[test]
    fn the_padding_hook_passes_the_type_and_the_length() {
        PADDING.with(|calls| calls.borrow_mut().clear());
        let mut hook = PaddingHook::new(ptr::null_mut(), pad, ptr::null_mut()).into_callback();
        let padding = hook(ContentType::Handshake, 37, None);
        assert_eq!(padding, 74);
        assert_eq!(PADDING.with(|calls| calls.borrow().clone()), vec![(22, 37)]);
    }
}
