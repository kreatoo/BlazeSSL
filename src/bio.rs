//! The `BIO` objects that carry the bytes of a connection.
//!
//! The application gives each `SSL` a read `BIO` and a write `BIO`, or a file descriptor. [`Bio`] reads and
//! writes through them. It also keeps the `errno` of a failed call, and whether a record is only partly read.
//!
//! This module declares the `BIO` types. `openssl_sys` does not declare the internal type of `BIO_METHOD`.
//! [`Bio`] releases the references it owns on drop.

use core::ffi::{c_char, c_int, c_long, c_void};
use core::{mem, ptr};
use std::io;

use crate::error;

// nb. cannot use any BIO types from openssl_sys: it doesn't
// have the internal type for BIO_METHOD, and once we provide
// it here their opaque type doesn't match ours.

/// Safe, owning wrapper around an OpenSSL BIO pair.
///
/// This owns references to both BIOs, even if they
/// are the same pointer.  That means `drop()` can
/// be straight-forward.
pub struct Bio {
    read: *mut BIO,
    write: *mut BIO,
    record_limit: RecordLimit,
    /// Something was written since the last flush.
    unflushed: bool,
    /// `errno` after the last failure, or zero.
    errno: c_int,
}

impl Bio {
    /// Use a pre-existing file descriptor.
    ///
    /// Does not (and cannot) validate the file descriptor.
    pub fn new_fd_no_close(fd: c_int) -> Self {
        let (read, write) = unsafe {
            let bio = BIO_new_fd(fd, 0);
            BIO_up_ref(bio);
            (bio, bio)
        };
        Self {
            read,
            write,
            record_limit: RecordLimit::default(),
            unflushed: false,
            errno: 0,
        }
    }

    /// Use a pair of raw BIO pointers.
    ///
    /// Absent pointers are silently replaced with a `BIO_s_null()`.
    /// `Some(ptr::null_mut())` is illegal.
    ///
    /// The caller donates their references, using the rules for `update()`.
    pub fn new_pair(rbio: Option<*mut BIO>, wbio: Option<*mut BIO>) -> Self {
        let null_2 = unsafe { BIO_new(BIO_s_null()) };
        unsafe { BIO_up_ref(null_2) };
        let mut ret = Self {
            read: null_2,
            write: null_2,
            record_limit: RecordLimit::default(),
            unflushed: false,
            errno: 0,
        };
        ret.update(rbio, wbio);
        ret
    }

    /// Another owner of the BIOs that some `Bio` has, from `borrow_read` and `borrow_write`.
    pub fn share(read: *mut BIO, write: *mut BIO) -> Self {
        for bio in [read, write] {
            if !bio.is_null() {
                unsafe { BIO_up_ref(bio) };
            }
        }
        Self {
            read,
            write,
            record_limit: RecordLimit::default(),
            unflushed: false,
            errno: 0,
        }
    }

    /// Go on where `earlier` was, as far as this has the same BIOs.
    pub fn continue_from(&mut self, earlier: &mut Self) {
        self.errno = earlier.errno;
        if ptr::eq(self.read, earlier.read) {
            self.record_limit = mem::take(&mut earlier.record_limit);
        }
        if ptr::eq(self.write, earlier.write) {
            self.unflushed = earlier.unflushed;
        }
    }

    /// Update this object with a pair of raw BIO pointers.
    ///
    pub fn update(&mut self, rbio: Option<*mut BIO>, wbio: Option<*mut BIO>) {
        match (rbio, wbio) {
            (Some(rbio), Some(wbio)) => {
                // See `SSL_set_bio` for the overcomplex ownership rules when both
                // `rbio` and `wbio` are `Some`:
                //
                // <https://www.openssl.org/docs/man3.2/man3/SSL_set_bio.html>
                //
                // If neither the rbio or wbio have changed from their
                // previous values then nothing is done.
                if ptr::eq(rbio, self.read) && ptr::eq(wbio, self.write) {
                    return;
                }

                // If the rbio and wbio parameters are different and both are
                // different to their previously set values then one reference
                // is consumed for the rbio and one reference is consumed for
                // the wbio.
                if !ptr::eq(rbio, wbio) && !ptr::eq(rbio, self.read) && !ptr::eq(wbio, self.write) {
                    self.set_read(rbio);
                    self.set_write(wbio);
                    return;
                }

                // If the rbio and wbio parameters are the same and the rbio
                // is not the same as the previously set value then one reference
                // is consumed for the rbio.
                if ptr::eq(rbio, wbio) && !ptr::eq(rbio, self.read) {
                    if !rbio.is_null() {
                        unsafe { BIO_up_ref(rbio) };
                    }
                    self.set_read(rbio);
                    self.set_write(wbio);
                    return;
                }

                // If the rbio and wbio parameters are the same and the rbio
                // is the same as the previously set value, then no additional
                // references are consumed.
                if ptr::eq(rbio, wbio) && ptr::eq(rbio, self.read) {
                    // (er, what about self.write though?)
                    return;
                }

                // If the rbio and wbio parameters are different and the rbio
                // is the same as the previously set value then one reference
                // is consumed for the wbio and no references are consumed for
                // the rbio.
                if !ptr::eq(rbio, wbio) && ptr::eq(rbio, self.read) {
                    self.set_write(wbio);
                    return;
                }

                // If the rbio and wbio parameters are different and the wbio
                // is the same as the previously set value and the old rbio and
                // wbio values were the same as each other then one reference
                // is consumed for the rbio and no references are consumed for
                // the wbio.
                if !ptr::eq(rbio, wbio)
                    && ptr::eq(wbio, self.write)
                    && ptr::eq(self.read, self.write)
                {
                    self.set_read(rbio);
                    return;
                }

                // If the rbio and wbio parameters are different and the wbio
                // is the same as the previously set value and the old rbio and
                // wbio values were different to each other, then one reference
                // is consumed for the rbio and one reference is consumed for the wbio.
                if !ptr::eq(rbio, wbio)
                    && ptr::eq(wbio, self.write)
                    && !ptr::eq(self.read, self.write)
                {
                    self.set_read(rbio);
                    self.set_write(wbio);
                }
            }
            (Some(rbio), None) => {
                self.set_read(rbio);
            }
            (None, Some(wbio)) => {
                self.set_write(wbio);
            }
            (None, None) => {}
        }
    }

    /// Sets `write` to `wbio`.
    ///
    /// Frees the old `write` if needed.
    /// Consumes the `wbio` reference unconditionally.
    ///
    /// `wbio` must be non-NULL.
    fn set_write(&mut self, wbio: *mut BIO) {
        if !ptr::eq(wbio, self.write) {
            unsafe { BIO_free_all(self.write) };
            self.write = wbio;
        } else {
            unsafe { BIO_free_all(wbio) };
        }
    }

    /// Sets `read` to `rbio`.
    ///
    /// Frees the old `read` if needed.
    /// Consumes the `rbio` reference unconditionally.
    ///
    /// `rbio` must be non-NULL.
    fn set_read(&mut self, rbio: *mut BIO) {
        if !ptr::eq(rbio, self.read) {
            unsafe { BIO_free_all(self.read) };
            self.read = rbio;
            // a different transport means a different record stream
            self.record_limit = RecordLimit::default();
        } else {
            unsafe { BIO_free_all(rbio) };
        }
    }

    /// What the `BIO` for reading waits for, if it should be tried again.
    pub fn read_retry(&self) -> Option<Retry> {
        Retry::of(self.read, [Retry::Read, Retry::Write])
    }

    /// The same for the `BIO` for writing.
    pub fn write_retry(&self) -> Option<Retry> {
        Retry::of(self.write, [Retry::Write, Retry::Read])
    }

    /// Flush the `BIO`, if anything was written since the last time.
    ///
    /// This is not `io::Write::flush`, because OpenSSL does not do it for application data.
    pub fn flush_written(&mut self) -> io::Result<()> {
        const BIO_CTRL_FLUSH: c_int = 11;
        if self.unflushed {
            clear_errno();
            if unsafe { BIO_ctrl(self.write, BIO_CTRL_FLUSH, 0, ptr::null_mut()) } <= 0 {
                // OpenSSL always tries this again
                self.errno = errno();
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.unflushed = false;
        }
        Ok(())
    }

    /// Whether a part of a record was read, but not the rest.
    pub fn inside_record(&self) -> bool {
        self.record_limit.header_used > 0 || self.record_limit.body_started
    }

    /// Whether a record was read to its end, and nothing of the next one.
    pub fn between_records(&self) -> bool {
        self.record_limit.header_used == 0 && self.record_limit.body_remaining == 0
    }

    /// Whether there is more to read of a record, and its header is one that TLS allows.
    pub fn inside_good_record(&self) -> bool {
        self.record_limit.inside_good_record()
    }

    /// Make the `BIO` for reading look as if it had nothing more, so that the application waits.
    pub fn pretend_read_blocked(&mut self) {
        const BIO_RETRY_FLAGS: c_int = 0x0f;
        const BIO_FLAGS_READ_AND_SHOULD_RETRY: c_int = 0x09;
        if !self.read.is_null() {
            unsafe {
                BIO_clear_flags(self.read, BIO_RETRY_FLAGS);
                BIO_set_flags(self.read, BIO_FLAGS_READ_AND_SHOULD_RETRY);
            }
        }
    }

    /// The reason code for a peer that does not speak TLS, going by the first bytes it sent.
    pub fn not_tls(&self) -> Option<c_int> {
        self.record_limit.first_header.and_then(not_tls)
    }

    /// Whether the last failure was because the peer closed the socket.
    pub fn peer_is_gone(&self) -> bool {
        let kind = io::Error::from_raw_os_error(self.errno).kind();
        matches!(
            kind,
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
        )
    }

    /// Start an operation, which has not failed yet.
    pub fn forget_errno(&mut self) {
        self.errno = 0;
    }

    /// Set `errno` for the application to what it was after the last failure.
    pub fn restore_errno(&self) {
        set_errno(self.errno);
    }

    /// Returns `read`.
    ///
    /// See `SSL_get_rbio` docs for semantics, and confirmation
    /// that this API is const-incorrect.
    pub fn borrow_read(&self) -> *mut BIO {
        self.read
    }

    /// Returns `write`.
    ///
    /// See `SSL_get_wbio` docs for semantics, and confirmation
    /// that this API is const-incorrect.
    pub fn borrow_write(&self) -> *mut BIO {
        self.write
    }
}

/// Tracks where we are in the TLS record currently being read.
///
/// OpenSSL never reads more from a `BIO` than the record it is currently
/// processing needs (read-ahead is off by default, and callers rely on
/// that).  Anything belonging to a later record stays in the underlying
/// socket, so the caller's poll loop still sees it as readable.
///
/// rustls, by contrast, hands `read_tls` a large buffer and takes
/// everything the transport will give it.  Doing that here breaks callers
/// like haproxy: if the client's `Finished` and its first application data
/// arrive in one segment we swallow both, the caller completes the
/// handshake, subscribes for a read event that can never arrive, and the
/// request sits undelivered in our buffer until the caller times out.
///
/// So: read a record header, then no more than that record's body.
#[derive(Default)]
struct RecordLimit {
    /// Bytes of the current record's body still to be read.
    body_remaining: usize,

    /// Whether some of that body was read. OpenSSL reports such data in `SSL_has_pending`, but not
    /// a header on its own.
    body_started: bool,

    /// The record header, while we have less than all of it.
    header: [u8; Self::HEADER_LEN],
    header_used: usize,

    /// The first record header of the connection.
    first_header: Option<[u8; Self::HEADER_LEN]>,
}

impl RecordLimit {
    /// How many bytes may be read from the transport right now.
    fn allowance(&self) -> usize {
        match self.body_remaining {
            0 => Self::HEADER_LEN - self.header_used,
            body => body,
        }
    }

    fn inside_good_record(&self) -> bool {
        const MAX_BODY: usize = 16384 + 2048;
        if self.header_used > 0 {
            return true;
        }
        let [typ, major, ..] = self.header;
        (1..=MAX_BODY).contains(&self.body_remaining) && matches!(typ, 20..=23) && major == 3
    }

    /// Account for `data`, which was just read from the transport.
    fn update(&mut self, data: &[u8]) {
        debug_assert!(data.len() <= self.allowance());
        if self.body_remaining > 0 {
            self.body_remaining -= data.len().min(self.body_remaining);
            self.body_started = self.body_remaining > 0;
            return;
        }

        let take = data.len().min(Self::HEADER_LEN - self.header_used);
        self.header[self.header_used..self.header_used + take].copy_from_slice(&data[..take]);
        self.header_used += take;

        if self.header_used == Self::HEADER_LEN {
            self.body_remaining = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
            self.header_used = 0;
            self.first_header.get_or_insert(self.header);
        }
    }

    const HEADER_LEN: usize = 5;
}

impl io::Read for Bio {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let allowance = buf.len().min(self.record_limit.allowance());
        let buf = &mut buf[..allowance];

        let mut read_bytes = 0;
        clear_errno();
        let rc = unsafe {
            BIO_read_ex(
                self.read,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                &mut read_bytes,
            )
        };
        self.errno = errno();

        match rc {
            1 => {
                let read_bytes = read_bytes.min(buf.len());
                self.record_limit.update(&buf[..read_bytes]);
                Ok(read_bytes)
            }
            _ if should_retry(self.read) => Err(io::ErrorKind::WouldBlock.into()),
            _ if eof(self.read) => Ok(0),
            _ => Err(io::Error::other("BIO_read_ex failed")),
        }
    }
}

impl io::Write for Bio {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut written_bytes = 0;
        clear_errno();
        let rc = unsafe {
            BIO_write_ex(
                self.write,
                buf.as_ptr() as *const c_void,
                buf.len(),
                &mut written_bytes,
            )
        };
        self.errno = errno();

        match rc {
            1 => {
                self.unflushed = true;
                Ok(written_bytes)
            }
            _ if should_retry(self.write) => Err(io::ErrorKind::WouldBlock.into()),
            _ => Err(io::Error::other("BIO_write_ex failed")),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        // nb. BIO_flush "in some cases it is used to signal EOF and
        // that no more data will be written." so is not a good match.
        Ok(())
    }
}

impl Drop for Bio {
    fn drop(&mut self) {
        unsafe {
            BIO_free_all(self.read);
            BIO_free_all(self.write);
        }
    }
}

// This is a public interface between libcrypto and libssl, but is
// defined in `internal/bio.h`.  Hmm.
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct bio_method_st {
    pub type_: c_int,
    pub name: *const c_char,
    pub bwrite: Option<
        unsafe extern "C" fn(
            arg1: *mut BIO,
            arg2: *const c_char,
            arg3: usize,
            arg4: *mut usize,
        ) -> c_int,
    >,
    pub bwrite_old:
        Option<unsafe extern "C" fn(arg1: *mut BIO, arg2: *const c_char, arg3: c_int) -> c_int>,
    pub bread: Option<
        unsafe extern "C" fn(
            arg1: *mut BIO,
            arg2: *mut c_char,
            arg3: usize,
            arg4: *mut usize,
        ) -> c_int,
    >,
    pub bread_old:
        Option<unsafe extern "C" fn(arg1: *mut BIO, arg2: *mut c_char, arg3: c_int) -> c_int>,
    pub bputs: Option<unsafe extern "C" fn(arg1: *mut BIO, arg2: *const c_char) -> c_int>,
    pub bgets:
        Option<unsafe extern "C" fn(arg1: *mut BIO, arg2: *mut c_char, arg3: c_int) -> c_int>,
    pub ctrl: Option<
        unsafe extern "C" fn(
            arg1: *mut BIO,
            arg2: c_int,
            arg3: c_long,
            arg4: *mut c_void,
        ) -> c_long,
    >,
    pub create: Option<unsafe extern "C" fn(arg1: *mut BIO) -> c_int>,
    pub destroy: Option<unsafe extern "C" fn(arg1: *mut BIO) -> c_int>,
    pub callback_ctrl:
        Option<unsafe extern "C" fn(arg1: *mut BIO, arg2: c_int, arg3: BIO_info_cb) -> c_long>,
    // These are new in 3.2, and not read before that.
    pub bsendmmsg: Option<unsafe extern "C" fn()>,
    pub brecvmmsg: Option<unsafe extern "C" fn()>,
}

unsafe impl Send for bio_method_st {}
unsafe impl Sync for bio_method_st {}

#[allow(non_camel_case_types)]
pub type BIO_info_cb =
    Option<unsafe extern "C" fn(arg1: *mut BIO, arg2: c_int, arg3: c_int) -> c_int>;

#[repr(C)]
pub struct OpaqueBio {
    _private: [u8; 0],
}

#[allow(non_camel_case_types)]
#[allow(clippy::upper_case_acronyms)]
pub type BIO = OpaqueBio;
#[allow(non_camel_case_types)]
#[allow(clippy::upper_case_acronyms)]
pub type BIO_METHOD = bio_method_st;

/// `BIO_TYPE_SOCKET`
const TYPE_SOCKET: c_int = 5 | 0x0400 | 0x0100;

/// The file descriptor of a `BIO`, or of one that it filters, or else -1.
pub fn descriptor(bio: *mut BIO) -> c_int {
    const TYPE_DESCRIPTOR: c_int = 0x0100;
    if bio.is_null() {
        return -1;
    }
    match unsafe { BIO_find_type(bio, TYPE_DESCRIPTOR) } {
        found if found.is_null() => -1,
        found => get_fd(found),
    }
}

fn get_fd(bio: *mut BIO) -> c_int {
    const BIO_C_GET_FD: c_int = 105;
    let mut fd: c_int = -1;
    unsafe { BIO_ctrl(bio, BIO_C_GET_FD, 0, ptr::addr_of_mut!(fd).cast()) };
    fd
}

/// A `BIO` for this file descriptor, which the caller owns. This is `other` if that has it already.
pub fn for_descriptor(fd: c_int, other: *mut BIO) -> *mut BIO {
    const BIO_C_SET_FD: c_int = 104;
    unsafe {
        if !other.is_null() && BIO_method_type(other) == TYPE_SOCKET && get_fd(other) == fd {
            BIO_up_ref(other);
            return other;
        }
        let bio = BIO_new(BIO_s_socket());
        if !bio.is_null() {
            let mut fd = fd;
            BIO_ctrl(bio, BIO_C_SET_FD, 0, ptr::addr_of_mut!(fd).cast());
        }
        bio
    }
}

/// What a `BIO` needs before it should be tried again.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Retry {
    Read,
    Write,
    Connect,
    Accept,
    Other,
}

impl Retry {
    /// `order` says which of reading and writing to look for first.
    fn of(bio: *mut BIO, order: [Self; 2]) -> Option<Self> {
        const BIO_FLAGS_READ: c_int = 0x01;
        const BIO_FLAGS_WRITE: c_int = 0x02;
        const BIO_FLAGS_IO_SPECIAL: c_int = 0x04;
        const BIO_RR_CONNECT: c_int = 2;
        const BIO_RR_ACCEPT: c_int = 3;

        if bio.is_null() {
            return None;
        }
        let has = |flag| unsafe { BIO_test_flags(bio, flag) != 0 };
        for direction in order {
            let flag = match direction {
                Self::Read => BIO_FLAGS_READ,
                _ => BIO_FLAGS_WRITE,
            };
            if has(flag) {
                return Some(direction);
            }
        }
        if !has(BIO_FLAGS_IO_SPECIAL) {
            return None;
        }
        Some(match unsafe { BIO_get_retry_reason(bio) } {
            BIO_RR_CONNECT => Self::Connect,
            BIO_RR_ACCEPT => Self::Accept,
            _ => Self::Other,
        })
    }
}

fn should_retry(b: *const BIO) -> bool {
    const BIO_FLAGS_SHOULD_RETRY: c_int = 0x08;
    !b.is_null() && unsafe { BIO_test_flags(b, BIO_FLAGS_SHOULD_RETRY) != 0 }
}

fn eof(b: *mut BIO) -> bool {
    const BIO_CTRL_EOF: c_int = 2;
    !b.is_null() && unsafe { BIO_ctrl(b, BIO_CTRL_EOF, 0, ptr::null_mut()) != 0 }
}

fn not_tls(header: [u8; RecordLimit::HEADER_LEN]) -> Option<c_int> {
    match &header {
        [b'G', b'E', b'T', b' ', _]
        | [b'P', b'O', b'S', b'T', b' ']
        | [b'H', b'E', b'A', b'D', b' ']
        | [b'P', b'U', b'T', b' ', _] => Some(error::HTTP_REQUEST),
        b"CONNE" => Some(error::HTTPS_PROXY_REQUEST),
        [_, 3, ..] => None,
        _ => Some(error::WRONG_VERSION_NUMBER),
    }
}

/// `BIO`s report the cause of a failure in `errno`, and programs read it after `SSL_get_error`.
fn errno() -> c_int {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn set_errno(value: c_int) {
    // SAFETY: this is always a valid pointer, to a variable of this thread.
    unsafe { *__errno_location() = value };
}

pub fn clear_errno() {
    set_errno(0);
}

extern "C" {
    fn BIO_new(meth: *const BIO_METHOD) -> *mut BIO;
    fn BIO_free_all(b: *mut BIO);
    fn BIO_new_fd(fd: c_int, close_flag: c_int) -> *mut BIO;
    fn BIO_read_ex(b: *mut BIO, data: *mut c_void, dlen: usize, readbytes: *mut usize) -> c_int;
    fn BIO_write_ex(b: *mut BIO, data: *const c_void, dlen: usize, written: *mut usize) -> c_int;
    fn BIO_up_ref(b: *mut BIO) -> c_int;
    fn BIO_test_flags(b: *const BIO, flags: c_int) -> c_int;
    fn BIO_ctrl(b: *mut BIO, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long;
    fn BIO_get_retry_reason(b: *mut BIO) -> c_int;
    fn BIO_set_flags(b: *mut BIO, flags: c_int);
    fn BIO_clear_flags(b: *mut BIO, flags: c_int);
    fn __errno_location() -> *mut c_int;
    fn BIO_s_null() -> *const BIO_METHOD;
    fn BIO_s_socket() -> *const BIO_METHOD;
    fn BIO_find_type(b: *mut BIO, typ: c_int) -> *mut BIO;
    fn BIO_method_type(b: *const BIO) -> c_int;
}

#[cfg(test)]
mod tests {
    use super::{not_tls, RecordLimit};
    use crate::error;

    #[test]
    fn recognises_what_is_not_tls() {
        assert_eq!(not_tls(*b"\x16\x03\x01\x02\x00"), None);
        assert_eq!(not_tls(*b"GET /"), Some(error::HTTP_REQUEST));
        assert_eq!(not_tls(*b"POST "), Some(error::HTTP_REQUEST));
        assert_eq!(not_tls(*b"CONNE"), Some(error::HTTPS_PROXY_REQUEST));
        assert_eq!(not_tls(*b"SSH-2"), Some(error::WRONG_VERSION_NUMBER));
    }

    #[test]
    fn stops_at_record_boundary() {
        let mut limit = RecordLimit::default();
        // header first, then the body: two reads, and never more.
        assert_eq!(drive(&mut limit, &record(64), usize::MAX), 2);
        assert_eq!(limit.allowance(), RecordLimit::HEADER_LEN);
    }

    #[test]
    fn waits_for_the_rest_of_good_records_only() {
        let after = |data: &[u8]| {
            let mut limit = RecordLimit::default();
            limit.update(data);
            limit.inside_good_record()
        };
        assert!(after(b"\x17\x03"));
        assert!(after(b"\x17\x03\x03\x48\x00"));
        // too long, empty, and two that are not TLS
        assert!(!after(b"\x17\x03\x03\x48\x01"));
        assert!(!after(b"\x17\x03\x03\x00\x00"));
        assert!(!after(b"\x18\x03\x03\x00\x01"));
        assert!(!after(b"\x17\x02\x03\x00\x01"));

        let mut limit = RecordLimit::default();
        limit.update(&record(64)[..5]);
        assert!(limit.inside_good_record());
        limit.update(&record(64)[5..]);
        assert!(!limit.inside_good_record());
    }

    #[test]
    fn a_header_alone_is_not_inside_the_body() {
        let mut limit = RecordLimit::default();
        let record = record(64);
        limit.update(&record[..5]);
        assert!(!limit.body_started);
        limit.update(&record[5..6]);
        assert!(limit.body_started);
        limit.update(&record[6..]);
        assert!(!limit.body_started);
    }

    #[test]
    fn handles_split_header() {
        let mut limit = RecordLimit::default();
        assert_eq!(drive(&mut limit, &record(64), 1), 5 + 64);
        assert_eq!(limit.allowance(), RecordLimit::HEADER_LEN);
    }

    #[test]
    fn handles_consecutive_records() {
        let mut limit = RecordLimit::default();
        for len in [0, 1, 5, 4096, 16384] {
            drive(&mut limit, &record(len), usize::MAX);
            assert_eq!(limit.allowance(), RecordLimit::HEADER_LEN);
        }
    }

    fn drive(limit: &mut RecordLimit, record: &[u8], chunk: usize) -> usize {
        let mut offset = 0;
        let mut reads = 0;
        while offset < record.len() {
            // the limiter must ask for exactly the rest of the header,
            // then exactly the rest of the body
            let expected = match offset < RecordLimit::HEADER_LEN {
                true => RecordLimit::HEADER_LEN - offset,
                false => record.len() - offset,
            };
            assert_eq!(limit.allowance(), expected);

            let take = expected.min(chunk);
            limit.update(&record[offset..offset + take]);
            offset += take;
            reads += 1;
        }
        reads
    }

    fn record(body_len: u16) -> Vec<u8> {
        let mut r = vec![0x17, 0x03, 0x03];
        r.extend_from_slice(&body_len.to_be_bytes());
        r.extend(std::iter::repeat_n(0xab, body_len as usize));
        r
    }
}
