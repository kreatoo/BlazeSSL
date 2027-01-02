//! The `BIO` objects that carry the bytes of a connection.
//!
//! The application gives each `SSL` a read `BIO` and a write `BIO`, or a file descriptor. [`Bio`] reads and
//! writes through them. It also keeps the `errno` of a failed call, and whether a record is only partly read.
//!
//! This module declares the `BIO` types. `openssl_sys` does not declare the internal type of `BIO_METHOD`.
//! [`Bio`] releases the references it owns on drop.

use core::ffi::{c_int, c_ulong, c_void};
use core::{mem, ptr};
use std::io;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;

use crate::error;
use crate::libcrypto::sys::{
    BIO_clear_flags, BIO_ctrl, BIO_find_type, BIO_free, BIO_free_all, BIO_get_callback_ex,
    BIO_get_retry_reason, BIO_method_type, BIO_new, BIO_read, BIO_s_null, BIO_s_socket,
    BIO_set_flags, BIO_test_flags, BIO_up_ref, BIO_write_ex, BIO,
};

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
    /// The blocking sockets of `read` and `write`, while the connection is shared with other threads.
    sockets: Option<Sockets>,
    /// Whether [`Self::find_sockets`] found another kind of `BIO`. Then it does not look again.
    no_sockets: bool,
    /// Whether a read may wait for the peer inside the application's code, see [`may_wait`].
    may_wait: bool,
    /// A read from it gave a retry, so its reads do not wait.
    retried: bool,
    /// What a [`DetachedRead`] read while the connection was given back: a part of a record header. The
    /// connection takes it before it reads again.
    pending: Pending,
}

/// Blocking sockets that are read and written without waiting, see [`Bio::find_sockets`].
#[derive(Clone, Copy)]
struct Sockets {
    read: c_int,
    write: c_int,
    /// Nothing can be read, or written, without waiting.
    must_wait: bool,
}

impl Bio {
    /// Use a pre-existing file descriptor, with a socket `BIO`, as `SSL_set_fd` does in OpenSSL.
    ///
    /// Does not (and cannot) validate the file descriptor.
    pub fn new_fd_no_close(fd: c_int) -> Self {
        // SAFETY: without another `BIO`, this makes a new one, which is ours.
        let bio = unsafe { for_descriptor(fd, ptr::null_mut()) };
        let (read, write) = (bio, bio);
        if !bio.is_null() {
            // SAFETY: the `BIO` is valid, and `drop` frees it twice.
            unsafe { BIO_up_ref(bio) };
        }
        Self {
            read,
            write,
            record_limit: RecordLimit::default(),
            unflushed: false,
            errno: 0,
            sockets: None,
            no_sockets: false,
            may_wait: false,
            retried: false,
            pending: Pending::default(),
        }
    }

    /// Use a pair of raw BIO pointers.
    ///
    /// Absent pointers are silently replaced with a `BIO_s_null()`.
    /// `Some(ptr::null_mut())` leaves that side without a BIO, as `SSL_set_bio` does.
    ///
    /// The caller donates their references, using the rules for `update()`.
    ///
    /// # Safety
    /// Each `Some` pointer is null or a valid BIO. The caller donates a reference to
    /// it, as `update()` says.
    pub unsafe fn new_pair(rbio: Option<*mut BIO>, wbio: Option<*mut BIO>) -> Self {
        let null_2 = unsafe { BIO_new(BIO_s_null()) };
        unsafe { BIO_up_ref(null_2) };
        let mut ret = Self {
            read: null_2,
            write: null_2,
            record_limit: RecordLimit::default(),
            unflushed: false,
            errno: 0,
            sockets: None,
            no_sockets: false,
            may_wait: false,
            retried: false,
            pending: Pending::default(),
        };
        // SAFETY: the pointers are as the caller of `new_pair` promises.
        unsafe { ret.update(rbio, wbio) };
        ret
    }

    /// Another owner of the BIOs that some `Bio` has, from `borrow_read` and `borrow_write`.
    ///
    /// # Safety
    /// `read` and `write` are each null or a valid BIO. Each one that is not null gets one more
    /// reference, which this `Bio` frees on drop.
    pub unsafe fn share(read: *mut BIO, write: *mut BIO) -> Self {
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
            sockets: None,
            no_sockets: false,
            may_wait: may_wait(read),
            retried: false,
            pending: Pending::default(),
        }
    }

    /// Go on where `earlier` was, as far as this has the same BIOs.
    pub fn continue_from(&mut self, earlier: &mut Self) {
        self.errno = earlier.errno;
        if ptr::eq(self.read, earlier.read) {
            self.retried = earlier.retried;
        }
        if ptr::eq(self.write, earlier.write) {
            self.unflushed = earlier.unflushed;
        }
        self.take_stream_from(earlier);
    }

    /// Goes on in the record where `earlier` stopped, and takes the bytes that it has not given on. They belong
    /// to the connection and not to the `BIO`, so another `BIO` continues the same records, as in OpenSSL.
    pub fn take_stream_from(&mut self, earlier: &mut Self) {
        self.record_limit = mem::take(&mut earlier.record_limit);
        if self.pending.is_empty() {
            self.pending = mem::take(&mut earlier.pending);
        }
    }

    /// Forgets the records of the connection, and the bytes that were read and not given on. `SSL_clear` does
    /// this, so that a new connection starts at a record. Before OpenSSL 3.2, that record does not count as a
    /// first one again.
    pub fn restart_stream(&mut self) {
        let seen = self.record_limit.first_header;
        self.record_limit = RecordLimit {
            first_header: seen.filter(|_| crate::libcrypto::version() < 0x3020_0000),
            ..RecordLimit::default()
        };
        self.pending = Pending::default();
    }

    /// Update this object with a pair of raw BIO pointers.
    ///
    /// # Safety
    /// Each `Some` pointer is null or a valid BIO. The references that the caller gives
    /// are taken as the rules in the body say.
    pub unsafe fn update(&mut self, rbio: Option<*mut BIO>, wbio: Option<*mut BIO>) {
        self.no_sockets = false;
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
    /// `wbio` is null or a valid BIO. Without a BIO, a write fails.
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
    /// `rbio` is null or a valid BIO. Without a BIO, a read fails.
    fn set_read(&mut self, rbio: *mut BIO) {
        if !ptr::eq(rbio, self.read) {
            unsafe { BIO_free_all(self.read) };
            self.read = rbio;
            self.may_wait = may_wait(rbio);
            self.retried = false;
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
        if !self.read.is_null() {
            unsafe {
                BIO_clear_flags(self.read, BIO_RETRY_FLAGS);
                BIO_set_flags(self.read, BIO_FLAGS_READ | BIO_FLAGS_SHOULD_RETRY);
            }
        }
    }

    /// From here to [`Self::forget_sockets`], reads and writes do not wait on a blocking socket. They
    /// fail instead, and then [`Self::socket_to_wait_for`] gives the socket, so that the caller can wait
    /// without holding the connection. This is for plain socket `BIO`s only, without a callback. For
    /// every other `BIO`, nothing changes.
    pub fn find_sockets(&mut self) {
        if self.no_sockets {
            return;
        }
        let plain = |bio: *mut BIO| {
            // SAFETY: the `BIO`s are ours, and are valid or null.
            unsafe {
                !bio.is_null()
                    && BIO_method_type(bio) == TYPE_SOCKET
                    && BIO_get_callback_ex(bio).is_none()
            }
        };
        self.sockets = None;
        if plain(self.read) && plain(self.write) {
            self.sockets = Some(Sockets {
                read: get_fd(self.read),
                write: get_fd(self.write),
                must_wait: false,
            });
        } else {
            self.no_sockets = true;
        }
    }

    /// Whether [`Self::find_sockets`] found sockets.
    pub fn has_sockets(&self) -> bool {
        self.sockets.is_some()
    }

    /// Whether the next read should run without the connection, see [`DetachedRead`]. That is so when it
    /// waits for the next record in the application's own `BIO`, and there is another thread that could use
    /// the connection meanwhile. It costs two more locks, so it is not done inside a record. It is also not
    /// done for a `BIO` that gives a retry when it has nothing, unless `shared`: another thread has used this
    /// connection too. This runs for each read.
    #[inline]
    pub fn should_detach(&self, shared: bool) -> bool {
        self.may_wait
            && (shared || !self.retried)
            && self.record_limit.body_remaining == 0
            && self.pending.is_empty()
            && !single_threaded()
    }

    /// The `BIO` for a read without the connection, with a reference of its own.
    pub fn detach_read(&self) -> DetachedRead {
        // SAFETY: `read` is a valid `BIO`, because `may_wait` is not set for a null one, and this `Bio` has a
        // reference to it. The reference that is taken here is the one that `DetachedRead` frees.
        unsafe { BIO_up_ref(self.read) };
        DetachedRead {
            read: self.read,
            len: self.record_limit.allowance(),
        }
    }

    /// Whether bytes were read, and the connection has not taken them yet.
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Keeps what a [`DetachedRead`] read. The record limit counts it when it is given on, see `read`.
    pub fn keep_fetched(&mut self, fetched: Pending) {
        self.pending = fetched;
    }

    /// Remembers whether a read failed because there was nothing to read yet.
    #[cold]
    pub fn saw_failure(&mut self, error: &io::Error) {
        self.retried |= error.kind() == io::ErrorKind::WouldBlock;
    }

    /// Sets `errno` to what the last read left, see [`DetachedRead::read`].
    pub fn set_read_errno(&mut self, errno: c_int) {
        self.errno = errno;
    }

    /// Ends what [`Self::find_sockets`] started.
    pub fn forget_sockets(&mut self) {
        // A write here would slow down the move of `self` that follows.
        if self.sockets.is_some() {
            self.sockets = None;
        }
    }

    /// The sockets for reading and writing, if the last read or write failed because it would wait.
    pub fn socket_to_wait_for(&self) -> Option<(c_int, c_int)> {
        self.sockets
            .filter(|sockets| sockets.must_wait)
            .map(|sockets| (sockets.read, sockets.write))
    }

    /// Account for `len` bytes that were written directly to the socket.
    pub fn wrote_directly(&mut self, len: usize) {
        self.unflushed |= len > 0;
    }

    /// A direct wait on the socket for reading failed with `errno`. This leaves the `BIO` as its own
    /// method does.
    pub fn read_wait_failed(&mut self, errno: c_int) -> io::Error {
        self.errno = errno;
        wait_failed(self.read, errno, BIO_FLAGS_READ)
    }

    /// The same for the socket for writing.
    pub fn write_wait_failed(&mut self, errno: c_int) -> io::Error {
        self.errno = errno;
        wait_failed(self.write, errno, BIO_FLAGS_WRITE)
    }

    /// What OpenSSL refuses in the record header that the last read completed, if anything. Call it
    /// after each read, before the record is processed.
    #[inline]
    pub fn refused_header(&mut self, phase: impl FnOnce() -> Phase) -> Option<Refusal> {
        let (header, first) = self.record_limit.take_completed()?;
        // Nearly every record is one of application data that is not too long, and it is never refused.
        if let [23, 3, 3, 0..=0x3f, _] = header {
            return None;
        }
        refuse_header(header, first, phase(), crate::libcrypto::version)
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

    /// The header that the last read completed, and whether it is the first of the connection.
    completed: Option<([u8; Self::HEADER_LEN], bool)>,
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
        // A header that an earlier read completed was checked by now, or its read failed: drop it.
        self.completed = None;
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
            let first = self.first_header.is_none();
            self.first_header.get_or_insert(self.header);
            self.completed = Some((self.header, first));
        }
    }

    fn take_completed(&mut self) -> Option<([u8; Self::HEADER_LEN], bool)> {
        self.completed.take()
    }

    const HEADER_LEN: usize = 5;
}

impl io::Read for Bio {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // Bytes that an earlier read took. They are counted when they are given on, as a read counts them.
        if !self.pending.is_empty() {
            let allowance = buf.len().min(self.record_limit.allowance());
            let len = self.pending.give(&mut buf[..allowance]);
            self.record_limit.update(&buf[..len]);
            return Ok(len);
        }
        let allowance = buf.len().min(self.record_limit.allowance());
        let buf = &mut buf[..allowance];

        if let Some(sockets) = &mut self.sockets {
            sockets.must_wait = false;
            // SAFETY: the buffer has room for its length.
            let got = unsafe {
                libc::recv(
                    sockets.read,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            match usize::try_from(got) {
                Ok(got @ 1..) => {
                    clear_retry(self.read);
                    self.record_limit.update(&buf[..got]);
                    return Ok(got);
                }
                Err(_) if would_block(errno()) && blocks(sockets.read) => {
                    sockets.must_wait = true;
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                // The `BIO` sees the same end, and reports it below.
                Ok(_) => {}
                // This works for anything that `read` takes, such as a pipe.
                Err(_) if errno() == libc::ENOTSOCK => self.forget_sockets(),
                // The error of a socket is reported once. So it is kept here, and not looked for again.
                Err(_) => {
                    let errno = errno();
                    return Err(self.read_wait_failed(errno));
                }
            }
        }

        // SAFETY: the connection has a reference to `read`, so it is valid.
        let fetched = unsafe { read_from(self.read, buf) };
        self.errno = fetched.errno;
        match &fetched.data {
            Ok(len) => self.record_limit.update(&buf[..*len]),
            Err(err) => self.saw_failure(err),
        }
        fetched.data
    }
}

impl io::Write for Bio {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(sockets) = &mut self.sockets {
            sockets.must_wait = false;
            // SAFETY: the buffer has its length.
            let sent = unsafe {
                libc::send(
                    sockets.write,
                    buf.as_ptr().cast(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            match usize::try_from(sent) {
                Ok(sent) => {
                    clear_retry(self.write);
                    self.unflushed = true;
                    return Ok(sent);
                }
                Err(_) if would_block(errno()) && blocks(sockets.write) => {
                    sockets.must_wait = true;
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                // This works for anything that `write` takes, such as a pipe.
                Err(_) if errno() == libc::ENOTSOCK => self.forget_sockets(),
                // The error of a socket is reported once. So it is kept here, and not looked for again.
                Err(_) => {
                    let errno = errno();
                    return Err(self.write_wait_failed(errno));
                }
            }
        }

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

/// A part of a record header that was read before the connection asked for it.
#[derive(Debug, Default)]
pub struct Pending {
    bytes: [u8; RecordLimit::HEADER_LEN],
    at: u8,
    end: u8,
}

impl Pending {
    pub fn is_empty(&self) -> bool {
        self.at == self.end
    }

    /// Copies as much as `out` takes, and forgets it.
    fn give(&mut self, out: &mut [u8]) -> usize {
        let waiting = &self.bytes[usize::from(self.at)..usize::from(self.end)];
        let len = waiting.len().min(out.len());
        out[..len].copy_from_slice(&waiting[..len]);
        // `len` is at most the length of a header.
        self.at += len as u8;
        len
    }
}

/// A read from the read `BIO`, which the connection does not hold, see [`Bio::detach_read`]. It owns a
/// reference to the `BIO`, so the `BIO` lives through the read, even if the `SSL` drops it meanwhile.
pub struct DetachedRead {
    read: *mut BIO,
    len: usize,
}

/// What a read gave: the number of bytes, or the failure, and `errno` after the read. Zero bytes mean the
/// end of the data.
struct Fetch {
    data: io::Result<usize>,
    errno: c_int,
}

impl DetachedRead {
    /// Reads the rest of a record header, or a part of it. Nothing at all means the end. It also gives `errno`.
    /// The callbacks of the application run in this call, so the caller must not hold the connection.
    pub fn read(self) -> (io::Result<Pending>, c_int) {
        let mut pending = Pending::default();
        let len = self.len.min(pending.bytes.len());
        // SAFETY: `read` is valid, because this owns a reference to it.
        let fetched = unsafe { read_from(self.read, &mut pending.bytes[..len]) };
        let data = fetched.data.map(|len| {
            // It is at most the length of a header.
            pending.end = len as u8;
            pending
        });
        (data, fetched.errno)
    }
}

/// Reads from `bio` into `buf`, and tells an end and a retry from a failure, as OpenSSL's record layer does.
///
/// # Safety
///
/// `bio` must be a valid `BIO`.
#[inline]
unsafe fn read_from(bio: *mut BIO, buf: &mut [u8]) -> Fetch {
    let len = c_int::try_from(buf.len()).unwrap_or(c_int::MAX);
    clear_errno();
    // SAFETY: `bio` is valid, as the caller promises, and `buf` has room for `len` bytes.
    let got = unsafe { BIO_read(bio, buf.as_mut_ptr().cast(), len) };
    let errno = errno();
    let data = match usize::try_from(got) {
        Ok(got @ 1..) => Ok(got.min(buf.len())),
        _ if should_retry(bio) => Err(io::ErrorKind::WouldBlock.into()),
        _ if eof(bio) => Ok(0),
        // The `BIO` gave nothing, and does not say that this is the end.
        Ok(_) => Err(io::ErrorKind::UnexpectedEof.into()),
        Err(_) => Err(io::Error::other("BIO_read failed")),
    };
    Fetch { data, errno }
}

impl Drop for DetachedRead {
    fn drop(&mut self) {
        // SAFETY: the reference was taken by `Bio::detach_read`, and this frees it once.
        unsafe { BIO_free(self.read) };
    }
}

/// Whether a read from this `BIO` may wait for the peer inside the application's code. Sockets are left out:
/// blocking ones wait in `wait_to_read`, and others do not wait. Memory and pair `BIO`s never wait.
fn may_wait(bio: *mut BIO) -> bool {
    const TYPE_MEM: c_int = 1 | 0x0400;
    const TYPE_NULL: c_int = 6 | 0x0400;
    const TYPE_PAIR: c_int = 19 | 0x0400;
    if bio.is_null() {
        return false;
    }
    // SAFETY: `bio` is not null, so it is a valid `BIO`, as the caller of this function has it.
    let kind = unsafe { BIO_method_type(bio) };
    !matches!(kind, TYPE_MEM | TYPE_NULL | TYPE_PAIR | TYPE_SOCKET)
}

/// Whether this process has only one thread for certain. The C library knows that since glibc 2.32. With any
/// other, this is false.
fn single_threaded() -> bool {
    static FLAG: OnceLock<Option<&'static AtomicU8>> = OnceLock::new();
    FLAG.get_or_init(|| {
        // SAFETY: the name is a C string. The result is null, or the address of a `char` of the C library,
        // which lives as long as the process. The C library writes it in `pthread_create` with a plain store of
        // one byte, and not with an atomic one. On every machine that it supports, such a store is not torn.
        unsafe {
            let flag = libc::dlsym(libc::RTLD_DEFAULT, c"__libc_single_threaded".as_ptr());
            flag.cast::<AtomicU8>().as_ref()
        }
    })
    .is_some_and(|flag| flag.load(Ordering::Relaxed) != 0)
}

const BIO_FLAGS_READ: c_int = 0x01;
const BIO_FLAGS_WRITE: c_int = 0x02;
const BIO_FLAGS_SHOULD_RETRY: c_int = 0x08;
/// `BIO_FLAGS_RWS | BIO_FLAGS_SHOULD_RETRY`
const BIO_RETRY_FLAGS: c_int = 0x0f;

fn clear_retry(bio: *mut BIO) {
    // SAFETY: the `BIO` is one of a `Bio`, and is not null.
    unsafe { BIO_clear_flags(bio, BIO_RETRY_FLAGS) };
}

fn would_block(errno: c_int) -> bool {
    errno == libc::EAGAIN || errno == libc::EWOULDBLOCK
}

/// Leaves `bio` as `sock_read` and `sock_write` in libcrypto do after `errno`.
fn wait_failed(bio: *mut BIO, errno: c_int, direction: c_int) -> io::Error {
    if bio.is_null() {
        return io::Error::other("no BIO");
    }
    clear_retry(bio);
    // `BIO_sock_non_fatal_error`
    let again = would_block(errno)
        || matches!(
            errno,
            libc::EINTR | libc::EINPROGRESS | libc::EALREADY | libc::ENOTCONN | libc::EPROTO
        );
    if !again {
        return io::Error::other("the socket failed");
    }
    // SAFETY: as in `clear_retry`.
    unsafe { BIO_set_flags(bio, direction | BIO_FLAGS_SHOULD_RETRY) };
    io::ErrorKind::WouldBlock.into()
}

/// Whether calls on this socket wait.
fn blocks(fd: c_int) -> bool {
    // SAFETY: no pointers. This cannot fail for a socket that was just used, so `errno` stays.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    flags >= 0 && flags & libc::O_NONBLOCK == 0
}

/// Waits until there is something to read from a blocking socket, and leaves it there. The end of the
/// data counts too. The error is an `errno`.
pub fn wait_to_read(fd: c_int) -> Result<(), c_int> {
    let mut byte = 0u8;
    // SAFETY: there is room for one byte.
    match unsafe { libc::recv(fd, ptr::addr_of_mut!(byte).cast(), 1, libc::MSG_PEEK) } {
        0.. => Ok(()),
        _ => Err(errno()),
    }
}

/// Writes at least a part of `data` to a blocking socket, and waits as long as that takes. The error is an
/// `errno`.
pub fn wait_to_write(fd: c_int, data: &[u8]) -> Result<usize, c_int> {
    // SAFETY: the pointer goes with its length.
    let sent = unsafe { libc::send(fd, data.as_ptr().cast(), data.len(), 0) };
    usize::try_from(sent).map_err(|_| errno())
}

/// `BIO_TYPE_SOCKET`
const TYPE_SOCKET: c_int = 5 | 0x0400 | 0x0100;

/// The file descriptor of a `BIO`, or of one that it filters, or else -1.
///
/// # Safety
/// `bio` is null, or a valid BIO that lives for the call.
pub unsafe fn descriptor(bio: *mut BIO) -> c_int {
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
///
/// # Safety
/// `other` is null, or a valid BIO that lives for the call. If it is returned, its reference count
/// goes up, and the caller owns the result.
pub unsafe fn for_descriptor(fd: c_int, other: *mut BIO) -> *mut BIO {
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

/// OpenSSL 4 has a function for this. It also knows the end of a `BIO` whose read callback gives 0.
#[cfg(ossl_abi = "4")]
fn eof(b: *mut BIO) -> bool {
    // SAFETY: `b` is null or a valid `BIO`, and null is checked first.
    !b.is_null() && unsafe { super::sys::BIO_eof(b) != 0 }
}

#[cfg(not(ossl_abi = "4"))]
fn eof(b: *mut BIO) -> bool {
    const BIO_CTRL_EOF: c_int = 2;
    !b.is_null() && unsafe { BIO_ctrl(b, BIO_CTRL_EOF, 0, ptr::null_mut()) != 0 }
}

/// OpenSSL 3.5 and later know more HTTP methods, and they refuse them as HTTP.
const OPENSSL_3_5: c_ulong = 0x3050_0000;

/// The largest body of a TLS 1.3 record, as OpenSSL 3.5 and 4.0 check it: `SSL3_RT_MAX_TLS13_ENCRYPTED_LENGTH`.
const MAX_TLS13_BODY: usize = 16384 + 256;

/// The largest body of a plaintext record: `SSL3_RT_MAX_PLAIN_LENGTH`.
const MAX_PLAIN_BODY: usize = 16384;

/// The largest body that OpenSSL 3.0 accepts for a record, without compression:
/// `SSL3_RT_MAX_ENCRYPTED_LENGTH`.
const MAX_ENCRYPTED_BODY_30: usize = 16384 + 256 + 64;

/// What OpenSSL refuses in a record header before it reads the body: the reason, and the alert that it
/// sends, if it sends one.
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal {
    pub reason: c_int,
    /// The alert description, as its code.
    pub alert: Option<u8>,
}

/// How far a connection is, for [`Bio::refused_header`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// The first message of the peer has not come.
    Hello,
    /// The handshake goes on, so records may be encrypted.
    Handshake,
    /// The handshake is over, with TLS 1.3.
    Tls13,
    /// The handshake is over, with TLS 1.2. rustls checks these records.
    Tls12,
}

/// Check a record header as OpenSSL does. `first` tells whether it is the first one from this `BIO`, which is
/// not always the first of the connection. `version` gives the libcrypto version, and it is asked only where the
/// answer matters. OpenSSL 3.0 checks the version of the header first after the handshake, and 3.5 and 4.0 check
/// the content type first.
///
/// Not covered: a body with a length between the limits of two releases.
fn refuse_header(
    header: [u8; RecordLimit::HEADER_LEN],
    first: bool,
    phase: Phase,
    version: impl FnOnce() -> c_ulong,
) -> Option<Refusal> {
    const APPLICATION_DATA: u8 = 23;
    const ALERT_UNEXPECTED_MESSAGE: u8 = 10;
    const ALERT_PROTOCOL_VERSION: u8 = 70;
    const ALERT_DECODE_ERROR: u8 = 50;
    const ALERT_RECORD_OVERFLOW: u8 = 22;

    let [typ, major, minor, len_high, len_low] = header;
    let len = usize::from(u16::from_be_bytes([len_high, len_low]));
    if phase != Phase::Tls13 {
        // Before the end of the handshake, the records of the first message are looked at. Another protocol is
        // refused without an alert. A record that is too long for the buffer gets one.
        if phase == Phase::Tls12 || (!first && phase != Phase::Hello) {
            return None;
        }
        if major == 3 {
            if phase != Phase::Hello {
                return None;
            }
            // OpenSSL 3.5 and later refuse a plaintext record over 16384 bytes as data, and 3.0 as a
            // packet that is too long for the buffer.
            let (limit, reason) = match version() >= OPENSSL_3_5 {
                true => (MAX_PLAIN_BODY, error::DATA_LENGTH_TOO_LONG),
                false => (MAX_ENCRYPTED_BODY_30, error::PACKET_LENGTH_TOO_LONG),
            };
            return (len > limit).then_some(Refusal {
                reason,
                alert: Some(ALERT_RECORD_OVERFLOW),
            });
        }
        // Later records get an alert, and no guess at what the peer speaks.
        if !first {
            return Some(Refusal {
                reason: error::WRONG_VERSION_NUMBER,
                alert: Some(ALERT_PROTOCOL_VERSION),
            });
        }
        return Some(Refusal {
            reason: not_tls_reason(&header, version() >= OPENSSL_3_5),
            alert: None,
        });
    }

    if typ == APPLICATION_DATA && major == 3 && minor == 3 && len <= MAX_TLS13_BODY {
        return None;
    }
    let modern = version() >= OPENSSL_3_5;
    if !modern && major != 3 {
        return Some(Refusal {
            reason: error::WRONG_VERSION_NUMBER,
            alert: Some(ALERT_PROTOCOL_VERSION),
        });
    }
    if typ != APPLICATION_DATA {
        return Some(Refusal {
            reason: error::BAD_RECORD_TYPE,
            alert: Some(ALERT_UNEXPECTED_MESSAGE),
        });
    }
    if major != 3 || minor != 3 {
        return Some(Refusal {
            reason: error::WRONG_VERSION_NUMBER,
            alert: Some(ALERT_DECODE_ERROR),
        });
    }
    let (limit, reason) = match modern {
        true => (MAX_TLS13_BODY, error::ENCRYPTED_LENGTH_TOO_LONG),
        false => (MAX_ENCRYPTED_BODY_30, error::PACKET_LENGTH_TOO_LONG),
    };
    (len > limit).then_some(Refusal {
        reason,
        alert: Some(ALERT_RECORD_OVERFLOW),
    })
}

/// The reason for a first record that is not TLS, from its first five bytes. OpenSSL 3.5 also knows
/// the other HTTP methods.
fn not_tls_reason(header: &[u8; RecordLimit::HEADER_LEN], modern: bool) -> c_int {
    match header {
        [b'G', b'E', b'T', b' ', _]
        | [b'P', b'O', b'S', b'T', b' ']
        | [b'H', b'E', b'A', b'D', b' ']
        | [b'P', b'U', b'T', b' ', _] => error::HTTP_REQUEST,
        [b'P', b'A', b'T', b'C', b'H']
        | [b'O', b'P', b'T', b'I', b'O']
        | [b'D', b'E', b'L', b'E', b'T']
        | [b'T', b'R', b'A', b'C', b'E']
            if modern =>
        {
            error::HTTP_REQUEST
        }
        b"CONNE" => error::HTTPS_PROXY_REQUEST,
        _ => error::WRONG_VERSION_NUMBER,
    }
}

/// `BIO`s report the cause of a failure in `errno`, and programs read it after `SSL_get_error`.
fn errno() -> c_int {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn set_errno(value: c_int) {
    // SAFETY: this is always a valid pointer, to a variable of this thread.
    unsafe { *libc::__errno_location() = value };
}

pub fn clear_errno() {
    set_errno(0);
}

#[cfg(test)]
mod tests {
    use super::{refuse_header, Phase, RecordLimit, Refusal};
    use crate::error;
    use core::ffi::c_ulong;

    fn v30() -> c_ulong {
        0x3000_0000
    }
    fn v35() -> c_ulong {
        0x3050_0000
    }
    fn v40() -> c_ulong {
        0x4000_0000
    }

    #[test]
    fn recognises_what_is_not_tls() {
        let refused = |reason| {
            Some(Refusal {
                reason,
                alert: None,
            })
        };
        assert_eq!(
            refuse_header(*b"\x16\x03\x01\x02\x00", true, Phase::Hello, v35),
            None
        );
        assert_eq!(
            refuse_header(*b"GET /", true, Phase::Hello, v30),
            refused(error::HTTP_REQUEST)
        );
        assert_eq!(
            refuse_header(*b"POST ", true, Phase::Hello, v30),
            refused(error::HTTP_REQUEST)
        );
        assert_eq!(
            refuse_header(*b"CONNE", true, Phase::Hello, v30),
            refused(error::HTTPS_PROXY_REQUEST)
        );
        assert_eq!(
            refuse_header(*b"SSH-2", true, Phase::Hello, v30),
            refused(error::WRONG_VERSION_NUMBER)
        );
        // OpenSSL 3.5 and 4.0 refuse more methods as HTTP, and 3.0 does not.
        assert_eq!(
            refuse_header(*b"OPTIO", true, Phase::Hello, v30),
            refused(error::WRONG_VERSION_NUMBER)
        );
        assert_eq!(
            refuse_header(*b"OPTIO", true, Phase::Hello, v35),
            refused(error::HTTP_REQUEST)
        );
        assert_eq!(
            refuse_header(*b"TRACE", true, Phase::Hello, v40),
            refused(error::HTTP_REQUEST)
        );
        // A later record gets an alert, in every release. In the handshake, rustls checks it.
        for version in [v30, v35, v40] {
            let refusal = refuse_header(*b"GET /", false, Phase::Hello, version).unwrap();
            assert_eq!(refusal.reason, error::WRONG_VERSION_NUMBER);
            assert_eq!(refusal.alert, Some(70));
        }
        assert_eq!(refuse_header(*b"GET /", false, Phase::Handshake, v30), None);
    }

    #[test]
    fn refuses_records_after_the_handshake_as_openssl_does() {
        let junk = [0xff; 5];
        assert_eq!(
            refuse_header(junk, false, Phase::Tls13, v35),
            Some(Refusal {
                reason: error::BAD_RECORD_TYPE,
                alert: Some(10)
            })
        );
        assert_eq!(
            refuse_header(junk, false, Phase::Tls13, v40),
            Some(Refusal {
                reason: error::BAD_RECORD_TYPE,
                alert: Some(10)
            })
        );
        assert_eq!(
            refuse_header(junk, false, Phase::Tls13, v30),
            Some(Refusal {
                reason: error::WRONG_VERSION_NUMBER,
                alert: Some(70)
            })
        );
        assert_eq!(
            refuse_header(*b"\x17\x03\x03\xff\xff", false, Phase::Tls13, v35),
            Some(Refusal {
                reason: error::ENCRYPTED_LENGTH_TOO_LONG,
                alert: Some(22)
            })
        );
        assert_eq!(
            refuse_header(*b"\x17\x03\x03\xff\xff", false, Phase::Tls13, v30),
            Some(Refusal {
                reason: error::PACKET_LENGTH_TOO_LONG,
                alert: Some(22)
            })
        );
        assert_eq!(
            refuse_header(*b"\x17\x03\x01\x00\x05", false, Phase::Tls13, v35),
            Some(Refusal {
                reason: error::WRONG_VERSION_NUMBER,
                alert: Some(50)
            })
        );
        assert_eq!(
            refuse_header(*b"\x17\x03\x03\x00\x05", false, Phase::Tls13, v35),
            None
        );
        // Before the handshake, a first record that is too long is refused with an alert.
        assert_eq!(
            refuse_header(*b"\x16\x03\x01\xff\xff", true, Phase::Hello, v35),
            Some(Refusal {
                reason: error::DATA_LENGTH_TOO_LONG,
                alert: Some(22)
            })
        );
        assert_eq!(
            refuse_header(*b"\x16\x03\x01\xff\xff", true, Phase::Hello, v30),
            Some(Refusal {
                reason: error::PACKET_LENGTH_TOO_LONG,
                alert: Some(22)
            })
        );
        assert_eq!(
            refuse_header(*b"\x16\x03\x01\x40\x00", true, Phase::Hello, v30),
            None
        );
        assert_eq!(
            refuse_header(*b"\x17\x03\x03\x40\x00", false, Phase::Tls13, v35),
            None
        );
    }

    #[test]
    fn a_new_bio_does_not_start_a_connection() {
        // A full record of TLS 1.2, which is longer than a message in the clear.
        let full = *b"\x17\x03\x03\x40\x18";
        for phase in [Phase::Tls12, Phase::Handshake, Phase::Tls13] {
            assert_eq!(refuse_header(full, true, phase, v35), None);
        }
    }

    #[test]
    fn a_completed_header_is_taken_once() {
        let mut limit = RecordLimit::default();
        limit.update(b"\x17\x03\x03\x00\x01");
        assert_eq!(limit.take_completed(), Some(([0x17, 3, 3, 0, 1], true)));
        assert_eq!(limit.take_completed(), None);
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
