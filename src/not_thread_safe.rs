//! Cells for the objects applications hold pointers to.
//!
//! The application can call us with the same object while we are in the middle of something, because
//! we call its callbacks. So a borrow from these cells must never be held while application code
//! may run: when calling a callback, rustls, a `BIO`, or anything in libcrypto that calls back.

use core::cell::{Ref, RefCell, RefMut};
use core::fmt;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Holds an object that only one thread uses at a time, such as an `SSL`.
///
/// Borrowing it in conflict with another borrow panics. That is a bug in this library, and reaches
/// the application as an internal error.
pub struct NotThreadSafe<T> {
    cell: RefCell<T>,
}

impl<T> NotThreadSafe<T> {
    pub fn new(value: T) -> Self {
        Self {
            cell: RefCell::new(value),
        }
    }

    pub fn get(&self) -> Ref<'_, T> {
        self.cell.borrow()
    }

    pub fn get_mut(&self) -> RefMut<'_, T> {
        self.cell.borrow_mut()
    }
}

impl<T: fmt::Debug> fmt::Debug for NotThreadSafe<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> Result<(), fmt::Error> {
        self.cell.fmt(f)
    }
}

// SAFETY: OpenSSL does not allow these objects to be used by two threads at once, see
// <https://docs.openssl.org/master/man7/openssl-threads/>. They may move between threads.
unsafe impl<T> Send for NotThreadSafe<T> {}
unsafe impl<T> Sync for NotThreadSafe<T> {}

/// Holds an object that threads may share, which are `SSL_CTX` and `SSL_SESSION`.
///
/// A thread that already holds a borrow must not take another, even to read: it can deadlock.
pub struct Shared<T> {
    lock: RwLock<T>,
    /// Called just before the value is dropped.
    on_drop: Option<fn(&mut T)>,
}

impl<T> Shared<T> {
    pub fn new(value: T) -> Self {
        Self {
            lock: RwLock::new(value),
            on_drop: None,
        }
    }

    pub(crate) fn with_last(value: T, on_drop: fn(&mut T)) -> Self {
        let mut shared = Self::new(value);
        shared.on_drop = Some(on_drop);
        shared
    }

    pub fn get(&self) -> RwLockReadGuard<'_, T> {
        // A panic while writing is reported to the application, which may carry on.
        self.lock.read().unwrap_or_else(|err| err.into_inner())
    }

    pub fn get_mut(&self) -> RwLockWriteGuard<'_, T> {
        self.lock.write().unwrap_or_else(|err| err.into_inner())
    }
}

impl<T> Drop for Shared<T> {
    fn drop(&mut self) {
        if let Some(on_drop) = self.on_drop {
            on_drop(self.lock.get_mut().unwrap_or_else(|err| err.into_inner()));
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for Shared<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> Result<(), fmt::Error> {
        self.lock.fmt(f)
    }
}

// SAFETY: `T` is not `Send` or `Sync` only because it contains pointers. Those are either pointers
// to libcrypto objects, whose reference counts are atomic, or belong to the application, which
// gives them to us knowing that we use them on any thread that uses the object.
unsafe impl<T> Send for Shared<T> {}
unsafe impl<T> Sync for Shared<T> {}
