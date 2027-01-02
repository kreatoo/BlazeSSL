//! Cells for the objects applications hold pointers to.
//!
//! The application can call us with the same object while we are in the middle of something, because
//! we call its callbacks. So a borrow from these cells must never be held while application code
//! may run: when calling a callback, rustls, a `BIO`, or anything in libcrypto that calls back.

use core::cell::{Cell, UnsafeCell};
use core::fmt;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Holds an `SSL`.
///
/// Borrowing it in conflict with another borrow of the same thread panics. That is a bug in this library,
/// and reaches the application as an internal error.
///
/// OpenSSL does not allow two threads to use one `SSL` at once. But many programs read in one thread and
/// write in another, and that works there. So a borrow waits for the borrows of other threads. They are
/// short: no application code runs during one, and nothing waits for the peer.
pub struct NotThreadSafe<T> {
    /// The thread that has borrows or a [`Hold`], see [`this_thread`]. Zero for none.
    owner: AtomicUsize,
    /// What the owner has: [`SHARED`] for each shared borrow, [`EXCLUSIVE`] for an exclusive borrow, and
    /// [`HOLD`] for each [`Hold`]. It is one number because every read and write changes it many times, and
    /// two small ones next to each other make that slow. Only the owner uses this.
    uses: Cell<u32>,
    value: UnsafeCell<T>,
}

const SHARED: u32 = 1;
const HOLD: u32 = 1 << 16;
const EXCLUSIVE: u32 = 1 << 31;
/// The part for shared borrows.
const SHARED_MASK: u32 = HOLD - 1;

/// A number that no other running thread has. It is never zero.
pub fn this_thread() -> usize {
    thread_local! {
        static PLACE: u8 = const { 0 };
    }
    PLACE.with(|place| ptr::from_ref(place) as usize)
}

impl<T> NotThreadSafe<T> {
    pub fn new(value: T) -> Self {
        Self {
            owner: AtomicUsize::new(0),
            uses: Cell::new(0),
            value: UnsafeCell::new(value),
        }
    }

    /// Makes this thread the owner, and waits for another owner to finish.
    fn own(&self) {
        let me = this_thread();
        // Only this thread stores its own number, so a stale value cannot equal it.
        if self.owner.load(Ordering::Relaxed) == me {
            return;
        }
        let mut waits = 0;
        while self
            .owner
            .compare_exchange_weak(0, me, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            wait(&mut waits);
        }
    }

    /// Ends one use, and lets other threads in if it was the last one. Only the owner may call this.
    fn end(&self, one: u32) {
        let left = self.uses.get() - one;
        self.uses.set(left);
        if left == 0 {
            self.owner.store(0, Ordering::Release);
        }
    }

    pub fn get(&self) -> Ref<'_, T> {
        self.own();
        let uses = self.uses.get();
        // The code never has more than a few borrows at once, so the other limit is never reached.
        if uses & EXCLUSIVE != 0 || uses & SHARED_MASK == SHARED_MASK {
            panic!("the object is already borrowed");
        }
        self.uses.set(uses + SHARED);
        Ref {
            cell: self,
            _not_send: PhantomData,
        }
    }

    pub fn get_mut(&self) -> RefMut<'_, T> {
        self.own();
        let uses = self.uses.get();
        if uses & (EXCLUSIVE | SHARED_MASK) != 0 {
            panic!("the object is already borrowed");
        }
        self.uses.set(uses | EXCLUSIVE);
        RefMut {
            cell: self,
            _not_send: PhantomData,
        }
    }

    /// Keeps other threads out until the result is dropped. This is not a borrow, but it makes the borrows
    /// of this thread cheap. The rules are those of a borrow: no application code may run during it, and
    /// nothing may wait.
    pub fn hold(&self) -> Hold<'_, T> {
        self.own();
        self.uses.set(self.uses.get() + HOLD);
        Hold {
            cell: self,
            _not_send: PhantomData,
        }
    }
}

/// Lets another thread finish with the object.
#[cold]
fn wait(waits: &mut u32) {
    *waits = waits.saturating_add(1);
    match *waits {
        0..=50 => core::hint::spin_loop(),
        51..=1000 => std::thread::yield_now(),
        _ => std::thread::sleep(Duration::from_micros(50)),
    }
}

/// Keeps other threads away from a [`NotThreadSafe`], see [`NotThreadSafe::hold`].
pub struct Hold<'a, T> {
    cell: &'a NotThreadSafe<T>,
    /// It must be dropped by the owner.
    _not_send: PhantomData<*const ()>,
}

impl<T> Drop for Hold<'_, T> {
    fn drop(&mut self) {
        self.cell.end(HOLD);
    }
}

/// A shared borrow of a [`NotThreadSafe`].
pub struct Ref<'a, T> {
    cell: &'a NotThreadSafe<T>,
    /// It must be dropped by the owner.
    _not_send: PhantomData<*const ()>,
}

impl<T> Deref for Ref<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: while this exists, there is no exclusive borrow.
        unsafe { &*self.cell.value.get() }
    }
}

impl<T> Drop for Ref<'_, T> {
    fn drop(&mut self) {
        self.cell.end(SHARED);
    }
}

/// An exclusive borrow of a [`NotThreadSafe`].
pub struct RefMut<'a, T> {
    cell: &'a NotThreadSafe<T>,
    /// It must be dropped by the owner.
    _not_send: PhantomData<*const ()>,
}

impl<T> Deref for RefMut<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: while this exists, there is no other borrow.
        unsafe { &*self.cell.value.get() }
    }
}

impl<T> DerefMut for RefMut<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as above.
        unsafe { &mut *self.cell.value.get() }
    }
}

impl<T> Drop for RefMut<'_, T> {
    fn drop(&mut self) {
        self.cell.end(EXCLUSIVE);
    }
}

impl<T: fmt::Debug> fmt::Debug for NotThreadSafe<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> Result<(), fmt::Error> {
        self.get().fmt(f)
    }
}

// SAFETY: only the owner uses the counts and the value, and one thread at a time is the owner. `T` is not
// `Send` only because it contains pointers, see `Shared` below.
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

    pub fn get(&self) -> SharedRef<'_, T> {
        let held = Held::new(ptr::from_ref(&self.lock).cast());
        SharedRef {
            // A panic while writing is reported to the application, which may carry on.
            guard: self.lock.read().unwrap_or_else(|err| err.into_inner()),
            _held: held,
        }
    }

    pub fn get_mut(&self) -> SharedMut<'_, T> {
        let held = Held::new(ptr::from_ref(&self.lock).cast());
        SharedMut {
            guard: self.lock.write().unwrap_or_else(|err| err.into_inner()),
            _held: held,
        }
    }
}

/// A shared borrow of a [`Shared`].
pub struct SharedRef<'a, T> {
    guard: RwLockReadGuard<'a, T>,
    _held: Held,
}

impl<T> Deref for SharedRef<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.guard
    }
}

/// An exclusive borrow of a [`Shared`].
pub struct SharedMut<'a, T> {
    guard: RwLockWriteGuard<'a, T>,
    _held: Held,
}

impl<T> Deref for SharedMut<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> DerefMut for SharedMut<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

/// In debug builds, this knows which [`Shared`] objects the thread has borrowed. A second borrow of one
/// panics. In a release build it would work nearly always, and deadlock when another thread waits to write.
struct Held {
    #[cfg(debug_assertions)]
    lock: *const (),
}

#[cfg(debug_assertions)]
thread_local! {
    static HELD: core::cell::RefCell<Vec<*const ()>> = const { core::cell::RefCell::new(Vec::new()) };
}

#[cfg(debug_assertions)]
impl Held {
    fn new(lock: *const ()) -> Self {
        // While a thread ends, the list may be gone. Then nothing is checked.
        let again = HELD.try_with(|held| {
            let mut held = held.borrow_mut();
            let again = held.contains(&lock);
            held.push(lock);
            again
        });
        let this = Self { lock };
        assert!(
            again != Ok(true),
            "this thread has borrowed the object already, which can deadlock"
        );
        this
    }
}

#[cfg(debug_assertions)]
impl Drop for Held {
    fn drop(&mut self) {
        let _ = HELD.try_with(|held| {
            let mut held = held.borrow_mut();
            if let Some(at) = held.iter().rposition(|lock| *lock == self.lock) {
                held.remove(at);
            }
        });
    }
}

#[cfg(not(debug_assertions))]
impl Held {
    #[inline(always)]
    fn new(_: *const ()) -> Self {
        Self {}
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

#[cfg(test)]
mod tests {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::atomic::AtomicBool;

    use super::*;

    fn panics<R>(run: impl FnOnce() -> R) -> bool {
        catch_unwind(AssertUnwindSafe(|| {
            run();
        }))
        .is_err()
    }

    #[test]
    fn borrows_of_one_thread_conflict() {
        let cell = NotThreadSafe::new(1);
        {
            let (one, two) = (cell.get(), cell.get());
            assert_eq!(*one + *two, 2);
            assert!(panics(|| cell.get_mut()));
        }
        {
            let _hold = cell.hold();
            *cell.get_mut() += 1;
            let _borrow = cell.get_mut();
            assert!(panics(|| cell.get()));
            assert!(panics(|| cell.get_mut()));
        }
        // and nothing is left of them
        assert_eq!(*cell.get_mut(), 2);
        assert_eq!(cell.owner.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn threads_take_turns() {
        const TURNS: usize = if cfg!(miri) { 50 } else { 20_000 };
        let cell = NotThreadSafe::new((0, 0));
        std::thread::scope(|scope| {
            for thread in 0..4 {
                let cell = &cell;
                scope.spawn(move || {
                    for turn in 0..TURNS {
                        let hold = (turn % 3 == thread % 3).then(|| cell.hold());
                        cell.get_mut().0 += 1;
                        if hold.is_some() {
                            // nobody else came in between
                            let first = cell.get().0;
                            assert_eq!(cell.get().0, first);
                        }
                        drop(hold);
                        let mut both = cell.get_mut();
                        both.1 += 1;
                    }
                });
            }
        });
        assert_eq!(*cell.get(), (4 * TURNS, 4 * TURNS));
    }

    #[test]
    fn a_hold_keeps_other_threads_out() {
        let cell = NotThreadSafe::new(0);
        let entered = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let hold = cell.hold();
            scope.spawn(|| {
                *cell.get_mut() += 1;
                entered.store(true, Ordering::Release);
            });
            std::thread::sleep(Duration::from_millis(20));
            assert!(!entered.load(Ordering::Acquire));
            assert_eq!(*cell.get(), 0);
            drop(hold);
        });
        assert_eq!(*cell.get(), 1);
    }

    #[cfg(debug_assertions)]
    #[test]
    fn a_second_borrow_of_a_shared_object_is_found() {
        let (one, two) = (Shared::new(1), Shared::new(2));
        {
            // Different objects may be borrowed at once.
            let (a, b) = (one.get(), two.get());
            assert_eq!(*a + *b, 3);
            assert!(panics(|| one.get()));
            assert!(panics(|| one.get_mut()));
        }
        // Nothing is left of them.
        *one.get_mut() += 1;
        assert_eq!(*one.get(), 2);
    }
}
