//! `STACK_OF(T)`: a list of pointers.
//!
//! These functions take the stacks of the application and of libcrypto as pointers, of any element type.
//! [`super::x509`] has types that own a stack.

use core::ffi::{c_int, c_void};

use super::sys;

/// An empty stack. Null if there is no memory.
pub fn new<S>() -> *mut S {
    // SAFETY: no arguments.
    unsafe { sys::OPENSSL_sk_new_null() }.cast()
}

/// The number of elements, or -1 for null.
///
/// # Safety
/// `stack` is null or a valid stack.
pub unsafe fn len<S>(stack: *const S) -> c_int {
    sys::OPENSSL_sk_num(stack.cast())
}

/// The element at `index`. Null if there is none, or if `stack` is null.
///
/// # Safety
/// `stack` is null or a valid stack.
pub unsafe fn get<S>(stack: *const S, index: c_int) -> *mut c_void {
    sys::OPENSSL_sk_value(stack.cast(), index)
}

/// Adds an element at the end. The stack does not know its type, and frees nothing by itself.
///
/// # Safety
/// `stack` is null or a valid stack, and nothing else uses it during the call.
#[must_use]
pub unsafe fn push<S>(stack: *mut S, item: *const c_void) -> bool {
    sys::OPENSSL_sk_push(stack.cast(), item) > 0
}

/// Frees the stack, but not its elements.
///
/// # Safety
/// `stack` is null, or a valid stack that is not used again.
pub unsafe fn free<S>(stack: *mut S) {
    sys::OPENSSL_sk_free(stack.cast());
}
