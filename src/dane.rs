//! DANE (RFC 6698, RFC 7671, RFC 7672): the TLSA records of a connection, and the state that libcrypto
//! uses to check a chain against them.
//!
//! OpenSSL keeps this state in three structs in `include/internal/dane.h`. libcrypto reads and writes
//! them while it verifies a chain, through `X509_STORE_CTX_set0_dane`. So the layout here is the same,
//! and it is checked at compile time below. `tests/dane.c` checks it again against a copy of the header.
//! The logic follows `ssl/ssl_lib.c` in OpenSSL 3.5.10. The versions below differ only in the error
//! reasons that they raise for allocation failures, and in `OPENSSL_realloc` calls.
//!
//! The state is in heap allocations that never move, so pointers to it stay valid while the `SSL` or
//! `SSL_CTX` lives. Only raw pointers touch it, so libcrypto can write to it while a verification runs.

use core::ffi::{c_int, c_long, c_uint, c_ulong, c_void};
use core::mem::{self, offset_of, size_of};
use core::ptr::{self, NonNull};

use openssl_sys::{
    d2i_PUBKEY, d2i_X509, EVP_MD_get_size, EVP_PKEY_free, EVP_get_digestbyname, OPENSSL_free,
    OPENSSL_malloc, OPENSSL_sk_free, OPENSSL_sk_new_null, OPENSSL_sk_num, OPENSSL_sk_push,
    OPENSSL_sk_value, X509_free, EVP_MD, EVP_PKEY, OPENSSL_STACK, X509,
};

use crate::error::{Error, ERR_RFLAG_COMMON};

/// The releases of libcrypto whose DANE layout is known to match this module: from OpenSSL 3.0.0 up to,
/// but not including, 4.2.0. The structs are the same in every release in this range, as checked against
/// the headers of 3.0.22, 3.5.10, 3.6.5, 4.0.4 and 4.1.1. `OpenSSL_version_num` gives the value. Outside
/// this range the two functions that turn DANE on refuse, because the structs may have changed.
pub const KNOWN_LIBCRYPTO_VERSIONS: core::ops::Range<c_ulong> = 0x3000_0000..0x4020_0000;

/// Says whether the libcrypto that is loaded has the layout that this module expects.
pub fn layout_is_known(version: c_ulong) -> bool {
    KNOWN_LIBCRYPTO_VERSIONS.contains(&version)
}

/// The error for DANE on a libcrypto outside `KNOWN_LIBCRYPTO_VERSIONS`.
pub fn unsupported_libcrypto() -> Error {
    Error::not_supported("DANE needs libcrypto from OpenSSL 3.0 to 4.1")
}

/// Usages, selectors and matching types, RFC 6698 section 2.1. These are the values of the
/// `DANETLS_*` macros.
pub const USAGE_PKIX_TA: u8 = 0;
pub const USAGE_DANE_TA: u8 = 2;
pub const USAGE_DANE_EE: u8 = 3;
const USAGE_LAST: u8 = USAGE_DANE_EE;
const SELECTOR_LAST: u8 = 1;
const MATCHING_FULL: u8 = 0;
const MATCHING_LAST: u8 = 2;
const MATCHING_2256: u8 = 1;
const MATCHING_2512: u8 = 2;

const TA_MASK: u32 = (1 << USAGE_PKIX_TA) | (1 << USAGE_DANE_TA);

/// `SSL_R_*` reason codes, from `include/openssl/sslerr.h`.
const R_CONTEXT_NOT_DANE_ENABLED: c_int = 167;
const R_DANE_ALREADY_ENABLED: c_int = 172;
const R_DANE_CANNOT_OVERRIDE_MTYPE_FULL: c_int = 173;
const R_DANE_NOT_ENABLED: c_int = 175;
const R_DANE_TLSA_BAD_CERTIFICATE: c_int = 180;
const R_DANE_TLSA_BAD_CERTIFICATE_USAGE: c_int = 184;
const R_DANE_TLSA_BAD_DATA_LENGTH: c_int = 189;
const R_DANE_TLSA_BAD_DIGEST_LENGTH: c_int = 192;
const R_DANE_TLSA_BAD_MATCHING_TYPE: c_int = 200;
const R_DANE_TLSA_BAD_PUBLIC_KEY: c_int = 201;
const R_DANE_TLSA_BAD_SELECTOR: c_int = 202;
const R_DANE_TLSA_NULL_DATA: c_int = 203;
const R_ERROR_SETTING_TLSA_BASE_DOMAIN: c_int = 204;
/// `ERR_R_CRYPTO_LIB`: a libcrypto allocation or call failed.
const R_CRYPTO_LIB: c_int = 15 | ERR_RFLAG_COMMON;

/// One TLSA record, `danetls_record` in OpenSSL. The stack holds pointers to these.
#[repr(C)]
pub struct DanetlsRecord {
    pub usage: u8,
    pub selector: u8,
    pub mtype: u8,
    pub data: *mut u8,
    pub dlen: usize,
    pub spki: *mut EVP_PKEY,
}

/// The settings shared by the connections of one `SSL_CTX`, `struct dane_ctx_st` in OpenSSL.
#[repr(C)]
pub struct DaneCtxSt {
    /// Digest for each matching type, indexed by the type. Null for a type that is not enabled.
    pub mdevp: *mut *const EVP_MD,
    /// Preference order of each matching type.
    pub mdord: *mut u8,
    /// The highest matching type that has an entry in the arrays above.
    pub mdmax: u8,
    pub flags: c_ulong,
}

/// The DANE state of one connection, `struct ssl_dane_st` in OpenSSL. libcrypto writes `mdpth`,
/// `pdpth`, `mcert` and `mtlsa` while it verifies.
#[repr(C)]
pub struct SslDaneSt {
    pub dctx: *mut DaneCtxSt,
    pub trecs: *mut OPENSSL_STACK,
    /// Full certificates of usages PKIX-TA(0) and DANE-TA(2), added to the chain.
    pub certs: *mut OPENSSL_STACK,
    pub mtlsa: *mut DanetlsRecord,
    pub mcert: *mut X509,
    pub umask: c_uint,
    pub mdpth: c_int,
    pub pdpth: c_int,
    pub flags: c_ulong,
}

// The layout that libcrypto expects, on 64-bit systems. A change of any of these fails the build.
#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<DanetlsRecord>() == 32);
    assert!(offset_of!(DanetlsRecord, selector) == 1);
    assert!(offset_of!(DanetlsRecord, mtype) == 2);
    assert!(offset_of!(DanetlsRecord, data) == 8);
    assert!(offset_of!(DanetlsRecord, dlen) == 16);
    assert!(offset_of!(DanetlsRecord, spki) == 24);
    assert!(size_of::<DaneCtxSt>() == 32);
    assert!(offset_of!(DaneCtxSt, mdord) == 8);
    assert!(offset_of!(DaneCtxSt, mdmax) == 16);
    assert!(offset_of!(DaneCtxSt, flags) == 24);
    assert!(size_of::<SslDaneSt>() == 64);
    assert!(offset_of!(SslDaneSt, trecs) == 8);
    assert!(offset_of!(SslDaneSt, certs) == 16);
    assert!(offset_of!(SslDaneSt, mtlsa) == 24);
    assert!(offset_of!(SslDaneSt, mcert) == 32);
    assert!(offset_of!(SslDaneSt, umask) == 40);
    assert!(offset_of!(SslDaneSt, mdpth) == 44);
    assert!(offset_of!(SslDaneSt, pdpth) == 48);
    assert!(offset_of!(SslDaneSt, flags) == 56);
};

extern "C" {
    fn OPENSSL_sk_insert(stack: *mut OPENSSL_STACK, data: *const c_void, index: c_int) -> c_int;
    fn X509_get0_pubkey(cert: *const X509) -> *mut EVP_PKEY;
    fn X509_STORE_CTX_set0_dane(ctx: *mut openssl_sys::X509_STORE_CTX, dane: *mut SslDaneSt);
}

/// Records an error on the queue, as `ERR_raise(ERR_LIB_SSL, reason)` does.
fn raise(reason: c_int) {
    Error::ssl(reason).raise();
}

fn stack_len(stack: *const OPENSSL_STACK) -> c_int {
    if stack.is_null() {
        0
    } else {
        // SAFETY: a stack from libcrypto, or null.
        unsafe { OPENSSL_sk_num(stack) }
    }
}

/// Element `index` of a stack that is not null, as a pointer.
///
/// # Safety
/// `index` must be below the length of `stack`.
unsafe fn stack_at<T>(stack: *const OPENSSL_STACK, index: c_int) -> *mut T {
    OPENSSL_sk_value(stack, index).cast()
}

/// Allocates an array of `count` zeroed elements of `size` bytes, from libcrypto's allocator, which is
/// what the caller frees with `OPENSSL_free`.
///
/// # Safety
/// No requirement beyond calling libcrypto.
unsafe fn zeroed_array(count: usize, size: usize) -> *mut u8 {
    let Some(bytes) = count.checked_mul(size) else {
        return ptr::null_mut();
    };
    let ptr: *mut u8 = OPENSSL_malloc(bytes).cast();
    if !ptr.is_null() {
        ptr::write_bytes(ptr, 0, bytes);
    }
    ptr
}

/// `dane_ctx_enable`: install the digests of the matching types 1 and 2. Returns 0 if memory ran out.
///
/// # Safety
/// `dctx` must point to a live `DaneCtxSt`.
unsafe fn ctx_enable(dctx: *mut DaneCtxSt) -> bool {
    if !(*dctx).mdevp.is_null() {
        return true;
    }
    let count = usize::from(MATCHING_LAST) + 1;
    let mdevp: *mut *const EVP_MD = zeroed_array(count, size_of::<*const EVP_MD>()).cast();
    let mdord = zeroed_array(count, 1);
    if mdevp.is_null() || mdord.is_null() {
        OPENSSL_free(mdevp.cast());
        OPENSSL_free(mdord.cast());
        return false;
    }
    // The default digests, from `dane_mds` in OpenSSL. The full certificate has none.
    for (mtype, ord, name) in [
        (MATCHING_FULL, 0, None),
        (MATCHING_2256, 1, Some(c"SHA256")),
        (MATCHING_2512, 2, Some(c"SHA512")),
    ] {
        let Some(name) = name else { continue };
        let md = EVP_get_digestbyname(name.as_ptr());
        if !md.is_null() {
            *mdevp.add(usize::from(mtype)) = md;
            *mdord.add(usize::from(mtype)) = ord;
        }
    }
    (*dctx).mdevp = mdevp;
    (*dctx).mdord = mdord;
    (*dctx).mdmax = MATCHING_LAST;
    true
}

/// `dane_mtype_set`: set the digest and the preference of a matching type. A null digest turns the
/// type off. Returns 1, or 0 with an error if the type is the full certificate.
///
/// # Safety
/// `dctx` must point to a live `DaneCtxSt`.
unsafe fn mtype_set(dctx: *mut DaneCtxSt, md: *const EVP_MD, mtype: u8, ord: u8) -> c_int {
    if mtype == MATCHING_FULL && !md.is_null() {
        raise(R_DANE_CANNOT_OVERRIDE_MTYPE_FULL);
        return 0;
    }
    // OpenSSL grows the arrays when the type is above `mdmax`. Ours also grows them when there are
    // none, which OpenSSL does not: it writes through a null pointer there, for the full certificate.
    if (*dctx).mdevp.is_null() || mtype > (*dctx).mdmax {
        let count = usize::from(mtype) + 1;
        let mdevp: *mut *const EVP_MD = zeroed_array(count, size_of::<*const EVP_MD>()).cast();
        let mdord = zeroed_array(count, 1);
        if mdevp.is_null() || mdord.is_null() {
            OPENSSL_free(mdevp.cast());
            OPENSSL_free(mdord.cast());
            return -1;
        }
        if !(*dctx).mdevp.is_null() {
            let old = usize::from((*dctx).mdmax) + 1;
            ptr::copy_nonoverlapping((*dctx).mdevp, mdevp, old);
            ptr::copy_nonoverlapping((*dctx).mdord, mdord, old);
            OPENSSL_free((*dctx).mdevp.cast());
            OPENSSL_free((*dctx).mdord.cast());
        }
        (*dctx).mdevp = mdevp;
        (*dctx).mdord = mdord;
        (*dctx).mdmax = mtype;
    }
    *(*dctx).mdevp.add(usize::from(mtype)) = md;
    // Coerce the preference of a disabled type to 0, as OpenSSL does.
    *(*dctx).mdord.add(usize::from(mtype)) = if md.is_null() { 0 } else { ord };
    1
}

/// `tlsa_md_get`: the digest of a matching type, or null.
///
/// # Safety
/// `dctx` must point to a live `DaneCtxSt`.
unsafe fn tlsa_md(dctx: *const DaneCtxSt, mtype: u8) -> *const EVP_MD {
    if dctx.is_null() || mtype > (*dctx).mdmax || (*dctx).mdevp.is_null() {
        return ptr::null();
    }
    *(*dctx).mdevp.add(usize::from(mtype))
}

/// The preference of a matching type, 0 when there is no table, as an OpenSSL context that is not
/// enabled would give.
///
/// # Safety
/// `dctx` must be null or point to a live `DaneCtxSt`.
unsafe fn ordinal(dctx: *const DaneCtxSt, mtype: u8) -> u8 {
    if dctx.is_null() || (*dctx).mdord.is_null() || mtype > (*dctx).mdmax {
        return 0;
    }
    *(*dctx).mdord.add(usize::from(mtype))
}

/// Frees a record, with its data and key. Null is allowed.
///
/// # Safety
/// `record` must be null or a record made by `tlsa_add`, which nothing else frees.
unsafe fn free_record(record: *mut DanetlsRecord) {
    if record.is_null() {
        return;
    }
    OPENSSL_free((*record).data.cast());
    EVP_PKEY_free((*record).spki);
    drop(Box::from_raw(record));
}

/// `dane_tlsa_add`. Returns 1 when the record is kept, 0 when the record is unusable, and -1 for a
/// failure of the library. Each failure leaves its error on the queue.
///
/// # Safety
/// `dane` must point to a live `SslDaneSt`. `data` must be valid for `dlen` bytes, or null.
pub unsafe fn tlsa_add(
    dane: *mut SslDaneSt,
    usage: u8,
    selector: u8,
    mtype: u8,
    data: *const u8,
    dlen: usize,
) -> c_int {
    if (*dane).trecs.is_null() {
        raise(R_DANE_NOT_ENABLED);
        return -1;
    }
    let Ok(ilen) = c_int::try_from(dlen) else {
        raise(R_DANE_TLSA_BAD_DATA_LENGTH);
        return 0;
    };
    if usage > USAGE_LAST {
        raise(R_DANE_TLSA_BAD_CERTIFICATE_USAGE);
        return 0;
    }
    if selector > SELECTOR_LAST {
        raise(R_DANE_TLSA_BAD_SELECTOR);
        return 0;
    }
    let dctx = (*dane).dctx;
    let mut md = ptr::null();
    if mtype != MATCHING_FULL {
        md = tlsa_md(dctx, mtype);
        if md.is_null() {
            raise(R_DANE_TLSA_BAD_MATCHING_TYPE);
            return 0;
        }
    }
    if !md.is_null() {
        let size = EVP_MD_get_size(md);
        if size <= 0 || dlen != size as usize {
            raise(R_DANE_TLSA_BAD_DIGEST_LENGTH);
            return 0;
        }
    }
    if data.is_null() {
        raise(R_DANE_TLSA_NULL_DATA);
        return 0;
    }

    let record = Box::into_raw(Box::new(DanetlsRecord {
        usage,
        selector,
        mtype,
        data: ptr::null_mut(),
        dlen,
        spki: ptr::null_mut(),
    }));
    let copy: *mut u8 = OPENSSL_malloc(dlen).cast();
    if copy.is_null() {
        free_record(record);
        return -1;
    }
    ptr::copy_nonoverlapping(data, copy, dlen);
    (*record).data = copy;

    // Validate and keep the full certificate or the public key.
    if mtype == MATCHING_FULL {
        let mut p = data;
        match selector {
            0 => {
                let mut cert: *mut X509 = ptr::null_mut();
                let parsed = d2i_X509(&mut cert, &mut p, c_long::from(ilen));
                if parsed.is_null()
                    || (p as usize) < (data as usize)
                    || dlen != p.offset_from(data) as usize
                {
                    X509_free(cert);
                    free_record(record);
                    raise(R_DANE_TLSA_BAD_CERTIFICATE);
                    return 0;
                }
                if X509_get0_pubkey(cert).is_null() {
                    X509_free(cert);
                    free_record(record);
                    raise(R_DANE_TLSA_BAD_CERTIFICATE);
                    return 0;
                }
                if ((1u32 << usage) & TA_MASK) == 0 {
                    // PKIX-EE(1) and DANE-EE(3) match the raw bytes, so the certificate is not needed.
                    X509_free(cert);
                } else {
                    // For usage DANE-TA(2) and PKIX-TA(0), the certificate may be missing from the chain.
                    if (*dane).certs.is_null() {
                        (*dane).certs = OPENSSL_sk_new_null();
                    }
                    if (*dane).certs.is_null() || OPENSSL_sk_push((*dane).certs, cert.cast()) <= 0 {
                        X509_free(cert);
                        free_record(record);
                        raise(R_CRYPTO_LIB);
                        return -1;
                    }
                }
            }
            _ => {
                let mut key: *mut EVP_PKEY = ptr::null_mut();
                let parsed = d2i_PUBKEY(&mut key, &mut p, c_long::from(ilen));
                if parsed.is_null()
                    || (p as usize) < (data as usize)
                    || dlen != p.offset_from(data) as usize
                {
                    EVP_PKEY_free(key);
                    free_record(record);
                    raise(R_DANE_TLSA_BAD_PUBLIC_KEY);
                    return 0;
                }
                // The key is only kept for DANE-TA(2), where it is a trust anchor.
                if usage == USAGE_DANE_TA {
                    (*record).spki = key;
                } else {
                    EVP_PKEY_free(key);
                }
            }
        }
    }

    // Find the place for the record. DANE-EE(3) records come first, and then the larger usages, the
    // selectors and the preferred matching types. This is the order of OpenSSL's `dane_tlsa_add`.
    let trecs = (*dane).trecs;
    let num = stack_len(trecs);
    let mut at = 0;
    while at < num {
        let other = stack_at::<DanetlsRecord>(trecs, at);
        if (*other).usage > usage {
            at += 1;
            continue;
        }
        if (*other).usage < usage {
            break;
        }
        if (*other).selector > selector {
            at += 1;
            continue;
        }
        if (*other).selector < selector {
            break;
        }
        if ordinal(dctx, (*other).mtype) > ordinal(dctx, mtype) {
            at += 1;
            continue;
        }
        break;
    }
    if OPENSSL_sk_insert(trecs, record.cast(), at) <= 0 {
        free_record(record);
        raise(R_CRYPTO_LIB);
        return -1;
    }
    (*dane).umask |= 1u32 << usage;
    1
}

/// Frees the records and the certificates of `dane`, and its result. The settings stay, as in
/// OpenSSL's `dane_final`.
///
/// # Safety
/// `dane` must point to a live `SslDaneSt`, and no other thread may use it.
unsafe fn final_state(dane: *mut SslDaneSt) -> *mut X509 {
    let trecs = mem::replace(&mut (*dane).trecs, ptr::null_mut());
    if !trecs.is_null() {
        for index in 0..stack_len(trecs) {
            free_record(stack_at::<DanetlsRecord>(trecs, index));
        }
        OPENSSL_sk_free(trecs);
    }
    let certs = mem::replace(&mut (*dane).certs, ptr::null_mut());
    if !certs.is_null() {
        for index in 0..stack_len(certs) {
            X509_free(stack_at::<X509>(certs, index));
        }
        OPENSSL_sk_free(certs);
    }
    clear_result(dane)
}

/// `SSL_clear` for the DANE state: forget the matched record and certificate. Returns the old matched
/// certificate, which the caller frees once no borrow of the `SSL` is open.
///
/// # Safety
/// `dane` must point to a live `SslDaneSt`.
unsafe fn clear_result(dane: *mut SslDaneSt) -> *mut X509 {
    (*dane).mdpth = -1;
    (*dane).pdpth = -1;
    (*dane).mtlsa = ptr::null_mut();
    mem::replace(&mut (*dane).mcert, ptr::null_mut())
}

/// Whether DANE is on for this connection, that is, whether it has TLSA records. OpenSSL's
/// `DANETLS_ENABLED`.
///
/// # Safety
/// `dane` must be null or point to a live `SslDaneSt`.
pub unsafe fn enabled(dane: *const SslDaneSt) -> bool {
    !dane.is_null() && stack_len((*dane).trecs) > 0
}

/// Gets the state ready for a new verification, which libcrypto records into. Returns nothing to
/// free; the matched certificate is freed here, as `dane_reset` in libcrypto would.
///
/// # Safety
/// `dane` must point to a live `SslDaneSt`, and no borrow of the `SSL` may be open.
pub unsafe fn reset_for_verify(dane: *mut SslDaneSt) {
    X509_free(clear_result(dane));
}

/// Gives the DANE state to a verification context, as `ssl_verify_internal` does when DANE is on.
///
/// # Safety
/// `ctx` must be a live `X509_STORE_CTX`, and `dane` a live `SslDaneSt` that outlives it.
pub unsafe fn attach(ctx: *mut openssl_sys::X509_STORE_CTX, dane: *mut SslDaneSt) {
    X509_STORE_CTX_set0_dane(ctx, dane);
}

/// `ssl_dane_dup`: copy the settings and the records of `from` into `to`, which was made from the same
/// context. Returns false if a record could not be added.
///
/// # Safety
/// Both must point to live `SslDaneSt` values, and `to_ctx` to the live `DaneCtxSt` of `to`'s context.
pub unsafe fn copy(from: *const SslDaneSt, to: *mut SslDaneSt, to_ctx: *mut DaneCtxSt) -> bool {
    if !enabled(from) {
        return true;
    }
    let num = stack_len((*from).trecs);
    X509_free(final_state(to));
    (*to).flags = (*from).flags;
    (*to).dctx = to_ctx;
    (*to).trecs = OPENSSL_sk_new_null();
    if (*to).trecs.is_null() {
        raise(R_CRYPTO_LIB);
        return false;
    }
    for index in 0..num {
        let record = stack_at::<DanetlsRecord>((*from).trecs, index);
        let added = tlsa_add(
            to,
            (*record).usage,
            (*record).selector,
            (*record).mtype,
            (*record).data,
            (*record).dlen,
        );
        if added <= 0 {
            return false;
        }
    }
    true
}

/// `SSL_dane_enable` after the checks: set the state, with the context's settings and a new record
/// list. Returns false if the list could not be made.
///
/// # Safety
/// `dane` must point to a live `SslDaneSt`, and `dctx` to a live `DaneCtxSt` that outlives it.
pub unsafe fn start(dane: *mut SslDaneSt, dctx: *mut DaneCtxSt) -> bool {
    (*dane).mdpth = -1;
    (*dane).pdpth = -1;
    (*dane).dctx = dctx;
    (*dane).trecs = OPENSSL_sk_new_null();
    if (*dane).trecs.is_null() {
        raise(R_CRYPTO_LIB);
        return false;
    }
    true
}

/// The records as bytes, for the session cache, so that a session is only offered for the same TLSA
/// records. Empty when DANE is off.
///
/// # Safety
/// `dane` must be null or point to a live `SslDaneSt`.
pub unsafe fn fingerprint(dane: *const SslDaneSt) -> Vec<u8> {
    let mut out = Vec::new();
    if !enabled(dane) {
        return out;
    }
    // A session that was made without name checks must not serve a connection that has them.
    out.extend((*dane).flags.to_le_bytes());
    for index in 0..stack_len((*dane).trecs) {
        let record = stack_at::<DanetlsRecord>((*dane).trecs, index);
        out.extend([(*record).usage, (*record).selector, (*record).mtype]);
        out.extend(((*record).dlen as u64).to_le_bytes());
        if (*record).dlen > 0 {
            out.extend(core::slice::from_raw_parts((*record).data, (*record).dlen));
        }
    }
    out
}

/// Turns on the digests of an `SSL_CTX`. Returns 0 if memory ran out.
///
/// # Safety
/// `dctx` must point to a live `DaneCtxSt`.
pub unsafe fn enable_context(dctx: *mut DaneCtxSt) -> c_int {
    ctx_enable(dctx) as c_int
}

/// `SSL_CTX_dane_mtype_set`.
///
/// # Safety
/// `dctx` must point to a live `DaneCtxSt`. `md` must be null or a digest.
pub unsafe fn set_mtype(dctx: *mut DaneCtxSt, md: *const EVP_MD, mtype: u8, ord: u8) -> c_int {
    mtype_set(dctx, md, mtype, ord)
}

/// The reason for an error that `SSL_dane_enable` raises when the base domain is refused.
pub const ERROR_SETTING_BASE_DOMAIN: c_int = R_ERROR_SETTING_TLSA_BASE_DOMAIN;
/// The reason for an error that `SSL_dane_enable` raises when the context has no digests.
pub const CONTEXT_NOT_ENABLED: c_int = R_CONTEXT_NOT_DANE_ENABLED;
/// The reason for an error that `SSL_dane_enable` raises when DANE is on already.
pub const ALREADY_ENABLED: c_int = R_DANE_ALREADY_ENABLED;

/// The owner of a `DaneCtxSt`, kept in an `SSL_CTX`.
pub struct DaneCtx(NonNull<DaneCtxSt>);

// SAFETY: the pointers are to memory that this owns. As in OpenSSL, the application must set up the
// digests before connections use the context: `SSL_CTX_dane_mtype_set` can move the arrays, and
// libcrypto reads them during a verification without a lock.
unsafe impl Send for DaneCtx {}
unsafe impl Sync for DaneCtx {}

impl Default for DaneCtx {
    fn default() -> Self {
        Self::new()
    }
}

impl DaneCtx {
    pub fn new() -> Self {
        let state = Box::new(DaneCtxSt {
            mdevp: ptr::null_mut(),
            mdord: ptr::null_mut(),
            mdmax: 0,
            flags: 0,
        });
        Self(NonNull::from(Box::leak(state)))
    }

    /// The address of the state. It stays the same until the context is dropped.
    pub fn ptr(&self) -> *mut DaneCtxSt {
        self.0.as_ptr()
    }

    pub fn flags(&self) -> c_ulong {
        // SAFETY: the state lives as long as `self`.
        unsafe { (*self.ptr()).flags }
    }

    /// Sets (`set`) or clears the bits of `flags`, and returns the flags before the change.
    pub fn change_flags(&self, bits: c_ulong, set: bool) -> c_ulong {
        // SAFETY: the state lives as long as `self`, and nothing else uses it during this call.
        unsafe {
            let orig = (*self.ptr()).flags;
            (*self.ptr()).flags = if set { orig | bits } else { orig & !bits };
            orig
        }
    }

    pub fn max_matching_type(&self) -> u8 {
        // SAFETY: as for `flags`.
        unsafe { (*self.ptr()).mdmax }
    }
}

impl Drop for DaneCtx {
    fn drop(&mut self) {
        // SAFETY: the state was made by `Box::leak` in `new`, and nothing else frees it.
        unsafe {
            let state = Box::from_raw(self.ptr());
            OPENSSL_free(state.mdevp.cast());
            OPENSSL_free(state.mdord.cast());
        }
    }
}

/// The owner of a `SslDaneSt`, kept in an `SSL`. The address never changes, so libcrypto and the
/// application may keep pointers to it while the `SSL` lives.
pub struct SslDane {
    state: NonNull<SslDaneSt>,
    /// The context whose settings `dctx` points to. Kept alive, so that the pointer is not left
    /// dangling when the application changes the object's context, as OpenSSL would leave it.
    owner: Option<crate::ContextRef>,
}

// SAFETY: the `SSL` that holds this is in a `NotThreadSafe` cell, which is itself `Send`.
unsafe impl Send for SslDane {}
unsafe impl Sync for SslDane {}

impl SslDane {
    /// The state of a new `SSL`, which takes its flags from the context, as `SSL_new` does.
    pub fn new(flags: c_ulong) -> Self {
        let state = Box::new(SslDaneSt {
            dctx: ptr::null_mut(),
            trecs: ptr::null_mut(),
            certs: ptr::null_mut(),
            mtlsa: ptr::null_mut(),
            mcert: ptr::null_mut(),
            umask: 0,
            mdpth: -1,
            pdpth: -1,
            flags,
        });
        Self {
            state: NonNull::from(Box::leak(state)),
            owner: None,
        }
    }

    pub fn ptr(&self) -> *mut SslDaneSt {
        self.state.as_ptr()
    }

    /// Whether `SSL_dane_enable` has run, that is, whether the record list exists.
    pub fn is_started(&self) -> bool {
        // SAFETY: the state lives as long as `self`.
        unsafe { !(*self.ptr()).trecs.is_null() }
    }

    pub fn change_flags(&self, bits: c_ulong, set: bool) -> c_ulong {
        // SAFETY: as above, and no other use is open during this call.
        unsafe {
            let orig = (*self.ptr()).flags;
            (*self.ptr()).flags = if set { orig | bits } else { orig & !bits };
            orig
        }
    }

    /// Starts DANE for this connection, with the settings of `owner`. Returns false if the state
    /// could not be made.
    pub fn start(&mut self, owner: crate::ContextRef, dctx: *mut DaneCtxSt) -> bool {
        // SAFETY: the state lives as long as `self`.
        let started = unsafe { start(self.ptr(), dctx) };
        if started {
            self.owner = Some(owner);
        }
        started
    }

    /// Forgets the matched record and certificate, as `SSL_clear` does. The caller frees the
    /// returned certificate, after its borrow of the `SSL` has ended.
    pub fn clear_result(&self) -> *mut X509 {
        // SAFETY: as above.
        unsafe { clear_result(self.ptr()) }
    }

    /// `ssl_dane_dup`. Makes this state a copy of `from`, with the settings of `owner`.
    pub fn copy_from(
        &mut self,
        from: &Self,
        owner: crate::ContextRef,
        dctx: *mut DaneCtxSt,
    ) -> bool {
        // SAFETY: both states live as long as their owners.
        let copied = unsafe { copy(from.ptr(), self.ptr(), dctx) };
        if copied {
            self.owner = Some(owner);
        }
        copied
    }

    pub fn fingerprint(&self) -> Vec<u8> {
        // SAFETY: as above.
        unsafe { fingerprint(self.ptr()) }
    }
}

impl Drop for SslDane {
    fn drop(&mut self) {
        // SAFETY: the state was made by `Box::leak` in `new`, and nothing else frees it.
        unsafe {
            X509_free(final_state(self.ptr()));
            drop(Box::from_raw(self.ptr()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_versions_are_3_0_to_4_1() {
        assert!(layout_is_known(0x3000_0000));
        assert!(layout_is_known(0x3005_0000));
        assert!(layout_is_known(0x3060_5000));
        assert!(layout_is_known(0x4000_0000));
        assert!(layout_is_known(0x4010_1000));
        assert!(!layout_is_known(0x2fff_ffff));
        assert!(!layout_is_known(0x4020_0000));
        assert!(!layout_is_known(0x4030_0000));
    }

    #[test]
    fn ssl_dane_st_has_the_openssl_offsets() {
        assert_eq!(offset_of!(SslDaneSt, flags), 56);
        assert_eq!(offset_of!(DaneCtxSt, flags), 24);
    }

    #[test]
    fn a_new_context_has_no_digests() {
        let ctx = DaneCtx::new();
        assert_eq!(ctx.max_matching_type(), 0);
        assert_eq!(ctx.change_flags(0b10, true), 0);
        assert_eq!(ctx.change_flags(0b11, false), 0b10);
        assert_eq!(ctx.flags(), 0);
    }
}
