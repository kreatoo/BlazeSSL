# Architecture

This chapter describes how the parts of BlazeSSL fit together. Read it before you change the connection code or the entry points.

## Layers

A call from a C program passes through these layers:

```text
C program
  |  calls an exported function, for example SSL_read
  v
entry point            src/entry.rs and src/entry/*.rs     entry! macro
  |  changes arguments to Rust values, catches panics
  v
objects                src/lib.rs                          Ssl and SslContext
  |  SSL is a NotThreadSafe cell, SSL_CTX is a Shared cell
  v
connection             src/connection.rs                   Io takes the connection and the BIO out
  |
  +--> rustls          vendor/rustls, rustls 0.23          the TLS protocol
  |      +--> crypto engine  src/engine.rs, src/engine/*.rs  AWS-LC or ring, chosen by a feature
  +--> libcrypto       src/libcrypto.rs, src/libcrypto/*.rs  certificates, keys, BIO, the error queue
```

An entry point should not contain protocol logic. It converts the arguments, calls the code in another module, and returns the result.

## An exported function

An entry point has the name of the OpenSSL function, with a `_` at the start in this source. For example, `_SSL_read` is in `src/entry.rs`:

```rust,ignore
entry! {
    pub fn _SSL_read(ssl: *mut SSL, buf: *mut c_void, num: c_int) -> c_int {
        // converts the arguments, then calls the connection code
    }
}
```

The `entry!` macro does these things:

- It calls `one_time_init`, which starts the logger and loads the error texts once.
- It wraps the body in `ffi_panic_boundary`. A panic does not unwind into C.
- In a debug build, it logs the name and the arguments on entry, and the result on exit.

The build script gives the exported name, without `_`, a symbol version. See the section on the build below.

## The SSL and SSL_CTX objects

An `SSL_CTX` is an `SslContext`. `SSL_new` copies its settings into each `SSL` that it makes. It also holds the session cache and the ticket keys.

An `SSL` is an `Ssl`. It holds the settings, the `BIO` objects, the callbacks, and the connection. The connection is a `ConnState` value. It changes while a call runs, for example from a waiting state to an established connection.

The C code gets a pointer to each object. The type of the pointer depends on its `Castable` implementation in `src/entry.rs`:

- `SSL` and `SSL_CTX` pointers are `Arc` values. Each object is reference-counted.
- `SSL_METHOD` pointers are plain references to static values.

The cells that hold the objects follow these rules:

- An `SSL` is in a `NotThreadSafe` cell. Borrowing it again while a borrow is open panics. The panic reaches the application as an internal error.
- An `SSL_CTX` and an `SSL_SESSION` are in a `Shared` cell. The cell is a read-write lock. A thread that holds a borrow must not take another one of the same object, even for reading. That deadlocks if another thread waits to write. A debug build panics on the second borrow, so the tests find it.

When the last reference to an `SSL_CTX` goes, the library flushes the session cache. Then it frees the extra data.

## The Io loop

A function that reads, writes or runs the handshake calls `Io::begin`. This function does these things:

1. It fails if the connection is already taken out, with the error "SSL is already in use, further up the call stack".
2. It takes the rustls connection out of the `SSL`, and sets the state to `Busy`.
3. It takes the `BIO` out of the `SSL`.
4. It stores the pointer of the `SSL` in a thread-local value, for the callbacks.

When the `Io` value is dropped, it puts the connection and the `BIO` back. It also gives the client sessions that the connection received to the application.

While the `Io` value exists, the function calls rustls and the `BIO`. Both may call the application. The application may then call the same `SSL`. That call finds the connection `Busy`, and fails with the error above. This is why nothing borrows the `SSL` at that time.

A function ends with a `Stop` value when it does not finish. A `Stop` value says what happened:

- `Wait` means that the `BIO` is not ready. The application must wait, and then call again.
- `Transport` means that the `BIO` failed.
- `Eof` means that the peer stopped sending, without a `close_notify`.
- `Alert` means that the peer sent a fatal alert.
- `Broken` means that the connection cannot go on.
- `Refused` means that the call is not allowed now, but the connection is still usable.

## Callbacks

The application sets callbacks, for example for certificates, client hellos, sessions and certificate checks. The library stores them and calls them. Each callback runs in one of these places:

- rustls calls the certificate resolvers, the session store and the key log while it processes a message. For a QUIC server, it calls the transport parameters hook when it makes the ServerHello. The hook runs the QUIC callbacks for the ServerHello and the handshake secrets, while the connection is `Busy`. `Ssl::busy_view` lets these callbacks read the connection.
- rustls calls the record padding callback while it makes a TLS 1.3 record. It keeps the events of the message callback, which `Io` hands to the application when it is dropped.
- The `BIO` calls the application's read and write functions.
- libcrypto calls the password callback when it reads an encrypted key.

The rules that follow from this are:

- No `SSL` borrow may be open when a callback runs. The `Io` loop takes the connection out for this reason.
- No `SSL_CTX` read or write lock may be open when a callback runs.
- The library records what it receives during a callback, and acts on it after the call. For example, the client session store keeps the sessions that rustls gives it, and `client_session::deliver` passes them on later.

## Sessions, tickets and caches

A server session is an `SslSession`. It holds the session id, the encoded value, the session id context, the creation time and the timeout. The `SSL_CTX` cache keeps it.

`SessionCaches` in `src/cache.rs` holds the server sessions. A connection gets a `SingleServerCache`, with the resumption settings of that connection. When the cache is full, it removes the oldest sessions.

Session tickets use OpenSSL's format in `src/ticket.rs`: `key_name[16] || iv || ciphertext || hmac`. The keys come from the built-in ticket keys, or from the application's key callback. rustls does not check the age of a ticket, or the session id context. So the library stores both inside the encrypted value, and checks them itself.

The library keeps a client session in memory. rustls 0.23 cannot write its session values to bytes. The library gives each connection its own store. See `src/client_session.rs`.

## The error queue

Each failure is an `Error` in `src/error.rs`. An `Error` holds a library, a reason and an optional text. `Error::raise` puts the error on the OpenSSL error queue, and returns the value that the function returns. The `From` implementations give this value for each return type, such as a pointer or an integer.

The reason codes and their texts come from `abi/ssl-reasons-3.txt` and `abi/ssl-reasons-4.txt`. The build script writes them to a table. `error::load_strings` gives the table to libcrypto once.

The connection keeps the failure of the last operation, as OpenSSL 4 does. OpenSSL 3 reads that failure from the error queue.

## The crypto engine

The cipher suites, the key exchange groups and the signature checks come from one crypto engine. `src/engine.rs` picks it with a cargo feature, and holds the contract. Nothing else in the library names an engine: the code asks `engine::cipher_suite`, `engine::group`, `engine::verifies` and `engine::record_padding`. `admin/check-engine-names.py` checks this in CI.

## libcrypto

The library uses the system's libcrypto for certificates, private keys, session tickets, `BIO` objects and the error queue. Only `src/libcrypto.rs` and `src/libcrypto/` call it. The header of `src/libcrypto.rs` holds the contract.

`src/libcrypto/sys.rs` and its submodules declare the C functions, each one once. They are private to the module. The other files give them a Rust interface, for example `x509` for certificates, `evp_pkey` for keys and `err` for the error queue. Code outside the module gets types that own their object, and results as `bool`, `Option` or `Result`. The compiler refuses a call to a C function from outside. `admin/check-libcrypto-calls.py` checks in CI that no other file declares one.

## The vendored rustls

`vendor/rustls` holds rustls 0.23.49, with changes. `Cargo.toml` uses it through `[patch.crates-io]`. `vendor/README.md` lists the changes. They add block padding of TLS 1.3 records, external pre-shared keys, and the TLS 1.2 pre-shared key suites. They keep the handshake randoms, and add key update and certificate hooks. They also change how the record buffers work.

Keep the changes small. List each change in `vendor/README.md`. Carry each change forward when rustls is updated.

## The build

`build.rs` does these things:

1. It reads the OpenSSL version from `DEP_OPENSSL_VERSION_NUMBER`. The `openssl-sys` crate sets this value from the headers. The result is the ABI, 3 or 4. If you set `BLAZESSL_ABI`, the build checks that it matches.
2. It reads the exported names from `abi/openssl-N.num`, for the ABI that it builds. Only the names with `EXIST` are exported. It writes a version script with one node for each OpenSSL version. Each name goes in the node of the version that added it.
3. It renames each exported symbol with `--defsym`, from the name with `_` to the name without `_`. So each entry point in Rust has the exported name in C.
4. It sets the SONAME to `libssl.so.N`, sets `-z nodelete`, and links with `lld`. The library must not unload, because libcrypto keeps pointers to the error texts.
5. It writes `unimplemented.rs` into `OUT_DIR`. This file has a stub for each exported name that has no `entry!` or `entry_stub!`. `src/unimplemented.rs` holds the code that the stubs use.
6. It reads the failure values from `abi/failure-values.txt`. A stub returns the failure value that the file gives for its name. The default is 0 or `NULL`. The file also gives the output arguments that the stub zeroes.
7. It writes the reason table from `abi/ssl-reasons-N.txt`.

A name that is in `abi/failure-values.txt` must not be implemented. The build stops with an error if it is.

## Generated functions

Do not edit the stubs. `build.rs` generates them. To change one, change `abi/failure-values.txt`, or write an `entry!` for the function.

The files in `abi/` are these:

- `openssl-3.num` and `openssl-4.num` list the exported names, from OpenSSL's `util/libssl.num`.
- `ssl-reasons-3.txt` and `ssl-reasons-4.txt` give the reason codes and their texts.
- `failure-values.txt` gives the failure values and output arguments of the stubs.
- `abi/openssl-manpages.txt` links each function to its manual page. The function matrix uses it.
