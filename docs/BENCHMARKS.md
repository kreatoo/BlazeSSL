# Benchmarks

## First round, December 2026

`openssl-bench` is one compiled program. It runs with OpenSSL's libssl, and then with BlazeSSL. The builds are release
builds of commit `4a8fcf4`. They ran in a virtual machine on a Xeon E-2246G, with AES-NI and AVX2, and without
AVX-512. They used one core. Each value is the median of five rounds. Most rounds differ by less than 5%. The client
and the server run in one process. They pass data through memory. So system calls and the network are not measured.

The table shows the relative speed of BlazeSSL to OpenSSL. A value above 1 means that BlazeSSL is faster.

| | OpenSSL 3.5 | OpenSSL 4.0 |
|---|---:|---:|
| Send, TLS 1.3 AES-128-GCM | 1.06 | 1.04 |
| Send, TLS 1.3 AES-256-GCM | 1.04 | 1.04 |
| Send, TLS 1.3 ChaCha20 | 1.04 | 1.03 |
| Send, 1 KiB at a time | 1.00 | 0.96 |
| Receive, TLS 1.3 AES-128-GCM | 0.73 | 0.77 |
| Receive, TLS 1.3 AES-256-GCM | 0.78 | 0.77 |
| Receive, TLS 1.3 ChaCha20 | 0.88 | 0.87 |
| Receive, 1 KiB at a time | 0.68 | 0.64 |
| Full handshake, TLS 1.3, RSA, server | 1.18 | 1.16 |
| Full handshake, TLS 1.3, RSA, client | 1.06 | 1.05 |
| Full handshake, TLS 1.3, ECDSA, server | 1.52 | 1.47 |
| Full handshake, TLS 1.3, ECDSA, client | 1.00 | 1.00 |
| Full handshake, TLS 1.2, RSA, server | 1.10 | 1.08 |
| Full handshake, TLS 1.2, RSA, client | 1.07 | 1.05 |
| Resumed with a ticket, TLS 1.3, server | 1.51 | 1.42 |
| Resumed with a ticket, TLS 1.3, client | 1.86 | 1.75 |
| Resumed with a ticket, TLS 1.2, server | 1.24 | 1.09 |
| Resumed with a ticket, TLS 1.2, client | 0.53 | 0.46 |

A process with 1000 connections peaks at 57 MB with BlazeSSL. With OpenSSL, it peaks at 90 MB.

For resumption with TLS 1.3, the program uses a new ticket each time. It does this with both libraries.

A profile shows these causes for the two slow cases:

- **Receiving.** Encryption takes the same share of the time as when sending. So it is not the cause. rustls reads at
  most 4 KiB at a time. It grows its buffer for each record. It also copies the data one more time than OpenSSL does.
  With sockets, this means more system calls.
- **Resuming with TLS 1.2 as a client.** We read the ticket from rustls's debugging output. rustls has no other way to
  give it to us. This step takes a third of the time.

## After two improvements, December 2026

The same machine and program were used, with OpenSSL 3.5. Each value is the median of five rounds, relative to
OpenSSL. These were the changes:

- Our copy of rustls reads whole records. It keeps its buffer between them while much data arrives. See
  [vendor/README.md](https://github.com/kreatoo/BlazeSSL/blob/main/vendor/README.md).
- We stop formatting a session when we have its ticket. This is before the certificates.

| | Before | After |
|---|---:|---:|
| Receive, TLS 1.3 AES-128-GCM | 0.73 | 0.85 |
| Receive, TLS 1.3 AES-256-GCM | 0.78 | 0.88 |
| Receive, TLS 1.3 ChaCha20 | 0.87 | 0.94 |
| Receive, TLS 1.2 AES-256-GCM | 0.76 | 0.85 |
| Receive, 1 KiB at a time | 0.69 | 0.67 |
| Resumed with a ticket, TLS 1.2, client | 0.53 | 0.93 |
| Resumed with a session id, TLS 1.2, client | 0.59 | 1.16 |

Memory with 1000 connections and the speed of sending did not change. With sockets, each record needs fewer system
calls too. This measurement does not show that.

Most of the remaining time in receiving is copying. rustls decrypts into its own buffer. It moves the data to another
buffer. Then it copies the data to the application. Its unbuffered API could avoid these copies.

## Where the time goes when receiving

This table shows one `SSL_read` of a whole record. The test uses TLS 1.3 and OpenSSL 3.5. Each value is the median of
five rounds, on the same machine. The program is smaller than `openssl-bench`. It measures only the reads.

| | OpenSSL | Ours before | Ours after |
|---|---:|---:|---:|
| AES-128-GCM, 16 KiB | 3246 ns | 3869 ns | 3597 ns |
| AES-128-GCM, 1 KiB | 578 ns | 872 ns | 645 ns |
| AES-128-GCM, 100 bytes | 401 ns | 682 ns | 461 ns |
| AES-256-GCM, 16 KiB | 4108 ns | 4724 ns | 4437 ns |
| AES-256-GCM, 1 KiB | 622 ns | 914 ns | 695 ns |
| AES-256-GCM, 100 bytes | 412 ns | 695 ns | 466 ns |

These changes were made:

- Each call used to look for new session tickets. It also copied the host names, even when there were none.
- Each record was processed three times. The steps were: after its header, after its body, and a check for more data.
- The rustls connection was moved out of the `SSL` and back by value. It now moves by pointer.
- Release builds use link-time optimization.

rustls on its own needs about 530 ns for 1 KiB with AES-256. It gets a header and then a body, as BlazeSSL gives it.
With large records, rustls alone is about 10% slower than OpenSSL. It copies the data one more time. Its unbuffered
API does not copy. It is as fast as OpenSSL there.

## After the new features, December 2026

Many features were added: pre-shared keys, security rules, message callbacks, DANE, certificate compression and
Certificate Transparency. This made handshakes and small reads slower. Two changes repaired most of it. The table shows
the speed relative to OpenSSL 3.5, on the same machine. Each value is the median of five rounds. The column "With
features" comes from an earlier run on the same day.

| | Before the features | With features | Repaired |
|---|---:|---:|---:|
| Send, TLS 1.3 AES-256-GCM | 1.02 | 1.04 | 1.02 |
| Receive, TLS 1.3 AES-256-GCM | 0.92 | 0.91 | 0.91 |
| Receive, TLS 1.3 AES-128-GCM | 0.90 | 0.88 | 0.90 |
| Receive, 1 KiB at a time | 0.88 | 0.87 | 0.89 |
| Full handshake, TLS 1.3, ECDSA, server | 1.84 | 0.90 | 1.75 |
| Full handshake, TLS 1.3, ECDSA, client | 1.11 | 1.10 | 1.08 |
| Resumed with a ticket, TLS 1.3, server | 1.92 | 0.84 | 1.93 |
| Resumed with a ticket, TLS 1.3, client | 2.29 | 2.14 | 2.20 |
| Resumed with a ticket, TLS 1.2, server | 1.55 | 0.33 | 1.32 |
| Resumed with a ticket, TLS 1.2, client | 1.42 | 1.10 | 1.24 |
| Resumed with a session id, TLS 1.2, server | 1.61 | 0.29 | 1.34 |
| Resumed with a session id, TLS 1.2, client | 1.70 | 1.25 | 1.45 |

A process with 1000 connections peaks at 59 MB. Before the features, it peaked at 57 MB. OpenSSL peaks at 90 MB.

These were the causes:

- **The security rules.** For each handshake, the server parsed its certificates again to ask the security callback
  about them. This also happened for resumed handshakes. Now the parsed certificates are kept with the key.
- **Reads and writes.** Each call prepared the message and padding callbacks, and copied data of the handshake. Now a
  call does this only during the handshake, or when a callback is set.

Resumption with TLS 1.2 is still 13% to 17% slower than before the features. It is faster than OpenSSL.

## New processes

A program that makes one short connection, such as `curl` or `psql`, also pays for one-time work of the process. The
table shows the time of a whole process. The process makes a client context and a server context. It connects them
three times in memory, with TLS 1.3 and an ECDSA certificate. Each value is the median of three rounds of 100
processes, on the same machine.

| | Time per process |
|---|---:|
| OpenSSL 3.5 | 7.9 ms |
| Ours, with AWS-LC's defaults | 38.1 ms |
| Ours | 7.2 ms |

By default, AWS-LC seeds its random numbers from small differences in how long the CPU takes. This is called jitter
entropy. It costs 30 ms before the first connection. `.cargo/config.toml` turns it off when AWS-LC is built. Then the
seed comes from the operating system. The CPU's random number instruction is also used, if the CPU has one. OpenSSL
uses the operating system by default too.

Handshakes are faster too. AWS-LC no longer runs the slow CPU instruction for each request. It runs it only for a new
seed. With TLS 1.3 and ECDSA, a server makes 5536 full handshakes a second. Before, it made 4588. A client makes 1832
a second. Before, it made 1570. OpenSSL made 2997 and 1664 in an earlier run on the same machine.

## Engines

The same machine and program were used, with OpenSSL 3.5. BlazeSSL was built once for each engine. The test uses
TLS 1.3 with AES-256-GCM and X25519. The handshakes use an ECDSA certificate. Each value is the median of five rounds,
relative to OpenSSL. Rind was measured in a second run. In that run, OpenSSL, AWS-LC and Graviola came out within 3%
of the first run.

| | AWS-LC | Rind 0.5.0 | Graviola 0.4.6 | ring | RustCrypto | `rustls-openssl` |
|---|---:|---:|---:|---:|---:|---:|
| Send | 1.05 | 1.06 | 0.80 | 1.06 | 0.60 | 0.94 |
| Receive | 0.78 | 0.78 | 0.68 | 0.78 | 0.49 | 0.69 |
| Full handshake, server | 1.38 | 1.81 | 1.77 | 1.52 | 1.39 | 0.39 |
| Full handshake, client | 0.83 | 1.02 | 1.00 | 0.95 | 0.71 | 0.28 |
| Failures in our 103 tests | 0 | 1 | 2 | 13 | 13 | 3 |

The server signs with the system's libcrypto, whatever the engine is. These handshakes use X25519 only. ring and
RustCrypto have no post-quantum groups. So these results do not compare with the first table.

BlazeSSL uses AWS-LC. It is widely used, and it passes all tests. It is written in C and assembly. Rind and Graviola
have no C code. But Rind is two months old, is little known, and has no independent audit. Graviola is slower with
bulk data. It also needs a CPU with certain features. [src/engine.rs](https://github.com/kreatoo/BlazeSSL/blob/main/src/engine.rs) says how to change the engine.
