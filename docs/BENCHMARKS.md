# Benchmarks

## First round, December 2026

`openssl-bench` runs as one compiled program, with OpenSSL's libssl and then with ours. Release builds, commit
`4a8fcf4`, in a virtual machine on a Xeon E-2246G (AES-NI and AVX2, no AVX-512), on one core. Medians of five
rounds, which mostly differ by less than 5%. Client and server run in one process and pass data through memory, so
system calls and the network are not measured.

Relative speed, ours to OpenSSL. More than 1 means that ours is faster.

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

Peak memory of a process with 1000 connections is 57 MB with ours and 90 MB with OpenSSL.

For resumption with TLS 1.3 the program was changed to use a new ticket each time, with both libraries.

What a profile shows about the two slow cases:

- **Receiving.** Encryption takes the same share of the time as when sending, so it is not the cause. rustls reads at
  most 4 KiB at a time and grows its buffer for each record, and it copies the data once more than OpenSSL. With
  sockets, this also means more system calls.
- **Resuming with TLS 1.2 as a client.** We read the ticket out of rustls's debugging output, because it has no other
  way to get it, and that takes a third of the time.

## After two improvements, December 2026

The same machine and program, OpenSSL 3.5, medians of five rounds relative to OpenSSL. The changes:

- Our copy of rustls reads whole records and keeps its buffer between them while much data arrives, see
  [vendor/README.md](../vendor/README.md).
- We stop formatting a session once we have its ticket, before the certificates.

| | Before | After |
|---|---:|---:|
| Receive, TLS 1.3 AES-128-GCM | 0.73 | 0.85 |
| Receive, TLS 1.3 AES-256-GCM | 0.78 | 0.88 |
| Receive, TLS 1.3 ChaCha20 | 0.87 | 0.94 |
| Receive, TLS 1.2 AES-256-GCM | 0.76 | 0.85 |
| Receive, 1 KiB at a time | 0.69 | 0.67 |
| Resumed with a ticket, TLS 1.2, client | 0.53 | 0.93 |
| Resumed with a session id, TLS 1.2, client | 0.59 | 1.16 |

Memory with 1000 connections and the speed of sending are the same as before. With sockets there are fewer system
calls per record too, which this does not measure.

What is left when receiving is mostly copying: rustls decrypts in its own buffer, moves the data to another one, and
copies it to the application from there. Its unbuffered API could avoid that.

## Where the time goes when receiving

One `SSL_read` of a whole record, TLS 1.3, OpenSSL 3.5, medians of five rounds, on the same machine. This is a smaller
program than `openssl-bench`, which measures nothing but the reads.

| | OpenSSL | Ours before | Ours after |
|---|---:|---:|---:|
| AES-128-GCM, 16 KiB | 3246 ns | 3869 ns | 3597 ns |
| AES-128-GCM, 1 KiB | 578 ns | 872 ns | 645 ns |
| AES-128-GCM, 100 bytes | 401 ns | 682 ns | 461 ns |
| AES-256-GCM, 16 KiB | 4108 ns | 4724 ns | 4437 ns |
| AES-256-GCM, 1 KiB | 622 ns | 914 ns | 695 ns |
| AES-256-GCM, 100 bytes | 412 ns | 695 ns | 466 ns |

What changed:

- After each call we looked for new session tickets, and copied the host names even if there were none.
- Each record was processed three times: after its header, after its body, and to see whether there is data.
- The rustls connection was moved out of the `SSL` and back by value, now by pointer.
- Release builds use link-time optimization.

rustls on its own needs about 530 ns for 1 KiB with AES-256 when it is given a header and then a body, as we do. With large
records it is about 10% slower than OpenSSL by itself, because it copies the data once more. Its unbuffered API does
not, and is as fast as OpenSSL there.

## With rustls 0.24

A trial with the pre-release 0.24.0-dev.4, on the same machine with OpenSSL 3.5 = 1. 0.24 decrypts a record where it lies, and
we leave the data there until the application reads it, so it is copied once, as in OpenSSL. Medians of five to seven rounds.

| | 0.23 | 0.24 |
|---|---:|---:|
| One `SSL_read` of 16 KiB, AES-256-GCM | 0.93 | 1.01 |
| One `SSL_read` of 1 KiB, AES-256-GCM | 0.89 | 1.03 |
| One `SSL_read` of 100 bytes, AES-256-GCM | 0.88 | 1.05 |
| Receive, TLS 1.3 AES-256-GCM | 0.94 | 0.99 |
| Receive, TLS 1.3 AES-128-GCM | 0.91 | 0.99 |
| Receive, TLS 1.3 ChaCha20 | 0.98 | 1.02 |
| Receive, TLS 1.2 AES-256-GCM | 0.91 | 0.99 |
| Send, TLS 1.3 AES-256-GCM | 1.04 | 1.14 |
| Send, TLS 1.3 AES-128-GCM | 1.05 | 1.19 |
| Send, 1 KiB at a time | 1.15 | 1.41 |
| Full handshake, TLS 1.3, ECDSA, server | 1.87 | 1.95 |
| Full handshake, TLS 1.3, ECDSA, client | 1.12 | 1.10 |
| Resumed with a ticket, TLS 1.2, client (three rounds) | 1.42 | 1.78 |
| Memory with 1000 connections (lower is better) | 0.63 | 0.57 |

## New processes

A program that makes one short connection, such as `curl` or `psql`, also pays for what a process does once. This is the
whole time of a process that makes a client and a server context and connects them three times in memory, with TLS 1.3 and
an ECDSA certificate. Medians of three rounds of 100 processes, on the same machine.

| | Time per process |
|---|---:|
| OpenSSL 3.5 | 7.9 ms |
| Ours, with AWS-LC's defaults | 38.1 ms |
| Ours | 7.2 ms |

By default, AWS-LC seeds its random numbers from small differences in how long the CPU takes (jitter entropy), which costs
30 ms before the first connection. `.cargo/config.toml` turns that off when AWS-LC is built. The seed then comes from the
operating system, combined with the CPU's random number instruction if it has one. OpenSSL uses the operating system by
default too.

Handshakes are faster as well, because AWS-LC no longer runs that slow CPU instruction for every request, only for a new
seed. With TLS 1.3 and ECDSA, a server makes 5536 full handshakes a second instead of 4588, and a client 1832 instead of
1570. OpenSSL made 2997 and 1664 in an earlier run on the same machine.

## Engines

The same machine and program, OpenSSL 3.5, with our library built once for each engine. TLS 1.3 with AES-256-GCM,
X25519 and, for the handshakes, an ECDSA certificate. Medians of five rounds, relative to OpenSSL. Rind was measured
in a second run, in which OpenSSL, AWS-LC and Graviola came out within 3% of the first.

| | AWS-LC | Rind 0.5.0 | Graviola 0.4.6 | ring | RustCrypto | `rustls-openssl` |
|---|---:|---:|---:|---:|---:|---:|
| Send | 1.05 | 1.06 | 0.80 | 1.06 | 0.60 | 0.94 |
| Receive | 0.78 | 0.78 | 0.68 | 0.78 | 0.49 | 0.69 |
| Full handshake, server | 1.38 | 1.81 | 1.77 | 1.52 | 1.39 | 0.39 |
| Full handshake, client | 0.83 | 1.02 | 1.00 | 0.95 | 0.71 | 0.28 |
| Failures in our 103 tests | 0 | 1 | 2 | 13 | 13 | 3 |

The server signs with the system's libcrypto whatever the engine is. These handshakes use X25519 alone, because ring
and RustCrypto have no post-quantum groups, so they do not compare with the first table.

We use AWS-LC: it is widely used and passes everything. It is C and assembly. Rind and Graviola have no C, but Rind is
two months old, little known and not independently audited, and Graviola is slower with bulk data and needs a CPU with
certain features. `src/engine.rs` says how to change the engine.
