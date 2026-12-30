# libcrypto plan

BlazeSSL should replace all of OpenSSL. So it needs a drop-in `libcrypto.so.3` and `libcrypto.so.4` beside the two
libssl libraries.

## How big it is

| | libssl | libcrypto |
|---|---:|---:|
| Functions in OpenSSL 3.6.5 | 607 | 5,939 |
| Functions in OpenSSL 4.1.1 | 628 | 5,733 |
| Common to both lines | 588 | 5,682 |

We scanned every package that depends on OpenSSL. Debian 13 has 916 such packages, and Arch has 573. Leaving out
OpenSSL's own packages, 880 Debian packages call libcrypto directly. Of these, 418 do not use libssl at all. Together,
they use 2,954 libcrypto functions. That is about half of the functions that libcrypto exports. The median package
uses 28.

| Family | Exported by 4.1.1 | Used by packages |
|---|---:|---:|
| ASN.1 encode/decode, types and templates | 996 | 383 |
| X.509 certificates, stores, extensions | 935 | 553 |
| EVP: digests, ciphers, keys, MACs, KDFs | 883 | 571 |
| OCSP, timestamps, CT, CMP | 542 | 154 |
| RSA, DSA, DH, EC and other low-level keys | 432 | 292 |
| PKCS#7, PKCS#12, CMS | 337 | 134 |
| Providers, engines, parameters, config | 319 | 220 |
| PEM and key files | 318 | 142 |
| Errors, memory, threads, lists | 270 | 160 |
| Old low-level ciphers and hashes | 207 | 100 |
| BIO input and output | 204 | 118 |
| Big numbers | 201 | 109 |
| Other | 89 | 18 |

The data is in `docs/research/program-usage.json`. It was made with `admin/scan-programs.py`.

## Approach: forward first, then replace

From the start, our libcrypto exports every function. It passes each call to the original library, which it loads
privately. Then we replace families of functions with our own code, one family at a time. Programs keep working
throughout. Anything that we have not written still reaches the original.

A prototype forwarded all 5,859 functions of the Debian 13 library. It worked for the `openssl` command, curl, nginx,
Python and ssh-keygen. Two findings from the prototype are now rules:

- Load the original with `RTLD_DEEPBIND`. Without it, 3,491 of its internal calls came back through our library. They
  would reach our replacements with the original's private objects. With it, none did.
- Replace a type, and every function that uses it, at the same time. An object that our code made must never reach
  the original. The reverse is also true. Where a family boundary cuts through a type, our object keeps a matching
  original object. The forwarding code swaps them.

Algorithms come from AWS-LC. Older algorithms that AWS-LC lacks come from RustCrypto. Parsing of certificates, keys
and messages is written in Rust. Memory safety helps most there.

## Stages

| Stage | Work | Finished when |
|---|---|---|
| C0. Stand-in | Both libraries, every call forwarded | OpenSSL's own tests pass through it |
| C1. Helpers | Random numbers, comparison, memory, one-shot hashes, base64 | Same results as the original |
| C2. Hashes and ciphers | EVP digests, ciphers, MACs, key derivation | Same, plus published test vectors |
| C3. Keys | RSA, EC, Ed25519, DH, big numbers, `EVP_PKEY` | Same |
| C4. Certificates | ASN.1, X.509, verification, PEM | Same, plus path validation suites |
| C5. Containers | PKCS#7, PKCS#12, CMS, OCSP, timestamps, CT | Same |
| C6. Standalone | Run without the original installed | Common packages work without it |

C0 can start beside libssl phase 1. The two share no code. C1 follows when the libssl base is sound.

Every replaced function is tested against the original in the same process, on the same inputs.

## Limits

- **Certification.** BlazeSSL is not a validated FIPS module. Systems that need one must keep the original library.
- **Plug-ins.** Hardware keys, TPMs and other providers and engines work only while the original is installed. 73
  Debian packages use provider functions. 74 use engine functions.
- **System-wide use comes last.** apt, systemd, sudo and OpenSSH all load libcrypto. So a bug can lock people out of a
  machine. Until C6, users switch it on for one program at a time.

## Relation to libssl

libssl uses only public libcrypto functions. So it works with the system's libcrypto, or with ours. Each library can be
adopted without the other.
