# libcrypto plan

BlazeSSL should replace all of OpenSSL, so it needs a drop-in `libcrypto.so.3` and `libcrypto.so.4` beside the
two libssl libraries.

## How big it is

| | libssl | libcrypto |
|---|---:|---:|
| Functions in OpenSSL 3.6.5 | 607 | 5,939 |
| Functions in OpenSSL 4.1.1 | 628 | 5,733 |
| Common to both lines | 588 | 5,682 |

We scanned every package that depends on OpenSSL in Debian 13 (916) and Arch (573). Leaving out OpenSSL's own
packages, 880 Debian packages call libcrypto directly, and 418 of those do not use libssl at all. Together
they use 2,954 libcrypto functions, about half of what it exports. The median package uses 28.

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

Data: `docs/research/program-usage.json`, made with `admin/scan-programs.py`.

## Approach: forward first, then replace

Our libcrypto exports every function from the start and passes each call to the original library, which it
loads privately. Families of functions are then replaced with our own code, one at a time. Programs keep
working throughout, because anything we have not written still reaches the original.

A prototype forwarding all 5,859 functions of Debian 13's library worked for the `openssl` command, curl, nginx,
Python and ssh-keygen. Two findings from it are now rules:

- Load the original with `RTLD_DEEPBIND`. Without it, 3,491 of its internal calls came back through our library,
  where they would reach our replacements with the original's private objects. With it, none did.
- Replace a type and every function that touches it together. An object made by our code must never reach the
  original, and the other way round. Where a family boundary cuts through a type, our object keeps a matching
  original object and the forwarding code swaps them.

Algorithms come from AWS-LC, with RustCrypto for older ones it lacks. Parsing of certificates, keys and messages
is written in Rust, which is where memory safety helps most.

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

Every replaced function is tested against the original in the same process, on the same inputs.

C0 can start beside libssl phase 1, because it shares no code with it. C1 follows once the libssl base is sound.

## Limits

- **Certification.** Our library is not a validated FIPS module. Systems that need one must keep the original.
- **Plug-ins.** Hardware keys, TPMs and other providers and engines keep working only while the original is
  installed. 73 Debian packages use provider functions and 74 use engine functions.
- **System-wide use comes last.** apt, systemd, sudo and OpenSSH all load libcrypto, so a bug can lock people out of
  a machine. Until C6 it is switched on per program.

## Relation to libssl

libssl keeps using only public libcrypto functions, so it works on the system's libcrypto or on ours, and each
library can be adopted without the other.
