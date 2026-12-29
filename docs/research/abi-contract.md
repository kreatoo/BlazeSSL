# BlazeSSL ABI Contract: OpenSSL 3.x (`libssl.so.3`) and 4.x (`libssl.so.4`)

Research report for a drop-in replacement of OpenSSL's `libssl` shared library.
Sources are the local trees under `/tmp/blazessl-research/` (paths below are relative to that root): `openssl-3.0.22`, `openssl-3.5.10`, `openssl-3.6.5`, `openssl-4.0.4`, `openssl-4.1.1`, `rustls`, and `compat`. Claims are backed by a `file:line`, a command run during this research, or a URL. Items marked **INFERENCE** are consequences or expectations not directly verified by source inspection or an executed test.

## 0. Contract in one page

* **Two separate builds are required**, both generated from one code base:
  * **3.x build:** `libssl.so.3` (ELF SONAME `libssl.so.3`; macOS install name `.../libssl.3.dylib`), version nodes `OPENSSL_3.0.0`, `OPENSSL_3.2.0`, `OPENSSL_3.3.0`, `OPENSSL_3.4.0`, `OPENSSL_3.5.0`; linked against `libcrypto.so.3`.
  * **4.x build:** `libssl.so.4` (ELF SONAME `libssl.so.4`; macOS install name `.../libssl.4.dylib`), one version node `OPENSSL_4.0.0`; linked against `libcrypto.so.4`.
* **No cross-major binary:** 4.0.0 renumbers every libssl symbol to `4_0_0`, removes 19 exported 3.x functions and adds 40 new ones; `libcrypto` changes the signature of internal-exported `conf_ssl_get()`/`conf_ssl_name_find()` and moves the SSL error-string table. A `libssl.so.3` cannot satisfy `libssl.so.4` consumers and vice versa.
* **3.x symbol surface ends at 3.6.5 with 607 exported functions and no `OPENSSL_3.6.0` libssl node.** 3.6.5 adds two `SSL_ctrl` commands (`142`, `143`) and macros (OCSP multi-stapling) but **no new exported symbols**; its `util/libssl.num` is byte-identical (SHA-256 `738a4189...`) to 3.5.10. The 3.x symbol count grew from 521 in 3.0.22 to 607 in 3.5/3.6; no symbol was removed.
* **4.x symbol surface:** 628 exported functions in both 4.0.4 and 4.1.1, all at `OPENSSL_4.0.0`. 4.1.1 adds no symbols and no nodes. Its only `.num` change from 4.0.4 is adding `DEPRECATEDIN_4_1` to `SSL_test_functions` (4.1.1 `util/libssl.num:561`).
* **Caller-visible struct layout is small and stable:** only six structs have public definitions (`SRTP_PROTECTION_PROFILE`, `TLS_SESSION_TICKET_EXT`, `SSL_SHUTDOWN_EX_ARGS`, `SSL_STREAM_RESET_ARGS`, `SSL_CONN_CLOSE_INFO`, `SSL_POLL_ITEM`). The latter four were added starting in 3.2/3.3; their layouts are unchanged in 3.6.5 and 4.1.1. `SSL`, `SSL_CTX`, `SSL_SESSION`, `SSL_CIPHER`, `SSL_METHOD`, `SSL_CONF_CTX`, `TLS_SIGALGS`, `SSL_COMP`, `SSL_DANE` and (4.x only) `OSSL_ECHSTORE` are opaque.
* **One trap the symbol table does not show:** `OSSL_HANDSHAKE_STATE` (`TLS_ST_*`) was **renumbered in 3.x**: 3.0.22 has 50 values; 3.5/3.6/4.0 have 54 because four `*_COMP_CERT` states were inserted, shifting 45 existing values; 4.1.1 appends four `*_ACK` states to make 58. See §4.3.
* **One perfect-match control ABI:** all 149 control wrapper macros present in 3.6.5 are byte-for-byte identical in 4.0.4 and 4.1.1, with the same command numbers (114 numeric constants, plus 5 aliases). 3.0.22 has 143 wrappers / 108 numeric command constants; by 3.5 there are 147/112, and 3.6 adds 149/114. No command number was removed or renumbered.
* **libssl is the dependent side of the boundary:** no `libcrypto` undefined symbol refers to libssl; `build.info` has `DEPEND[libssl]=libcrypto` only. libssl imports hundreds of libcrypto symbols. Five are exported-from-libcrypto but declared only in `include/internal`: `conf_ssl_get`, `conf_ssl_get_cmd`, `conf_ssl_name_find`, `OPENSSL_DIR_read`, `OPENSSL_DIR_end`. The first two configuration functions gained a `CONF_IMODULE *` argument in 4.0.
* **Minimum libcrypto differs by build:** Debian's OpenSSL 3.6.5 `libssl.so.3` requires `OPENSSL_3.6.0` from `libcrypto.so.3` (five symbols: `CRYPTO_malloc_array`, `CRYPTO_realloc_array`, `CRYPTO_calloc`, `OPENSSL_sk_set_thunks`, `X509_STORE_CTX_set_ocsp_resp`); a 3.5.9 Homebrew build requires symbols through `OPENSSL_3.4.0`; an Arch 4.1.1 build requires `OPENSSL_4.1.0` (three symbols: `ASN1_STRING_get_length`, `BIO_socket_ready`, `OPENSSL_sk_set_copy_thunks`); a 4.0.4 build requires only `OPENSSL_4.0.0`. A replacement intended to run against *all* libcrypto 3.x (or all 4.x) must avoid importing newer symbols than the oldest libcrypto it targets.
* **Behavioral changes that are not symbols:** `SSL_get_error()` in 3.0.22/3.6.5 consults the thread error queue; in 4.0.4/4.1.1 it uses per-connection `error_state` and no longer requires an empty error queue. Error-reason code counts are 288 (3.0.22), 357 (3.5/3.6), 358 (4.0/4.1); 4.0 renames 15 codes and adds 3 ECH codes. Error string tables live in libssl in 3.0, but in libcrypto from 3.5 onward.
* **macOS is not ELF:** Mach-O has no per-symbol version nodes. Homebrew's `libssl.3.dylib` (3.5.9) and `libssl.4.dylib` (4.1.0) export 2,032 and 2,232 symbols respectively because the Darwin build has no export restriction; 1,429 and 1,605 are non-`.num` internal symbols. The install name and `compatibility_version` (3.0.0 or 4.0.0) are the macOS ABI gate.
* **Distribution symbol nodes match upstream:** every inspected Debian, Ubuntu, Fedora and Arch build of the 4.x line defines only `OPENSSL_4.0.0` and the 3.x builds define the same nodes as upstream. Ubuntu 26.10 (stonking) actually ships both `libssl.so.3` (3.5.5 from source `openssl3`) and `libssl.so.4` (4.0.3 from source `openssl`). Details in §7.
* **One `libssl.so.4` can serve 4.0.4 and 4.1.1 at the symbol/version/ctrl/struct level, but not with identical 4.0 behavior.** 4.1 adds constants and changes defaults (notably DTLS 1.3, no subject-DN fallback, no TLS padding extension). A 4.x replacement must choose 4.1.1 behavior if it is to implement the primary target; 4.0-compiled callers still resolve all symbols but may observe the 4.1 defaults. See §9 and §10.


## 1. Exported symbols and version nodes from `util/libssl.num`

### 1.1 Counts and node distribution

All entries in `util/libssl.num` are `FUNCTION` (no exported data symbols in the `.num` contract). `NOEXIST` entries are placeholders retained for ordinal continuity, not exports. `util/mkdef.pl` filters features and builds the ELF version script with node names obtained by replacing `_` with `.` in the `.num` version field (`openssl-3.6.5/util/perl/OpenSSL/Ordinals.pm:825-839`; `openssl-3.6.5/util/mkdef.pl:190-210,247-282`).

| Tree | `.num` entries | `EXIST` | `NOEXIST` | Nodes (`EXIST` counts) |
|---|---:|---:|---:|---|
| 3.0.22 | 522 (`util/libssl.num:1-522`) | **521** | 1 | `3_0_0` = 521 |
| 3.5.10 | 608 (`util/libssl.num:1-608`) | **607** | 1 | `3_0_0` = 521, `3_2_0` = 57 (`523-579`), `3_3_0` = 6 (`580-585`), `3_4_0` = 4 (`586-589`), `3_5_0` = 19 (`590-608`) |
| 3.6.5 | 608 (`util/libssl.num:1-608`) | **607** | 1 | identical to 3.5.10; SHA-256 of the file is `738a41899cafb6575b9d547f46a333a45811068e317c2f86876bed10c814fd49` for both |
| 4.0.4 | 628 (`util/libssl.num:1-628`) | **628** | 0 | `4_0_0` = 628 |
| 4.1.1 | 628 (`util/libssl.num:1-628`) | **628** | 0 | `4_0_0` = 628 |

The single `NOEXIST` entry in 3.0.22 and 3.5/3.6 is `SSL_get_peer_certificate` (`util/libssl.num:82`, ordinal 83); the replacement is `SSL_get1_peer_certificate` (`util/libssl.num:518` in 3.0.22/3.5/3.6). In 4.0.4/4.1.1 that placeholder is gone and `SSL_get1_peer_certificate` is ordinal 232 (`util/libssl.num:232`).

### 1.2 SONAME source of truth

`VERSION.dat` defines `SHLIB_VERSION=3` in 3.0.22, 3.5.10 and 3.6.5 (`VERSION.dat:7`), and `SHLIB_VERSION=4` in 4.0.4 and 4.1.1 (`VERSION.dat:7`). `Configurations/unix-Makefile.tmpl` passes that value as `SHLIB_VERSION_NUMBER`; the default Unix shared-library extension is `.so.$(SHLIB_VERSION_NUMBER)` (`Configurations/platform/Unix.pm:18-24`), and Linux targets pass `-Wl,-soname,` (`Configurations/shared-info.pl:27-41`). Therefore the ELF SONAMEs are **`libssl.so.3` for the 3.x line and `libssl.so.4` for the 4.x line**. On Darwin the same `SHLIB_VERSION_NUMBER` is used for `.$(SHLIB_VERSION_NUMBER).dylib` and `-install_name` (`Configurations/10-main.conf` darwin-common; `Configurations/shared-info.pl:49-53`).

### 1.3 3.0.22 -> 3.6.5 (and the 3.5 step)

No exported symbol was removed going 3.0.22 -> 3.5.10 or 3.5.10 -> 3.6.5. There are **86 additions** from 3.0.22 to 3.6.5, all introduced by 3.5.10; 3.5.10 -> 3.6.5 adds zero symbols. The exact additions grouped by their `.num` version node follow (all are unconditional except the four `QUIC`-tagged names marked *):


* **`3_2_0` (57 symbols; `openssl-3.6.5/util/libssl.num:523-579`):** `SSL_client_hello_get_extension_order`, `OSSL_QUIC_client_method` *(QUIC)*, `OSSL_QUIC_client_thread_method` *(QUIC)*, `SSL_CTX_set1_cert_comp_preference`, `SSL_set1_cert_comp_preference`, `SSL_CTX_compress_certs`, `SSL_compress_certs`, `SSL_CTX_set1_compressed_cert`, `SSL_set1_compressed_cert`, `SSL_CTX_get1_compressed_cert`, `SSL_get1_compressed_cert`, `SSL_get_rpoll_descriptor`, `SSL_get_wpoll_descriptor`, `SSL_set_blocking_mode`, `SSL_get_blocking_mode`, `SSL_set1_initial_peer_addr`, `SSL_net_read_desired`, `SSL_net_write_desired`, `SSL_shutdown_ex`, `SSL_stream_conclude`, `SSL_inject_net_dgram` *(QUIC)*, `SSL_get0_peer_rpk`, `SSL_SESSION_get0_peer_rpk`, `SSL_set1_client_cert_type`, `SSL_get0_client_cert_type`, `SSL_set1_server_cert_type`, `SSL_get0_server_cert_type`, `SSL_CTX_set1_client_cert_type`, `SSL_CTX_get0_client_cert_type`, `SSL_CTX_set1_server_cert_type`, `SSL_CTX_get0_server_cert_type`, `SSL_get_negotiated_client_cert_type`, `SSL_get_negotiated_server_cert_type`, `SSL_add_expected_rpk`, `d2i_SSL_SESSION_ex`, `SSL_is_tls`, `SSL_is_quic`, `SSL_get_handshake_rtt`, `SSL_new_stream`, `SSL_get0_connection`, `SSL_is_connection`, `SSL_get_stream_type`, `SSL_get_stream_id`, `SSL_set_default_stream_mode`, `SSL_accept_stream`, `SSL_get_accept_stream_queue_len`, `SSL_stream_reset`, `SSL_get_stream_read_state`, `SSL_get_stream_write_state`, `SSL_get_stream_read_error_code`, `SSL_get_stream_write_error_code`, `SSL_get_conn_close_info`, `SSL_set_incoming_stream_policy`, `SSL_handle_events`, `SSL_get_event_timeout`, `SSL_get0_group_name`, `SSL_is_stream_local`.

* **`3_3_0` (6 symbols; `:580-585`):** `SSL_write_ex2`, `SSL_get_value_uint`, `SSL_set_value_uint`, `SSL_poll`, `SSL_SESSION_get_time_ex`, `SSL_SESSION_set_time_ex`.

* **`3_4_0` (4 symbols; `:586-589`):** `SSL_CTX_flush_sessions_ex`, `SSL_CTX_set_block_padding_ex`, `SSL_set_block_padding_ex`, `SSL_get1_builtin_sigalgs`.

* **`3_5_0` (19 symbols; `:590-608`):** `SSL_set_quic_tls_cbs`, `SSL_set_quic_tls_transport_params`, `SSL_set_quic_tls_early_data_enabled`, `OSSL_QUIC_server_method` *(QUIC)*, `SSL_is_listener`, `SSL_get0_listener`, `SSL_new_listener`, `SSL_accept_connection`, `SSL_get_accept_connection_queue_len`, `SSL_listen`, `SSL_new_from_listener`, `SSL_new_listener_from`, `SSL_is_domain`, `SSL_get0_domain`, `SSL_new_domain`, `SSL_CTX_set_domain_flags`, `SSL_CTX_get_domain_flags`, `SSL_get_domain_flags`, `SSL_CTX_set_new_pending_conn_cb`.


Conditional additions in the 3.x range: the four `QUIC`-tagged symbols are `OSSL_QUIC_client_method`, `OSSL_QUIC_client_thread_method`, `OSSL_QUIC_server_method`, `SSL_inject_net_dgram` (`util/libssl.num` tags `QUIC`). All other 82 additions have no build tag.

3.6.5 also adds **no symbol** for its new TLS 1.3 OCSP multi-stapling API: `SSL_get0_tlsext_status_ocsp_resp_ex` and `SSL_set0_tlsext_status_ocsp_resp_ex` are macros over `SSL_ctrl()` commands 142 and 143 (`openssl-3.6.5/include/openssl/tls1.h:327-330`; `openssl-3.6.5/include/openssl/ssl.h.in:1349-1350`). This is why the 3.6.5 and 3.5.10 `.num` files are identical and why 3.6 has no `OPENSSL_3.6.0` libssl node.

### 1.4 3.6.5 -> 4.0.4: removals and additions

`libssl.num` was fully renumbered at 4.0.0 (1..628, all version `4_0_0`). Relative to 3.6.5, **20 names disappear** (19 were `EXIST`; `SSL_get_peer_certificate` was already `NOEXIST`) and **40 names are added**. The exact deltas are:

**Removed from `util/libssl.num` (20 names; 19 actual exports):**


* **19 exported functions removed:** `TLSv1_2_server_method`, `SSLv3_client_method`, `DTLSv1_2_method`, `DTLSv1_2_server_method`, `TLSv1_1_client_method`, `TLSv1_client_method`, `TLSv1_2_method`, `TLSv1_server_method`, `TLSv1_1_server_method`, `TLSv1_2_client_method`, `DTLSv1_client_method`, `SSLv3_method`, `SSL_CTX_set_client_cert_engine`, `DTLSv1_server_method`, `DTLSv1_method`, `SSLv3_server_method`, `TLSv1_method`, `TLSv1_1_method`, `DTLSv1_2_client_method`.

* **1 placeholder removed:** `SSL_get_peer_certificate` (`NOEXIST` in 3.0–3.6).


The 19 removals are exactly the deprecated fixed-version method constructors (SSLv3, TLS 1.0/1.1/1.2, DTLS 1.0/1.2; tags `DEPRECATEDIN_1_1_0` plus the method-family tag) and the ENGINE-tagged `SSL_CTX_set_client_cert_engine` (`openssl-3.6.5/util/libssl.num`; CHANGES 4.0 at `openssl-4.0.4/CHANGES.md:1996,1975`).

**Added in 4.0.4 (40 functions):**

* **27 `ECH`-tagged functions** (all tag `ECH`): `OSSL_ECHSTORE_new`, `OSSL_ECHSTORE_free`, `OSSL_ECHSTORE_new_config`, `OSSL_ECHSTORE_write_pem`, `OSSL_ECHSTORE_read_echconfiglist`, `OSSL_ECHSTORE_get1_info`, `OSSL_ECHSTORE_downselect`, `OSSL_ECHSTORE_set1_key_and_read_pem`, `OSSL_ECHSTORE_read_pem`, `OSSL_ECHSTORE_num_keys`, `OSSL_ECHSTORE_flush_keys`, `SSL_CTX_set1_echstore`, `SSL_set1_echstore`, `SSL_CTX_get1_echstore`, `SSL_get1_echstore`, `SSL_ech_get1_status`, `SSL_ech_set_grease_type`, `SSL_ech_set_callback`, `SSL_CTX_ech_set_callback`, `OSSL_ECHSTORE_num_entries`, `SSL_ech_set1_server_names`, `SSL_ech_set1_outer_server_name`, `SSL_ech_set1_outer_alpn_protos`, `SSL_ech_set1_grease_suite`, `SSL_ech_get1_retry_config`, `SSL_CTX_ech_set1_outer_alpn_protos`, `SSL_set1_ech_config_list`. (`openssl-4.0.4/util/libssl.num:600-626`.)
* **1 `QUIC`-tagged function:** `OSSL_QUIC_method` (`util/libssl.num:598`).
* **12 untagged additions:** `SSL_CTX_get0_alpn_protos`, `SSL_get0_alpn_protos`, `SSL_set1_dnsname`, `SSL_add1_dnsname`, `SSL_set1_ipaddr`, `SSL_add1_ipaddr`, `SSL_get_peer_addr`, `SSL_CTX_is_quic`, `SSL_CTX_is_server`, `SSL_listen_ex`, `SSL_get0_sigalg`, `SSL_get0_shared_sigalg` (`util/libssl.num:57-58,272,274,475,596-597,599,627-628`).

### 1.5 4.0.4 -> 4.1.1

The exported function set is **identical**: 628 names, all version `4_0_0`. The only `.num` change is the build/deprecation tag on `SSL_test_functions`:

* 4.0.4: `SSL_test_functions 561 4_0_0 EXIST::FUNCTION:UNIT_TEST` (`openssl-4.0.4/util/libssl.num:561`)
* 4.1.1: `SSL_test_functions 561 4_0_0 EXIST::FUNCTION:DEPRECATEDIN_4_1,UNIT_TEST` (`openssl-4.1.1/util/libssl.num:561`)
* Declaration in 4.1.1 is wrapped in `#ifndef OPENSSL_NO_DEPRECATED_4_1` and marked `OSSL_DEPRECATEDIN_4_1` (`openssl-4.1.1/include/openssl/ssl.h.in:2800-2803`). In a default build `deprecated` is enabled, so the tag does not remove it; with `no-deprecated` and API >= 4.1 it does.

### 1.6 Conditional entries in `util/libssl.num`

`mkdef.pl` treats the comma-separated tags after `FUNCTION:` as disable-feature names. It uppercases them and converts `-` to `_` (`util/mkdef.pl:146-147`), then drops an entry if any matching feature is disabled (`util/mkdef.pl:190-209`). `DEPRECATEDIN_x_y[_z]` is special: when `no-deprecated` is configured, an entry is dropped when the configured API level is at least that version (`util/mkdef.pl:199-207`). `NOEXIST` is never exported. There are no platform tags in any of the five `libssl.num` files (the parser's platform field is empty on every `EXIST::FUNCTION:` line).

Tag counts by tree (symbols may have two tags, so totals exceed conditional symbols; the table records only tags that work as filters):

| Tag / build condition | 3.0.22 | 3.6.5 | 4.0.4 | 4.1.1 |
|---|---:|---:|---:|---:|
| *(unconditional)* | 437 | 516 | 525 | 525 |
| `CT` (no-ct) | 11 | 11 | 11 | 11 |
| `DEPRECATEDIN_1_1_0` | 19 | 19 | 1 | 1 |
| `DEPRECATEDIN_3_0` | 29 | 29 | 29 | 29 |
| `DEPRECATEDIN_3_4` | 0 | 3 | 3 | 3 |
| `DEPRECATEDIN_4_0` | 0 | 0 | 3 | 3 |
| `DEPRECATEDIN_4_1` | 0 | 0 | 0 | 1 |
| `DH` | 2 | 2 | 2 | 2 |
| `DTLS1_METHOD` / `DTLS1_2_METHOD` | 3 / 3 | 3 / 3 | 0 / 0 | 0 / 0 |
| `ENGINE` | 1 | 1 | 0 | 0 |
| `NEXTPROTONEG` | 3 | 3 | 3 | 3 |
| `PSK` | 8 | 8 | 8 | 8 |
| `QUIC` | 0 | 4 | 5 | 5 |
| `SOCK` | 4 | 4 | 4 | 4 |
| `SRP` | 19 | 19 | 19 | 19 |
| `SRTP` | 4 | 4 | 4 | 4 |
| `SSL3_METHOD` | 3 | 3 | 0 | 0 |
| `SSL_TRACE` | 1 | 1 | 1 | 1 |
| `STDIO` | 3 | 3 | 3 | 3 |
| `TLS1_METHOD` / `TLS1_1_METHOD` / `TLS1_2_METHOD` | 3 / 3 / 3 | 3 / 3 / 3 | 0 / 0 / 0 | 0 / 0 / 0 |
| `UNIT_TEST` | 1 | 1 | 1 | 1 |
| `ECH` | 0 | 0 | 27 | 27 |

The exact symbol lists for the significant non-default-tag groups are in Appendix C. In summary of deltas:

* 3.0 -> 3.6: new tag groups `QUIC` (4: `OSSL_QUIC_client_method`, `OSSL_QUIC_client_thread_method`, `OSSL_QUIC_server_method`, `SSL_inject_net_dgram`) and `DEPRECATEDIN_3_4` (3: `SSL_CTX_flush_sessions`, `SSL_SESSION_get_time`, `SSL_SESSION_set_time`). All other tags are unchanged in name and membership (the 86 new 3.5 symbols are unconditional except the four QUIC ones).
* 3.6 -> 4.0: the fixed-method tags disappear with their symbols (`SSL3_METHOD`, `TLS1_METHOD`, `TLS1_1_METHOD`, `TLS1_2_METHOD`, `DTLS1_METHOD`, `DTLS1_2_METHOD`) and `ENGINE` disappears with `SSL_CTX_set_client_cert_engine`; `DEPRECATEDIN_4_0` adds three (`SSL_add1_host`, `SSL_client_hello_isv2`, `SSL_set1_host`); `ECH` adds 27; `QUIC` gains `OSSL_QUIC_method` (5 total).
* 4.0 -> 4.1: only `DEPRECATEDIN_4_1` on `SSL_test_functions` is new.

### 1.7 What is removed/conditional matters for a replacement

A replacement should implement the union of all `EXIST` entries for its line (607 for 3.x; 628 for 4.x) if it wants to work against every distro build of that line. Whether a symbol is compiled into upstream libssl is not a fixed property of the SONAME: default-configure builds omit `SSL3_METHOD` (`ssl3-method` default-disabled at `openssl-3.6.5/Configure:622`) and `UNIT_TEST` (`unit-test` default-disabled at `:627`), which is directly visible in the macOS Homebrew binaries (§2). A single distro's `libssl.so.3` therefore may have fewer than 607 exports even though all are legal `.num` entries.


## 2. The real macOS exports (Homebrew 3.5.9 and 4.1.0)

The installed Homebrew formulae are **3.5.9** (`/opt/homebrew/opt/openssl@3.5`) and **4.1.0** (`/opt/homebrew/opt/openssl@4`), not the local source snapshots 3.5.10/4.1.1 (`ls -la` symlinks to Cellar versions; see commands below). The comparisons use the matching `.num` from `openssl-3.5.10` (identical exports to 3.6.5) and `openssl-4.1.1`.

Commands run:

```
otool -D /opt/homebrew/opt/openssl@3.5/lib/libssl.dylib
otool -L /opt/homebrew/opt/openssl@3.5/lib/libssl.dylib
nm -gU /opt/homebrew/opt/openssl@3.5/lib/libssl.dylib | wc -l
dyld_info -exports /opt/homebrew/opt/openssl@3.5/lib/libssl.dylib
# same four commands for /opt/homebrew/opt/openssl@4/lib/libssl.dylib
```

### 2.1 Install names and compatibility versions

| Binary | `LC_ID_DYLIB` / install name | compatibility_version / current_version | Dependency recorded for libcrypto |
|---|---|---|---|
| Homebrew 3.5.9 `libssl.dylib` (real file `libssl.3.dylib`) | `/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib` | `3.0.0` / `3.0.0` (`otool -l`: LC_ID_DYLIB) | `/opt/homebrew/Cellar/openssl@3/3.5.9/lib/libcrypto.3.dylib` (`3.0.0`, current `3.0.0`) |
| Homebrew 4.1.0 `libssl.dylib` (real file `libssl.4.dylib`) | `/opt/homebrew/opt/openssl@4/lib/libssl.4.dylib` | `4.0.0` / `4.0.0` | `/opt/homebrew/Cellar/openssl@4/4.1.0/lib/libcrypto.4.dylib` (`4.0.0`, current `4.0.0`) |

`otool -D` reports the install names above; `otool -L` shows each library's own ID line with the compatibility/current versions and the libcrypto dependency with its compatibility/current versions. The dependency has two levels: the ID path uses the stable `/opt/homebrew/opt/openssl@3` or `@4` symlink alias, while the `LC_LOAD_DYLIB` for libcrypto records the Cellar path and major compatibility version.

**Mach-O has no per-symbol versions:** `strings libssl.dylib | grep '^OPENSSL_[0-9]'` returned no matches for either Homebrew binary. The only version gate is the dylib install name plus `compatibility_version` (3.0.0 or 4.0.0). A replacement dylib must reproduce the install name and compatibility/current version for already-linked clients; simply placing an unversioned file under the same name is not equivalent in dyld's two-level namespace if clients recorded `/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib` or `@4/...` (INFERENCE from the install-name records, not tested by linking a client).

### 2.2 Export count vs `.num`

`nm -gU` and `dyld_info -exports` produced the same symbol sets:

| Binary | `nm -gU` exports (T + S) | Symbols in matching `.num` (`EXIST`) | Public `.num` symbols actually exported | Extra exports not in `.num` | `.num` exports missing from dylib |
|---|---:|---:|---:|---:|---|
| Homebrew 3.5.9 | **2,032** (2,009 `T` + 23 `S`) | 607 (3.5.10, same set as 3.6.5) | **603** | **1,429** | 4: `SSLv3_client_method`, `SSLv3_method`, `SSLv3_server_method`, `SSL_test_functions` |
| Homebrew 4.1.0 | **2,232** (2,209 `T` + 23 `S`) | 628 | **627** | **1,605** | 1: `SSL_test_functions` |

The 23 `S` symbols are data/const symbols in sections (for example `TLSv1_3_enc_data`, `DTLSv1_3_enc_data` in 4.1.0); they are not in `libssl.num` (no variables in that file). Examples of the extra exports in 3.5.9 include `DTLS_RECORD_LAYER_new`, `SSL_CTX_is_quic` (not in the 3.5/3.6 `.num`; it becomes public only in 4.0), `RECORD_LAYER_clear`, `WPACKET_*`, and hundreds of `ossl_*`/`tls*`/`dtls*` implementation symbols. In 4.1.0 they include `ossl_*`, `DTLS_RECORD_LAYER_*`, `DTLS13_*`, etc.

The missing `.num` exports have build-option explanations:

* **3.5.9:** `ssl3-method` is disabled by default (`openssl-3.6.5/Configure:622`; 3.5.10 has the same default at `Configure:618`), so the three SSLv3 method symbols tagged `SSL3_METHOD` are absent. `unit-test` is disabled by default (`:627`), so `SSL_test_functions` is absent. `SSL_get_peer_certificate` is `NOEXIST` and is not expected. This is a default Homebrew configure, not a corrupted `.num`.
* **4.1.0:** `ssl3-method` is gone as a public method, and `unit-test` is disabled by default (`openssl-4.1.1/Configure:658`); `SSL_test_functions` is the only missing `.num` export.

### 2.3 Why Darwin exports so many internals

The ELF shared-library build uses `-Wl,--version-script=` generated by `util/mkdef.pl` (`openssl-3.6.5/Configurations/shared-info.pl:31-41`; `util/mkdef.pl:247-282`), which has `global:` entries and `local: *;`. The Darwin shared target has no version-script/exported-symbols-list setting in `Configurations/shared-info.pl:49-53`; it only supplies `-dynamiclib -current_version ... -compatibility_version ... -install_name ...`. Therefore all non-static C symbols in the 3.x/4.x sources are exported on macOS. The `.num` file is still the upstream public-symbol contract; the 1,429/1,605 extra names are implementation leakage on Darwin, not upstream public API.

**Design consequence (INFERENCE):** a BlazeSSL dylib that exports only the `.num` set will satisfy callers that use the documented API, but any macOS binary that accidentally bound to an exported internal symbol from a Homebrew dylib (for example `WPACKET_*` or `SSL_CTX_is_quic` in 3.5) will fail to resolve it. Reproducing all leaked internals is not a reasonable public contract; the replacement should decide explicitly whether to export only `.num` symbols or add a compatibility allow-list. On Linux the loader sees only the `.num` version script, so this leak is macOS-specific.

### 2.4 Relating macOS 3.5.9 to the 3.0 -> 3.6 contract

The 3.5.9 dylib contains all 3.0's conditional symbols except the default-disabled SSLv3 methods and `SSL_test_functions`; it also contains all 3.5 additions (e.g. `SSL_poll`, `SSL_new_stream`, `SSL_set_quic_tls_cbs`), but it does not contain the 3.6-only ctrl commands 142/143 in its macro API (they are compile-time macros in headers, not dylib symbols). Since the 3.6.5 `.num` equals 3.5.10's, a 3.6.5-compatible shared code base has no extra dynamic symbols to add relative to this 3.5.9 binary; the 3.6 additions are macro/control-entry and behavior changes.


## 3. Public types: visible layout vs opaque handles

The public libssl headers were inspected from `include/openssl/ssl.h.in`, `tls1.h`, `ssl3.h`, `dtls1.h`, `srtp.h`, `quic.h` (3.2+/3.5+), `ech.h` (4.x), plus `types.h` for the opaque forward typedefs that `ssl.h` includes. `ssl3.h` and `dtls1.h` contain only constants/macros and no public struct definitions; `srtp.h` and `quic.h` contain no type definitions; `ech.h` declares only the callback typedef `SSL_ech_cb_func` and function prototypes.

### 3.1 Caller-visible layouts

The public defined structs are:

| Type | First present | Definition (fields in order) | arm64 macOS size/align (from clang layout dump) |
|---|---|---|---:|
| `SRTP_PROTECTION_PROFILE` | 3.0 | `typedef struct srtp_protection_profile_st { const char *name; unsigned long id; }` (`openssl-3.0.22/include/openssl/ssl.h.in:243-246`; 3.6.5 `ssl.h.in:245-248`; 4.1.1 `ssl.h.in:246-249`) | 16 / 8 |
| `TLS_SESSION_TICKET_EXT` | 3.0 | forward `ssl.h` (`ssl.h.in:231` in 3.0); definition `struct tls_session_ticket_ext_st { unsigned short length; void *data; }` (`tls1.h:1213-1216`; 4.1.1 `tls1.h:1226-1229`) | 16 / 8 |
| `SSL_SHUTDOWN_EX_ARGS` | 3.2 | `{ uint64_t quic_error_code; const char *quic_reason; }` (`openssl-4.1.1/include/openssl/ssl.h.in:2385-2388`) | 16 / 8 |
| `SSL_STREAM_RESET_ARGS` | 3.2 | `{ uint64_t quic_error_code; }` (`4.1.1 ssl.h.in:2401-2403`) | 8 / 8 |
| `SSL_CONN_CLOSE_INFO` | 3.2 | `{ uint64_t error_code, frame_type; const char *reason; size_t reason_len; uint32_t flags; }` (`4.1.1 ssl.h.in:2425-2430`) | 40 / 8 |
| `SSL_POLL_ITEM` | 3.3 | `{ BIO_POLL_DESCRIPTOR desc; uint64_t events, revents; }` (`4.1.1 ssl.h.in:2541-2544`); `BIO_POLL_DESCRIPTOR` is defined in libcrypto's `bio.h.in` as `{ uint32_t type; union { int fd; void *custom; uintptr_t custom_ui; SSL *ssl; } value; }` (`openssl-4.1.1/include/openssl/bio.h.in:406-414`; same layout in 3.5.10 `:397-405`) | 32 / 8 |

The layout dump was produced with `clang -x c -fsyntax-only -Xclang -fdump-record-layouts-complete -I/opt/homebrew/opt/openssl@4/include -` (and `@3.5` for 3.5.9 headers); the types in 3.6.5 and 4.1.1 are textually identical for the common four (`openssl-3.6.5` vs `openssl-4.1.1` `ssl.h.in` struct blocks compare equal). `SRTP_PROTECTION_PROFILE` and `TLS_SESSION_TICKET_EXT` have identical field sequences in 3.0.22; their arm64 sizes are taken from the rebuilt 3.5/4.1 headers and are **INFERENCE** for an actual 3.0.22 arm64 build (same fields, same LP64 layout, not compiled from 3.0 headers).

`SSL_POLL_ITEM`'s embedded `BIO_POLL_DESCRIPTOR` is a cross-library layout dependency: the layout of a libssl public struct contains a libcrypto public struct. A replacement must use the system libcrypto's `BIO_POLL_DESCRIPTOR` definition (same 16-byte layout in both lines).

### 3.2 Opaque types

Opaque handles, with no public layout, are:

| Type | Declaration / evidence | Notes |
|---|---|---|
| `SSL`, `SSL_CTX` | `typedef struct ssl_st SSL; typedef struct ssl_ctx_st SSL_CTX;` (`openssl-3.0.22/include/openssl/types.h:186-187`; 4.1.1 `types.h:192-193`) | Callers may only hold pointers; the 4.x source adds an internal `SSL_CONNECTION` wrapper but the public type stays opaque. |
| `SSL_METHOD` | `ssl.h.in:232` (3.0), `:237` (4.1) | opaque |
| `SSL_CIPHER` | `ssl.h.in:233` (3.0), `:238` (4.1) | opaque |
| `SSL_SESSION` | `ssl.h.in:234` (3.0), `:239` (4.1) | opaque |
| `TLS_SIGALGS` | `ssl.h.in:235` (3.0), `:240` (4.1) | opaque |
| `SSL_CONF_CTX` | `ssl.h.in:236` (3.0), `:241` (4.1) | opaque |
| `SSL_COMP` | `ssl.h.in:237` in 3.0; moved to `include/openssl/comp.h.in:68` in 3.5+ | opaque; `ssl.h` includes `comp.h`, so source use is unaffected |
| `SSL_DANE` | `types.h:158` (3.0), `:164` (4.1) | opaque |
| `OSSL_ECHSTORE` | `types.h:243` (4.1; guarded by `OPENSSL_NO_ECH`), absent 3.x | opaque type for ECH store |
| `ssl_crock_st` | `typedef struct ssl_st *ssl_crock_st;` (`ssl.h.in:230` 3.0; `:235` 4.1) | pointer typedef, not a layout |

No other type in the listed libssl headers has a public layout. In particular, `SSL_SESSION` is not serializable by direct layout; callers use `i2d_SSL_SESSION`/`d2i_SSL_SESSION` (plus `d2i_SSL_SESSION_ex` added in 3.2), and `SSL_CIPHER`/`SSL_METHOD` are only accessible through accessors/pointers.

### 3.3 Enums and numeric type aliases

* `OSSL_HANDSHAKE_STATE`: anonymous enum typedef in `ssl.h.in` at 3.0.22 `:995-1046` / 3.6.5 `:1018-1073` / 4.1.1 `:1046-1105`. Counts/renumbering are in §8; this is an ABI-visible return type of `SSL_get_state()`.
* `SSL_CT_VALIDATION_PERMISSIVE = 0`, `SSL_CT_VALIDATION_STRICT = 1`: `enum` in `ssl.h.in` 3.0 `:2306-2309`, 4.1 `:2640-2643`; unchanged.
* `SSL_TICKET_STATUS` and `SSL_TICKET_RETURN` are `typedef int`, not enums (`ssl.h.in:2470,2489` in 3.0; `:2811,2830` in 4.1); the status constants `0..6` and return constants `0..4` are stable across all five trees.
* `SSL_ECH_STATUS_*` are macros (`ech.h:50-60` in 4.x), not an enum; the string values match between 4.0 and 4.1 (files identical).

### 3.4 What a shared codebase must switch on for types

* 3.0 build vs 3.6/4.x: the four QUIC/stream/poll structs do not exist in 3.0; 3.2 adds the first three and 3.3 adds `SSL_POLL_ITEM`.
* 4.0/4.1 adds only the opaque `OSSL_ECHSTORE`; no new visible-layout struct was added in 4.0 or 4.1.
* All visible-layout structs that exist in both lines are identical in shape; therefore a single Rust/FFI layout definition can be shared. Only the type's existence and the `OSSL_ECHSTORE` opaque handle need cfg-gating.
* `OSSL_HANDSHAKE_STATE` numeric values are not shared between 3.0 and 3.5/3.6 (renumbering); 4.0 and 4.1 share all pre-existing values, with 4.1 appending four values.


## 4. Control-command ABI: `SSL_ctrl`, `SSL_CTX_ctrl`, `SSL_callback_ctrl`, `SSL_CTX_callback_ctrl`

The control API is ABI not visible in the dynamic symbol table: callers compiled against a header macro emit a numeric command on the wire to `SSL_ctrl`/`SSL_CTX_ctrl` or a callback pointer through `SSL_callback_ctrl`/`SSL_CTX_callback_ctrl`. The public headers expose both the command constants and wrappers; applications can also call the four exported functions directly with any public command number. The implementation dispatch is layered:

* `ssl_lib.c` `SSL_ctrl()` handles a core set and otherwise calls `s->method->ssl_ctrl()` (`openssl-3.0.22/ssl/ssl_lib.c:2341-2433`; 3.6.5 `ssl_lib.c:2943`; 4.1.1 `:3312-3443`).
* `ssl3_ctrl()`/`ssl3_callback_ctrl()`/`ssl3_ctx_ctrl()`/`ssl3_ctx_callback_ctrl()` in `ssl/s3_lib.c` handle the protocol-specific remainder (`openssl-3.0.22/ssl/s3_lib.c:3838,4152,4179,4402`; 4.1.1 `:3963,4391,4426,4668`).
* `SSL_callback_ctrl()`/`SSL_CTX_callback_ctrl()` take the generic signature `long (SSL *, int, void (*)(void))` / `long (SSL_CTX *, int, void (*)(void))`; callers cast a typed callback to `void (*)(void)` and the implementation casts it back to the real type. The real signature is therefore not visible in the symbol table but is part of the behavioral contract (see §4.3). `SSL_CTX_set_msg_callback` and `SSL_set_msg_callback` are real functions that call `callback_ctrl(..., SSL_CTRL_SET_MSG_CALLBACK, ...)` (`openssl-3.0.22/ssl/ssl_lib.c:4656,4664`; 4.1.1 `:6406,6414`), so command 15 also matters even though it has no wrapper macro.

### 4.1 Command numbers and wrapper inventory

Counts by tree:

| Tree | Numeric command constants | Wrapper macros (direct) | Extra indirect wrapper macros | Total wrapper names |
|---|---:|---:|---:|---:|
| 3.0.22 | 108 | 143 | 5 | 148 |
| 3.5.10 | 112 | 147 | 5 | 152 |
| 3.6.5 | 114 | 149 | 5 | 154 |
| 4.0.4 | 114 | 149 | 5 | 154 |
| 4.1.1 | 114 | 149 | 5 | 154 |

All five trees have the same 5 indirect aliases and the same 114 numeric constants from 3.6 onward. **From 3.6.5 through 4.1.1 the wrapper definitions are identical** (same names, parameter lists, target functions, command names, command numbers, `larg`, and `parg` expressions; only source line numbers differ). The six wrappers absent in 3.0.22 are listed at the end of the table with availability `3.5+` or `3.6+`.

The table below is complete for the union (3.6.5 = 4.0.4 = 4.1.1): every direct wrapper macro plus the five indirect aliases. `larg` and `parg` are the expressions passed to the listed target; for callback targets the `larg / fp` cell is the callback cast. Availability means: `3.0+` present in all five trees; `3.5+` present in 3.5.10, 3.6.5, 4.0.4, 4.1.1 but absent 3.0.22; `3.6+` present only from 3.6.5 onward (and in both 4.x trees). The table is sorted by target and command number. Wrappers guarded by `#ifndef OPENSSL_NO_DEPRECATED_3_0` in all trees: `SSL_CTX_set_tmp_dh`, `SSL_set_tmp_dh`, `SSL_CTX_set_tmp_ecdh`, `SSL_set_tmp_ecdh`, `SSL_CTX_set_tlsext_ticket_key_cb`; the corresponding constants `SSL_CTRL_SET_TMP_DH` (3), `SSL_CTRL_SET_TMP_ECDH` (4), `SSL_CTRL_SET_TMP_DH_CB` (6), and `SSL_CTRL_SET_TLSEXT_TICKET_KEY_CB` (72) are similarly guarded (`openssl-3.6.5/include/openssl/ssl.h.in:1262-1264,1321`; `tls1.h:381-384`).

| Macro (parameters) | Target | Command (number) | larg / fp | parg | Available | Notes |
|---|---|---|---|---:|---|---|

| `SSL_set_tmp_dh(ssl, dh)` | `SSL_ctrl` | `SSL_CTRL_SET_TMP_DH` (3) | `0` | `(char *)(dh)` | 3.0+ |  |
| `SSL_set_tmp_ecdh(ssl, ecdh)` | `SSL_ctrl` | `SSL_CTRL_SET_TMP_ECDH` (4) | `0` | `(char *)(ecdh)` | 3.0+ |  |
| `SSL_num_renegotiations(ssl)` | `SSL_ctrl` | `SSL_CTRL_GET_NUM_RENEGOTIATIONS` (10) | `0` | `NULL` | 3.0+ |  |
| `SSL_clear_num_renegotiations(ssl)` | `SSL_ctrl` | `SSL_CTRL_CLEAR_NUM_RENEGOTIATIONS` (11) | `0` | `NULL` | 3.0+ |  |
| `SSL_total_renegotiations(ssl)` | `SSL_ctrl` | `SSL_CTRL_GET_TOTAL_RENEGOTIATIONS` (12) | `0` | `NULL` | 3.0+ |  |
| `SSL_set_msg_callback_arg(ssl, arg)` | `SSL_ctrl` | `SSL_CTRL_SET_MSG_CALLBACK_ARG` (16) | `0` | `(arg)` | 3.0+ |  |
| `SSL_set_mtu(ssl, mtu)` | `SSL_ctrl` | `SSL_CTRL_SET_MTU` (17) | `(mtu)` | `NULL` | 3.0+ |  |
| `SSL_get_mode(ssl)` | `SSL_ctrl` | `SSL_CTRL_MODE` (33) | `0` | `NULL` | 3.0+ |  |
| `SSL_set_mode(ssl, op)` | `SSL_ctrl` | `SSL_CTRL_MODE` (33) | `(op)` | `NULL` | 3.0+ |  |
| `SSL_get_max_cert_list(ssl)` | `SSL_ctrl` | `SSL_CTRL_GET_MAX_CERT_LIST` (50) | `0` | `NULL` | 3.0+ |  |
| `SSL_set_max_cert_list(ssl, m)` | `SSL_ctrl` | `SSL_CTRL_SET_MAX_CERT_LIST` (51) | `m` | `NULL` | 3.0+ |  |
| `SSL_set_max_send_fragment(ssl, m)` | `SSL_ctrl` | `SSL_CTRL_SET_MAX_SEND_FRAGMENT` (52) | `m` | `NULL` | 3.0+ |  |
| `SSL_set_tlsext_host_name(s, name)` | `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_HOSTNAME` (55) | `TLSEXT_NAMETYPE_host_name` | `(void *)name` | 3.0+ |  |
| `SSL_set_tlsext_debug_arg(ssl, arg)` | `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_DEBUG_ARG` (57) | `0` | `arg` | 3.0+ |  |
| `SSL_set_tlsext_status_type(ssl, type)` | `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE` (65) | `type` | `NULL` | 3.0+ |  |
| `SSL_get_tlsext_status_exts(ssl, arg)` | `SSL_ctrl` | `SSL_CTRL_GET_TLSEXT_STATUS_REQ_EXTS` (66) | `0` | `arg` | 3.0+ |  |
| `SSL_set_tlsext_status_exts(ssl, arg)` | `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_STATUS_REQ_EXTS` (67) | `0` | `arg` | 3.0+ |  |
| `SSL_get_tlsext_status_ids(ssl, arg)` | `SSL_ctrl` | `SSL_CTRL_GET_TLSEXT_STATUS_REQ_IDS` (68) | `0` | `arg` | 3.0+ |  |
| `SSL_set_tlsext_status_ids(ssl, arg)` | `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_STATUS_REQ_IDS` (69) | `0` | `arg` | 3.0+ |  |
| `SSL_get_tlsext_status_ocsp_resp(ssl, arg)` | `SSL_ctrl` | `SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP` (70) | `0` | `arg` | 3.0+ |  |
| `SSL_set_tlsext_status_ocsp_resp(ssl, arg, arglen)` | `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP` (71) | `arglen` | `arg` | 3.0+ |  |
| `DTLSv1_get_timeout(ssl, arg)` | `SSL_ctrl` | `DTLS_CTRL_GET_TIMEOUT` (73) | `0` | `(void *)(arg)` | 3.0+ |  |
| `DTLSv1_handle_timeout(ssl)` | `SSL_ctrl` | `DTLS_CTRL_HANDLE_TIMEOUT` (74) | `0` | `NULL` | 3.0+ |  |
| `SSL_get_secure_renegotiation_support(ssl)` | `SSL_ctrl` | `SSL_CTRL_GET_RI_SUPPORT` (76) | `0` | `NULL` | 3.0+ |  |
| `SSL_clear_mode(ssl, op)` | `SSL_ctrl` | `SSL_CTRL_CLEAR_MODE` (78) | `(op)` | `NULL` | 3.0+ |  |
| `SSL_clear_chain_certs(s)` | `SSL_ctrl` | `SSL_CTRL_CHAIN` (88) | `0` | `(char *)(NULL)` | 3.0+ | via SSL_set0_chain(s, NULL) |
| `SSL_set0_chain(s, sk)` | `SSL_ctrl` | `SSL_CTRL_CHAIN` (88) | `0` | `(char *)(sk)` | 3.0+ |  |
| `SSL_set1_chain(s, sk)` | `SSL_ctrl` | `SSL_CTRL_CHAIN` (88) | `1` | `(char *)(sk)` | 3.0+ |  |
| `SSL_add0_chain_cert(s, x509)` | `SSL_ctrl` | `SSL_CTRL_CHAIN_CERT` (89) | `0` | `(char *)(x509)` | 3.0+ |  |
| `SSL_add1_chain_cert(s, x509)` | `SSL_ctrl` | `SSL_CTRL_CHAIN_CERT` (89) | `1` | `(char *)(x509)` | 3.0+ |  |
| `SSL_get1_groups(s, glist)` | `SSL_ctrl` | `SSL_CTRL_GET_GROUPS` (90) | `0` | `(int *)(glist)` | 3.0+ |  |
| `SSL_set1_groups(s, glist, glistlen)` | `SSL_ctrl` | `SSL_CTRL_SET_GROUPS` (91) | `glistlen` | `(char *)(glist)` | 3.0+ |  |
| `SSL_set1_groups_list(s, str)` | `SSL_ctrl` | `SSL_CTRL_SET_GROUPS_LIST` (92) | `0` | `(char *)(str)` | 3.0+ |  |
| `SSL_get_shared_group(s, n)` | `SSL_ctrl` | `SSL_CTRL_GET_SHARED_GROUP` (93) | `n` | `NULL` | 3.0+ |  |
| `SSL_set1_sigalgs(s, slist, slistlen)` | `SSL_ctrl` | `SSL_CTRL_SET_SIGALGS` (97) | `slistlen` | `(int *)(slist)` | 3.0+ |  |
| `SSL_set1_sigalgs_list(s, str)` | `SSL_ctrl` | `SSL_CTRL_SET_SIGALGS_LIST` (98) | `0` | `(char *)(str)` | 3.0+ |  |
| `SSL_set_cert_flags(s, op)` | `SSL_ctrl` | `SSL_CTRL_CERT_FLAGS` (99) | `(op)` | `NULL` | 3.0+ |  |
| `SSL_clear_cert_flags(s, op)` | `SSL_ctrl` | `SSL_CTRL_CLEAR_CERT_FLAGS` (100) | `(op)` | `NULL` | 3.0+ |  |
| `SSL_set1_client_sigalgs(s, slist, slistlen)` | `SSL_ctrl` | `SSL_CTRL_SET_CLIENT_SIGALGS` (101) | `slistlen` | `(int *)(slist)` | 3.0+ |  |
| `SSL_set1_client_sigalgs_list(s, str)` | `SSL_ctrl` | `SSL_CTRL_SET_CLIENT_SIGALGS_LIST` (102) | `0` | `(char *)(str)` | 3.0+ |  |
| `SSL_get0_certificate_types(s, clist)` | `SSL_ctrl` | `SSL_CTRL_GET_CLIENT_CERT_TYPES` (103) | `0` | `(char *)(clist)` | 3.0+ |  |
| `SSL_set1_client_certificate_types(s, clist, clistlen)` | `SSL_ctrl` | `SSL_CTRL_SET_CLIENT_CERT_TYPES` (104) | `clistlen` | `(char *)(clist)` | 3.0+ |  |
| `SSL_build_cert_chain(s, flags)` | `SSL_ctrl` | `SSL_CTRL_BUILD_CERT_CHAIN` (105) | `flags` | `NULL` | 3.0+ |  |
| `SSL_set0_verify_cert_store(s, st)` | `SSL_ctrl` | `SSL_CTRL_SET_VERIFY_CERT_STORE` (106) | `0` | `(char *)(st)` | 3.0+ |  |
| `SSL_set1_verify_cert_store(s, st)` | `SSL_ctrl` | `SSL_CTRL_SET_VERIFY_CERT_STORE` (106) | `1` | `(char *)(st)` | 3.0+ |  |
| `SSL_set0_chain_cert_store(s, st)` | `SSL_ctrl` | `SSL_CTRL_SET_CHAIN_CERT_STORE` (107) | `0` | `(char *)(st)` | 3.0+ |  |
| `SSL_set1_chain_cert_store(s, st)` | `SSL_ctrl` | `SSL_CTRL_SET_CHAIN_CERT_STORE` (107) | `1` | `(char *)(st)` | 3.0+ |  |
| `SSL_get_peer_signature_nid(s, pn)` | `SSL_ctrl` | `SSL_CTRL_GET_PEER_SIGNATURE_NID` (108) | `0` | `pn` | 3.0+ |  |
| `SSL_get_peer_tmp_key(s, pk)` | `SSL_ctrl` | `SSL_CTRL_GET_PEER_TMP_KEY` (109) | `0` | `pk` | 3.0+ |  |
| `SSL_get_server_tmp_key(s, pk)` | `SSL_ctrl` | `SSL_CTRL_GET_PEER_TMP_KEY` (109) | `0` | `pk` | 3.0+ | via SSL_get_peer_tmp_key(s, pk) |
| `SSL_get0_raw_cipherlist(s, plst)` | `SSL_ctrl` | `SSL_CTRL_GET_RAW_CIPHERLIST` (110) | `0` | `plst` | 3.0+ |  |
| `SSL_get0_ec_point_formats(s, plst)` | `SSL_ctrl` | `SSL_CTRL_GET_EC_POINT_FORMATS` (111) | `0` | `plst` | 3.0+ |  |
| `SSL_get0_chain_certs(s, px509)` | `SSL_ctrl` | `SSL_CTRL_GET_CHAIN_CERTS` (115) | `0` | `px509` | 3.0+ |  |
| `SSL_select_current_cert(s, x509)` | `SSL_ctrl` | `SSL_CTRL_SELECT_CURRENT_CERT` (116) | `0` | `(char *)(x509)` | 3.0+ |  |
| `SSL_set_current_cert(s, op)` | `SSL_ctrl` | `SSL_CTRL_SET_CURRENT_CERT` (117) | `op` | `NULL` | 3.0+ |  |
| `SSL_set_dh_auto(s, onoff)` | `SSL_ctrl` | `SSL_CTRL_SET_DH_AUTO` (118) | `onoff` | `NULL` | 3.0+ |  |
| `DTLS_set_link_mtu(ssl, mtu)` | `SSL_ctrl` | `DTLS_CTRL_SET_LINK_MTU` (120) | `(mtu)` | `NULL` | 3.0+ |  |
| `DTLS_get_link_min_mtu(ssl)` | `SSL_ctrl` | `DTLS_CTRL_GET_LINK_MIN_MTU` (121) | `0` | `NULL` | 3.0+ |  |
| `SSL_get_extms_support(s)` | `SSL_ctrl` | `SSL_CTRL_GET_EXTMS_SUPPORT` (122) | `0` | `NULL` | 3.0+ |  |
| `SSL_set_min_proto_version(s, version)` | `SSL_ctrl` | `SSL_CTRL_SET_MIN_PROTO_VERSION` (123) | `version` | `NULL` | 3.0+ |  |
| `SSL_set_max_proto_version(s, version)` | `SSL_ctrl` | `SSL_CTRL_SET_MAX_PROTO_VERSION` (124) | `version` | `NULL` | 3.0+ |  |
| `SSL_set_split_send_fragment(ssl, m)` | `SSL_ctrl` | `SSL_CTRL_SET_SPLIT_SEND_FRAGMENT` (125) | `m` | `NULL` | 3.0+ |  |
| `SSL_set_max_pipelines(ssl, m)` | `SSL_ctrl` | `SSL_CTRL_SET_MAX_PIPELINES` (126) | `m` | `NULL` | 3.0+ |  |
| `SSL_get_tlsext_status_type(ssl)` | `SSL_ctrl` | `SSL_CTRL_GET_TLSEXT_STATUS_REQ_TYPE` (127) | `0` | `NULL` | 3.0+ |  |
| `SSL_get_min_proto_version(s)` | `SSL_ctrl` | `SSL_CTRL_GET_MIN_PROTO_VERSION` (130) | `0` | `NULL` | 3.0+ |  |
| `SSL_get_max_proto_version(s)` | `SSL_ctrl` | `SSL_CTRL_GET_MAX_PROTO_VERSION` (131) | `0` | `NULL` | 3.0+ |  |
| `SSL_get_signature_nid(s, pn)` | `SSL_ctrl` | `SSL_CTRL_GET_SIGNATURE_NID` (132) | `0` | `pn` | 3.0+ |  |
| `SSL_get_tmp_key(s, pk)` | `SSL_ctrl` | `SSL_CTRL_GET_TMP_KEY` (133) | `0` | `pk` | 3.0+ |  |
| `SSL_get_negotiated_group(s)` | `SSL_ctrl` | `SSL_CTRL_GET_NEGOTIATED_GROUP` (134) | `0` | `NULL` | 3.0+ |  |
| `SSL_get0_iana_groups(s, plst)` | `SSL_ctrl` | `SSL_CTRL_GET_IANA_GROUPS` (135) | `0` | `(uint16_t **)(plst)` | 3.5+ |  |
| `SSL_set_retry_verify(ssl)` | `SSL_ctrl` | `SSL_CTRL_SET_RETRY_VERIFY` (136) | `0` | `NULL` | 3.0+ |  |
| `SSL_get0_verify_cert_store(s, st)` | `SSL_ctrl` | `SSL_CTRL_GET_VERIFY_CERT_STORE` (137) | `0` | `(char *)(st)` | 3.0+ |  |
| `SSL_get0_chain_cert_store(s, st)` | `SSL_ctrl` | `SSL_CTRL_GET_CHAIN_CERT_STORE` (138) | `0` | `(char *)(st)` | 3.0+ |  |
| `SSL_get0_signature_name(s, str)` | `SSL_ctrl` | `SSL_CTRL_GET_SIGNATURE_NAME` (140) | `0` | `(1 ? (str) : (const char **)NULL)` | 3.5+ |  |
| `SSL_get0_peer_signature_name(s, str)` | `SSL_ctrl` | `SSL_CTRL_GET_PEER_SIGNATURE_NAME` (141) | `0` | `(1 ? (str) : (const char **)NULL)` | 3.5+ |  |
| `SSL_get0_tlsext_status_ocsp_resp_ex(ssl, arg)` | `SSL_ctrl` | `SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP_EX` (142) | `0` | `arg` | 3.6+ |  |
| `SSL_set0_tlsext_status_ocsp_resp_ex(ssl, arg)` | `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP_EX` (143) | `0` | `arg` | 3.6+ |  |
| `SSL_set_tlsext_debug_callback(ssl, cb)` | `SSL_callback_ctrl` | `SSL_CTRL_SET_TLSEXT_DEBUG_CB` (56) | `(void (*)(void))cb` | `—` | 3.0+ |  |
| `SSL_CTX_set_tmp_dh(ctx, dh)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TMP_DH` (3) | `0` | `(char *)(dh)` | 3.0+ |  |
| `SSL_CTX_set_tmp_ecdh(ctx, ecdh)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TMP_ECDH` (4) | `0` | `(char *)(ecdh)` | 3.0+ |  |
| `SSL_CTX_add_extra_chain_cert(ctx, x509)` | `SSL_CTX_ctrl` | `SSL_CTRL_EXTRA_CHAIN_CERT` (14) | `0` | `(char *)(x509)` | 3.0+ |  |
| `SSL_CTX_set_msg_callback_arg(ctx, arg)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MSG_CALLBACK_ARG` (16) | `0` | `(arg)` | 3.0+ |  |
| `SSL_CTX_sess_number(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_SESS_NUMBER` (20) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_sess_connect(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_SESS_CONNECT` (21) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_sess_connect_good(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_SESS_CONNECT_GOOD` (22) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_sess_connect_renegotiate(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_SESS_CONNECT_RENEGOTIATE` (23) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_sess_accept(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_SESS_ACCEPT` (24) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_sess_accept_good(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_SESS_ACCEPT_GOOD` (25) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_sess_accept_renegotiate(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_SESS_ACCEPT_RENEGOTIATE` (26) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_sess_hits(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_SESS_HIT` (27) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_sess_cb_hits(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_SESS_CB_HIT` (28) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_sess_misses(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_SESS_MISSES` (29) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_sess_timeouts(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_SESS_TIMEOUTS` (30) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_sess_cache_full(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_SESS_CACHE_FULL` (31) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_get_mode(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_MODE` (33) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_set_mode(ctx, op)` | `SSL_CTX_ctrl` | `SSL_CTRL_MODE` (33) | `(op)` | `NULL` | 3.0+ |  |
| `SSL_CTX_get_default_read_ahead(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_READ_AHEAD` (40) | `0` | `NULL` | 3.0+ | via SSL_CTX_get_read_ahead(ctx) |
| `SSL_CTX_get_read_ahead(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_READ_AHEAD` (40) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_set_default_read_ahead(ctx, m)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_READ_AHEAD` (41) | `m` | `NULL` | 3.0+ | via SSL_CTX_set_read_ahead(ctx, m) |
| `SSL_CTX_set_read_ahead(ctx, m)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_READ_AHEAD` (41) | `m` | `NULL` | 3.0+ |  |
| `SSL_CTX_sess_set_cache_size(ctx, t)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_SESS_CACHE_SIZE` (42) | `t` | `NULL` | 3.0+ |  |
| `SSL_CTX_sess_get_cache_size(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_SESS_CACHE_SIZE` (43) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_set_session_cache_mode(ctx, m)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_SESS_CACHE_MODE` (44) | `m` | `NULL` | 3.0+ |  |
| `SSL_CTX_get_session_cache_mode(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_SESS_CACHE_MODE` (45) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_get_max_cert_list(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_MAX_CERT_LIST` (50) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_set_max_cert_list(ctx, m)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MAX_CERT_LIST` (51) | `m` | `NULL` | 3.0+ |  |
| `SSL_CTX_set_max_send_fragment(ctx, m)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MAX_SEND_FRAGMENT` (52) | `m` | `NULL` | 3.0+ |  |
| `SSL_CTX_set_tlsext_servername_arg(ctx, arg)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG` (54) | `0` | `arg` | 3.0+ |  |
| `SSL_CTX_get_tlsext_ticket_keys(ctx, keys, keylen)` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_TLSEXT_TICKET_KEYS` (58) | `keylen` | `keys` | 3.0+ |  |
| `SSL_CTX_set_tlsext_ticket_keys(ctx, keys, keylen)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TLSEXT_TICKET_KEYS` (59) | `keylen` | `keys` | 3.0+ |  |
| `SSL_CTX_set_tlsext_status_arg(ssl, arg)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG` (64) | `0` | `arg` | 3.0+ |  |
| `SSL_CTX_set_tlsext_status_type(ssl, type)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE` (65) | `type` | `NULL` | 3.0+ |  |
| `SSL_CTX_clear_mode(ctx, op)` | `SSL_CTX_ctrl` | `SSL_CTRL_CLEAR_MODE` (78) | `(op)` | `NULL` | 3.0+ |  |
| `SSL_CTX_get_extra_chain_certs(ctx, px509)` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_EXTRA_CHAIN_CERTS` (82) | `0` | `px509` | 3.0+ |  |
| `SSL_CTX_get_extra_chain_certs_only(ctx, px509)` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_EXTRA_CHAIN_CERTS` (82) | `1` | `px509` | 3.0+ |  |
| `SSL_CTX_clear_extra_chain_certs(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_CLEAR_EXTRA_CHAIN_CERTS` (83) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_clear_chain_certs(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_CHAIN` (88) | `0` | `(char *)(NULL)` | 3.0+ | via SSL_CTX_set0_chain(ctx, NULL) |
| `SSL_CTX_set0_chain(ctx, sk)` | `SSL_CTX_ctrl` | `SSL_CTRL_CHAIN` (88) | `0` | `(char *)(sk)` | 3.0+ |  |
| `SSL_CTX_set1_chain(ctx, sk)` | `SSL_CTX_ctrl` | `SSL_CTRL_CHAIN` (88) | `1` | `(char *)(sk)` | 3.0+ |  |
| `SSL_CTX_add0_chain_cert(ctx, x509)` | `SSL_CTX_ctrl` | `SSL_CTRL_CHAIN_CERT` (89) | `0` | `(char *)(x509)` | 3.0+ |  |
| `SSL_CTX_add1_chain_cert(ctx, x509)` | `SSL_CTX_ctrl` | `SSL_CTRL_CHAIN_CERT` (89) | `1` | `(char *)(x509)` | 3.0+ |  |
| `SSL_CTX_set1_groups(ctx, glist, glistlen)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_GROUPS` (91) | `glistlen` | `(int *)(glist)` | 3.0+ |  |
| `SSL_CTX_set1_groups_list(ctx, s)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_GROUPS_LIST` (92) | `0` | `(char *)(s)` | 3.0+ |  |
| `SSL_CTX_set1_sigalgs(ctx, slist, slistlen)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_SIGALGS` (97) | `slistlen` | `(int *)(slist)` | 3.0+ |  |
| `SSL_CTX_set1_sigalgs_list(ctx, s)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_SIGALGS_LIST` (98) | `0` | `(char *)(s)` | 3.0+ |  |
| `SSL_CTX_set_cert_flags(ctx, op)` | `SSL_CTX_ctrl` | `SSL_CTRL_CERT_FLAGS` (99) | `(op)` | `NULL` | 3.0+ |  |
| `SSL_CTX_clear_cert_flags(ctx, op)` | `SSL_CTX_ctrl` | `SSL_CTRL_CLEAR_CERT_FLAGS` (100) | `(op)` | `NULL` | 3.0+ |  |
| `SSL_CTX_set1_client_sigalgs(ctx, slist, slistlen)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_CLIENT_SIGALGS` (101) | `slistlen` | `(int *)(slist)` | 3.0+ |  |
| `SSL_CTX_set1_client_sigalgs_list(ctx, s)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_CLIENT_SIGALGS_LIST` (102) | `0` | `(char *)(s)` | 3.0+ |  |
| `SSL_CTX_set1_client_certificate_types(ctx, clist, clistlen)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_CLIENT_CERT_TYPES` (104) | `clistlen` | `(char *)(clist)` | 3.0+ |  |
| `SSL_CTX_build_cert_chain(ctx, flags)` | `SSL_CTX_ctrl` | `SSL_CTRL_BUILD_CERT_CHAIN` (105) | `flags` | `NULL` | 3.0+ |  |
| `SSL_CTX_set0_verify_cert_store(ctx, st)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_VERIFY_CERT_STORE` (106) | `0` | `(char *)(st)` | 3.0+ |  |
| `SSL_CTX_set1_verify_cert_store(ctx, st)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_VERIFY_CERT_STORE` (106) | `1` | `(char *)(st)` | 3.0+ |  |
| `SSL_CTX_set0_chain_cert_store(ctx, st)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_CHAIN_CERT_STORE` (107) | `0` | `(char *)(st)` | 3.0+ |  |
| `SSL_CTX_set1_chain_cert_store(ctx, st)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_CHAIN_CERT_STORE` (107) | `1` | `(char *)(st)` | 3.0+ |  |
| `SSL_CTX_get0_chain_certs(ctx, px509)` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_CHAIN_CERTS` (115) | `0` | `px509` | 3.0+ |  |
| `SSL_CTX_select_current_cert(ctx, x509)` | `SSL_CTX_ctrl` | `SSL_CTRL_SELECT_CURRENT_CERT` (116) | `0` | `(char *)(x509)` | 3.0+ |  |
| `SSL_CTX_set_current_cert(ctx, op)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_CURRENT_CERT` (117) | `op` | `NULL` | 3.0+ |  |
| `SSL_CTX_set_dh_auto(ctx, onoff)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_DH_AUTO` (118) | `onoff` | `NULL` | 3.0+ |  |
| `SSL_CTX_set_min_proto_version(ctx, version)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MIN_PROTO_VERSION` (123) | `version` | `NULL` | 3.0+ |  |
| `SSL_CTX_set_max_proto_version(ctx, version)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MAX_PROTO_VERSION` (124) | `version` | `NULL` | 3.0+ |  |
| `SSL_CTX_set_split_send_fragment(ctx, m)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_SPLIT_SEND_FRAGMENT` (125) | `m` | `NULL` | 3.0+ |  |
| `SSL_CTX_set_max_pipelines(ctx, m)` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MAX_PIPELINES` (126) | `m` | `NULL` | 3.0+ |  |
| `SSL_CTX_get_tlsext_status_type(ssl)` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_TLSEXT_STATUS_REQ_TYPE` (127) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_get_tlsext_status_cb(ssl, cb)` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_TLSEXT_STATUS_REQ_CB` (128) | `0` | `(void *)cb` | 3.0+ |  |
| `SSL_CTX_get_tlsext_status_arg(ssl, arg)` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_TLSEXT_STATUS_REQ_CB_ARG` (129) | `0` | `arg` | 3.0+ |  |
| `SSL_CTX_get_min_proto_version(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_MIN_PROTO_VERSION` (130) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_get_max_proto_version(ctx)` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_MAX_PROTO_VERSION` (131) | `0` | `NULL` | 3.0+ |  |
| `SSL_CTX_get0_verify_cert_store(ctx, st)` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_VERIFY_CERT_STORE` (137) | `0` | `(char *)(st)` | 3.0+ |  |
| `SSL_CTX_get0_chain_cert_store(ctx, st)` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_CHAIN_CERT_STORE` (138) | `0` | `(char *)(st)` | 3.0+ |  |
| `SSL_CTX_get0_implemented_groups(ctx, all, out)` | `SSL_CTX_ctrl` | `SSL_CTRL_GET0_IMPLEMENTED_GROUPS` (139) | `all` | `(STACK_OF(OPENSSL_CSTRING) *)(out)` | 3.5+ |  |
| `SSL_CTX_set_tlsext_servername_callback(ctx, cb)` | `SSL_CTX_callback_ctrl` | `SSL_CTRL_SET_TLSEXT_SERVERNAME_CB` (53) | `(void (*)(void))cb` | `—` | 3.0+ |  |
| `SSL_CTX_set_tlsext_status_cb(ssl, cb)` | `SSL_CTX_callback_ctrl` | `SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB` (63) | `(void (*)(void))cb` | `—` | 3.0+ |  |
| `SSL_CTX_set_tlsext_ticket_key_cb(ssl, cb)` | `SSL_CTX_callback_ctrl` | `SSL_CTRL_SET_TLSEXT_TICKET_KEY_CB` (72) | `(void (*)(void))cb` | `—` | 3.0+ |  |


### 4.2 Commands used without a public wrapper, aliases, and collisions

`SSL_CTX_ctrl`/`SSL_ctrl`/callback ctrl accept public numeric commands even where no wrapper macro exists. The 12 numeric constants with no wrapper macro are (all present since 3.0; all still exported/defined in 3.6.5 and 4.1.1):

| Command | Value | Use / callback signature where applicable |
|---|---:|---|
| `SSL_CTRL_SET_TMP_DH_CB` | 6 | callback ctrl on SSL/SSL_CTX; real type `DH *(*)(SSL *, int, int)` (`s3_lib.c:4158,4406` in 3.0; `4401,4672` in 4.1) |
| `SSL_CTRL_GET_CLIENT_CERT_REQUEST` | 9 | read-only query, handled in `ssl3_ctrl()` |
| `SSL_CTRL_GET_FLAGS` | 13 | read-only query |
| `SSL_CTRL_SET_MSG_CALLBACK` | 15 | callback ctrl; real type `void (*)(int write_p, int version, int content_type, const void *buf, size_t len, SSL *ssl, void *arg)` (`ssl_lib.c:2438,2586` in 3.0; `3588` in 4.1; SSL-object path `s3_lib.c:4417` in 4.1) |
| `SSL_CTRL_SET_SRP_VERIFY_PARAM_CB` | 76 | duplicate numeric value with `SSL_CTRL_GET_RI_SUPPORT`; callback ctrl type `int (*)(SSL *, void *)` (`s3_lib.c:4428,4430` 3.0; `4694,4696` 4.1) |
| `SSL_CTRL_SET_SRP_GIVE_CLIENT_PWD_CB` | 77 | callback ctrl type `char *(*)(SSL *, void *)` (`s3_lib.c:4436-4438` 3.0; `4702-4704` 4.1) |
| `SSL_CTRL_SET_SRP_ARG` | 78 | duplicate numeric value with `SSL_CTRL_CLEAR_MODE`; reached via `SSL_CTX_set_srp_cb_arg()` -> `ssl3_ctx_ctrl()` (`tls_srp.c:530`; `s3_lib.c:4542` in 3.6) |
| `SSL_CTRL_SET_TLS_EXT_SRP_USERNAME` | 79 | duplicate numeric value with `SSL_CTRL_SET_NOT_RESUMABLE_SESS_CB`; data ctrl via `tls1_ctx_ctrl` (`tls_srp.c:507`) |
| `SSL_CTRL_SET_TLS_EXT_SRP_USERNAME_CB` | 75 | callback ctrl type `int (*)(SSL *, int *, void *)` (`s3_lib.c:4432-4434` 3.0; `4698-4700` 4.1) |
| `SSL_CTRL_SET_TLS_EXT_SRP_STRENGTH` | 80 | data ctrl (`tls_srp.c:517`; `s3_lib.c:4303` 3.0 / `4554` 4.1) |
| `SSL_CTRL_SET_TLS_EXT_SRP_PASSWORD` | 81 | data ctrl (`tls_srp.c:512`; `s3_lib.c:4289` 3.0 / `4540` 4.1) |
| `SSL_CTRL_SET_NOT_RESUMABLE_SESS_CB` | 79 | callback ctrl type `int (*)(SSL *, int)`; called by the public not-resumable-session callback setters (`ssl_lib.c:5965,5973` 3.6; `s3_lib.c:4692,4707` 4.1) |

Five public macro aliases resolve to the same numbers (all 3.0+):

* `SSL_CTRL_GET_SERVER_TMP_KEY` -> `SSL_CTRL_GET_PEER_TMP_KEY` (109)
* `SSL_CTRL_GET_CURVES` -> `SSL_CTRL_GET_GROUPS` (90)
* `SSL_CTRL_SET_CURVES` -> `SSL_CTRL_SET_GROUPS` (91)
* `SSL_CTRL_SET_CURVES_LIST` -> `SSL_CTRL_SET_GROUPS_LIST` (92)
* `SSL_CTRL_GET_SHARED_CURVE` -> `SSL_CTRL_GET_SHARED_GROUP` (93)

The duplicate numeric values are real:

| Number | Constants sharing it |
|---:|---|
| 6 | `SSL_CTRL_SET_TMP_DH_CB` (callback ctrl) |
| 76 | `SSL_CTRL_SET_SRP_VERIFY_PARAM_CB` (callback ctrl) and `SSL_CTRL_GET_RI_SUPPORT` (data ctrl) |
| 78 | `SSL_CTRL_SET_SRP_ARG` (SRP context ctrl path) and `SSL_CTRL_CLEAR_MODE` (SSL/SSL_CTX mode ctrl) |
| 79 | `SSL_CTRL_SET_TLS_EXT_SRP_USERNAME` (SRP context ctrl path) and `SSL_CTRL_SET_NOT_RESUMABLE_SESS_CB` (callback ctrl) |

Therefore a replacement must dispatch on the called API (and when required on compile-time feature/context), not assume a command number alone identifies a single operation. The 3.0 table has the same collisions; the 3.6 additions 142/143 do not collide.

### 4.3 Callback pointer types hidden behind `callback_ctrl`

Because the exported signature is `void (*)(void)`, the ABI burden is the real callback signature:

| Command | Callback target | Real callback signature | Implementation cast |
|---:|---|---|---|
| 6 | `SSL`/`SSL_CTX` | `DH *(*)(SSL *, int, int)` | `s3_lib.c:4158-4160` (3.0), `4401-4404` (4.1) |
| 15 | `SSL`/`SSL_CTX` | `void (*)(int write_p, int version, int content_type, const void *buf, size_t len, SSL *ssl, void *arg)` | `ssl_lib.c:2438-2441,2586-2589` (3.0); `ssl_lib.c:3588-3591` (4.1 ctx); `s3_lib.c:4417-4419` (4.1 SSL) |
| 53 | `SSL_CTX` | `int (*)(SSL *, int *, void *)` | `s3_lib.c:4410-4412` (3.0), `4676-4678` (4.1) |
| 56 | `SSL` | `void (*)(SSL *, int, int, const unsigned char *, int, void *)` | `s3_lib.c:4163-4166` (3.0), `4406-4409` (4.1) |
| 63 | `SSL_CTX` | `int (*)(SSL *, void *)` | `s3_lib.c:4414-4416` (3.0), `4680-4682` (4.1) |
| 72 | `SSL_CTX` | `int (*)(SSL *, unsigned char *, unsigned char *, EVP_CIPHER_CTX *, HMAC_CTX *, int)` (deprecated form) | `s3_lib.c:4419-4424` (3.0), `4685-4690` (4.1) |
| 75 | `SSL_CTX` | `int (*)(SSL *, int *, void *)` | `s3_lib.c:4432-4434` (3.0), `4698-4700` (4.1) |
| 76 | `SSL_CTX` | `int (*)(SSL *, void *)` | `s3_lib.c:4428-4430` (3.0), `4694-4696` (4.1) |
| 77 | `SSL_CTX` | `char *(*)(SSL *, void *)` | `s3_lib.c:4436-4438` (3.0), `4702-4704` (4.1) |
| 79 | `SSL`/`SSL_CTX` | `int (*)(SSL *, int)` | `s3_lib.c:4441-4443` (3.0), `4707-4709` (4.1) |

Commands 15/53/56/63/72/75/76/77/79 are exposed through macros or direct functions; 6 has no wrapper. The newer EVP ticket callback (`SSL_CTX_set_tlsext_ticket_key_evp_cb`) is **not** a `callback_ctrl` command: it assigns `ctx->ext.ticket_key_evp_cb` directly (`s3_lib.c:4716-4720` in 4.1; callback type `int (*)(SSL *, unsigned char *, unsigned char *, EVP_CIPHER_CTX *, EVP_MAC_CTX *, int)` in `tls1.h:385`). Command 72 remains available for old binaries but is guarded by the deprecated-3.0 conditional.

### 4.4 Differences across the target lines

* **3.0.22 -> 3.6.5:** no number removed or renumbered. Additions: 135 (`GET_IANA_GROUPS`) and 140/141 (signature name), 139 (`GET0_IMPLEMENTED_GROUPS`) by 3.5; 142/143 (`GET`/`SET TLSEXT_STATUS_REQ_OCSP_RESP_EX`) in 3.6. All six wrappers are in the table. 3.6.5's 142/143 are implemented via normal `SSL_ctrl` (`tls1.h:327-330`) and have no exported function symbols.
* **3.6.5 -> 4.0.4 -> 4.1.1:** command constants, wrapper bodies, parameter lists, and numbers are unchanged. The semantic difference is which protocol methods remain: commands for removed fixed-version methods are not in the control table (methods were direct symbols), while `SSL_OP_*` values and control paths such as `SSL_CTX_set_tmp_dh` remain. `SSL_CTRL_SET_TMP_DH` etc. still dispatch in 4.1 (`s3_lib.c:4430`, `4018`, etc.), even though 4.0 removed SSLv3 and the old protocol-method constructors.
* **Callers using raw numbers:** The public constants are ABI; the wrapper macro bodies are source ABI. A replacement must implement the exact `larg`/`parg` interpretation shown in the table, including the indirect aliases and the duplicate-number contexts.


## 5. The `libssl` / `libcrypto` boundary

### 5.1 What libssl actually imports

Commands run on the installed dylibs:

```
nm -m /opt/homebrew/opt/openssl@3.5/lib/libssl.dylib | grep '(from libcrypto)'
nm -m /opt/homebrew/opt/openssl@4/lib/libssl.dylib | grep '(from libcrypto)'
nm -u /opt/homebrew/opt/openssl@3.5/lib/libcrypto.3.dylib | grep -E 'SSL|ssl'
nm -u /opt/homebrew/opt/openssl@4/lib/libcrypto.4.dylib | grep -E 'SSL|ssl'
otool -L /opt/homebrew/opt/openssl@3.5/lib/libcrypto.3.dylib
otool -L /opt/homebrew/opt/openssl@4/lib/libcrypto.4.dylib
```

Results:

| libssl build | Undefined symbols from libcrypto | From libSystem | Total undefined | libcrypto imports absent from public `libcrypto.num` | Imports declared only in `include/internal` |
|---|---:|---:|---:|---:|---|
| Homebrew 3.5.9 | 547 | 48 | 595 | 0 | 5 |
| Homebrew 4.1.0 | 584 | 50 | 634 | 0 | 5 |
| Debian 3.6.5 (amd64 .deb, ELF verneed) | 569 OpenSSL-versioned imports | (libc/system imports omitted here) | — | 0 against 3.6.5 `libcrypto.num` | 5 |
| Arch 4.1.1 (x86_64 package, ELF verneed) | 578 OpenSSL-versioned imports | — | — | 0 against 4.1.1 `libcrypto.num` | 5 |

For the two Homebrew binaries every libcrypto import was present in the matching `util/libcrypto.num` *and* in the actual `nm -gU` export list of the installed libcrypto (547/547 and 584/584). The Debian 3.6.5 and Arch 4.1.1 checks were against the source `libcrypto.num` (569/569 and 578/578). The first two columns are counts of distinct names; the exact name-to-version mapping was parsed from ELF `.gnu.version_r`.

The five imports that are present in `libcrypto.num` and exported by libcrypto but are **not declared in any public header** are:

* `conf_ssl_get`, `conf_ssl_get_cmd`, `conf_ssl_name_find` — declared in `include/internal/sslconf.h` (`openssl-3.6.5/include/internal/sslconf.h:14-19`; `openssl-4.1.1/include/internal/sslconf.h:41-44`), not in `include/openssl`.
* `OPENSSL_DIR_read`, `OPENSSL_DIR_end` — declared in `include/internal/o_dir.h` (`openssl-3.0.22/include/internal/o_dir.h:43-51`; same in 4.1.1 `:43-51`), used by the config/`SSL_CONF` code.

`nm -m` evidence for the Homebrew 4.1.0 dylib shows all five as `(undefined) external ... (from libcrypto)`; the same five are imported by 3.5.9 and by the Debian/Arch 3.6.5/4.1.1 binaries. The upstream `util/other-internal.syms` mechanism (`openssl-3.6.5/util/other-internal.syms:1-5`) lists `asn1_d2i_read_bio` as an internal-exported libcrypto function, but libssl does not import it.

**No library-wide internalness beyond those five among the imports tested:** every other imported name is either literally declared in a public header or is a public declaration macro (`DECLARE_ASN1_FUNCTIONS`/`PEM_*` etc., e.g. `d2i_X509`, `PEM_read_bio_X509`, `ASN1_*_it`). This is an observation from comparing the nm imports against the public header tree, not a guarantee that no future internal symbol will be used. `conf_ssl_*` and `OPENSSL_DIR_*` are stable exports in `libcrypto.num` (`conf_ssl_get` version 3_0_0 in 3.0/3.5/3.6 and 4_0_0 in 4.0/4.1; `util/libcrypto.num:4343` in 3.6.5 and `:20` in 4.1.1).

### 5.2 The internal ABI that changed across the major boundary

The internal headers used by libssl are not public ABI, but libssl's calls to them are imported symbols and their C prototypes must match the system libcrypto's implementation:

* 3.0.22, 3.5.10, 3.6.5:
  * `const SSL_CONF_CMD *conf_ssl_get(size_t idx, const char **name, size_t *cnt);`
  * `int conf_ssl_name_find(const char *name, size_t *idx);`
  * `void conf_ssl_get_cmd(const SSL_CONF_CMD *cmd, size_t idx, char **cmdstr, char **arg);`
  * `openssl-3.6.5/include/internal/sslconf.h:16-19`
* 4.0.4, 4.1.1:
  * `const SSL_CONF_CMD *conf_ssl_get(CONF_IMODULE *m, size_t idx, const char **name, size_t *cnt);`
  * `int conf_ssl_name_find(CONF_IMODULE *m, const char *name, size_t *idx);`
  * `void conf_ssl_get_cmd(const SSL_CONF_CMD *c, size_t idx, char **cmd, char **arg);`
  * `openssl-4.1.1/include/internal/sslconf.h:41-44`

The first two functions gained a leading `CONF_IMODULE *` argument; `conf_ssl_get_cmd` kept the same parameter types (renamed parameters). `crypto/conf/conf_ssl.c` is built into libcrypto and comments “We load it here but defer all decisions about its contents to libssl” (`openssl-3.6.5/crypto/conf/conf_ssl.c:17-20`; in 4.x the module is passed through `CONF_IMODULE *`). This means a single source declaring `conf_ssl_get` with one prototype cannot be linked safely against both `libcrypto.so.3` and `libcrypto.so.4`; the call must be cfg-gated by major line, and the ABI is only defined for the matching GLIBC/ELF symbol version (`OPENSSL_3.0.0` vs `OPENSSL_4.0.0`).

### 5.3 The error-string table moved from libssl to libcrypto

This is a boundary change larger than a normal symbol addition:

* **3.0.22:** the SSL reason table `SSL_str_reasons[]` is in `ssl/ssl_err.c` (generated; `openssl-3.0.22/ssl/ssl_err.c:17`, `:568-575`), compiled into libssl (`ssl/build.info:29`). `ERR_load_SSL_strings()` calls the local `ossl_err_load_SSL_strings()` (`ssl/ssl_err_legacy.c:15-18`), and `SSL_init` registers it (`ssl/ssl_init.c:121-128`). The function symbol `ossl_err_load_SSL_strings` is not in `libssl.num` (it is internal and hidden by the Linux version script).
* **3.5.10 / 3.6.5 / 4.0.4 / 4.1.1:** the table is generated in `crypto/ssl_err.c`, compiled into **libcrypto** (`openssl-3.6.5/crypto/build.info:110`; 4.1.1 `crypto/build.info:108`; `crypto/err/openssl.ec:20`), and `ERR_load_SSL_strings()` simply calls `OPENSSL_init_crypto(OPENSSL_INIT_LOAD_SSL_STRINGS, 0)` (`ssl/ssl_err_legacy.c:14-18`; 4.1.1 same file). In 4.1.1 the generated `crypto/ssl_err.c` is not committed (`.gitignore` lists it; `crypto/err/openssl.ec:20`); the build generates it from `crypto/err/openssl.txt`.

Consequences for replacement:

* On a **3.0 system libcrypto**, `ERR_reason_error_string()` has no SSL reason strings unless the replacement libssl registers them. The replacement must implement `ERR_load_SSL_strings` (or an equivalent init path) and call public `ERR_load_strings_const()` with the 3.0 reason table, because libcrypto 3.0 does not know the table. On **3.5+ system libcrypto**, the system libcrypto owns the table, so the replacement must emit reason codes that exist in that libcrypto's table.
* The reason tables differ by line and version: 3.0.22 has 288 `SSL_R_*` entries (`crypto/err/openssl.txt:1247-1550`); 3.5.10/3.6.5 have 357 (`:1355-1731` in 3.5.10; same count in 3.6.5); 4.0.4/4.1.1 have 358 (`:1338-1714` in 4.0.4; `:1346-1722` in 4.1.1). Reason code values are not the same set across 4.0 (see §6.1).
* A replacement's `ERR_LIB_SSL` value must remain 20 (`err.h.in:91` in 3.0/3.5; `:72` in 4.0/4.1) and `SSLerr` is `ERR_raise_data(ERR_LIB_SSL, reason, NULL)` (`err.h.in:168` 3.0; `:149` 4.1).

### 5.4 Does libcrypto ever call into libssl?

**No direct symbol dependency was found.** `nm -u` on both installed `libcrypto` dylibs produced 160/161 undefined symbols and none matched `SSL_*`, `ssl_*`, or `OSSL_QUIC`; `otool -L libcrypto` lists only `libSystem` (plus its own ID); `build.info` has `DEPEND[libssl]=libcrypto` and no reverse dependency (`openssl-3.6.5/build.info:16,19`; `4.1.1/build.info:43,46`). `crypto/build.info` links `../libcrypto` only (`openssl-3.6.5/crypto/build.info:11`; 4.1.1 `:11`). The libcrypto `conf_ssl` module is data/config storage for libssl, not a caller into libssl; it exports `conf_ssl_*` for libssl to consume.

There is **callback inversion**, not a link dependency: libcrypto invokes function pointers supplied by the application/libssl (BIO methods and callbacks, ex_data callbacks, provider dispatch callbacks, `ERR` state callbacks). A libssl object and its attached BIOs/X509 objects remain shared across the boundary, so the callback signatures in §6.4 and the opaque object ownership rules still matter even though there is no `DT_NEEDED` edge from libcrypto to libssl.

### 5.5 What ties a libssl build to a libcrypto version?

SONAME/ABI major and imported symbol versions, not an exact patch version:

* **3.x line:** all 3.x builds use `libcrypto.so.3` and `libssl.so.3`. The 3.6.5 Debian `libssl.so.3` has `.gnu.version_r` requirements from `libcrypto.so.3`: `OPENSSL_3.0.0`, `OPENSSL_3.0.3`, `OPENSSL_3.2.0`, `OPENSSL_3.3.0`, `OPENSSL_3.4.0`, and **`OPENSSL_3.6.0`**. The 3.6.0 group contains five symbols: `CRYPTO_malloc_array`, `CRYPTO_realloc_array`, `CRYPTO_calloc`, `OPENSSL_sk_set_thunks`, `X509_STORE_CTX_set_ocsp_resp`. Homebrew 3.5.9's requirements stop at `OPENSSL_3.4.0` (no `3.6.0`), and it additionally avoids some Debian build-option symbols (brotli/zstd). The 3.6.5 libssl also requires 569 OpenSSL-versioned imports; 31 of those names are absent from the 3.0.22 `libcrypto.num` (including the 3.6 symbols, 3.2+ error/state/BIO symbols, and `BIO_f_brotli`/zstd/COMP symbols that depend on build options). Thus a libssl built like upstream 3.6.5 cannot load against libcrypto 3.0; its minimum is 3.6.0. Homebrew 3.5.9's requirements stop at 3.4.0; a build may require more depending on configuration, and a 3.2/3.0-era build would be lower.
* **4.x line:** Debian 4.0.4 `libssl.so.4` requires only `OPENSSL_4.0.0` from `libcrypto.so.4`; Arch 4.1.1 requires `OPENSSL_4.0.0` plus `OPENSSL_4.1.0`; the 4.1.0 Homebrew and 4.1.1 Arch builds require three 4.1.0 symbols: `ASN1_STRING_get_length`, `BIO_socket_ready`, `OPENSSL_sk_set_copy_thunks`. A libssl built like 4.1.1 therefore cannot load against 4.0.4 libcrypto; a 4.0.4-style build has a 4.0.0 floor.

### 5.6 Conclusion for replacing libssl alone

**Replacing `libssl` alone while keeping the system `libcrypto` is structurally sound only with a per-major build and a compatible libcrypto floor; it is not sound as a single cross-major binary, and not sound if the replacement imports newer libcrypto symbols than the host provides.** This is supported by:

1. 3.x and 4.x are different SONAME families with different symbol-version requirements (`libcrypto.so.3`/`OPENSSL_3.x` versus `libcrypto.so.4`/`OPENSSL_4.0.0`).
2. `conf_ssl_get`/`conf_ssl_name_find` change C prototype at 4.0, and the SSL error-string table moves from libssl to libcrypto at 3.5; neither change is visible in the libssl symbol table itself.
3. A libssl build whose imports include `OPENSSL_3.6.0` symbols will fail to resolve on a 3.0–3.5 libcrypto; a libssl build using only `OPENSSL_3.0.0` libcrypto symbols can in principle load against any 3.x libcrypto, but it must provide 3.0's libssl error strings itself and must not assume later libcrypto APIs. This is a design choice, not a claim that the upstream 3.6.5 libssl is compatible with 3.0 libcrypto.
4. A 4.x build using only `OPENSSL_4.0.0` libcrypto imports can run against both 4.0.4 and 4.1.1; one using 4.1.0 symbols requires >=4.1.0.
5. On macOS the same major gate is expressed by the dylib install name/compatibility version and the `libcrypto.N.dylib` path; Mach-O has no per-symbol versions to enforce the finer floor (the linker/loader will only find missing symbols at bind/load time).

**Recommended build policy (INFERENCE/design consequence):** build `libssl.so.3` against a 3.0.0-level libcrypto import baseline (or detect/document a higher minimum if using 3.6-only facilities), and build `libssl.so.4` against a 4.0.0-level baseline if it must serve 4.0.4 as well as 4.1.1. Do not ship one binary that links both; do not assume 4.1.1's imports work on 4.0.4 libcrypto.


## 6. Behavioural ABI

### 6.1 Error library and reason codes

* Library number: `ERR_LIB_SSL = 20` in all five trees (`openssl-3.0.22/include/openssl/err.h.in:91`; 3.6.5 `:91`; 4.0.4/4.1.1 `:72`). `ERR_R_SSL_LIB` is `20 | ERR_RFLAG_COMMON` (`err.h.in:332` 3.0; `:285` 4.1).
* Reason-code source of truth is `crypto/err/openssl.txt` (for 4.1.1, generated `include/openssl/sslerr.h` is not checked in; `.gitignore` lists `/include/openssl/sslerr.h` and `/crypto/ssl_err.c`, and `crypto/err/openssl.ec:20` names them as outputs). Reason-code counts and values:

| Tree | `SSL_R_*` count | First/last entries in `crypto/err/openssl.txt` | Notes |
|---|---:|---|---|
| 3.0.22 | 288 | `:1247-1550` | highest code 1120; no 3.5 additions |
| 3.5.10 | 357 | `:1355-1731` | adds 69 relative to 3.0 |
| 3.6.5 | 357 | `:1355-1731` | code/value set identical to 3.5.10 |
| 4.0.4 | 358 | `:1338-1714` | 17 removed, 18 added, net +1; 4.1.1 identical |
| 4.1.1 | 358 | `:1346-1722` | identical code set/value to 4.0.4 |

The 3.5 additions include the TLS alert reason aliases (`SSL_R_SSLV3_ALERT_*` / `TLSV1_ALERT_*` in 3.5), and QUIC/stream reason codes. No existing numeric reason code was renumbered across 3.0 -> 3.5, 3.5 -> 4.0 or 4.0 -> 4.1. The 4.0 changes are:

* **17 removed:** `SSL_R_SSL3_EXT_INVALID_MAX_FRAGMENT_LENGTH` (232), `SSL_R_SSL3_SESSION_ID_TOO_LONG` (300), `SSL_R_SSL3_EXT_INVALID_SERVERNAME` (319), `SSL_R_SSL3_EXT_INVALID_SERVERNAME_TYPE` (320), the 11 `SSL_R_SSLV3_ALERT_*` codes (1010,1020,1030,1040,1041,1042,1043,1044,1045,1046,1047), and `SSL_R_UNABLE_TO_LOAD_SSL3_MD5_ROUTINES` (242), `SSL_R_UNABLE_TO_LOAD_SSL3_SHA1_ROUTINES` (243).
* **18 added:** 15 renamed `SSL_R_TLS_EXT_*`/`SSL_R_TLS_ALERT_*`/`SSL_R_TLS_SESSION_ID_TOO_LONG` entries reusing the same numeric values (232, 300, 319, 320, 1010, 1020, 1030, 1040, 1041, 1042, 1043, 1044, 1045, 1046, 1047), plus three new ECH codes: `SSL_R_ECH_REQUIRED` (424), `SSL_R_BAD_ECHCONFIG_EXTENSION` (425), `SSL_R_ECH_DECODE_ERROR` (426).
* The 4.1.1 list is identical to 4.0.4 in values and text. Error strings (the second field in `openssl.txt`) change with the names; e.g. 3.5 `SSL_R_SSLV3_ALERT_BAD_CERTIFICATE` text becomes 4.0 `SSL_R_TLS_ALERT_BAD_CERTIFICATE` text (`SSL_R_SSLV3_ALERT_BAD_CERTIFICATE:1042:ssl/tls alert bad certificate` at `openssl-3.5.10/crypto/err/openssl.txt:1621`; `SSL_R_TLS_ALERT_BAD_CERTIFICATE:1042:tls alert bad certificate` at `openssl-4.0.4/crypto/err/openssl.txt:1646`).

For a replacement, the observable contract is `(ERR_LIB_SSL, reason)` returned to `ERR_get_error()` and the string returned by `ERR_reason_error_string()`/`ERR_error_string()`. Compiled code sees numeric codes; source code sees macro names. A 3.0-compatible binary may use the old names; a 4.x source using old macro names will not compile, while numeric 1042 remains 1042 across 4.0's rename. A replacement on 3.5+ system libcrypto must use codes present in that system's libcrypto reason table; on 3.0 it must load/register the 3.0 table itself as described in §5.3.

### 6.2 ex_data index classes and `SSL_get_ex_data_X509_STORE_CTX_idx`

The numeric ex_data classes are stable across 3.0.22, 3.6.5, 4.0.4 and 4.1.1 (`crypto.h.in` lines below):

| Class | Value | Constant |
|---|---:|---|
| SSL | 0 | `CRYPTO_EX_INDEX_SSL` |
| SSL_CTX | 1 | `CRYPTO_EX_INDEX_SSL_CTX` |
| SSL_SESSION | 2 | `CRYPTO_EX_INDEX_SSL_SESSION` |
| X509 | 3 | `CRYPTO_EX_INDEX_X509` |
| X509_STORE | 4 | `CRYPTO_EX_INDEX_X509_STORE` |
| X509_STORE_CTX | 5 | `CRYPTO_EX_INDEX_X509_STORE_CTX` |
| DH/DSA/EC_KEY/RSA/ENGINE/UI/BIO/APP/UI_METHOD/RAND_DRBG/OSSL_LIB_CTX/EVP_PKEY | 6..17 | as listed at `crypto.h.in:199-217` (3.0) and `:232-250` (4.1) |
| `_COUNT` | 18 | `CRYPTO_EX_INDEX__COUNT` |

`SSL_get_ex_new_index`, `SSL_CTX_get_ex_new_index`, `SSL_SESSION_get_ex_new_index` are macros over `CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_SSL/SSL_CTX/SSL_SESSION, ...)` (`ssl.h.in:2100-2111` 3.0; `:2171-2182` 4.1). The actual per-class slot indices are dynamically allocated by **libcrypto**; they are not fixed ABI constants. A replacement must call the system libcrypto's `CRYPTO_get_ex_new_index` and the `SSL*`/`SSL_CTX*`/`SSL_SESSION*` ex_data pointers must be managed through libcrypto's registry; implementing a private ex_data allocator would produce indices that caller callbacks (using libcrypto's allocator) cannot agree on. The callback signatures are `CRYPTO_EX_new(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx, long argl, void *argp)`, `CRYPTO_EX_free` with the same parameter list, and `CRYPTO_EX_dup(CRYPTO_EX_DATA *to, const CRYPTO_EX_DATA *from, void **from_d, int idx, long argl, void *argp)` (`crypto.h.in:220-229` 3.0; `:253-262` 4.1); unchanged in all five trees.

`SSL_get_ex_data_X509_STORE_CTX_idx()` is not a fixed slot. It lazily calls `X509_STORE_CTX_get_ex_new_index(0, "SSL for verify callback", NULL, NULL, NULL)` once and returns the allocated index, or `-1` on failure (`openssl-3.0.22/ssl/ssl_cert.c:41-58`; 4.1.1 `ssl_cert.c:44-61`). During certificate verification libssl stores the public `SSL *` at that index on the `X509_STORE_CTX` (`3.0 ssl_cert.c:417`; 4.1.1 `ssl_cert.c:483-486`, explicitly using `SSL_CONNECTION_GET_USER_SSL(s)` so the stored pointer is the caller's `SSL *`, not an internal connection object). The documented verify callback idiom is `ssl = X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx())` (`doc/man3/SSL_CTX_set_verify.pod:270-281` 3.0; `:279-284` 4.1). A replacement must set that pointer before invoking the verify callback and must return the same index value for every call in the process; it must not return a fixed index or a different object type.

### 6.3 Callback signatures

Counting public callback typedefs in `ssl.h`, `tls1.h`, `quic.h`, `ech.h` gives:

* 3.0.22: 25 callback typedefs
* 3.5.10/3.6.5: 26 (adds `SSL_new_pending_conn_cb_fn`, 3.5)
* 4.0.4/4.1.1: 27 (adds `SSL_ech_cb_func` in 4.0; no change 4.0 -> 4.1)

All callback typedefs common to two trees are textually identical across the versions compared: 3.0 -> 3.6 changes only by adding `SSL_new_pending_conn_cb_fn`; 3.6 -> 4.0 adds `SSL_ech_cb_func`; 4.0 -> 4.1 adds none. The exact typedef list is in the headers (e.g. 3.0 `ssl.h.in:253-320,662,760-843,914,1858,2276,2502-2519`; 4.1 `ssl.h.in:256-326,712,807-894,965,1962-1965,2610,2843-2860`; `ech.h:115`). Inline function-pointer callback parameters in setter declarations (for example `SSL_CTX_set_msg_callback`, `SSL_CTX_set_info_callback`, `SSL_CTX_sess_set_new_cb`, `SSL_CTX_set_alpn_select_cb`, `SSL_CTX_set_client_hello_cb`, `SSL_CTX_set_ticket_key_evp_cb`, `SSL_CTX_set_cookie_*`, `SSL_CTX_set_cert_cb`, `SSL_CTX_set_record_padding_callback`, `SSL_CTX_set_security_callback`, `SSL_set_verify`, etc.) are likewise unchanged in signature between 3.0/3.6 and 4.0/4.1; the only additions are the new callback typedefs above and the deprecated/removal status of functions.

Callback ABI notes that matter to a replacement:

* **Callback pointer casts are part of the ABI for the 10 `callback_ctrl` commands** in §4.3; a Rust implementation must transmute the `extern "C" fn()` pointer to the real typed function pointer at the exact ABI boundary and call it with the original ABI types, not with a generic void argument.
* `SSL_CTX_set_info_callback`/`SSL_set_info_callback` take `void (*)(const SSL *, int, int)`; `SSL_CTX_set_msg_callback` takes `void (*)(int, int, int, const void *, size_t, SSL *, void *)`; `SSL_get_info_callback` returns a function pointer with the same signature (`ssl.h.in:618-627,724-731,2080-2081` 3.0; 4.1 `:668-677,774-775,2151-2152`).
* Verify callbacks use `int (*)(int preverify_ok, X509_STORE_CTX *x509_ctx)` (`SSL_verify_cb`, `ssl.h.in:317` 3.0; `:323` 4.1); the callback is invoked synchronously from the handshake/verification path and may call `SSL_set_retry_verify()` to produce `SSL_ERROR_WANT_RETRY_VERIFY` (`doc/man3/SSL_CTX_set_verify.pod:47-53` in both).
* Cookie callbacks and session callbacks keep their original `unsigned int` lengths, `int *copy` flag, and return value conventions; a replacement must preserve `int`/`unsigned int` widths (not `size_t`) on the callback boundary, even where internal code uses `size_t`.
* `SSL_CTX_set_tlsext_ticket_key_evp_cb` is a direct function with callback type `int (*)(SSL *, unsigned char *, unsigned char *, EVP_CIPHER_CTX *, EVP_MAC_CTX *, int)` (`tls1.h:334` 3.0; `:385` 4.1); it is not command 72. The old `SSL_CTX_set_tlsext_ticket_key_cb` macro still targets callback_ctrl command 72 and casts to the deprecated `HMAC_CTX *` signature (`tls1.h:330-332` 3.0; `:381-383` 4.1). Do not conflate the two.

### 6.4 `SSL_get_error` and `SSL_want`

Return constants are unchanged in number and meaning across all five trees (`ssl.h.in:1184-1197` 3.0; `:1246-1259` 4.1):

| `SSL_ERROR_*` | Value | `SSL_want` state | Value |
|---|---:|---|---:|
| `SSL_ERROR_NONE` | 0 | `SSL_NOTHING` | 1 |
| `SSL_ERROR_SSL` | 1 | `SSL_WRITING` | 2 |
| `SSL_ERROR_WANT_READ` | 2 | `SSL_READING` | 3 |
| `SSL_ERROR_WANT_WRITE` | 3 | `SSL_X509_LOOKUP` | 4 |
| `SSL_ERROR_WANT_X509_LOOKUP` | 4 | `SSL_ASYNC_PAUSED` | 5 |
| `SSL_ERROR_SYSCALL` | 5 | `SSL_ASYNC_NO_JOBS` | 6 |
| `SSL_ERROR_ZERO_RETURN` | 6 | `SSL_CLIENT_HELLO_CB` | 7 |
| `SSL_ERROR_WANT_CONNECT` | 7 | `SSL_RETRY_VERIFY` | 8 |
| `SSL_ERROR_WANT_ACCEPT` | 8 | | |
| `SSL_ERROR_WANT_ASYNC` | 9 | | |
| `SSL_ERROR_WANT_ASYNC_JOB` | 10 | | |
| `SSL_ERROR_WANT_CLIENT_HELLO_CB` | 11 | | |
| `SSL_ERROR_WANT_RETRY_VERIFY` | 12 | | |

Macros `SSL_want_nothing/read/write/x509_lookup/retry_verify/async/async_job/client_hello_cb` compare `SSL_want(s)` to the `SSL_*` state, not to `SSL_ERROR_*` (`ssl.h.in:896-903` 3.0; `:947-954` 4.1).

**3.0.22 and 3.5/3.6 semantics (error-queue based):** after `i > 0` returns `SSL_ERROR_NONE`, `SSL_get_error()` calls `ERR_peek_error()`; a non-zero queue yields `SSL_ERROR_SYSCALL` if the top library is `ERR_LIB_SYS`, otherwise `SSL_ERROR_SSL`. It then maps `SSL_want_read()`/`SSL_want_write()` through the BIO's `BIO_should_*` flags and retry reason, then `SSL_want_*` states, then `SSL_RECEIVED_SHUTDOWN` + close-notify to `SSL_ERROR_ZERO_RETURN`, otherwise `SSL_ERROR_SYSCALL` (`openssl-3.0.22/ssl/ssl_lib.c:3818-3899`; 3.6.5 `ssl_lib.c:4826-4905`). The 3.0 man page explicitly requires the caller to run in the same thread, to leave no intervening OpenSSL calls, and to empty the error queue before the I/O operation (`doc/man3/SSL_get_error.pod:21-26`).

**4.0.4/4.1.1 semantics (per-connection state):** `SSL_get_error()` does not call `ERR_peek_error()`; it checks `SSL_QUIC` first (`ossl_quic_get_error`), returns `SSL_ERROR_SSL` if there is no SSL connection object, then checks `sc->statem.error_state` (`ERROR_STATE_SSL` -> `SSL_ERROR_SSL`; `ERROR_STATE_SYSCALL` -> `SSL_ERROR_SYSCALL`), then the same `SSL_want_read/write` + BIO and `SSL_want_*` mapping (`openssl-4.0.4/ssl/ssl_lib.c:5043-5145`; 4.1.1 `:5245-5373`). 4.1 adds a null-BIO special case for DTLS-listener connections (`4.1.1 ssl_lib.c:5283-5294,5329-5337`) and `SSL_get_error` can return QUIC-specific results. 4.0's CHANGES record this explicitly: “`SSL_get_error()` no longer depends on the state of the error stack, so it is no longer necessary to empty the error queue before the TLS/SSL I/O operations” (`openssl-4.0.4/CHANGES.md:1716-1718`).

**`SSL_want`:** 3.0.22 returns `s->rwstate` directly (`ssl_lib.c:4553-4556`). 3.6.5 and 4.1.1 first return `ossl_quic_want(s)` for QUIC objects, then `SSL_NOTHING` if not a connection, else `sc->rwstate` (`3.6.5 ssl_lib.c:5808-5821`; `4.1.1 ssl_lib.c:6265-6278`). The documented consistency rule — `SSL_want()` state must agree with `SSL_get_error()` mapping — is in `doc/man3/SSL_want.pod:32-43` (3.0) and `:32-43` (4.1).

A replacement targeting 3.x must reproduce the error-queue precedence because old callers may leave errors pending and expect `SSL_ERROR_SSL`/`SYSCALL`; a replacement targeting 4.x must reproduce per-connection `error_state` and must not require the caller to clear the queue. A single 3.x/4.x shared code base needs a compile-time switch for this precedence. `SSL_get_error`'s doc also records the 3.0 unexpected-EOF behaviour change (`SSL_R_UNEXPECTED_EOF_WHILE_READING` instead of `SSL_ERROR_SYSCALL`; `SSL_get_error.pod:30-37` in both 3.0 and 4.1).

### 6.5 BIO ownership rules

The documented and implemented ownership rules are the same base rules from 1.1.0 through 4.x, with newer QUIC/DTLS-listener exceptions:

* `SSL_set0_rbio(s, rbio)` / `SSL_set0_wbio(s, wbio)` transfer **ownership of one reference** to `s`; the BIO is freed with `BIO_free_all()` when `s` is freed, and any previously attached rbio/wbio is freed first via `BIO_free_all()` **including when the new pointer equals the old pointer** (`doc/man3/SSL_set_bio.pod:17-34` 3.0; same in 4.1). Source confirms unconditional `BIO_free_all(s->rbio); s->rbio = rbio` and the analogous wbio code, including `BIO_pop`/`BIO_push` around the output buffering BIO (`3.0 ssl_lib.c:1273-1293`; 4.1 `ssl_lib.c:1683-1744`). If the same BIO is attached as both rbio and wbio, the caller must `BIO_up_ref()` first because each set0 consumes a reference (`doc/man3/SSL_set_bio.pod:29-34`).
* `SSL_set_bio(s, rbio, wbio)` implements the historical reference-count cases: do nothing if unchanged; `BIO_up_ref` if `rbio == wbio` to compensate for the two separate setters; if only wbio changes adopt one reference; if only rbio changes and old rbio==old wbio adopt one; otherwise adopt both (`3.0 ssl_lib.c:1295-1333`; 4.1 `ssl_lib.c:1746-1786`; full rule list in `doc/man3/SSL_set_bio.pod:42-96` in both). `SSL_get_wbio()` hides the buffering BIO and returns the caller-configured BIO (`3.0 ssl_lib.c:1340-1350`).
* `SSL_set_fd`, `SSL_set_rfd`, `SSL_set_wfd` create a `BIO_s_socket()` (DATAGRAM for QUIC in 4.1) with `BIO_set_fd(bio, fd, BIO_NOCLOSE)` and pass it to `SSL_set_bio`/`set0_*`. **The fd is not owned/closed by the BIO** because of `BIO_NOCLOSE` (`3.0 ssl_lib.c:1382-1398,1400-1435`; 4.1 `ssl_lib.c:1865-1945`). The SSL object still owns the BIO object and frees it on `SSL_free`/replacement. If an old BIO was attached, `SSL_set_fd` routes through `SSL_set_bio` and frees it via the setter.
* `SSL_free` releases the BIO references late (`BIO_free_all(s->wbio); BIO_free_all(s->rbio)` after other references are dropped; comments explain the ordering; `4.1.1 ssl_lib.c:1667-1676`; 3.6.5 similarly).
* **New in 4.1:** `SSL_set0_rbio`/`set0_wbio` special-case QUIC and DTLS listener objects, forwarding to `ossl_quic_conn_set0_net_rbio/wbio` and `ossl_dtls_listener_set0_net_rbio/wbio` (`4.1.1 ssl_lib.c:1683-1725`); `SSL_set_fd` rejects QUIC stream objects (`SSL_TYPE_QUIC_XSO`) and chooses a datagram BIO for QUIC (`4.1.1 ssl_lib.c:1865-1896`). 3.6.5 has the QUIC special cases but not the DTLS-listener ones (`3.6.5 ssl_lib.c:1549-1590`). The 4.1 `SSL_set_bio` documentation adds QUIC blocking-mode and DTLS-listener concurrency rules (`doc/man3/SSL_set_bio.pod:98-116`).

These rules are observable through crashes/double-frees if wrong. A Rust wrapper must model BIO ownership as consuming a reference, never call `BIO_free` on a BIO after handing it to `SSL_set_bio`/`set0_*` without an extra `BIO_up_ref`, and must preserve the `set0_*` same-pointer-free behaviour and `set_bio` asymmetry.


## 7. Distribution survey: versions and symbol nodes for both lines

Method: for Debian and Ubuntu I read the `debian/libssl*.symbols` file from the source package (the Debian `#MINVER#` lines after `libssl.so.N` are the required symbol-version nodes) and, for packages selected as representatives, downloaded the `.deb`/`.rpm`/Arch package and parsed the ELF `.gnu.version_d`/`.gnu.version_r` sections. For brevity the table lists only the **libssl** file's nodes; `libcrypto` nodes are mentioned separately in the notes because they determine the libssl load floor. The refresh-confirmed versions come from `https://sources.debian.org/api/src/openssl/`, `https://packages.ubuntu.com/` (suite pages), Fedora mirrors and `https://archlinux.org/packages/core/x86_64/openssl/json/`.

| Distribution / release | OpenSSL source version | libssl SONAME (package) | `OPENSSL_*` nodes defined by libssl.so | Evidence / note |
|---|---:|---|---|---|
| Debian 12 bookworm | 3.0.20-1~deb12u2 | `libssl.so.3` (`libssl3`) | `3.0.0` | `debian/libssl3.symbols:7-9`: `libssl.so.3 libssl3 #MINVER#` ... `*@OPENSSL_3.0.0 3.0.0`. |
| Debian 13 trixie | 3.5.9-1~deb13u1 | `libssl.so.3` (`libssl3t64`) | `3.0.0`, `3.2.0`, `3.3.0`, `3.4.0`, `3.5.0` | `debian/libssl3t64.symbols:12-18`; file lines `1-11` also show libcrypto nodes through `3.5.0`. |
| Debian sid (forky) | 3.6.5-2 | `libssl.so.3` (`libssl3t64`) | `3.0.0`, `3.2.0`, `3.3.0`, `3.4.0`, `3.5.0` | `debian/libssl3t64.symbols:13-19`; the same file's libcrypto block has `*@OPENSSL_3.6.0 3.6.0` at line 12. Actual `libssl3t64_3.6.5-2_amd64.deb` ELF verneed confirms requirement `OPENSSL_3.6.0` from libcrypto and no 3.6 node defined. |
| Debian sid | 4.0.4-2 | `libssl.so.4` (`libssl4`) | `4.0.0` | `debian/libssl4.symbols:4-6`; actual `libssl4_4.0.4-2_amd64.deb` ELF defines only `OPENSSL_4.0.0`, needs only `OPENSSL_4.0.0`. |
| Ubuntu 24.04 LTS (noble) | 3.0.13-0ubuntu3.19 | `libssl.so.3` (`libssl3t64`) | `3.0.0` | `openssl_3.0.13-0ubuntu3.19.debian.tar.xz`, `debian/libssl3t64.symbols:1-9`: `libssl.so.3 libssl3t64` block has only `*@OPENSSL_3.0.0`. |
| Ubuntu 26.04 LTS (resolute) | 3.5.5-1ubuntu3.8 | `libssl.so.3` (`libssl3t64`) | `3.0.0`, `3.2.0`, `3.3.0`, `3.4.0`, `3.5.0` | `openssl_3.5.5-1ubuntu3.8.debian.tar.xz`, `debian/libssl3t64.symbols:1-18`; libcrypto block goes through `3.5.0` line 11. |
| Ubuntu 26.10 (stonking) | 3.5.5-1ubuntu6, source package `openssl3` | `libssl.so.3` (`libssl3t64`) | `3.0.0`, `3.2.0`, `3.3.0`, `3.4.0`, `3.5.0` | `http://mirrors.kernel.org/ubuntu/pool/main/o/openssl3/` lists `openssl3` 3.5.5-1ubuntu6; downloaded `libssl3t64_3.5.5-1ubuntu6_amd64.deb` ELF verdef/verneed parsed to those five nodes and libcrypto requirement through `OPENSSL_3.5.0`. Source package `openssl3` is listed on Launchpad/Ubuntu packages. |
| Ubuntu 26.10 (stonking) | 4.0.3-1ubuntu1 | `libssl.so.4` (`libssl4`) | `4.0.0` | `openssl_4.0.3-1ubuntu1.debian.tar.xz`, `debian/libssl4.symbols:4-6`; downloaded `libssl4_4.0.3-1ubuntu1_amd64.deb` ELF verifies only `OPENSSL_4.0.0`. Stonking therefore contains both libssl3 and libssl4 coexisting. |
| Fedora 42 (EOL) | 3.2.4-3.fc42 | `libssl.so.3` (`openssl-libs`) | `3.0.0`, `3.2.0` | Downloaded `openssl-libs-3.2.4-3.fc42.x86_64.rpm`; ELF verdef parse. |
| Fedora 43 | 3.5.1-2.fc43 | `libssl.so.3` (`openssl-libs`) | `3.0.0`, `3.2.0`, `3.3.0`, `3.4.0`, `3.5.0` | Downloaded `openssl-libs-3.5.1-2.fc43.x86_64.rpm`; ELF verdef parse. |
| Fedora Rawhide | 4.0.4-1.fc46 | `libssl.so.4` (`openssl-libs`) | `4.0.0` | Downloaded `openssl-libs-4.0.4-1.fc46.x86_64.rpm`; ELF verdef parse. |
| Arch Linux (rolling) | 4.1.1-1 | `libssl.so.4` (`openssl`) | `4.0.0` (but requires libcrypto `4.1.0`) | Downloaded `openssl-4.1.1-1-x86_64.pkg.tar.zst`; ELF verdef `OPENSSL_4.0.0`, verneed libcrypto includes `OPENSSL_4.1.0` (3 symbols). Package JSON confirms version 4.1.1; upstream 4.1.1 `VERSION.dat` has `SHLIB_VERSION=4`. |

Distribution-page URLs used:

* Debian package/suite source list: `https://sources.debian.org/api/src/openssl/`; symbols files: `https://sources.debian.org/data/main/o/openssl/<version>/debian/libssl3.symbols` or `libssl3t64.symbols` / `libssl4.symbols`.
* Debian `.deb`s from `https://deb.debian.org/debian/pool/main/o/openssl/` (`libssl3t64_3.6.5-2_amd64.deb`, `libssl4_4.0.4-2_amd64.deb`).
* Ubuntu packages: `https://packages.ubuntu.com/`; `.deb`s from `http://mirrors.kernel.org/ubuntu/pool/main/o/openssl/` and `.../openssl3/`.
* Fedora RPMs: `https://dl.fedoraproject.org/pub/fedora/linux/releases/43/Everything/x86_64/os/Packages/o/openssl-libs-3.5.1-2.fc43.x86_64.rpm`, `https://archives.fedoraproject.org/pub/archive/fedora/linux/releases/42/Everything/x86_64/os/Packages/o/openssl-libs-3.2.4-3.fc42.x86_64.rpm`, `https://dl.fedoraproject.org/pub/fedora/linux/development/rawhide/Everything/x86_64/os/Packages/o/openssl-libs-4.0.4-1.fc46.x86_64.rpm`.
* Arch: `https://geo.mirror.pkgbuild.com/core/os/x86_64/openssl-4.1.1-1-x86_64.pkg.tar.zst` and `https://archlinux.org/packages/core/x86_64/openssl/json/`.
* Ubuntu source `.debian.tar.xz` paths under `http://archive.ubuntu.com/ubuntu/pool/main/o/openssl/`: `openssl_3.0.13-0ubuntu3.19.debian.tar.xz`, `openssl_3.5.5-1ubuntu3.8.debian.tar.xz`, `openssl_4.0.3-1ubuntu1.debian.tar.xz`.

Notes:

* Every 3.x libssl inspected defines the **same five nodes max** (`3.0.0`, `3.2.0`, `3.3.0`, `3.4.0`, `3.5.0`), and a 3.0-era build defines only `3.0.0`; older library nodes are reused by newer releases rather than introducing a node for every minor. This matches the upstream `.num` exactly; no distribution-specific node was found. Fedora 42 (3.2) has only `3.0.0` + `3.2.0`; Debian 12/Ubuntu 24.04 (3.0) only `3.0.0`.
* Debian 3.6.5's libssl **does not define `OPENSSL_3.6.0`**, but its libcrypto does. This is the clearest distribution demonstration that upstream's 3.6 feature additions stayed in 3.5 node + macros/control commands and that `libssl3t64` now requires a 3.6.0 libcrypto. **Load consequence (INFERENCE, not executed):** installing this libssl over a 3.0/3.5 libcrypto would leave `OPENSSL_3.6.0` unresolved at load time; the test environment has no Linux host to run the loader. The ELF verneed metadata is the evidence.
* Ubuntu 26.10 stonking is the only inspected release shipping both lines at once: `openssl3` 3.5.5-1ubuntu6 provides `libssl.so.3`, and `openssl` 4.0.3-1ubuntu1 provides `libssl.so.4`. This means a BlazeSSL deployment on stonking must install the right file per SONAME and applications choose their ABI by link time; there is no single `libssl.so` that satisfies both sets of symbol versions.
* Arch 4.1.1 has no `OPENSSL_4.1.0` **libssl** node (because no exported libssl symbol changed), yet requires libcrypto `4.1.0`; the resolver enforces the requirement on the dependency, not the libssl node. A replacement using only `OPENSSL_4.0.0` libcrypto imports can load on 4.0.4 and 4.1.1; the stock 4.1.1 build cannot load on 4.0.4 libcrypto.
* Arch, Fedora, Debian and Ubuntu package builds all use the major package/SONAME split (`libssl.so.3` vs `libssl.so.4`) from upstream `SHLIB_VERSION`. No distro applied a SONAME-compatibility wrapper or symlinked `libssl.so.3` to the 4.x library.


## 8. Default behavior and protocol changes by line

Behavioral ABI is what a caller observes without recompiling: default protocol versions, cipher/group/signature lists, security levels, whether error stacks must be drained, whether session tickets are sent, how `SSL_get_error` behaves, and which extension types are emitted. The tables in §9 collect the build-time switches; this section gives the evidence.

### 8.1 3.0.22 -> 3.6.5

* **Security level default changes from 1 to 2** at 3.2 (`openssl-3.6.5/CHANGES.md:2904-2907`; restated in `NEWS.md:683`). 3.0.22's header has `OPENSSL_TLS_SECURITY_LEVEL 1` (`include/openssl/tls1.h:30`); 3.6.5 has `2` (`tls1.h:31`). The effective level used for new certificates (`SSL_CERT_set0_chain` path) is `SSL_get_security_level(s)` else `OPENSSL_TLS_SECURITY_LEVEL` (`openssl-3.0.22/ssl/ssl_cert.c:72`; 3.6.5 `ssl_cert.c:84`). This changes which keys/signatures/parameters negotiate without any API call.
* **Default TLS group list changes to include hybrid ML-KEM and X25519 with two default client key shares** (`openssl-3.6.5/CHANGES.md:1806-1813`, 3.5 section; source list `ssl/t1_lib.c:208`). The 3.0 list had no ML-KEM/hybrid; 3.0 uses `supported_groups_default` with ordinary EC/FFDHE groups (`openssl-3.0.22/ssl/t1_lib.c:190-210`). The 3.5 list is `?*X25519MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1 / ?ffdhe2048:?ffdhe3072`; group names are case-insensitive (`CHANGES.md:1813`; source `3.6.5/ssl/t1_lib.c:208-215`). 3.5 also extends `SSL_OP_CIPHER_SERVER_PREFERENCE` to control server group selection (`CHANGES.md:1817-1823`).
* **Default signature-algorithm list changes**: 3.5 prepends all three ML-DSA variants and adds brainpool ECDSA (`openssl-3.6.5/CHANGES.md:1688-1690`; source array `3.6.5/ssl/t1_lib.c:1913-1949`). 3.0's array has no ML-DSA/brainpool (`3.0.22/ssl/t1_lib.c:952-989`); 3.5/3.6 and 4.0/4.1 arrays are identical (verified by comparing extracted arrays).
* **Default EC point formats change** in 3.6 to uncompressed-only, controlled by new `SSL_OP_LEGACY_EC_POINT_FORMATS` (bit 36) (`openssl-3.6.5/CHANGES.md:1521-1523`; `ssl.h.in:432`; `ssl/t1_lib.c:1817`). 3.0's point-format logic accepts the legacy list; the flag/behavior is new in 3.6 and persists in 4.0/4.1.
* **New `SSL_OP_SERVER_PREFERENCE`** (bit 22) supersedes the misleadingly named `SSL_OP_CIPHER_SERVER_PREFERENCE` for server preference controls (`openssl-3.6.5/CHANGES.md:1445-1447`; `ssl.h.in:390-392`). The old constant remains as an alias to the new name (both bit 22).
* **TLS 1.3 OCSP multi-stapling** adds response list get/set via `SSL_ctrl` commands 142/143 and closure-delimited lists (`openssl-3.6.5/CHANGES.md:1549-1556`; `tls1.h:316-330`), with no new dynamic symbol.
* **TLS 1.3 session-ticket lifetime compliance** changed in 3.6 (`openssl-3.6.5/CHANGES.md:559-560`), * **QUIC and ECH:** 3.2 introduces client QUIC methods (`OSSL_QUIC_client_method`, `OSSL_QUIC_client_thread_method`); 3.5 adds server-side QUIC (`OSSL_QUIC_server_method`) and 3rd-party QUIC TLS callbacks (`SSL_set_quic_tls_cbs` etc.; `NEWS.md` lines 367-382, 692, 716); 3.6 has no ECH (the `ECH` macro/symbol group is first in 4.0). 3.3 adds `SSL_poll`, 3.2 adds `SSL_write_ex2`, 3.4 adds `SSL_CTX_flush_sessions_ex`.
* **Certificate compression** (`SSL_CTX_set1_cert_comp_preference`, `SSL_CTX_compress_certs`) arrives in 3.2/3.5? The `.num` 3.2 group includes `SSL_CTX_set1_cert_comp_preference`, `SSL_CTX_compress_certs`, etc.; `SSL_CTX_set1_cert_comp_preference` is in the 3.2 node (`util/libssl.num:523-579`). It is enabled by default if compiled with brotli/zlib/zstd; the 3.6.5 CHANGES note “Support for TLS certificate compression, including library” (`NEWS.md:716`). This affects default ClientHello and server behavior when built with compression libraries.

### 8.2 4.0.4 -> 4.1.1

* **DTLS 1.3 is added and becomes the default DTLS maximum version** (`openssl-4.1.1/CHANGES.md:416-419`; `NEWS.md:128-129`; `include/openssl/dtls1.h:30` `DTLS_MAX_VERSION DTLS1_3_VERSION`). The 4.1 method table shows DTLS1.3 first, and 4.1 adds `SSL_OP_NO_DTLSv1_3` (`ssl/methods.c:117-124`; `ssl/d1_lib.c:889-894`); a caller using `DTLS_method()`/`SSL_CTX_new()` without version caps now negotiates DTLS 1.2 or 1.3 where 4.0 negotiated only 1.2. 4.1 adds four ACK handshake states (`TLS_ST_*_ACK` 54–57) to `OSSL_HANDSHAKE_STATE` (appended, no renumbering of older states).
* **TLS/DTLS GREASE is opt-in** via the new `SSL_OP_GREASE` option bit; without it the client does not inject GREASE (`openssl-4.1.1/CHANGES.md:421-426`; `ssl.h.in:458`). 4.0 did not send GREASE by default. `SSL_OP_GREASE` is new at `ssl.h.in:416` (bit 41).
* **DTLS listener API** adds `SSL_listen_ex` with `SSL_LISTEN_FLAG_*` flags and datagram ownership rules (`openssl-4.1.1/CHANGES.md:437-449`; `ssl.h.in:524-550`). Listener handshakes use no-BIO / special error paths in `SSL_get_error` (`ssl_lib.c:5283-5294,5329-5337`), and `SSL_set0_rbio/wbio` route to `ossl_dtls_listener_set0_net_*` (`ssl_lib.c:1683-1725`). This is new behavior not representable by 4.0's API.
* **TLS 1.3 session-ticket handling** changes: 4.1 does not issue tickets when `SSL_OP_NO_TICKET` is set and the session cache is off (`openssl-4.1.1/CHANGES.md:686-694`), and 4.1 rejects early data when the selected ciphersuite differs from the PSK's ciphersuite (`CHANGES.md:840-852`).
* **TLS 1.3 PSK and 0-RTT may only be offered when a PSK callback is configured**; 0-RTT/PSK or early-data offers without a callback are ignored, and APIs to query offered PSKs are added (`openssl-4.1.1/CHANGES.md:401-412`; `ssl.h.in:2457-2459,2469-2477`). This changes client early-data behavior; a 4.0 caller that enabled early data without an external PSK callback sees a different offer in 4.1.
* **0-RTT / session-ticket correctness fixes**: replay of 0-RTT after ALPN mismatch, stale ticket handling, and early-data acceptance constraints (`openssl-4.1.1/CHANGES.md:789-795,812-817,821-826,828-833,834-839,840-852`). These are wire-visible 4.1 behavior changes against 4.0 servers/clients.
* **X.509 verification no longer falls back to the subject DN** for hostname checks by default; only subjectAltName DNS/IP/email/URI entries are considered unless an explicit CN check is configured (`openssl-4.1.1/CHANGES.md:704-712`). This changes certificate acceptance for 4.0 deployments whose certs have only CN.
* **TLS padding extension is no longer emitted and `SSL_OP_TLSEXT_PADDING` is a no-op** (`openssl-4.1.1/CHANGES.md:883-893`; `ssl.h.in:341,495`). In 4.0 and 3.x, `SSL_OP_TLSEXT_PADDING` (and `SSL_OP_ALL`) enabled padded ClientHello for F5 compatibility; a replacement built from 4.1 behavior must not add that extension unless the caller explicitly sets the 4.1-era no-op behavior. `SSL_OP_ALL` changes from `0x80000850` to `0x80000840` (the `0x10` padding bit is removed) — see §9.
* **Ed25519/Ed448 certificates can be used in DTLS 1.2** (`openssl-4.1.1/CHANGES.md:431-434`); `SSL_OP_NO_DTLSv1_3` is new in 4.1 (`ssl.h.in:413`), while `SSL_OP_NO_DTLSv1_2` existed in 4.0 (`4.0.4 ssl.h.in:412`).
* **X.509 duplicate extension rejection** in TLS/DTLS (`openssl-4.1.1/CHANGES.md:494-499`) rejects certificates with duplicated extensions in 4.1 that 4.0 accepted.
* **Deprecations:** `SSL_test_functions` gains `DEPRECATEDIN_4_1`/`OSSL_DEPRECATEDIN_4_1` (`util/libssl.num:561`; `ssl.h.in:2800-2803`); `X509_check_host`/`X509_check_email`/`X509_check_ip` are deprecated in favor of `X509_check_host_ex` etc. (`CHANGES.md:949-956`) — the latter are libcrypto symbols, not libssl exports, but callers of libssl's verification setup are affected.
* **DTLS listener known issues in 4.1.0 fixed in 4.1.1** (`#33277`, `#33278`, fixed `#32878`/`#33242`; `openssl-4.1.1/NEWS.md:214-225`); 4.1.1 also carries TLS/ECH/QUIC/DTLS bug fixes in its CHANGES (for example `CHANGES.md:36-36,77-101,113-119`). A replacement targeting 4.1.1 behavior should include those fixes; a replacement targeting 4.1.0 would not.

### 8.3 Defaults that did not change across the checked versions

* `SSL_get_error` return numbers, `SSL_want` numbers (see §6.4), `SSL_ERROR_*`/`SSL_want_*` values, `SSL_CT_VALIDATION_*` values, `SSL_TICKET_RETURN`/`SSL_TICKET_STATUS` values.
* `SSL_OP_NO_SSLv2`/`SSL_OP_NO_SSLv3`/`SSL_OP_NO_TLSv1*` bit meanings, except `SSL_OP_TLSEXT_PADDING`/`SSL_OP_ALL` in 4.1; all other option bits remain fixed (verified by common #define comparisons; see Appendix D).
* `SSL_VERIFY_NONE/PEER/FAIL_IF_NO_PEER_CERT` values (0,1,2), `SSL_SENT_SHUTDOWN`/`SSL_RECEIVED_SHUTDOWN` (1,2), `SSL_MODE_*` bits, and the 3.0 query command constants (1..143) are unchanged.
* `SSL_SESSION_is_resumable` behavior, session-id context APIs, and key update APIs keep their signatures and return codes; new APIs are additive.
* The default TLS/DTLS method names remain `TLS_method`/`DTLS_method`; fixed-version constructors remain only in 3.x conditional builds and are removed in 4.x (`CHANGES.md:1996`, `ssl.h.in` 4.0).


## 9. Build-time switch table for one shared source tree

This is the checklist of every difference found that a single BlazeSSL code base must select at compile time (or, where marked runtime, must dispatch from loaded options). The 3.x column covers the full 3.0.22 -> 3.6.5 span; 4.x covers 4.0.4 -> 4.1.1. Individual symbol names and constants are in §§1-8 and appendices.

| # | Dimension | 3.x build (`libssl.so.3`, 3.0.22 -> 3.6.5) | 4.x build (`libssl.so.4`, 4.0.4 -> 4.1.1) | Build-time switch / implementation note |
|---:|---|---|---|---|
| 1 | ABI identity / SONAME | `libssl.so.3`; macOS `libssl.3.dylib`, compatibility 3.0.0; `SHLIB_VERSION_NUMBER=3` | `libssl.so.4`; macOS `libssl.4.dylib`, compatibility 4.0.0; `SHLIB_VERSION_NUMBER=4` | One cfg `major = 3` vs `4`; produce two artifacts. |
| 2 | Exported function set | 521 (3.0) -> 607 (3.5/3.6); 86 additions, no removals | 628 (4.0 and 4.1); 40 added/20 removed vs 3.6; 4.1 adds/removes none | cfg generates the export list, symbol table and Rust `#[no_mangle]` wrappers per line. |
| 3 | ELF symbol versions | nodes `OPENSSL_3.0.0`, `3.2.0`, `3.3.0`, `3.4.0`, `3.5.0` (`3_0_0` has 521 entries, etc.) | single node `OPENSSL_4.0.0` for all 628 | cfg selects `.num`/version script; 3.x build must version each symbol exactly as its original node, not all 3.0.0. |
| 4 | Conditional/public API | tags `SSL3_METHOD`, fixed-version methods, `ENGINE`, `CRYPTO`, `QUIC` (4 new), `DEPRECATEDIN_3_4` (3 new), `SRP`, `PSK`, `SRTP`, `NEXTPROTONEG`, `UNIT_TEST`, etc.; default build omits SSLv3 methods and `SSL_test_functions` | fixed methods, `ENGINE`, `CT` still present; `ECH` 27, `QUIC` 5; `DEPRECATEDIN_4_0` 3, `DEPRECATEDIN_4_1` 1; no `SSL3_METHOD`/`TLS1_METHOD`/`DTLS1_METHOD` | cfg per feature; to be drop-in across distro builds, export the union of `.num` entries (see §1.6), with no-op/deprecated behavior chosen deliberately. |
| 5 | libcrypto imports and internal ABI | 547/569 imports typical; 5 internal-header imports; `conf_ssl_*` 3-arg/2-arg form; floor depends on build (Homebrew 3.5.9 reaches 3.4.0; Debian 3.6.5 reaches 3.6.0; 31 imports absent from 3.0 libcrypto) | 584/578 imports typical; 5 internal-header imports; `conf_ssl_get(CONF_IMODULE *, ...)`/`conf_ssl_name_find(CONF_IMODULE *, ...)` 4.x form; 4.0.4 floor 4.0.0; Arch 4.1.1 floor 4.1.0 | Separate FFI bindings for libcrypto 3 vs 4; if serving all 3.x/4.x systems, import only baseline-major symbols and implement missing higher-level behavior internally. |
| 6 | SSL error strings/table | 3.0: table in libssl (`ssl/ssl_err.c`); 3.5+: table in libcrypto (`crypto/ssl_err.c`); 288 reason codes in 3.0, 357 in 3.5/3.6 | 358 reason codes in 4.0/4.1, table only in libcrypto | cfg registers the 3.0 table in libssl on 3.0 targets; uses the system table on 3.5+; maps reason codes to the system libcrypto's table. |
| 7 | Public visible-layout structs | `SRTP_PROTECTION_PROFILE`, `TLS_SESSION_TICKET_EXT` always; `SSL_SHUTDOWN_EX_ARGS`, `SSL_STREAM_RESET_ARGS`, `SSL_CONN_CLOSE_INFO` from 3.2; `SSL_POLL_ITEM` from 3.3; no additions after 3.3 | all six exist; no new layouts in 4.0/4.1; all common fields identical | One layout definition per cfg availability; `SSL_POLL_ITEM` must use system `BIO_POLL_DESCRIPTOR` layout. |
| 8 | Opaque public handles | `SSL`, `SSL_CTX`, `SSL_SESSION`, `SSL_CIPHER`, `SSL_METHOD`, `SSL_CONF_CTX`, `TLS_SIGALGS`, `SSL_COMP`, `SSL_DANE` opaque | same plus `OSSL_ECHSTORE` opaque | cfg-gate `OSSL_ECHSTORE`; all handle internals are replacement-private. |
| 9 | `OSSL_HANDSHAKE_STATE` numeric values | 3.0: 50 values; 3.5/3.6: 54 values (four `*_COMP_CERT` inserted; 45 values renumbered) | 4.0: 54; 4.1: 58 (four `*_ACK` appended at 54-57; no renumbering of existing values) | ABI-sensitive return of `SSL_get_state()`; 3.x replacement must decide which enum era it returns; a 3.0-compiled caller cannot be transparently served old numeric values while also emitting 3.5+ states. |
| 10 | Public macro names | 3.5 adds ML-KEM default groups/sigalgs and 3rd-party QUIC callbacks; 3.6 adds `SSL_OP_LEGACY_EC_POINT_FORMATS`, `SSL_OP_SERVER_PREFERENCE`, and TLS1.3 OCSP multi-stapling macros | 4.0 removes `SSL_TXT_FIPS`/`SSL_TXT_SSLV3`, adds ECH/SM4 macros; 4.1 adds DTLS1.3/`SSL_OP_NO_DTLSv1_3`/GREASE/ACK macros without removing public macros | cfg per line and minor; headers/FFI constants generated from a compatibility macro set, not one 4.1 header. |
| 11 | Changed constant values | 3.0 -> 3.6: `OPENSSL_TLS_SECURITY_LEVEL` 1 -> 2; `SSL_OP_CIPHER_SERVER_PREFERENCE` keeps bit 22 (`0x400000`) but becomes an alias of new `SSL_OP_SERVER_PREFERENCE`; `SSL_OP_ALL` stays `0x80000850` | 4.1: `DTLS_MAX_VERSION` 1.2 -> 1.3; `SSL_OP_TLSEXT_PADDING` `0x10` -> `0x0`; `SSL_OP_ALL` `0x80000850` -> `0x80000840` | Compile-time constants must be per line/minor; see Appendix D for exact set. |
| 12 | `SSL_ctrl`/`SSL_CTX_ctrl` command numbers | 108 numeric constants (3.0) -> 112 (3.5) -> 114 (3.6); added 135,139,140,141,142,143; no removals/renumbers | 114 constants identical to 3.6; 142/143 exist since 3.6 | Shared enum plus cfg-gated additions; no command renumbering. |
| 13 | Control wrappers | 143 direct + 5 indirect (3.0) -> 147 -> 149; six new wrappers are 135/139/140/141/142/143 family; 4.1 identical to 3.6 | 149 direct + 5 indirect, identical bodies/targets/args to 3.6 | One macro table generated from common definitions; version-gate the six additions in 3.x. |
| 14 | `callback_ctrl` real signatures | 10 typed callbacks behind `void (*)(void)`, commands 6,15,53,56,63,72,75,76,77,79; all present from 3.0 | identical signatures and commands; dispatch routes SSL-object controls through the method in 3.6/4.1 (QUIC-aware) instead of top-level 3.0 handling | Rust must transmute callback pointers with exact signatures; see §4.3. |
| 15 | Public function signatures beyond `const` | none among common functions 3.0 -> 3.6; `SSL_get_servername(const int)` changes to `int` (not solely a top-level const change); `SSL_add1_host`/`SSL_set1_host` parameter rename; `SSL_get_peer_certificate` placeholder removed | 3.6 -> 4.0: no parameter type changes beyond the `const int` -> `int` for `SSL_group_to_name`/`SSL_get_servername` class; `SSL_get_peer_certificate` actually removed; 4.0 -> 4.1 none | FFI signatures can be common after removing parameter qualifiers; generate symbol-level availability per line. |
| 16 | Callback typedefs | 25 (3.0) -> 26 (3.5/3.6) gains `SSL_new_pending_conn_cb_fn` | 27 (4.0/4.1) gains `SSL_ech_cb_func`; 4.1 unchanged | Additive cfg-gated callback definitions. |
| 17 | ex_data classes and callbacks | `CRYPTO_EX_INDEX_*` 0..17, `_COUNT=18`, callback typedefs unchanged; dynamic SSL indices | identical | Must use system libcrypto `CRYPTO_get_ex_new_index`; no line split for base behavior. |
| 18 | `SSL_get_error` | error-queue based; empty queue needed before I/O; maps `SSL_ERROR_*` based on `ERR_peek_error`, `SSL_want`/BIO flags, shutdown state | per-connection `error_state`; error queue ignored; 4.1 adds null-BIO DTLS-listener / QUIC paths | 3.x vs 4.x switch is mandatory. A 4.x replacement must record its own connection error state; a 3.x one must interact with libcrypto's error stack. |
| 19 | `SSL_want` | 3.0 returns `s->rwstate`; 3.6 adds QUIC `ossl_quic_want` first | same QUIC first; no other change 4.0 -> 4.1 | Shared enum values; cfg QUIC branch. |
| 20 | BIO ownership | set0 consumes one ref and frees old even if same pointer; set_bio special-cases; fd BIO is `BIO_NOCLOSE`; no DTLS-listener routing | same base; 4.1 QUIC and DTLS-listener routing in `set0_rbio/wbio`/`set_fd`; `SSL_set_fd` rejects QUIC stream | Need separate ownership automata for 3.6 (QUIC only) and 4.1 (QUIC + DTLS listener). |
| 21 | Protocol methods / SSLv3 | fixed-version method symbols present (conditional); SSLv3 method exists in `.num` under `SSL3_METHOD` and is default-disabled; `SSLv3_method` and peers are declared in 3.x headers (`3.0.22 ssl.h.in:1932`; `3.6.5 ssl.h.in:2006`) | fixed method constructors and SSLv3 removed from `.num`; `TLS_method`/`DTLS_method`/QUIC methods only; `SSL_OP_NO_SSLv3` remains defined but SSLv3 is rejected | cfg per line; 4.x must not export removed symbols and must reject SSLv3. |
| 22 | DTLS version support/default | DTLS 1.0/1.2 fixed methods present in 3.x (conditional); default `DTLS_method` uses available versions; no DTLS 1.3 | 4.0: DTLS 1.0/1.2, `DTLS_MAX_VERSION` 1.2; 4.1: DTLS 1.3 added and `DTLS_MAX_VERSION`/`SSL_OP_NO_DTLSv1_3`, DTLS listener API | 3.x builds must provide DTLS 1.0/1.2 only (plus conditionals); 4.x split 4.0 vs 4.1 for DTLS 1.3/listener/default. |
| 23 | ECH | none; no `ECH` tag, no `OSSL_ECHSTORE` | 4.0 adds 27 ECH symbols, `SSL_CTX_set1_echstore` etc., ECH reason codes 424-426; 4.1 has same API, fixes/behavior changes | 4.x-only implementation; 4.0 vs 4.1 fix level. |
| 24 | QUIC | 3.2 client QUIC methods; 3.3 `SSL_poll`; 3.5 server QUIC + 3rd-party callbacks (`SSL_set_quic_tls_cbs` etc.) | 4.0 adds `OSSL_QUIC_method` and QUIC event/stream APIs; 4.1 has no new libssl QUIC symbols (only bug fixes and DTLS 1.3/ACK work) | 3.x build implements client/server QUIC per 3.2/3.5 API; 4.x build implements newer QUIC method + stream/poll APIs. |
| 25 | Engine/custom methods | ENGINE symbol `SSL_CTX_set_client_cert_engine` present (ENGINE tag); custom EVP cipher/method hooks exist | 4.0 removes engines (OPENSSL_NO_ENGINE forced; stubs only if `OPENSSL_ENGINE_STUBS`), removes custom EVP method support (`CHANGES.md:1985`) | 4.x must not export `SSL_CTX_set_client_cert_engine`; 3.x may export/implement it (conditional). Replacement cannot rely on OpenSSL ENGINE internals for 4.x. |
| 26 | Default security level | 3.0: 1; 3.2+ (3.5/3.6): 2 | 4.0/4.1: 2 | Compile-time default per line; behavior-level default if no level set. |
| 27 | Default signature algorithms | 3.0: no ML-DSA/brainpool; 3.5/3.6: ML-DSA-65/87/44 first + brainpool ECDSA | 4.0/4.1: same list as 3.6 | Compile-time default array; no 4.0->4.1 change. |
| 28 | Default groups / key shares | 3.0: ordinary EC/FFDHE list (`ssl/t1_lib.c:190-210`); 3.5/3.6: `X25519MLKEM768/X25519` first, two default client key shares (`CHANGES.md:1806-1813`); 3.6 adds `SSL_OP_SERVER_PREFERENCE` and group preference semantics | 4.0: new default list (`CHANGES.md:1674-1677`; `ssl/t1_lib.c:210-215`); 4.1 identical (`ssl/t1_lib.c:210-215`) | Compile-time default list per line; behavior-level if caller sets list. |
| 29 | Default EC point formats | 3.0: compressed and uncompressed formats supported by default (`ssl/t1_lib.c:188-193`); 3.6: uncompressed-only default; flag `SSL_OP_LEGACY_EC_POINT_FORMATS` re-enables (`3.6.5/ssl/t1_lib.c:1817`) | 4.0/4.1: uncompressed-only default, same flag (inherited from 3.6; `4.1.1/ssl/t1_lib.c:1950`) | Compile-time default per minor; flag constant shared 3.6+. |
| 30 | Hostname/CN verification | 3.x default accepts CN fallback subject to security level; X509_check_host used for SAN and CN | 4.1: no subject-DN fallback by default (`CHANGES.md:704-712`) | Build switch/4.1 behavior; 4.0 still old fallback. |
| 31 | TLS padding extension / `SSL_OP_ALL` | 3.0/3.6: `SSL_OP_TLSEXT_PADDING` bit 4, included in `SSL_OP_ALL` (`0x80000850`) | 4.0: same; 4.1: macro is `0x0` no-op and removed from `SSL_OP_ALL` (`0x80000840`), extension not emitted | Compile-time constant + behavior switch; 4.0 vs 4.1. |
| 32 | TLS 1.3 PSK/0-RTT/tickets | 3.x: no PSK-callback gating rule; session ticket code/limits vary by 3.x minor; 3.6 has OCSP multi-stapling/other fixes | 4.0: 4.0.1 fixes server NewSessionTicket after ciphersuite mismatch (`CHANGES.md:1308`), 4.0.2 caps TLS 1.3 client ticket lifetime at 7 days (`:931`); 4.1: PSK/0-RTT offered only when usable (`CHANGES.md:401-412`), no tickets when `SSL_OP_NO_TICKET`+session cache off (`:686`), 0-RTT/cipher-mismatch fixes (`:812-852`); 3.6 has ticket-lifetime compliance fix (`3.6.5/CHANGES.md:559`) | 4.1 behavior switch; 4.0->4.1 wire differences; 3.x should implement 3.x-era behavior. |
| 33 | Config parsing limits | 3.6/4.0: max key_share 16, max groups/sigalgs 128, cipher-list details; 4.0 rejects TLS1.2 ciphers in TLS1.3 suites/case-insensitive (`CHANGES.md:1623,1866`) | 4.1 inherits 4.0 limits; no 4.0->4.1 change found | `SSL_CONF` command parsing must use per-line limits/validation; FFI config strings are runtime input. |
| 34 | Cleanup/atexit and init | `OPENSSL_cleanup`/atexit behavior changed in 4.0 (`CHANGES.md:1943,1732,2010`); 3.x process-exit cleanup rules old | 4.0: `OPENSSL_cleanup()` runs in a global destructor or not at all by default; libcrypto no longer uses `atexit()` (`CHANGES.md:1732-1742,1943-1949`); 4.1 same | cfg init/shutdown path; must not leave libcrypto state inconsistent across libssl reload. |
| 35 | `SSL_test_functions`/deprecated APIs | `SSL_test_functions` present only `UNIT_TEST` build, not deprecated in 3.6; `SSL_get_peer_certificate` only NOEXIST; many deprecations `DEPRECATEDIN_3_0`/`3_4` | 4.0: `SSL_test_functions` present conditional, no deprecation; 4.0 `DEPRECATEDIN_4_0` adds hostname APIs, `SSL_client_hello_isv2`; 4.1 adds `DEPRECATEDIN_4_1` to `SSL_test_functions` | cfg export table/attributes; do not export removed methods in 4.x; export deprecated wrappers per line. |
| 36 | X509/const API effects on callbacks | 3.x `X509_*` accessors are non-const in many places | 4.0 constifies many X509 APIs (`CHANGES.md:1804-1859`) | FFI pointer ABI is unchanged; Rust wrapper constness/source bindings need a per-line layer. |



## 10. Can one `libssl.so.4` serve both 4.0.4 and 4.1.1?

**At the ABI-resolution level, yes — with one important qualification: a single 4.x binary built to 4.1.1's defaults is not behaviorally identical to 4.0.4, and its libcrypto floor is 4.1.0 unless it avoids three 4.1-only imports.**

* **Dynamic symbols/versions:** both 4.0.4 and 4.1.1 export exactly the same 628 functions, all at `OPENSSL_4.0.0` (§1.5). Every 4.0.4 caller resolves against a 4.1.1 `libssl.so.4`; there is no missing symbol or version node.
* **Structs/constants/control ABI:** the six visible layouts are unchanged; 114 command numbers and 149 wrappers are identical; 4.1 only appends four ACK values to `OSSL_HANDSHAKE_STATE` (existing 0..53 unchanged) and adds macros/constants without removing public macros except the 3.6→4.0 changes already present in 4.0.4.
* **Behavioral differences that a 4.0.4 caller can observe on a 4.1.1 library:** DTLS 1.3 becomes the default DTLS maximum (`DTLS_MAX_VERSION` 4.0=1.2, 4.1=1.3); `SSL_OP_TLSEXT_PADDING`/`SSL_OP_ALL` change; the padding extension is no longer sent; CN fallback is disabled by default; PSK/0-RTT offering and ticket suppression change; DTLS listener API is added; GREASE opt-in and new constants exist. A 4.0-compiled application that calls `DTLS_method()` with no version cap or relies on CN fallback/padding will see 4.1 behavior when running against a 4.1-behavior library.
* **libcrypto floor:** a stock 4.1.1 build imports `ASN1_STRING_get_length`, `BIO_socket_ready`, `OPENSSL_sk_set_copy_thunks` at `OPENSSL_4.1.0`; it will not load against 4.0.4 libcrypto. A 4.x replacement built to use only `OPENSSL_4.0.0` libcrypto symbols can load against both 4.0.4 and 4.1.1 libcrypto and provide the 4.1 API; that is the only way to get one 4.x binary that works with both libcrypto releases. **INFERENCE:** such a build must not call those three libcrypto functions (or must implement equivalent behavior internally); the loader cannot shim them.
* **What a 4.0.4 caller that links only 4.0.4 symbols sees:** all its imports resolve; behavior follows whichever default/version policy the replacement selects. If the requirement is “drop-in replacement for the installed 4.1.1 libssl while existing 4.0.4 programs keep running,” one 4.1.1-compatible `libssl.so.4` is sufficient at the ABI level. If the requirement is “exactly 4.0.4 behavior when running on a 4.0.4 system and exactly 4.1.1 behavior on a 4.1.1 system,” one statically configured `libssl.so.4` is not sufficient without a runtime version/behavior selection, because the library cannot know the caller's expected defaults from the SONAME alone (both use `libssl.so.4`).

## 11. TLS-related 4.0 and 4.1 entries in `CHANGES.md`/`NEWS.md`

The following table indexes the TLS/DTLS/QUIC/ECH entries most relevant to ABI/behavior compatibility. It is not a complete CVE list; patch-release security entries not affecting the ABI contract are omitted or grouped.

| Version | File:lines | Entry (short) | Relevance |
|---|---|---|---|
| 4.0.0 | `openssl-4.0.4/CHANGES.md:1908-1917`; `NEWS.md:398` | Remove SSLv2 ClientHello support; `SSL_client_hello_isv2()` returns 0 | 3.x `SSL_client_hello_isv2` behavior changes; 4.0 removes SSLv2 paths. |
| 4.0.0 | `CHANGES.md:1918-1923`; `NEWS.md:400` | Remove SSLv3 support | `SSLv3_method`/`SSLv3_*` symbols removed; protocol rejected. |
| 4.0.0 | `CHANGES.md:1996-2003`; `NEWS.md` 4.0 notes | Remove deprecated fixed-version TLS/DTLS method constructors | 18 method symbols removed; TLS/DTLS servers now use `TLS_method()`/`DTLS_method()` only. |
| 4.0.0 | `CHANGES.md:1975-1984` | Remove ENGINE support; `OPENSSL_NO_ENGINE` always defined; stubs only with `OPENSSL_ENGINE_STUBS` | `SSL_CTX_set_client_cert_engine` removed; no ENGINE key/cipher hooks in libssl. |
| 4.0.0 | `CHANGES.md:1985-1993` | Remove custom EVP cipher/digest/PKEY/asn1 method support | 4.x relies only on providers; 3.x custom-method APIs must be compile-gated/removed. |
| 4.0.0 | `CHANGES.md:2004-2009` | Remove `BIO_f_reliable` | Removal from libcrypto; libssl callers using reliable BIO must adapt. |
| 4.0.0 | `CHANGES.md:2010-2015` | `ERR_get_state()` etc. removed; `ERR_STATE` opaque; `SSL_get_error` no error-stack dependence | Error-state API/ABI break and new `SSL_get_error` model. |
| 4.0.0 | `CHANGES.md:1449-1477`; `NEWS.md:434` | Encrypted Client Hello (ECH) added | 27 ECH symbols, `OSSL_ECHSTORE`, ECH status/reason codes; 4.x-only. |
| 4.0.0 | `CHANGES.md:1349-1357` | `SSL_get0_sigalg()`/`SSL_get0_shared_sigalg()` added | New introspection APIs; additive. |
| 4.0.0 | `CHANGES.md:1511-1518` | `SSL_add1_dnsname`/`ipaddr` replacing host-only APIs; hostname APIs deprecated | New SAN/hostname matching; 4.0-only symbols and `DEPRECATEDIN_4_0` tags. |
| 4.0.0 | `CHANGES.md:1521-1527` | `SSL_listen_ex()` added, together with blank SSL objects via `OSSL_QUIC_method()` | New listener/QUIC API. |
| 4.0.0 | `CHANGES.md:1528-1536` | `SSL_CTX_get0_alpn_protos` etc. added and `SSL_CTX_is_server` added | New accessors. |
| 4.0.0 | `CHANGES.md:1623-1626` | Limit key shares to 16 and groups/sigalgs to 128 | Config parsing/wire limits; runtime behavior. |
| 4.0.0 | `CHANGES.md:1674-1677` | Default TLS group list updated to include PQC/hybrid first | Default ClientHello/keyshare behavior changes vs 3.x. |
| 4.0.0 | `CHANGES.md:1716-1719` | `SSL_get_error()` no longer depends on error stack, no need to drain error queue | Behavioral ABI break at 4.0. |
| 4.0.0 | `CHANGES.md:1804-1859` | Constification of X509 APIs and related public API | Source compatibility for X509 callbacks; no struct layout change. |
| 4.0.0 | `CHANGES.md:1866-1872` | Reject TLS1.2 cipher names in TLS1.3 ciphersuites; cipher-list parsing changes | Config string validation changes. |
| 4.0.0 | `CHANGES.md:1886-1891` | Remove `SSL_TXT_FIPS` option | Macro removed in 4.x; `SSL_TXT_SSLV3` also absent from 4.0 headers (macro delta). |
| 4.0.0 | `CHANGES.md:1924-1930` | Disable deprecated EC curves by default | Compile-time default (`enable-tls-deprecated-ec`). |
| 4.0.0 | `CHANGES.md:1931-1942` | Explicit EC curves disabled by default | Compile-time default (`enable-tls-explicit-ec-curves`). |
| 4.0.0 | `CHANGES.md:1943-1950` | `OPENSSL_cleanup()` handling/atexit changes | Process shutdown/init behavior; 3.x callers may see different cleanup. |
| 4.0.2 | `CHANGES.md:931-935` | TLS 1.3 clients cap `ticket_lifetime_hint` to 7 days (604800 s) | Client ticket handling; applies to 4.0.2+. |
| 4.0.1/4.0.4 | `CHANGES.md:1308-1312,1314-1320` | TLS1.3 server ticket after ciphersuite mismatch; PSK identity min length | Wire behavior fixes shared into 4.0.x/4.1.x. |
| 4.1.0 | `openssl-4.1.1/CHANGES.md:401-412` | TLS 1.3 PSK/0-RTT can only be offered with PSK callback; early data/PSK APIs | 4.1 wire/behavior change. |
| 4.1.0 | `CHANGES.md:416-419`; `NEWS.md:128-129` | DTLS 1.3 support added | New protocol/default DTLS max; four ACK states appended; 4.1 default changes. |
| 4.1.0 | `CHANGES.md:421-430` | GREASE support via `SSL_OP_GREASE` (no setter function) | New option bit; GREASE opt-in. |
| 4.1.0 | `CHANGES.md:431-434` | Ed25519/Ed448 certificates in DTLS 1.2 | New certificate support. |
| 4.1.0 | `CHANGES.md:437-449` | DTLS listener support (`SSL_listen_ex` and flags) | New API and special BIO/error handling. |
| 4.1.0 | `CHANGES.md:456-466` | QUIC transport parameter APIs and connection close/stream reset query functions | New QUIC APIs. |
| 4.1.0 | `CHANGES.md:494-499` | Reject certificates with duplicate X.509 extensions | Verification behavior changes. |
| 4.1.0 | `CHANGES.md:686-694` | Do not issue TLS 1.3 tickets when `SSL_OP_NO_TICKET` + session cache off; `:840-852` fixes early-data ciphersuite mismatch | Ticket/early-data behavior change. |
| 4.1.0 | `CHANGES.md:704-712` | No subject DN fallback in hostname verification by default | Validation behavior change; 4.1 accepts/rejects different certs. |
| 4.1.0 | `CHANGES.md:789-795,812-852` | 0-RTT/ALPN/ticket correctness and early-data fixes | Wire behavior differences vs 4.0. |
| 4.1.0 | `CHANGES.md:883-893` | Remove TLS padding extension emission; `SSL_OP_TLSEXT_PADDING` no-op | Forced `SSL_OP_ALL` value change; 4.1 handshake bytes differ. |
| 4.1.0 | `CHANGES.md:901-906` | Deprecate unit-test APIs (`SSL_test_functions`) and `OPENSSL_NO_UNIT_TEST` behavior | `DEPRECATEDIN_4_1` tag; export only with unit-test build. |
| 4.1.0 | `CHANGES.md:949-956` | Deprecate X509 check functions in favor of `_ex` variants | API source compatibility only; libcrypto API. |
| 4.1.0 | `NEWS.md:214-225` | Known issues in DTLS listener fixed in later releases; 4.1.1 fixed four issue numbers | 4.1.0 has known listener defects; target 4.1.1 behavior. |
| 4.1.1 | `CHANGES.md:36-119` (selected entries at `36`, `77-101`) | TLS/ECH/QUIC/DTLS bug fixes and security fixes | 4.1.1 is patch level; no ABI/symbol change. |

## 12. Limitations and unfinished checks

* **No Linux loader execution:** the ELF findings (defined/required versions, load failures) were parsed from `.deb`/`.rpm`/Arch package bytes on a macOS arm64 host. The statement that a `OPENSSL_3.6.0`-requiring `libssl` will fail to load against a 3.0/3.5 libcrypto is **INFERENCE from ELF verneed metadata**; no `ld.so` run was possible here.
* **3.0.22 and 3.5.10 were not built:** exported symbol lists and `.num` results come from source; actual ELF/Mach-O checks were performed for Homebrew 3.5.9/4.1.0, Debian 3.6.5/4.0.4, Ubuntu 4.0.3/3.5.5 packages, Fedora 3.2.4/3.5.1/4.0.4 and Arch 4.1.1. 3.0.22's 521 exports are from `util/libssl.num` (the 3.0 build in this environment was not available). 3.5.10 uses the same `.num` as 3.6.5.
* **Source snapshot vs installed patch level:** local trees are 3.6.5, 4.0.4, 4.1.1 and 3.5.10/3.0.22; Homebrew installed binaries are 3.5.9/4.1.0. `CHANGES.md` line citations refer to the local snapshots. Differences between 3.5.9 and 3.5.10 (patch fixes) were not audited beyond the export set; the export set is identical by `.num` and the observed 3.5.9 list.
* **No ABI test harness:** this report did not compile a C/Rust client against a shim or run handshakes. The “one libssl.so.4 serves both” conclusion is based on identical dynamic symbol/version/control/struct contracts plus documented behavior deltas; runtime behavior compatibility requires tests.
* **Exhaustive behavior not claimed:** `CHANGES.md` contains many patch-level TLS/QUIC/DTLS fixes and security advisories; §11 indexes the ABI/behavior-relevant entries found by reading the 4.0/4.1 change sections, not every CVE or bugfix. Likewise, constants whose *numeric values* are unchanged were not individually tabulated in §9 unless their macro body/default changed.
* **`SSL_OP_NO_SSLv3` in 4.x:** the macro remains defined (used by `SSL_OP_NO_SSL_MASK`), but SSLv3 itself is removed; treating it as disabling an available protocol is a no-op. No separate behavioral test was run.
* **Reason-code counts:** parser counted lines beginning `SSL_R_` in `crypto/err/openssl.txt`; 4.1.1's generated `sslerr.h` is not committed, so the 4.1.1 count comes from the checked-in `openssl.txt` source of the generator (`crypto/err/openssl.ec:20`).

## Appendix A. 3.0 -> 3.6 symbol additions (all 86, grouped by node)


* **`3_2_0` (57):** `SSL_client_hello_get_extension_order`, `OSSL_QUIC_client_method`, `OSSL_QUIC_client_thread_method`, `SSL_CTX_set1_cert_comp_preference`, `SSL_set1_cert_comp_preference`, `SSL_CTX_compress_certs`, `SSL_compress_certs`, `SSL_CTX_set1_compressed_cert`, `SSL_set1_compressed_cert`, `SSL_CTX_get1_compressed_cert`, `SSL_get1_compressed_cert`, `SSL_get_rpoll_descriptor`, `SSL_get_wpoll_descriptor`, `SSL_set_blocking_mode`, `SSL_get_blocking_mode`, `SSL_set1_initial_peer_addr`, `SSL_net_read_desired`, `SSL_net_write_desired`, `SSL_shutdown_ex`, `SSL_stream_conclude`, `SSL_inject_net_dgram`, `SSL_get0_peer_rpk`, `SSL_SESSION_get0_peer_rpk`, `SSL_set1_client_cert_type`, `SSL_get0_client_cert_type`, `SSL_set1_server_cert_type`, `SSL_get0_server_cert_type`, `SSL_CTX_set1_client_cert_type`, `SSL_CTX_get0_client_cert_type`, `SSL_CTX_set1_server_cert_type`, `SSL_CTX_get0_server_cert_type`, `SSL_get_negotiated_client_cert_type`, `SSL_get_negotiated_server_cert_type`, `SSL_add_expected_rpk`, `d2i_SSL_SESSION_ex`, `SSL_is_tls`, `SSL_is_quic`, `SSL_get_handshake_rtt`, `SSL_new_stream`, `SSL_get0_connection`, `SSL_is_connection`, `SSL_get_stream_type`, `SSL_get_stream_id`, `SSL_set_default_stream_mode`, `SSL_accept_stream`, `SSL_get_accept_stream_queue_len`, `SSL_stream_reset`, `SSL_get_stream_read_state`, `SSL_get_stream_write_state`, `SSL_get_stream_read_error_code`, `SSL_get_stream_write_error_code`, `SSL_get_conn_close_info`, `SSL_set_incoming_stream_policy`, `SSL_handle_events`, `SSL_get_event_timeout`, `SSL_get0_group_name`, `SSL_is_stream_local`.

* **`3_3_0` (6):** `SSL_write_ex2`, `SSL_get_value_uint`, `SSL_set_value_uint`, `SSL_poll`, `SSL_SESSION_get_time_ex`, `SSL_SESSION_set_time_ex`.

* **`3_4_0` (4):** `SSL_CTX_flush_sessions_ex`, `SSL_CTX_set_block_padding_ex`, `SSL_set_block_padding_ex`, `SSL_get1_builtin_sigalgs`.

* **`3_5_0` (19):** `SSL_set_quic_tls_cbs`, `SSL_set_quic_tls_transport_params`, `SSL_set_quic_tls_early_data_enabled`, `OSSL_QUIC_server_method`, `SSL_is_listener`, `SSL_get0_listener`, `SSL_new_listener`, `SSL_accept_connection`, `SSL_get_accept_connection_queue_len`, `SSL_listen`, `SSL_new_from_listener`, `SSL_new_listener_from`, `SSL_is_domain`, `SSL_get0_domain`, `SSL_new_domain`, `SSL_CTX_set_domain_flags`, `SSL_CTX_get_domain_flags`, `SSL_get_domain_flags`, `SSL_CTX_set_new_pending_conn_cb`.


## Appendix B. 4.0 symbol delta

See §1.4 for the exact 19 removed exports, 1 removed `NOEXIST`, and 40 added exports (27 `ECH`, 1 `QUIC`, 12 untagged). No symbol delta exists 4.0.4 -> 4.1.1.

## Appendix C. Conditional symbol sets of note (3.x/4.x)

* `QUIC` 3.6.5: `OSSL_QUIC_client_method`, `OSSL_QUIC_client_thread_method`, `OSSL_QUIC_server_method`, `SSL_inject_net_dgram`; 4.0.4/4.1.1: same four + `OSSL_QUIC_method`.
* `SSL3_METHOD` 3.x: `SSLv3_client_method`, `SSLv3_method`, `SSLv3_server_method`; absent in 4.0/4.1 `.num`.
* `ENGINE` 3.x: `SSL_CTX_set_client_cert_engine`; absent in 4.0/4.1 `.num`.
* `UNIT_TEST` all trees: `SSL_test_functions`; default-disabled.
* `DEPRECATEDIN_4_0` (4.0/4.1): `SSL_add1_host`, `SSL_client_hello_isv2`, `SSL_set1_host`.
* `DEPRECATEDIN_4_1` (4.1.1 only): `SSL_test_functions`.
* `ECH` (4.0.4/4.1.1): the 27 `OSSL_ECHSTORE_*`, `SSL*_ech*` functions enumerated in §1.4.

## Appendix D. Macro deltas that change values or names

* 3.0.22 -> 3.5/3.6: `OPENSSL_TLS_SECURITY_LEVEL` 1 -> 2; `SSL_OP_CIPHER_SERVER_PREFERENCE` becomes an alias of new `SSL_OP_SERVER_PREFERENCE` (both bit 22); new `SSL_OP_LEGACY_EC_POINT_FORMATS` bit 36 and `SSL_OP_SERVER_PREFERENCE` bit 22, etc.; `SSL_OP_NO_TLSv1_3` bit 29 already existed and `SSL_OP_NO_DTLSv1_3` is not added until 4.1. All other common macro values unchanged.
* 3.6.5 -> 4.0.4: removes `SSL_TXT_FIPS`, `SSL_TXT_SSLV3`; adds ECH/SM4 macros; `SSL_OP_TLSEXT_PADDING`/`SSL_OP_ALL` unchanged until 4.1.
* 4.0.4 -> 4.1.1: `DTLS_MAX_VERSION` DTLS1_2 -> DTLS1_3; `SSL_OP_TLSEXT_PADDING` `SSL_OP_BIT(4)` (`0x10`) -> `0x0`; `SSL_OP_ALL` `0x80000850` -> `0x80000840`; new `SSL_OP_NO_DTLSv1_3` (`SSL_OP_BIT(29)`), `SSL_OP_GREASE` (`SSL_OP_BIT(41)`). `SSL_OP_CIPHER_SERVER_PREFERENCE` remains bit 22 throughout.
