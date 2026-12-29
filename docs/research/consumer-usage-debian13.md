# BlazeSSL consumer libssl usage — Debian 13 (trixie) amd64

Research report for `/tmp/blazessl-research/reports/` (research only; no BlazeSSL source written).

## 0. Method and artifacts

- Package universe: Debian 13 trixie main amd64, `https://deb.debian.org/debian/dists/trixie/main/binary-amd64/Packages.xz` (9,679,304 bytes downloaded to `/tmp/blazessl-research/reports/Packages.xz`). Debian trixie's `libssl3t64` package metadata is 3.5.9-1~deb13u1; OpenSSL symbol totals below come from the supplied local sources `/tmp/blazessl-research/openssl-3.0.22` and `openssl-3.5.10`.
- 45 `.deb` files were resolved from `Packages.xz`, downloaded into `/tmp/blazessl-research/reports/pkgs/debs/`, and unpacked (ar + Python tarfile) under `/tmp/blazessl-research/reports/pkgs/<package>/`; nothing from the packages was executed.
- ELF analysis tool: `/tmp/blazessl-research/reports/elfimports/main.go` (Go `debug/elf`; uses `File.ImportedSymbols()`, which returns `(Name, Version, Library)` from `.dynsym`/verneed). Built binary: `/tmp/blazessl-research/reports/elfimports/elfimports`.
- Scanned 702 ELF files in the 45 packages; 44 ELF files in 33 packages have direct `libssl.so.3` imports (`/tmp/blazessl-research/reports/all-pkgs-imports.json`). `libcrypto.so.3` imports were collected separately with `-lib '^libcrypto\.so'` (`/tmp/blazessl-research/reports/all-pkgs-crypto-imports.json`).
- A consumer row below is the union of all selected ELF(s) in the package that import `libssl.so.3`; per-ELF counts are in `consumer-usage.json` (`files`, `note`). Counts are distinct symbol names; all imports seen are versioned (`OPENSSL_3.0.0`, `OPENSSL_3.2.0`, or `OPENSSL_3.3.0`), with `Library == "libssl.so.3"`.
- `libcrypto` count = distinct `libcrypto.so.3` symbols imported by the same selected ELF(s).
- Baseline is `/tmp/blazessl-research/compat/build.rs`: `ENTRYPOINTS` has **228** names (build.rs:41–269), all placed in one `OPENSSL_3.0.0` version block (build.rs:27–35).
- Method caveat: this counts direct `DT_NEEDED` dynamic imports only. Runtime `dlopen`/`dlsym` users (Qt6 below) are invisible to it; a dlopen audit is separate work.

## 1. Consumer table (Question 1)

| Consumer | Package (version) | ELF(s) analysed | libssl syms | exported by compat | missing |
|---|---|---|---:|---:|---:|
| nginx | nginx (1.26.3-3+deb13u10) | nginx | 113 | 113 | 0 |
| libcurl4 (OpenSSL build) | libcurl4t64 (8.14.1-2+deb13u7) | libcurl.so.4.8.0 | 88 | 65 | 23 |
| apache2 mod_ssl | apache2-bin (2.4.71-1~deb13u1) | mod_ssl.so | 118 | 118 | 0 |
| haproxy | haproxy (3.0.11-1+deb13u4) | haproxy | 111 | 110 | 1 |
| python3 _ssl module | libpython3.13-minimal (3.13.5-2+deb13u5) | _ssl.cpython-313-x86_64-linux-gnu.so | 101 | 80 | 21 |
| postgresql server | postgresql-17 (17.12-0+deb13u1) | postgres | 36 | 36 | 0 |
| libpq5 | libpq5 (17.12-0+deb13u1) | libpq.so.5.17 | 40 | 40 | 0 |
| mariadb server | mariadb-server-core (1:11.8.9+ds-0+deb13u1) | mariadbd | 48 | 44 | 4 |
| mariadb client library | libmariadb3 (1:11.8.9+ds-0+deb13u1) | libmariadb.so.3 | 34 | 33 | 1 |
| redis server (multicall) | redis-tools (5:8.0.2-3+deb13u3) | redis-check-rdb | 34 | 34 | 0 |
| valkey server (multicall) | valkey-tools (8.1.1+dfsg1-3+deb13u3) | valkey-check-rdb | 34 | 34 | 0 |
| php openssl extension | php8.4-cli (8.4.27-1~deb13u1) | php8.4 | 57 | 56 | 1 |
| ruby openssl extension | libruby3.3 (3.3.8-2) | openssl.so | 95 | 85 | 10 |
| perl Net::SSLeay | libnet-ssleay-perl (1.94-3) | SSLeay.so | 260 | 157 | 103 |
| Qt6 network TLS plugin | libqt6network6 (6.8.2+dfsg-9+deb13u2) | — (0 imports; skipped) | 0 | 0 | 0 |
| libevent-openssl | libevent-openssl-2.1-7t64 (2.1.13-stable-1~deb13u1) | libevent_openssl-2.1.so.7.0.2 | 16 | 15 | 1 |
| postfix | postfix (3.10.13-0+deb13u1) | libpostfix-tls.so, tlsproxy, posttls-finger | 97 | 77 | 20 |
| dovecot | dovecot-core (1:2.4.1+dfsg1-6+deb13u7) | libssl_iostream_openssl.so | 59 | 56 | 3 |
| exim4 | exim4-daemon-heavy (4.98.2-1+deb13u5) | — (0 imports; skipped) | 0 | 0 | 0 |
| openvpn | openvpn (2.6.14-1+deb13u3) | openvpn | 46 | 39 | 7 |
| stunnel4 | stunnel4 (3:5.74-2) | stunnel4 | 112 | 89 | 23 |
| unbound | unbound (1.26.2-0+deb13u1) | unbound, unbound-checkconf, unbound-control | 41 | 40 | 1 |
| bind9 libs | bind9-libs (1:9.20.30-1~deb13u1) | libisc-9.20.30-1~deb13u1-Debian.so | 49 | 44 | 5 |
| mosquitto | mosquitto (2.0.21-1) | mosquitto | 44 | 41 | 3 |
| squid-openssl | squid-openssl (6.13-2+deb13u4) | squid-openssl | 78 | 73 | 5 |
| memcached | memcached (1.6.38-1) | memcached | 26 | 26 | 0 |
| libldap/openldap | libldap2 (2.6.10+dfsg-1) | libldap.so.2.0.200 | 52 | 50 | 2 |
| nodejs shared build | libnode115 (20.19.2+dfsg-1+deb13u3) | libnode.so.115 | 91 | 80 | 11 |
| freeradius | freeradius (3.2.7+dfsg-1+deb13u2) | freeradius | 93 | 78 | 15 |
| lighttpd mod_openssl | lighttpd-mod-openssl (1.4.79-2) | mod_openssl.so | 55 | 53 | 2 |
| tor | tor (0.4.9.15-0+deb13u1) | tor, tor-gencert | 34 | 32 | 2 |
| librabbitmq | librabbitmq4 (0.15.0-1+deb13u2) | librabbitmq.so.0.15.0 | 22 | 21 | 1 |
| libmosquitto | libmosquitto1 (2.0.21-1) | libmosquitto.so.2.0.21 | 37 | 36 | 1 |

Notes on rows:
- **Qt6 network TLS plugin** (`libqt6network6`, `libqopensslbackend.so`): **skipped** — 0 direct libssl imports; `DT_NEEDED` is only `libQt6Network.so.6`, `libQt6Core.so.6`, `libstdc++.so.6`, `libc.so.6`; strings contain `libssl.*`, `libcrypto.*`, `Failed to load libssl/libcrypto.` and 91 `SSL_*`/`OPENSSL_*`/`OSSL_*` strings, i.e. runtime dlopen/dlsym. It needs a separate dlsym audit (see §6).
- **exim4** (`exim4-daemon-heavy` and `exim4-daemon-light`, 4.98.2-1+deb13u5): **skipped** — both binaries `DT_NEEDED` `libgnutls.so.30` and `libgnutls-dane.so.0`, no `libssl.so.3`.
- `php openssl extension`: Debian trixie has no `php8.4-openssl` binary package; `php8.4-common` has 17 extension `.so` files and no `openssl.so`. `/usr/bin/php8.4` (`php8.4-cli`) imports 57 libssl symbols and its strings include `OpenSSL support`, `php_openssl_encrypt`, `openssl_encrypt`, etc. → **INFERENCE**: ext/openssl is statically linked into the CLI SAPI binary. (`php8.4-common`'s unrelated `ftp.so` also imports 21 libssl symbols; its 5 extra names over php8.4-cli are all already in the global union.)
- `python3 _ssl module`: `_ssl.cpython-313-x86_64-linux-gnu.so` lives in **libpython3.13-minimal** (not in libpython3.13-stdlib).
- `nginx`: in trixie `nginx-core` is docs/metapackage only (no ELF); `/usr/sbin/nginx` is in the `nginx` package. `libcurl4t64` is the OpenSSL build (DT_NEEDED includes `libssl.so.3`).
- `redis`/`valkey`: `/usr/bin/redis-server` (in the `redis-server` package) is a symlink to `redis-check-rdb` (in `redis-tools`); `/usr/bin/valkey-server` is a symlink to `valkey-check-rdb` (in `valkey-tools`). Both multicall binaries import the **identical 34-symbol set**; both rows are shown. `redis-check-rdb`/`valkey-check-rdb` were used as the ELF because the symlinked server filename is in a separate package.
- `postfix`: union of 3 ELFs in the package: `libpostfix-tls.so` (96 symbols), `tlsproxy` (8), `posttls-finger` (1); union = 97 (only extra over `libpostfix-tls.so` is `SSL_get_peer_cert_chain`).
- `unbound`: union of `unbound` (41), `unbound-checkconf` (38), `unbound-control` (39) = 41; both helper binaries are subsets of `unbound`. Separately, `libunbound8` package imports 38, a subset of these 41.
- `bind9 libs`: `libisc-9.20.30-1~deb13u1-Debian.so` in `bind9-libs`; `/usr/sbin/named` (package `bind9`) links `libisc` but does not import libssl directly. `libldap/openldap`: `libldap.so.2.0.200` in `libldap2`; `slapd` links `libldap.so.2`, not libssl directly. `nodejs shared build`: `libnode.so.115` in `libnode115`; `/usr/bin/node` links only `libnode.so.115` + libc.
- `dovecot`: the only libssl-importing ELF in `dovecot-core` is the module `libssl_iostream_openssl.so` (59). `freeradius`: main `/usr/sbin/freeradius` (93); `squid-openssl`: `/usr/sbin/squid-openssl` (78); `apache2`: only `mod_ssl.so` in `apache2-bin` (mod_md imports libcrypto only).

### 1.1 Exactly which symbols are missing from compat today

Symbols suffixed `@OPENSSL_3.2.0` or `@OPENSSL_3.3.0` are not only absent from `ENTRYPOINTS` as names — they require a non-`OPENSSL_3.0.0` version node (see §4). Unannotated names are imported as `OPENSSL_3.0.0`.

- **nginx** (0): none
- **libcurl4 (OpenSSL build)** (23): `OSSL_QUIC_client_method@OPENSSL_3.2.0`, `SSL_CTX_new_ex`, `SSL_accept_stream@OPENSSL_3.2.0`, `SSL_get0_group_name@OPENSSL_3.2.0`, `SSL_get_event_timeout@OPENSSL_3.2.0`, `SSL_get_stream_id@OPENSSL_3.2.0`, `SSL_get_stream_read_error_code@OPENSSL_3.2.0`, `SSL_get_stream_read_state@OPENSSL_3.2.0`, `SSL_get_stream_type@OPENSSL_3.2.0`, `SSL_get_value_uint@OPENSSL_3.3.0`, `SSL_handle_events@OPENSSL_3.2.0`, `SSL_net_read_desired@OPENSSL_3.2.0`, `SSL_net_write_desired@OPENSSL_3.2.0`, `SSL_new_stream@OPENSSL_3.2.0`, `SSL_poll@OPENSSL_3.3.0`, `SSL_read_ex`, `SSL_set1_initial_peer_addr@OPENSSL_3.2.0`, `SSL_set_blocking_mode@OPENSSL_3.2.0`, `SSL_set_incoming_stream_policy@OPENSSL_3.2.0`, `SSL_shutdown_ex@OPENSSL_3.2.0`, `SSL_stream_conclude@OPENSSL_3.2.0`, `SSL_stream_reset@OPENSSL_3.2.0`, `SSL_write_ex2@OPENSSL_3.3.0`
- **apache2 mod_ssl** (0): none
- **haproxy** (1): `SSL_get0_group_name@OPENSSL_3.2.0`
- **python3 _ssl module** (21): `SSL_CIPHER_get_cipher_nid`, `SSL_CIPHER_get_digest_nid`, `SSL_CIPHER_is_aead`, `SSL_CTX_get0_param`, `SSL_CTX_get_default_passwd_cb`, `SSL_CTX_get_default_passwd_cb_userdata`, `SSL_CTX_get_security_level`, `SSL_CTX_set_psk_client_callback`, `SSL_CTX_set_psk_server_callback`, `SSL_CTX_use_psk_identity_hint`, `SSL_SESSION_get_ticket_lifetime_hint`, `SSL_SESSION_get_time_ex@OPENSSL_3.3.0`, `SSL_SESSION_has_ticket`, `SSL_get0_param`, `SSL_get_client_ciphers`, `SSL_read_ex`, `SSL_set_read_ahead`, `SSL_write_ex`, `TLSv1_1_method`, `TLSv1_2_method`, `TLSv1_method`
- **postgresql server** (0): none
- **libpq5** (0): none
- **mariadb server** (4): `SSL_clear`, `SSL_get_cipher_list`, `SSL_get_default_timeout`, `SSL_get_fd`
- **mariadb client library** (1): `SSL_clear`
- **redis server (multicall)** (0): none
- **valkey server (multicall)** (0): none
- **php openssl extension** (1): `SSL_copy_session_id`
- **ruby openssl extension** (10): `PEM_read_bio_SSL_SESSION`, `PEM_write_bio_SSL_SESSION`, `SSL_CTX_add_session`, `SSL_CTX_flush_sessions`, `SSL_CTX_get_ciphers`, `SSL_CTX_get_security_level`, `SSL_SESSION_get_protocol_version`, `SSL_SESSION_new`, `SSL_SESSION_print`, `SSL_export_keying_material`
- **perl Net::SSLeay** (103): `BIO_new_buffer_ssl_connect`, `BIO_new_ssl`, `BIO_new_ssl_connect`, `BIO_ssl_copy_session_id`, `BIO_ssl_shutdown`, `SSL_CIPHER_get_cipher_nid`, `SSL_CIPHER_get_digest_nid`, `SSL_CIPHER_get_handshake_digest`, `SSL_COMP_add_compression_method`, `SSL_CTX_add_session`, `SSL_CTX_flush_sessions`, `SSL_CTX_get0_param`, `SSL_CTX_get_quiet_shutdown`, `SSL_CTX_get_security_level`, `SSL_CTX_sessions`, `SSL_CTX_set1_param`, `SSL_CTX_set_cert_verify_callback`, `SSL_CTX_set_psk_client_callback`, `SSL_CTX_set_psk_find_session_callback`, `SSL_CTX_set_psk_server_callback`, `SSL_CTX_set_psk_use_session_callback`, `SSL_CTX_set_purpose`, `SSL_CTX_set_quiet_shutdown`, `SSL_CTX_set_ssl_version`, `SSL_CTX_set_trust`, `SSL_CTX_use_RSAPrivateKey`, `SSL_CTX_use_RSAPrivateKey_file`, `SSL_CTX_use_psk_identity_hint`, `SSL_SESSION_dup`, `SSL_SESSION_get0_cipher`, `SSL_SESSION_get_ex_data`, `SSL_SESSION_is_resumable`, `SSL_SESSION_new`, `SSL_SESSION_print`, `SSL_SESSION_print_fp`, `SSL_SESSION_set1_master_key`, `SSL_SESSION_set_cipher`, `SSL_SESSION_set_ex_data`, `SSL_SESSION_set_protocol_version`, `SSL_add_client_CA`, `SSL_add_dir_cert_subjects_to_stack`, `SSL_callback_ctrl`, `SSL_clear`, `SSL_client_hello_get0_compression_methods`, `SSL_client_hello_get0_legacy_version`, `SSL_client_hello_get0_random`, `SSL_client_hello_get0_session_id`, `SSL_client_hello_get1_extensions_present`, `SSL_client_hello_get_extension_order@OPENSSL_3.2.0`, `SSL_client_hello_isv2`, `SSL_client_version`, `SSL_copy_session_id`, `SSL_dup`, `SSL_export_keying_material`, `SSL_get0_param`, `SSL_get_cipher_list`, `SSL_get_default_timeout`, `SSL_get_fd`, `SSL_get_quiet_shutdown`, `SSL_get_read_ahead`, `SSL_get_security_level`, `SSL_get_ssl_method`, `SSL_is_dtls`, `SSL_peek_ex`, `SSL_read_ex`, `SSL_rstate_string`, `SSL_rstate_string_long`, `SSL_set1_param`, `SSL_set_ciphersuites`, `SSL_set_default_passwd_cb`, `SSL_set_default_passwd_cb_userdata`, `SSL_set_psk_client_callback`, `SSL_set_psk_find_session_callback`, `SSL_set_psk_server_callback`, `SSL_set_psk_use_session_callback`, `SSL_set_purpose`, `SSL_set_read_ahead`, `SSL_set_rfd`, `SSL_set_session_secret_cb`, `SSL_set_session_ticket_ext`, `SSL_set_session_ticket_ext_cb`, `SSL_set_ssl_method`, `SSL_set_tmp_dh_callback`, `SSL_set_trust`, `SSL_set_wfd`, `SSL_use_PrivateKey_ASN1`, `SSL_use_RSAPrivateKey`, `SSL_use_RSAPrivateKey_ASN1`, `SSL_use_RSAPrivateKey_file`, `SSL_use_certificate_ASN1`, `SSL_use_certificate_chain_file`, `SSL_use_certificate_file`, `SSL_use_psk_identity_hint`, `SSL_write_ex`, `TLSv1_1_client_method`, `TLSv1_1_method`, `TLSv1_1_server_method`, `TLSv1_2_client_method`, `TLSv1_2_method`, `TLSv1_2_server_method`, `TLSv1_client_method`, `TLSv1_method`, `TLSv1_server_method`
- **libevent-openssl** (1): `SSL_clear`
- **postfix** (20): `SSL_CTX_dane_enable`, `SSL_CTX_dane_mtype_set`, `SSL_CTX_set1_client_cert_type@OPENSSL_3.2.0`, `SSL_CTX_set1_server_cert_type@OPENSSL_3.2.0`, `SSL_CTX_use_cert_and_key`, `SSL_add1_host`, `SSL_dane_enable`, `SSL_dane_set_flags`, `SSL_dane_tlsa_add`, `SSL_get0_dane_authority`, `SSL_get0_dane_tlsa`, `SSL_get0_group_name@OPENSSL_3.2.0`, `SSL_get0_peer_rpk@OPENSSL_3.2.0`, `SSL_get0_peername`, `SSL_get_negotiated_client_cert_type@OPENSSL_3.2.0`, `SSL_get_negotiated_server_cert_type@OPENSSL_3.2.0`, `SSL_set1_client_cert_type@OPENSSL_3.2.0`, `SSL_set1_server_cert_type@OPENSSL_3.2.0`, `SSL_set_hostflags`, `SSL_use_cert_and_key`
- **dovecot** (3): `SSL_COMP_get_name`, `SSL_client_hello_get1_extensions_present`, `SSL_export_keying_material`
- **openvpn** (7): `SSL_CTX_get_default_passwd_cb`, `SSL_CTX_get_default_passwd_cb_userdata`, `SSL_CTX_new_ex`, `SSL_CTX_use_cert_and_key`, `SSL_export_keying_material`, `SSL_get1_supported_ciphers`, `SSL_get_cipher_list`
- **stunnel4** (23): `SSL_COMP_add_compression_method`, `SSL_COMP_get0_name`, `SSL_COMP_get_id`, `SSL_COMP_get_name`, `SSL_COMP_set0_compression_methods`, `SSL_CTX_add_session`, `SSL_CTX_get_ciphers`, `SSL_CTX_get_security_level`, `SSL_CTX_new_ex`, `SSL_CTX_set_client_cert_engine`, `SSL_CTX_set_psk_client_callback`, `SSL_CTX_set_psk_server_callback`, `SSL_CTX_set_session_ticket_cb`, `SSL_SESSION_dup`, `SSL_SESSION_get0_ticket_appdata`, `SSL_SESSION_get_ex_data`, `SSL_SESSION_is_resumable`, `SSL_SESSION_set1_ticket_appdata`, `SSL_SESSION_set_ex_data`, `SSL_add_dir_cert_subjects_to_stack`, `SSL_get_current_expansion`, `SSL_set_rfd`, `SSL_set_wfd`
- **unbound** (1): `SSL_get0_peername`
- **bind9 libs** (5): `SSL_CTX_get0_param`, `SSL_CTX_set1_cert_store`, `SSL_SESSION_is_resumable`, `SSL_read_ex`, `SSL_write_ex`
- **mosquitto** (3): `SSL_CTX_set_psk_client_callback`, `SSL_CTX_set_psk_server_callback`, `SSL_CTX_use_psk_identity_hint`
- **squid-openssl** (5): `SSL_CTX_set_cert_verify_callback`, `SSL_CTX_set_quiet_shutdown`, `SSL_get0_param`, `SSL_get_security_level`, `SSL_get_verify_callback`
- **memcached** (0): none
- **libldap/openldap** (2): `SSL_add_dir_cert_subjects_to_stack`, `SSL_set_ciphersuites`
- **nodejs shared build** (11): `SSL_CTX_get_keylog_callback`, `SSL_CTX_set_client_cert_engine`, `SSL_SESSION_get0_ticket`, `SSL_SESSION_get_protocol_version`, `SSL_export_keying_material`, `SSL_get_shared_sigalgs`, `SSL_set_cert_cb`, `SSL_set_psk_client_callback`, `SSL_set_psk_server_callback`, `SSL_trace`, `SSL_use_psk_identity_hint`
- **freeradius** (15): `SSL_CTX_get_security_level`, `SSL_CTX_set_psk_client_callback`, `SSL_CTX_set_psk_find_session_callback`, `SSL_CTX_set_psk_server_callback`, `SSL_CTX_set_quiet_shutdown`, `SSL_SESSION_new`, `SSL_SESSION_set1_master_key`, `SSL_SESSION_set_cipher`, `SSL_SESSION_set_ex_data`, `SSL_SESSION_set_protocol_version`, `SSL_get_client_ciphers`, `SSL_get_pending_cipher`, `SSL_get_psk_identity`, `SSL_use_certificate_chain_file`, `SSL_use_certificate_file`
- **lighttpd mod_openssl** (2): `SSL_set_read_ahead`, `SSL_use_cert_and_key`
- **tor** (2): `SSL_export_keying_material`, `SSL_set_ciphersuites`
- **librabbitmq** (1): `SSL_CTX_use_RSAPrivateKey`
- **libmosquitto** (1): `SSL_CTX_set_psk_client_callback`

Compat note: of the 228 `ENTRYPOINTS`, **227** are actual `libssl.num` exports in 3.0/3.5; the 228th, `X509_check_private_key` (build.rs:269), is **not in `util/libssl.num`** in either 3.0.22 or 3.5.10; it is a libcrypto export (`openssl-3.0.22/util/libcrypto.num:2987`). No sampled consumer imports it from libssl. Ten compat entries are unused by this sample (9 real libssl + that libcrypto name): `SSL_CIPHER_get_protocol_id`, `SSL_CONF_CTX_clear_flags`, `SSL_CONF_CTX_set1_prefix`, `SSL_CONF_CTX_set_ssl`, `SSL_CTX_set_default_verify_dir`, `SSL_CTX_set_default_verify_file`, `SSL_CTX_set_default_verify_store`, `SSL_group_to_name`, `SSL_up_ref`, `X509_check_private_key`.

## 2. Union vs OpenSSL 3.0 and 3.5 exports (Question 2)

Sources: `/tmp/blazessl-research/openssl-3.0.22/util/libssl.num` (522 symbol lines) and `/tmp/blazessl-research/openssl-3.5.10/util/libssl.num` (608 symbol lines); parsed as `symbol<TAB>ordinal<TAB>node<TAB>...` where node `3_0_0`/`3_2_0`/`3_3_0`/`3_4_0`/`3_5_0` maps to ELF version `OPENSSL_3.0.0`/`OPENSSL_3.2.0`/etc. (e.g. 3.5.10 num:524 `OSSL_QUIC_client_method 3_2_0`; 3.5.10 num:584 `SSL_SESSION_get_time_ex 3_3_0`).

| Measure | OpenSSL 3.0.22 | OpenSSL 3.5.10 |
|---|---:|---:|
| libssl.num exported symbols | 522 | 608 |
| version-node breakdown | 3.0.0: 522 | 3.0.0: 522; 3.2.0: 57; 3.3.0: 6; 3.4.0: 4; 3.5.0: 19 |
| used by this sample | 362 (69.3%) | 392 (64.5%) |
| nobody in this sample uses | 160 | 216 |

- Union across all consumers (**including** all packages' libssl importers; the 44-ELF scan also has the same union): **392 symbols**.
- All 522 OpenSSL 3.0 symbols are present in OpenSSL 3.5 (set subset check: true). OpenSSL 3.5 adds **86** symbols (all under 3.2.0/3.3.0/3.4.0/3.5.0); this sample uses **30** of them and uses none from 3.4.0 or 3.5.0.
- Therefore the 216 OpenSSL 3.5 exports nobody here uses = the 160 already in 3.0 + 56 new-in-3.5 symbols.

The 30 used symbols that do not exist in OpenSSL 3.0 (all are in 3.5): `OSSL_QUIC_client_method`, `SSL_CTX_set1_client_cert_type`, `SSL_CTX_set1_server_cert_type`, `SSL_SESSION_get_time_ex`, `SSL_accept_stream`, `SSL_client_hello_get_extension_order`, `SSL_get0_group_name`, `SSL_get0_peer_rpk`, `SSL_get_event_timeout`, `SSL_get_negotiated_client_cert_type`, `SSL_get_negotiated_server_cert_type`, `SSL_get_stream_id`, `SSL_get_stream_read_error_code`, `SSL_get_stream_read_state`, `SSL_get_stream_type`, `SSL_get_value_uint`, `SSL_handle_events`, `SSL_net_read_desired`, `SSL_net_write_desired`, `SSL_new_stream`, `SSL_poll`, `SSL_set1_client_cert_type`, `SSL_set1_initial_peer_addr`, `SSL_set1_server_cert_type`, `SSL_set_blocking_mode`, `SSL_set_incoming_stream_policy`, `SSL_shutdown_ex`, `SSL_stream_conclude`, `SSL_stream_reset`, `SSL_write_ex2`.

### 2.1 Unused OpenSSL 3.0 exports (160)

```
DTLS_client_method, DTLS_get_data_mtu, DTLS_method, DTLS_server_method, DTLS_set_timer_cb,
DTLSv1_2_client_method, DTLSv1_2_method, DTLSv1_2_server_method, DTLSv1_client_method, DTLSv1_listen,
DTLSv1_method, DTLSv1_server_method, OPENSSL_cipher_name, OSSL_default_cipher_list, OSSL_default_ciphersuites,
PEM_read_SSL_SESSION, PEM_write_SSL_SESSION, SRP_Calc_A_param, SSL_CIPHER_get_protocol_id,
SSL_CONF_CTX_clear_flags, SSL_CONF_CTX_set1_prefix, SSL_CONF_CTX_set_ssl, SSL_CONF_cmd_argv,
SSL_CTX_SRP_CTX_free, SSL_CTX_SRP_CTX_init, SSL_CTX_add1_to_CA_list, SSL_CTX_add_client_custom_ext,
SSL_CTX_config, SSL_CTX_ct_is_enabled, SSL_CTX_dane_clear_flags, SSL_CTX_dane_set_flags, SSL_CTX_enable_ct,
SSL_CTX_get0_CA_list, SSL_CTX_get0_ctlog_store, SSL_CTX_get0_security_ex_data, SSL_CTX_get_client_cert_cb,
SSL_CTX_get_info_callback, SSL_CTX_get_record_padding_callback_arg, SSL_CTX_get_recv_max_early_data,
SSL_CTX_get_security_callback, SSL_CTX_get_ssl_method, SSL_CTX_load_verify_store, SSL_CTX_sess_get_get_cb,
SSL_CTX_sess_get_new_cb, SSL_CTX_sess_get_remove_cb, SSL_CTX_set0_CA_list, SSL_CTX_set0_ctlog_store,
SSL_CTX_set0_security_ex_data, SSL_CTX_set_allow_early_data_cb, SSL_CTX_set_async_callback,
SSL_CTX_set_async_callback_arg, SSL_CTX_set_block_padding, SSL_CTX_set_cookie_generate_cb,
SSL_CTX_set_cookie_verify_cb, SSL_CTX_set_ct_validation_callback, SSL_CTX_set_ctlog_list_file,
SSL_CTX_set_default_ctlog_list_file, SSL_CTX_set_default_read_buffer_len, SSL_CTX_set_default_verify_dir,
SSL_CTX_set_default_verify_file, SSL_CTX_set_default_verify_store, SSL_CTX_set_generate_session_id,
SSL_CTX_set_not_resumable_session_callback, SSL_CTX_set_record_padding_callback,
SSL_CTX_set_record_padding_callback_arg, SSL_CTX_set_recv_max_early_data, SSL_CTX_set_security_callback,
SSL_CTX_set_srp_client_pwd_callback, SSL_CTX_set_srp_strength, SSL_CTX_set_srp_verify_param_callback,
SSL_CTX_set_stateless_cookie_generate_cb, SSL_CTX_set_stateless_cookie_verify_cb,
SSL_CTX_set_tlsext_max_fragment_length, SSL_CTX_set_tlsext_use_srtp, SSL_CTX_use_PrivateKey_ASN1,
SSL_CTX_use_RSAPrivateKey_ASN1, SSL_CTX_use_certificate_ASN1, SSL_CTX_use_serverinfo,
SSL_CTX_use_serverinfo_ex, SSL_CTX_use_serverinfo_file, SSL_SESSION_get0_alpn_selected,
SSL_SESSION_get0_id_context, SSL_SESSION_get0_peer, SSL_SESSION_get_max_fragment_length,
SSL_SESSION_print_keylog, SSL_SESSION_set1_alpn_selected, SSL_SESSION_set1_hostname,
SSL_SESSION_set_max_early_data, SSL_SRP_CTX_free, SSL_SRP_CTX_init, SSL_add1_to_CA_list, SSL_add_ssl_module,
SSL_add_store_cert_subjects_to_stack, SSL_alloc_buffers, SSL_bytes_to_cipher_list, SSL_certs_clear,
SSL_check_chain, SSL_config, SSL_ct_is_enabled, SSL_dane_clear_flags, SSL_enable_ct,
SSL_export_keying_material_early, SSL_extension_supported, SSL_free_buffers, SSL_get0_CA_list, SSL_get0_dane,
SSL_get0_peer_CA_list, SSL_get0_peer_scts, SSL_get0_security_ex_data, SSL_get_async_status,
SSL_get_default_passwd_cb, SSL_get_default_passwd_cb_userdata, SSL_get_info_callback, SSL_get_key_update_type,
SSL_get_max_early_data, SSL_get_peer_certificate, SSL_get_psk_identity_hint,
SSL_get_record_padding_callback_arg, SSL_get_recv_max_early_data, SSL_get_rfd, SSL_get_security_callback,
SSL_get_selected_srtp_profile, SSL_get_sigalgs, SSL_get_signature_type_nid, SSL_get_srp_N, SSL_get_srp_g,
SSL_get_srtp_profiles, SSL_get_wfd, SSL_group_to_name, SSL_has_matching_session_id, SSL_key_update,
SSL_load_client_CA_file_ex, SSL_new_session_ticket, SSL_renegotiate_abbreviated, SSL_set0_CA_list,
SSL_set0_security_ex_data, SSL_set0_tmp_dh_pkey, SSL_set_allow_early_data_cb, SSL_set_async_callback,
SSL_set_async_callback_arg, SSL_set_block_padding, SSL_set_ct_validation_callback, SSL_set_debug,
SSL_set_default_read_buffer_len, SSL_set_generate_session_id, SSL_set_not_resumable_session_callback,
SSL_set_record_padding_callback, SSL_set_record_padding_callback_arg, SSL_set_recv_max_early_data,
SSL_set_security_callback, SSL_set_srp_server_param_pw, SSL_set_tlsext_max_fragment_length,
SSL_set_tlsext_use_srtp, SSL_srp_server_param_with_username, SSL_stateless, SSL_test_functions, SSL_up_ref,
SSLv3_client_method, SSLv3_method, SSLv3_server_method
```

### 2.2 Unused OpenSSL 3.5-only exports (56)

```
OSSL_QUIC_client_thread_method, OSSL_QUIC_server_method, SSL_CTX_compress_certs, SSL_CTX_flush_sessions_ex,
SSL_CTX_get0_client_cert_type, SSL_CTX_get0_server_cert_type, SSL_CTX_get1_compressed_cert,
SSL_CTX_get_domain_flags, SSL_CTX_set1_cert_comp_preference, SSL_CTX_set1_compressed_cert,
SSL_CTX_set_block_padding_ex, SSL_CTX_set_domain_flags, SSL_CTX_set_new_pending_conn_cb,
SSL_SESSION_get0_peer_rpk, SSL_SESSION_set_time_ex, SSL_accept_connection, SSL_add_expected_rpk,
SSL_compress_certs, SSL_get0_client_cert_type, SSL_get0_connection, SSL_get0_domain, SSL_get0_listener,
SSL_get0_server_cert_type, SSL_get1_builtin_sigalgs, SSL_get1_compressed_cert,
SSL_get_accept_connection_queue_len, SSL_get_accept_stream_queue_len, SSL_get_blocking_mode,
SSL_get_conn_close_info, SSL_get_domain_flags, SSL_get_handshake_rtt, SSL_get_rpoll_descriptor,
SSL_get_stream_write_error_code, SSL_get_stream_write_state, SSL_get_wpoll_descriptor, SSL_inject_net_dgram,
SSL_is_connection, SSL_is_domain, SSL_is_listener, SSL_is_quic, SSL_is_stream_local, SSL_is_tls, SSL_listen,
SSL_new_domain, SSL_new_from_listener, SSL_new_listener, SSL_new_listener_from, SSL_set1_cert_comp_preference,
SSL_set1_compressed_cert, SSL_set_block_padding_ex, SSL_set_default_stream_mode, SSL_set_quic_tls_cbs,
SSL_set_quic_tls_early_data_enabled, SSL_set_quic_tls_transport_params, SSL_set_value_uint, d2i_SSL_SESSION_ex
```

## 3. Greedy order by fewest new symbols (Question 3)

Baseline `ENTRYPOINTS`: **228** names (218 of them are in the sampled consumer union; **174** sampled symbols are missing at the start). Greedy rule: repeatedly pick the remaining consumer with the fewest symbols not yet covered; ties are broken alphabetically for a deterministic order (ties are interchangeable). `redis`/`valkey` are treated as one consumer below (identical sets; both are zero-cost).

| Step | Consumer | new symbols | cumulative new | cumulative exported (228 + new) | cumulative consumer-union (218 + new) |
|---:|---|---:|---:|---:|---:|
| 1 | apache2 mod_ssl | 0 | 0 | 228 | 218 |
| 2 | libpq5 | 0 | 0 | 228 | 218 |
| 3 | memcached | 0 | 0 | 228 | 218 |
| 4 | nginx | 0 | 0 | 228 | 218 |
| 5 | postgresql server | 0 | 0 | 228 | 218 |
| 6 | redis server (multicall) | 0 | 0 | 228 | 218 |
| 7 | haproxy | 1 | 1 | 229 | 219 |
| 8 | libevent-openssl | 1 | 2 | 230 | 220 |
| 9 | mariadb client library | 0 | 2 | 230 | 220 |
| 10 | libmosquitto | 1 | 3 | 231 | 221 |
| 11 | librabbitmq | 1 | 4 | 232 | 222 |
| 12 | php openssl extension | 1 | 5 | 233 | 223 |
| 13 | unbound | 1 | 6 | 234 | 224 |
| 14 | libldap/openldap | 2 | 8 | 236 | 226 |
| 15 | tor | 1 | 9 | 237 | 227 |
| 16 | dovecot | 2 | 11 | 239 | 229 |
| 17 | lighttpd mod_openssl | 2 | 13 | 241 | 231 |
| 18 | mosquitto | 2 | 15 | 243 | 233 |
| 19 | mariadb server | 3 | 18 | 246 | 236 |
| 20 | bind9 libs | 5 | 23 | 251 | 241 |
| 21 | openvpn | 5 | 28 | 256 | 246 |
| 22 | squid-openssl | 5 | 33 | 261 | 251 |
| 23 | ruby openssl extension | 9 | 42 | 270 | 260 |
| 24 | nodejs shared build | 9 | 51 | 279 | 269 |
| 25 | freeradius | 10 | 61 | 289 | 279 |
| 26 | python3 _ssl module | 9 | 70 | 298 | 288 |
| 27 | stunnel4 | 12 | 82 | 310 | 300 |
| 28 | postfix | 16 | 98 | 326 | 316 |
| 29 | libcurl4 (OpenSSL build) | 20 | 118 | 346 | 336 |
| 30 | perl Net::SSLeay | 56 | 174 | 402 | 392 |

- Six consumers need **zero** new symbols today: apache2 mod_ssl, libpq5, memcached, nginx, postgresql server, redis/valkey server (valkey also zero).
- After step 7 (`haproxy`, +`SSL_get0_group_name@OPENSSL_3.2.0`), `mariadb client library` becomes zero-cost at step 9.
- Final total to cover every sampled consumer: **402 exported names** = 228 baseline + 174 new; 10 baseline names remain unused by this sample. Largest single block is `perl Net::SSLeay` (+56) at the end; `libcurl4` still adds 20 at step 29 because earlier steps do not cover its QUIC/3.3 API symbols and various options.
- Exact new-symbol lists for every step, including `@OPENSSL_3.2.0`/`@OPENSSL_3.3.0` annotations, are in `consumer-usage.json` → `greedy_order[].new_symbols`.

## 4. Version nodes on imports (Question 4)

Every version node observed by the tool across all selected ELFs: **OPENSSL_3.0.0**, **OPENSSL_3.2.0**, **OPENSSL_3.3.0**. No sampled import requires OPENSSL_3.4.0 or OPENSSL_3.5.0 (OpenSSL 3.5 defines 4 and 19 symbols there respectively).

Consumers needing nodes other than OPENSSL_3.0.0:

| Consumer | node(s) | symbols (with node) |
|---|---|---|
| libcurl4 (OpenSSL build) | OPENSSL_3.2.0, OPENSSL_3.3.0 | `OSSL_QUIC_client_method@OPENSSL_3.2.0`, `SSL_accept_stream@OPENSSL_3.2.0`, `SSL_get0_group_name@OPENSSL_3.2.0`, `SSL_get_event_timeout@OPENSSL_3.2.0`, `SSL_get_stream_id@OPENSSL_3.2.0`, `SSL_get_stream_read_error_code@OPENSSL_3.2.0`, `SSL_get_stream_read_state@OPENSSL_3.2.0`, `SSL_get_stream_type@OPENSSL_3.2.0`, `SSL_get_value_uint@OPENSSL_3.3.0`, `SSL_handle_events@OPENSSL_3.2.0`, `SSL_net_read_desired@OPENSSL_3.2.0`, `SSL_net_write_desired@OPENSSL_3.2.0`, `SSL_new_stream@OPENSSL_3.2.0`, `SSL_poll@OPENSSL_3.3.0`, `SSL_set1_initial_peer_addr@OPENSSL_3.2.0`, `SSL_set_blocking_mode@OPENSSL_3.2.0`, `SSL_set_incoming_stream_policy@OPENSSL_3.2.0`, `SSL_shutdown_ex@OPENSSL_3.2.0`, `SSL_stream_conclude@OPENSSL_3.2.0`, `SSL_stream_reset@OPENSSL_3.2.0`, `SSL_write_ex2@OPENSSL_3.3.0` |
| haproxy | OPENSSL_3.2.0 | `SSL_get0_group_name@OPENSSL_3.2.0` |
| python3 _ssl module | OPENSSL_3.3.0 | `SSL_SESSION_get_time_ex@OPENSSL_3.3.0` |
| perl Net::SSLeay | OPENSSL_3.2.0 | `SSL_client_hello_get_extension_order@OPENSSL_3.2.0` |
| postfix | OPENSSL_3.2.0 | `SSL_CTX_set1_client_cert_type@OPENSSL_3.2.0`, `SSL_CTX_set1_server_cert_type@OPENSSL_3.2.0`, `SSL_get0_group_name@OPENSSL_3.2.0`, `SSL_get0_peer_rpk@OPENSSL_3.2.0`, `SSL_get_negotiated_client_cert_type@OPENSSL_3.2.0`, `SSL_get_negotiated_server_cert_type@OPENSSL_3.2.0`, `SSL_set1_client_cert_type@OPENSSL_3.2.0`, `SSL_set1_server_cert_type@OPENSSL_3.2.0` |

- `libcurl4`: 18 symbols at `OPENSSL_3.2.0` + 3 at `OPENSSL_3.3.0` (`SSL_get_value_uint`, `SSL_poll`, `SSL_write_ex2`).
- `haproxy`: 1 (`SSL_get0_group_name`); `python3 _ssl`: 1 (`SSL_SESSION_get_time_ex`); `perl Net::SSLeay`: 1 (`SSL_client_hello_get_extension_order`); `postfix`: 8 all at `OPENSSL_3.2.0`.
- `compat/build.rs` currently writes only an `OPENSSL_3.0.0 { ... }` version block (build.rs:27–35). **INFERENCE**: binaries with `OPENSSL_3.2.0`/`OPENSSL_3.3.0` version requirements cannot resolve against a libssl.so.3 that defines only `OPENSSL_3.0.0`; BlazeSSL must emit matching version nodes (and assign the relevant symbols to them), not just export the names.

## 5. Ctrl-backed macros used by nginx, curl, haproxy, httpd mod_ssl, CPython _ssl, postgres (Question 5)

Method: parsed all `#define` bodies containing `SSL_ctrl`/`SSL_CTX_ctrl` from `/tmp/blazessl-research/openssl-3.0.22/include/openssl/*.h*` (and verified the same macros/commands in `openssl-3.5.10`; no differences for 3.0 macros). Then grepped upstream sources at the exact tags below and verified **163 call sites** against the corresponding `raw.githubusercontent.com` URLs. `@` URL pattern = `https://raw.githubusercontent.com/<repo>/<ref>/<path>#L<line>`. For haproxy the public GitHub mirror has no `v3.0.11` tag (404); raw URLs use `v3.0.0`, and the macro set (22 macros) was also verified identical in Debian's `haproxy_3.0.11.orig.tar.gz` downloaded from `deb.debian.org`.

### nginx — 19 macros

| Macro called | expands to | command (id) | example source (raw URL) |
|---|---|---|---|
| `SSL_CTX_add_extra_chain_cert` | `SSL_CTX_ctrl` | `SSL_CTRL_EXTRA_CHAIN_CERT` (14) | [src/event/ngx_event_openssl.c:540](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl.c#L540) |
| `SSL_CTX_get_extra_chain_certs` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_EXTRA_CHAIN_CERTS` (82) | [src/event/ngx_event_openssl_stapling.c:250](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl_stapling.c#L250) |
| `SSL_CTX_select_current_cert` | `SSL_CTX_ctrl` | `SSL_CTRL_SELECT_CURRENT_CERT` (116) | [src/event/ngx_event_openssl_stapling.c:245](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl_stapling.c#L245) |
| `SSL_CTX_sess_set_cache_size` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_SESS_CACHE_SIZE` (42) | [src/event/ngx_event_openssl.c:3749](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl.c#L3749) |
| `SSL_CTX_set0_chain` | `SSL_CTX_ctrl` | `SSL_CTRL_CHAIN` (88) | [src/event/ngx_event_openssl.c:522](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl.c#L522) |
| `SSL_CTX_set1_curves_list` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_GROUPS_LIST` (92) | [src/event/ngx_event_openssl.c:1521](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl.c#L1521) |
| `SSL_CTX_set_max_proto_version` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MAX_PROTO_VERSION` (124) | [src/event/ngx_event_openssl.c:393](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl.c#L393) |
| `SSL_CTX_set_min_proto_version` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MIN_PROTO_VERSION` (123) | [src/event/ngx_event_openssl.c:392](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl.c#L392) |
| `SSL_CTX_set_mode` | `SSL_CTX_ctrl` | `SSL_CTRL_MODE` (33) | [src/event/ngx_event_openssl.c:418](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl.c#L418) |
| `SSL_CTX_set_read_ahead` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_READ_AHEAD` (41) | [src/event/ngx_event_openssl.c:425](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl.c#L425) |
| `SSL_CTX_set_session_cache_mode` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_SESS_CACHE_MODE` (44) | [src/event/ngx_event_openssl.c:1674](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl.c#L1674) |
| `SSL_CTX_set_tmp_dh` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TMP_DH` (3) | [src/event/ngx_event_openssl.c:1439](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl.c#L1439) |
| `SSL_CTX_set_tmp_ecdh` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TMP_ECDH` (4) | [src/event/ngx_event_openssl.c:1556](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl.c#L1556) |
| `SSL_get0_raw_cipherlist` | `SSL_ctrl` | `SSL_CTRL_GET_RAW_CIPHERLIST` (110) | [src/event/ngx_event_openssl.c:5063](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl.c#L5063) |
| `SSL_get1_curves` | `SSL_ctrl` | `SSL_CTRL_GET_GROUPS` (90) | [src/event/ngx_event_openssl.c:5182](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl.c#L5182) |
| `SSL_get_negotiated_group` | `SSL_ctrl` | `SSL_CTRL_GET_NEGOTIATED_GROUP` (134) | [src/event/ngx_event_openssl.c:5144](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl.c#L5144) |
| `SSL_set0_chain` | `SSL_ctrl` | `SSL_CTRL_CHAIN` (88) | [src/event/ngx_event_openssl.c:615](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl.c#L615) |
| `SSL_set_tlsext_host_name` | `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_HOSTNAME` (55) | [src/stream/ngx_stream_proxy_module.c:1256](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/stream/ngx_stream_proxy_module.c#L1256) |
| `SSL_set_tlsext_status_ocsp_resp` | `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP` (71) | [src/event/ngx_event_openssl_stapling.c:605](https://raw.githubusercontent.com/nginx/nginx/release-1.26.3/src/event/ngx_event_openssl_stapling.c#L605) |

### curl — 14 macros

| Macro called | expands to | command (id) | example source (raw URL) |
|---|---|---|---|
| `SSL_CTX_add0_chain_cert` | `SSL_CTX_ctrl` | `SSL_CTRL_CHAIN_CERT` (89) | [lib/vtls/openssl.c:1222](https://raw.githubusercontent.com/curl/curl/curl-8_14_1/lib/vtls/openssl.c#L1222) |
| `SSL_CTX_add_extra_chain_cert` | `SSL_CTX_ctrl` | `SSL_CTRL_EXTRA_CHAIN_CERT` (14) | [lib/vtls/openssl.c:1531](https://raw.githubusercontent.com/curl/curl/curl-8_14_1/lib/vtls/openssl.c#L1531) |
| `SSL_CTX_set1_curves_list` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_GROUPS_LIST` (92) | [lib/vtls/openssl.c:4172](https://raw.githubusercontent.com/curl/curl/curl-8_14_1/lib/vtls/openssl.c#L4172) |
| `SSL_CTX_set1_sigalgs_list` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_SIGALGS_LIST` (98) | [lib/vtls/openssl.c:4184](https://raw.githubusercontent.com/curl/curl/curl-8_14_1/lib/vtls/openssl.c#L4184) |
| `SSL_CTX_set_max_proto_version` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MAX_PROTO_VERSION` (124) | [lib/vtls/openssl.c:2919](https://raw.githubusercontent.com/curl/curl/curl-8_14_1/lib/vtls/openssl.c#L2919) |
| `SSL_CTX_set_min_proto_version` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MIN_PROTO_VERSION` (123) | [lib/vtls/openssl.c:2884](https://raw.githubusercontent.com/curl/curl/curl-8_14_1/lib/vtls/openssl.c#L2884) |
| `SSL_CTX_set_mode` | `SSL_CTX_ctrl` | `SSL_CTRL_MODE` (33) | [lib/vtls/openssl.c:4118](https://raw.githubusercontent.com/curl/curl/curl-8_14_1/lib/vtls/openssl.c#L4118) |
| `SSL_CTX_set_msg_callback_arg` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MSG_CALLBACK_ARG` (16) | [lib/vtls/openssl.c:4021](https://raw.githubusercontent.com/curl/curl/curl-8_14_1/lib/vtls/openssl.c#L4021) |
| `SSL_CTX_set_session_cache_mode` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_SESS_CACHE_MODE` (44) | [lib/vquic/curl_ngtcp2.c:2371](https://raw.githubusercontent.com/curl/curl/curl-8_14_1/lib/vquic/curl_ngtcp2.c#L2371) |
| `SSL_get_negotiated_group` | `SSL_ctrl` | `SSL_CTRL_GET_NEGOTIATED_GROUP` (134) | [lib/vtls/openssl.c:4576](https://raw.githubusercontent.com/curl/curl/curl-8_14_1/lib/vtls/openssl.c#L4576) |
| `SSL_get_tlsext_status_ocsp_resp` | `SSL_ctrl` | `SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP` (70) | [lib/vtls/openssl.c:2496](https://raw.githubusercontent.com/curl/curl/curl-8_14_1/lib/vtls/openssl.c#L2496) |
| `SSL_set_min_proto_version` | `SSL_ctrl` | `SSL_CTRL_SET_MIN_PROTO_VERSION` (123) | [lib/vtls/openssl.c:3833](https://raw.githubusercontent.com/curl/curl/curl-8_14_1/lib/vtls/openssl.c#L3833) |
| `SSL_set_tlsext_host_name` | `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_HOSTNAME` (55) | [lib/vtls/openssl.c:3877](https://raw.githubusercontent.com/curl/curl/curl-8_14_1/lib/vtls/openssl.c#L3877) |
| `SSL_set_tlsext_status_type` | `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE` (65) | [lib/vtls/openssl.c:3864](https://raw.githubusercontent.com/curl/curl/curl-8_14_1/lib/vtls/openssl.c#L3864) |

### haproxy — 22 macros

| Macro called | expands to | command (id) | example source (raw URL) |
|---|---|---|---|
| `SSL_CTX_add1_chain_cert` | `SSL_CTX_ctrl` | `SSL_CTRL_CHAIN_CERT` (89) | [src/ssl_gencert.c:217](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_gencert.c#L217) |
| `SSL_CTX_add_extra_chain_cert` | `SSL_CTX_ctrl` | `SSL_CTRL_EXTRA_CHAIN_CERT` (14) | [src/ssl_sock.c:3280](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L3280) |
| `SSL_CTX_build_cert_chain` | `SSL_CTX_ctrl` | `SSL_CTRL_BUILD_CERT_CHAIN` (105) | [src/ssl_sock.c:3293](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L3293) |
| `SSL_CTX_get_tlsext_status_cb` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_TLSEXT_STATUS_REQ_CB` (128) | [src/ssl_sock.c:1188](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L1188) |
| `SSL_CTX_set1_chain` | `SSL_CTX_ctrl` | `SSL_CTRL_CHAIN` (88) | [src/ssl_sock.c:3269](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L3269) |
| `SSL_CTX_set1_client_sigalgs_list` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_CLIENT_SIGALGS_LIST` (102) | [src/ssl_sock.c:4748](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L4748) |
| `SSL_CTX_set1_curves_list` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_GROUPS_LIST` (92) | [src/ssl_sock.c:4689](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L4689) |
| `SSL_CTX_set1_sigalgs_list` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_SIGALGS_LIST` (98) | [src/ssl_sock.c:4737](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L4737) |
| `SSL_CTX_set_max_proto_version` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MAX_PROTO_VERSION` (124) | [src/ssl_sock.c:1948](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L1948) |
| `SSL_CTX_set_min_proto_version` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MIN_PROTO_VERSION` (123) | [src/ssl_sock.c:1949](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L1949) |
| `SSL_CTX_set_mode` | `SSL_CTX_ctrl` | `SSL_CTRL_MODE` (33) | [src/ssl_sock.c:4079](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L4079) |
| `SSL_CTX_set_session_cache_mode` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_SESS_CACHE_MODE` (44) | [src/ssl_sock.c:4411](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L4411) |
| `SSL_CTX_set_tlsext_servername_arg` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG` (54) | [src/ssl_sock.c:4100](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L4100) |
| `SSL_CTX_set_tmp_dh` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TMP_DH` (3) | [src/ssl_sock.c:2930](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L2930) |
| `SSL_CTX_set_tmp_ecdh` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TMP_ECDH` (4) | [src/ssl_sock.c:4727](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L4727) |
| `SSL_clear_mode` | `SSL_ctrl` | `SSL_CTRL_CLEAR_MODE` (78) | [src/ssl_sock.c:6053](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L6053) |
| `SSL_get_negotiated_group` | `SSL_ctrl` | `SSL_CTRL_GET_NEGOTIATED_GROUP` (134) | [src/ssl_sample.c:1414](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sample.c#L1414) |
| `SSL_set_max_proto_version` | `SSL_ctrl` | `SSL_CTRL_SET_MAX_PROTO_VERSION` (124) | [src/ssl_sock.c:1952](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L1952) |
| `SSL_set_min_proto_version` | `SSL_ctrl` | `SSL_CTRL_SET_MIN_PROTO_VERSION` (123) | [src/ssl_sock.c:1953](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L1953) |
| `SSL_set_mode` | `SSL_ctrl` | `SSL_CTRL_MODE` (33) | [src/ssl_sock.c:6412](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L6412) |
| `SSL_set_tlsext_host_name` | `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_HOSTNAME` (55) | [src/ssl_sock.c:5656](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_sock.c#L5656) |
| `SSL_set_tlsext_status_ocsp_resp` | `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP` (71) | [src/ssl_ocsp.c:149](https://raw.githubusercontent.com/haproxy/haproxy/v3.0.0/src/ssl_ocsp.c#L149) |

### apache2 mod_ssl — 25 macros

| Macro called | expands to | command (id) | example source (raw URL) |
|---|---|---|---|
| `SSL_CTX_add_extra_chain_cert` | `SSL_CTX_ctrl` | `SSL_CTRL_EXTRA_CHAIN_CERT` (14) | [modules/ssl/ssl_engine_init.c:1305](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_init.c#L1305) |
| `SSL_CTX_clear_extra_chain_certs` | `SSL_CTX_ctrl` | `SSL_CTRL_CLEAR_EXTRA_CHAIN_CERTS` (83) | [modules/ssl/ssl_engine_init.c:1293](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_init.c#L1293) |
| `SSL_CTX_clear_mode` | `SSL_CTX_ctrl` | `SSL_CTRL_CLEAR_MODE` (78) | [modules/ssl/ssl_engine_init.c:956](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_init.c#L956) |
| `SSL_CTX_get_extra_chain_certs` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_EXTRA_CHAIN_CERTS` (82) | [modules/ssl/ssl_util_stapling.c:102](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_util_stapling.c#L102) |
| `SSL_CTX_get_max_proto_version` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_MAX_PROTO_VERSION` (131) | [modules/ssl/ssl_engine_kernel.c:2368](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_kernel.c#L2368) |
| `SSL_CTX_get_min_proto_version` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_MIN_PROTO_VERSION` (130) | [modules/ssl/ssl_engine_kernel.c:2367](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_kernel.c#L2367) |
| `SSL_CTX_set1_curves` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_GROUPS` (91) | [modules/ssl/ssl_engine_init.c:1716](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_init.c#L1716) |
| `SSL_CTX_set_current_cert` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_CURRENT_CERT` (117) | [modules/ssl/ssl_engine_init.c:2194](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_init.c#L2194) |
| `SSL_CTX_set_dh_auto` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_DH_AUTO` (118) | [modules/ssl/ssl_engine_init.c:1695](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_init.c#L1695) |
| `SSL_CTX_set_max_proto_version` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MAX_PROTO_VERSION` (124) | [modules/ssl/ssl_engine_init.c:871](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_init.c#L871) |
| `SSL_CTX_set_min_proto_version` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MIN_PROTO_VERSION` (123) | [modules/ssl/ssl_engine_init.c:891](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_init.c#L891) |
| `SSL_CTX_set_mode` | `SSL_CTX_ctrl` | `SSL_CTRL_MODE` (33) | [modules/ssl/ssl_engine_init.c:949](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_init.c#L949) |
| `SSL_CTX_set_session_cache_mode` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_SESS_CACHE_MODE` (44) | [modules/ssl/ssl_engine_init.c:991](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_init.c#L991) |
| `SSL_CTX_set_tlsext_servername_arg` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG` (54) | [modules/ssl/ssl_engine_init.c:654](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_init.c#L654) |
| `SSL_CTX_set_tmp_dh` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TMP_DH` (3) | [modules/ssl/ssl_engine_init.c:1669](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_init.c#L1669) |
| `SSL_CTX_set_tmp_ecdh` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TMP_ECDH` (4) | [modules/ssl/ssl_engine_init.c:1709](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_init.c#L1709) |
| `SSL_get_secure_renegotiation_support` | `SSL_ctrl` | `SSL_CTRL_GET_RI_SUPPORT` (76) | [modules/ssl/ssl_engine_kernel.c:817](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_kernel.c#L817) |
| `SSL_get_tlsext_status_exts` | `SSL_ctrl` | `SSL_CTRL_GET_TLSEXT_STATUS_REQ_EXTS` (66) | [modules/ssl/ssl_util_stapling.c:508](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_util_stapling.c#L508) |
| `SSL_num_renegotiations` | `SSL_ctrl` | `SSL_CTRL_GET_NUM_RENEGOTIATIONS` (10) | [modules/ssl/ssl_engine_kernel.c:2372](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_kernel.c#L2372) |
| `SSL_set_current_cert` | `SSL_ctrl` | `SSL_CTRL_SET_CURRENT_CERT` (117) | [modules/ssl/ssl_engine_kernel.c:1532](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_kernel.c#L1532) |
| `SSL_set_max_proto_version` | `SSL_ctrl` | `SSL_CTRL_SET_MAX_PROTO_VERSION` (124) | [modules/ssl/ssl_engine_kernel.c:2368](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_kernel.c#L2368) |
| `SSL_set_min_proto_version` | `SSL_ctrl` | `SSL_CTRL_SET_MIN_PROTO_VERSION` (123) | [modules/ssl/ssl_engine_kernel.c:2367](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_kernel.c#L2367) |
| `SSL_set_tlsext_host_name` | `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_HOSTNAME` (55) | [modules/ssl/ssl_engine_io.c:1294](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_io.c#L1294) |
| `SSL_set_tlsext_status_ocsp_resp` | `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP` (71) | [modules/ssl/ssl_util_stapling.c:382](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_util_stapling.c#L382) |
| `SSL_total_renegotiations` | `SSL_ctrl` | `SSL_CTRL_GET_TOTAL_RENEGOTIATIONS` (12) | [modules/ssl/ssl_engine_io.c:955](https://raw.githubusercontent.com/apache/httpd/2.4.71/modules/ssl/ssl_engine_io.c#L955) |

### CPython _ssl — 11 macros

| Macro called | expands to | command (id) | example source (raw URL) |
|---|---|---|---|
| `SSL_CTX_get_max_proto_version` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_MAX_PROTO_VERSION` (131) | [Modules/_ssl.c:3650](https://raw.githubusercontent.com/python/cpython/v3.13.5/Modules/_ssl.c#L3650) |
| `SSL_CTX_get_min_proto_version` | `SSL_CTX_ctrl` | `SSL_CTRL_GET_MIN_PROTO_VERSION` (130) | [Modules/_ssl.c:3619](https://raw.githubusercontent.com/python/cpython/v3.13.5/Modules/_ssl.c#L3619) |
| `SSL_CTX_set1_groups` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_GROUPS` (91) | [Modules/_ssl.c:4579](https://raw.githubusercontent.com/python/cpython/v3.13.5/Modules/_ssl.c#L4579) |
| `SSL_CTX_set_max_proto_version` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MAX_PROTO_VERSION` (124) | [Modules/_ssl.c:3599](https://raw.githubusercontent.com/python/cpython/v3.13.5/Modules/_ssl.c#L3599) |
| `SSL_CTX_set_min_proto_version` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MIN_PROTO_VERSION` (123) | [Modules/_ssl.c:3207](https://raw.githubusercontent.com/python/cpython/v3.13.5/Modules/_ssl.c#L3207) |
| `SSL_CTX_set_mode` | `SSL_CTX_ctrl` | `SSL_CTRL_MODE` (33) | [Modules/_ssl.c:3222](https://raw.githubusercontent.com/python/cpython/v3.13.5/Modules/_ssl.c#L3222) |
| `SSL_CTX_set_tlsext_servername_arg` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG` (54) | [Modules/_ssl.c:4742](https://raw.githubusercontent.com/python/cpython/v3.13.5/Modules/_ssl.c#L4742) |
| `SSL_CTX_set_tmp_dh` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TMP_DH` (3) | [Modules/_ssl.c:4398](https://raw.githubusercontent.com/python/cpython/v3.13.5/Modules/_ssl.c#L4398) |
| `SSL_CTX_set_tmp_ecdh` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TMP_ECDH` (4) | [Modules/_ssl.c:4576](https://raw.githubusercontent.com/python/cpython/v3.13.5/Modules/_ssl.c#L4576) |
| `SSL_set_mode` | `SSL_ctrl` | `SSL_CTRL_MODE` (33) | [Modules/_ssl.c:880](https://raw.githubusercontent.com/python/cpython/v3.13.5/Modules/_ssl.c#L880) |
| `SSL_set_tlsext_host_name` | `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_HOSTNAME` (55) | [Modules/_ssl.c:775](https://raw.githubusercontent.com/python/cpython/v3.13.5/Modules/_ssl.c#L775) |

### postgres (server + libpq) — 7 macros

| Macro called | expands to | command (id) | example source (raw URL) |
|---|---|---|---|
| `SSL_CTX_set_max_proto_version` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MAX_PROTO_VERSION` (124) | [src/backend/libpq/be-secure-openssl.c:234](https://raw.githubusercontent.com/postgres/postgres/REL_17_12/src/backend/libpq/be-secure-openssl.c#L234) |
| `SSL_CTX_set_min_proto_version` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_MIN_PROTO_VERSION` (123) | [src/backend/libpq/be-secure-openssl.c:211](https://raw.githubusercontent.com/postgres/postgres/REL_17_12/src/backend/libpq/be-secure-openssl.c#L211) |
| `SSL_CTX_set_mode` | `SSL_CTX_ctrl` | `SSL_CTRL_MODE` (33) | [src/backend/libpq/be-secure-openssl.c:140](https://raw.githubusercontent.com/postgres/postgres/REL_17_12/src/backend/libpq/be-secure-openssl.c#L140) |
| `SSL_CTX_set_session_cache_mode` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_SESS_CACHE_MODE` (44) | [src/backend/libpq/be-secure-openssl.c:276](https://raw.githubusercontent.com/postgres/postgres/REL_17_12/src/backend/libpq/be-secure-openssl.c#L276) |
| `SSL_CTX_set_tmp_dh` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TMP_DH` (3) | [src/backend/libpq/be-secure-openssl.c:1393](https://raw.githubusercontent.com/postgres/postgres/REL_17_12/src/backend/libpq/be-secure-openssl.c#L1393) |
| `SSL_CTX_set_tmp_ecdh` | `SSL_CTX_ctrl` | `SSL_CTRL_SET_TMP_ECDH` (4) | [src/backend/libpq/be-secure-openssl.c:1438](https://raw.githubusercontent.com/postgres/postgres/REL_17_12/src/backend/libpq/be-secure-openssl.c#L1438) |
| `SSL_set_tlsext_host_name` | `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_HOSTNAME` (55) | [src/interfaces/libpq/fe-secure-openssl.c:1264](https://raw.githubusercontent.com/postgres/postgres/REL_17_12/src/interfaces/libpq/fe-secure-openssl.c#L1264) |

Notes:
- All six projects import the wrapper functions themselves: nginx, curl, haproxy, apache2 mod_ssl and CPython `_ssl` import both `SSL_ctrl` and `SSL_CTX_ctrl` (nginx/haproxy/apache2/CPython also import `SSL_CTX_callback_ctrl`); PostgreSQL **server** (`postgres`) imports `SSL_CTX_ctrl` only, while **libpq5** also imports `SSL_ctrl` (for `SSL_set_tlsext_host_name`).
- `SSL_CTX_set_options`, `SSL_CTX_set_cipher_list`, `SSL_CTX_set_verify`, etc. are real functions in OpenSSL 3.x (present in `ssl.h.in` and `libssl.num`), not ctrl macros, so they are not in these tables even though they are in the ELF import tables.
- Direct `SSL_ctrl`/`SSL_CTX_ctrl` calls in these upstreams: none active on OpenSSL — httpd's `modules/ssl/ssl_private.h:160,162` is inside an `#if defined(LIBRESSL_VERSION_NUMBER)` block; curl's `lib/setup-vms.h:272` is VMS-only macro remapping. Everything active goes through the 44 distinct (function,command) pairs listed above (e.g. `SSL_CTX_ctrl(SSL_CTRL_SET_MIN_PROTO_VERSION=123)`, `SSL_CTX_ctrl(SSL_CTRL_MODE=33)`, `SSL_ctrl(SSL_CTRL_SET_TLSEXT_HOSTNAME=55)`).

## 6. Skipped consumers / caveats / extra findings

- **Qt6 TLS plugin**: `libqt6network6` `libqopensslbackend.so` has 0 direct imports; it `dlopen`s `libssl`/`libcrypto` at runtime (`strings`: `Failed to load libssl/libcrypto.`, `libssl.*`, `libcrypto.*`). It must be audited by intercepting `dlsym`/checking its symbol-string list, not by ELF imports. Its 91 `SSL_*`/`OPENSSL_*`/`OSSL_*` strings include `SSL_CTX_ctrl` and `SSL_ctrl`, so the ctrl commands may also matter here.
- **exim4**: GnuTLS build, no libssl imports (`libgnutls.so.30`); skipped.
- **Indirect links** (not counted as direct libssl imports): `slapd` → `libldap.so.2`; `/usr/sbin/named` → `libisc`; `/usr/bin/node` → `libnode.so.115`. Covered through the library rows (`libldap2`, `bind9-libs`, `libnode115`).
- **php8.4-common/ftp.so**: 21 libssl imports, 5 not in php8.4-cli (`SSL_CTX_sess_set_new_cb`, `SSL_SESSION_free`, `SSL_get1_session`, `SSL_get_SSL_CTX`, `SSL_set_session`), but all are already in the global used union (from other consumers); not part of the openssl extension ELF.
- **libunbound8**: 38 libssl imports, subset of the `unbound` 41.
- Method limits: ELF import scan cannot see (a) runtime `dlsym`/`dlopen` users (Qt6), (b) `SSL_ctrl`/`SSL_CTX_ctrl` numeric command IDs (covered separately in §5 for six consumers), (c) symbols called through OpenSSL function pointers or intra-library calls, (d) other distros/versions. `ImportedSymbols` includes all undefined libssl symbols, including weak ones.

## Appendix A — Reproduction / CI reuse

```
go build -o /tmp/blazessl-research/reports/elfimports/elfimports /tmp/blazessl-research/reports/elfimports
# all libssl importers, JSON:
/tmp/blazessl-research/reports/elfimports/elfimports -json <pkg-dirs...>
# include version nodes in text output:
/tmp/blazessl-research/reports/elfimports/elfimports -versions <pkg-dirs...>
# libcrypto:
/tmp/blazessl-research/reports/elfimports/elfimports -json -lib '^libcrypto\.so' <pkg-dirs...>
# CI gate: fail if any imported libssl symbol is not allowlisted:
/tmp/blazessl-research/reports/elfimports/elfimports -allow /tmp/blazessl-research/reports/compat-entrypoints.txt <pkg-dirs...>
```

Machine-readable data: `/tmp/blazessl-research/reports/consumer-usage.json` (consumers with full symbol lists, compat missing lists, union and unused lists, greedy order, version nodes, ctrl macro usage).
