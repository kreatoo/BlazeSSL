# BlazeSSL — OpenSSL 4.1.1 (libssl.so.4) consumer usage, Debian 13 (libssl.so.3) reclassification, combined greedy order

Research only; no BlazeSSL source written. Data: `/tmp/blazessl-research/reports/consumer-usage-4.json`. Scanner: `/tmp/blazessl-research/reports/elfimports/` (Go `debug/elf.ImportedSymbols`).

## 0. Method / source of truth

- OpenSSL 4 target line: Arch Linux `core` + `extra` x86_64 databases (`https://geo.mirror.pkgbuild.com/core/os/x86_64/core.db`, `.../extra/os/x86_64/extra.db`), where `openssl` is **4.1.1-1**; 113 Arch packages downloaded/unpacked under `/tmp/blazessl-research/reports/pkgs4/x/` and scanned (165 ELFs have `libssl.so.4` imports across 101 packages; 2 ELFs, Arch dovecot and python, have `libssl.so.3` imports; full scan `/tmp/blazessl-research/reports/pkgs4/all-imports.json`).
- Ubuntu 26.10 (`stonking`) amd64 fallback: `http://archive.ubuntu.com/ubuntu/dists/stonking/{main,universe}/binary-amd64/Packages.xz`; used where an Arch consumer does not link `libssl.so.4`: Python `_ssl` (Arch links `libssl.so.3`), dovecot (Arch links `libssl.so.3`), memcached (Arch has no libssl import), and redis (no Arch package). Ubuntu `libssl4` is 4.0.3-1ubuntu1; its ELFs import `OPENSSL_4.0.0`, same node/SONAME as 4.1.1. Ubuntu scan `/tmp/blazessl-research/reports/pkgs4/ubuntu/imports.json`.
- Arch package extraction: `.pkg.tar.zst`; system `bsdtar 3.5.3` reads zstd directly (tested on `libevent`), contents never executed. Debian 13 data reused from `/tmp/blazessl-research/reports/all-pkgs-imports.json`.
- Dependency sweep: Arch metadata lists **75** packages with an explicit `libssl.so=4-64` dependency; all 75 import `libssl.so.4` in ELF. The 68 not mapped to a named requested consumer are reported in §1.1. The other 498 packages that depend only on the `openssl` package name (often certificate/CLI tooling) were **not** swept, except the requested consumers themselves (nginx, apache, php, ruby, perl-net-ssleay, exim, etc., which do depend on plain `openssl` yet link libssl).
- Compat classification base: `/tmp/blazessl-research/compat/build.rs` `ENTRYPOINTS` = **228** names; `/tmp/blazessl-research/compat/src/entry.rs`: **168** `entry!` definitions (real) and **60** `entry_stub!` declarations (stubs), 168+60 = 228. **Discrepancy with the task statement**: the file actually contains **60** `entry_stub!` blocks, not 59; the 60th is `SSL_COMP_get_compression_methods` at entry.rs:2650 (its block has an interior comment, so a simple `entry_stub! { pub fn` regex misses it). All 60 are also in `build.rs` ENTRYPOINTS. Classification below uses the real source: real = in ENTRYPOINTS and not stub; stub = in the 60 stub names; missing = imported but not in ENTRYPOINTS.
- Per consumer = union of the selected ELF(s) in the package that import the relevant libssl soname; distinct symbol names. Full per-consumer symbol lists (`real_symbols`, `stub_symbols`, `missing_symbols`, `needs_write`) are in the JSON.

## 1. Per-consumer usage on libssl.so.4 (Question 1)

| Consumer | Package (version) | Source | ELF(s) | used | real | stub | missing |
|---|---|---|---|---:|---:|---:|---:|
| nginx | nginx (1.30.9-1) | arch | nginx | 118 | 99 | 9 | 10 |
| libcurl4 (OpenSSL build) | curl (8.24.0-1) | arch | libcurl.so.4.8.0 | 66 | 52 | 10 | 4 |
| apache2 mod_ssl | apache (2.4.72-1) | arch | mod_ssl.so | 118 | 90 | 27 | 1 |
| haproxy | haproxy (3.5.2-1) | arch | haproxy | 122 | 86 | 30 | 6 |
| python3 _ssl module | libpython3.14-minimal (3.14.8-1ubuntu1) | ubuntu | _ssl.cpython-314-x86_64-linux-gnu.so | 98 | 69 | 11 | 18 |
| postgresql server | postgresql (18.7-1) | arch | postgres | 36 | 31 | 5 | 0 |
| libpq5 | postgresql-libs (18.7-1) | arch | libpq.so.5.18 | 40 | 37 | 3 | 0 |
| mariadb server | mariadb (13.1.2-1) | arch | mariadbd | 50 | 43 | 3 | 4 |
| mariadb client library | mariadb-libs (13.1.2-1) | arch | libmariadb.so.3 | 34 | 31 | 2 | 1 |
| redis server (multicall) | redis-tools (5:8.0.6-3) | ubuntu | redis-check-rdb | 34 | 30 | 4 | 0 |
| valkey server | valkey (9.2.2-1) | arch | valkey-server | 36 | 32 | 4 | 0 |
| php openssl extension | php (8.5.14-1) | arch | php | 57 | 49 | 7 | 1 |
| ruby openssl extension | ruby (3.4.13-1) | arch | openssl.so | 95 | 67 | 18 | 10 |
| perl Net::SSLeay | perl-net-ssleay (1.96-3) | arch | SSLeay.so | 254 | 122 | 36 | 96 |
| Qt6 network TLS plugin (qt6-base) | qt6-base (6.12.1-2) | arch | libqopensslbackend.so | 82 | 62 | 6 | 14 |
| libevent-openssl | libevent (2.1.13-3) | arch | libevent_openssl-2.1.so.7.0.2 | 16 | 14 | 1 | 1 |
| postfix | postfix (3.11.8-1) | arch | posttls-finger, tlsproxy, libpostfix-tls.so | 100 | 69 | 10 | 21 |
| dovecot | dovecot-core (1:2.4.4+dfsg1-2ubuntu5) | ubuntu | libssl_iostream_openssl.so | 60 | 48 | 9 | 3 |
| exim4 | exim (4.100.4-1) | arch | exim | 87 | 63 | 13 | 11 |
| openvpn | openvpn (2.7.10-1) | arch | openvpn | 49 | 34 | 7 | 8 |
| stunnel4 | stunnel (5.83-1) | arch | stunnel | 124 | 84 | 10 | 30 |
| unbound | unbound (1.26.3-1) | arch | unbound | 49 | 40 | 5 | 4 |
| bind9 libs | bind (9.20.32-1) | arch | libisc-9.20.32.so | 49 | 35 | 9 | 5 |
| mosquitto | mosquitto (2.1.4-1) | arch | mosquitto | 49 | 37 | 7 | 5 |
| squid-openssl | squid (7.8-2) | arch | squid | 79 | 61 | 13 | 5 |
| memcached | memcached (1.6.45-1ubuntu1) | ubuntu | memcached | 27 | 25 | 2 | 0 |
| libldap/openldap | libldap (2.7.2-3) | arch | libldap.so.2.0.201 | 53 | 42 | 9 | 2 |
| nodejs shared build | nodejs (26.15.1-1) | arch | node | 104 | 67 | 17 | 20 |
| freeradius | freeradius (3.2.11-1) | arch | radiusd | 95 | 67 | 13 | 15 |
| lighttpd mod_openssl | lighttpd (1.4.85-2) | arch | mod_openssl.so | 61 | 47 | 7 | 7 |
| tor | tor (0.4.9.18-1) | arch | tor | 34 | 31 | 1 | 2 |
| librabbitmq | librabbitmq-c (0.16.0-2) | arch | librabbitmq.so.0.16.0 | 21 | 19 | 1 | 1 |
| libmosquitto | mosquitto (2.1.4-1) | arch | libmosquitto.so.2.1.4 | 37 | 32 | 3 | 2 |
| git (direct ELF: git-imap-send) | git (2.98.0-1) | arch | git-imap-send | 18 | 16 | 0 | 2 |
| neon | neon (0.37.1-2) | arch | libneon.so.27.10.1 | 50 | 40 | 7 | 3 |
| w3m | w3m (0.5.6-2) | arch | w3m | 23 | 22 | 1 | 0 |
| irssi | irssi (1.4.5-7) | arch | irssi | 28 | 26 | 2 | 0 |
| libtorrent-rasterbar (qbittorrent) | libtorrent-rasterbar (1:2.1.3-3) | arch | libtorrent-rasterbar.so.2.1.3 | 56 | 46 | 5 | 5 |

Rows without direct libssl.so.4 imports (see §8): openssh, wget, rsync, weechat, transmission, qbittorrent (the `qbittorrent` binary itself; `libtorrent-rasterbar` row above covers libtorrent), openldap server (libldap row covers it), Arch memcached / Arch python / Arch dovecot (fallbacks above).

Key corrections vs the first report (stubs were counted as covered before): on Debian 13 nginx is 100 real+13 stub, not 113 done; Apache mod_ssl 91 real+27 stub; PostgreSQL 32 real+4 stub; HAProxy 80 real+30 stub. No requested consumer row on libssl.so.4 is 100% real: every requested row has stubs and/or missing (e.g. nginx 99/9/10; apache2 mod_ssl 90/27/1; postgresql server 31/5/0; libpq5 37/3/0).

### 1.1 Other Arch packages that directly need libssl.so.4 (68 packages)

These are the Arch packages with `libssl.so=4-64` in `DEPENDS` (or direct importers) not already represented above; full lists in JSON `other_direct_dependents`.

| Package | Version | used | real | stub | missing |
|---|---|---:|---:|---:|---:|
| acme-redirect | 0.8.2-1 | 1 | 1 | 0 | 0 |
| adios2 | 2.13.0-1 | 17 | 16 | 0 | 1 |
| arch-repro-status | 1.4.3-4 | 32 | 29 | 0 | 3 |
| arti | 2.9.0-1 | 33 | 30 | 0 | 3 |
| atuin | 18.29.0-1 | 34 | 31 | 0 | 3 |
| atuin-server | 18.29.0-1 | 34 | 31 | 0 | 3 |
| authoscope | 0.9.0-2 | 33 | 29 | 1 | 3 |
| cargo-c | 0.10.28-1 | 1 | 1 | 0 | 0 |
| cargo-clone | 1.2.4-3 | 1 | 1 | 0 | 0 |
| cargo-crev | 0.27.1-3 | 32 | 29 | 0 | 3 |
| cargo-maelstrom | 0.14.0-3 | 32 | 29 | 0 | 3 |
| cargo-outdated | 0.20.0-1 | 1 | 1 | 0 | 0 |
| cargo-udeps | 0.1.61-2 | 1 | 1 | 0 | 0 |
| dog | 0.1.0-9 | 24 | 21 | 0 | 3 |
| findomain | 11.0.0-1 | 37 | 33 | 1 | 3 |
| forgejo-cli | 0.7.0-2 | 1 | 1 | 0 | 0 |
| freerdp | 2:3.35.0-1 | 44 | 39 | 1 | 4 |
| galera | 26.4.29-2 | 29 | 24 | 2 | 3 |
| lapce | 0.4.6-5 | 31 | 28 | 0 | 3 |
| libcurl-compat | 8.24.0-1 | 66 | 52 | 10 | 4 |
| libgit2 | 1:1.9.8-1 | 22 | 22 | 0 | 0 |
| libngtcp2 | 1.27.1-1 | 9 | 7 | 0 | 2 |
| links | 2.30-3 | 34 | 30 | 2 | 2 |
| lua-lux | 0.55.12-1 | 34 | 31 | 0 | 3 |
| lua51-lux | 0.55.12-1 | 34 | 31 | 0 | 3 |
| lua52-lux | 0.55.12-1 | 34 | 31 | 0 | 3 |
| lua53-lux | 0.55.12-1 | 34 | 31 | 0 | 3 |
| lua54-lux | 0.55.12-1 | 34 | 31 | 0 | 3 |
| maelstrom-broker | 0.14.0-3 | 32 | 29 | 0 | 3 |
| maelstrom-client | 0.14.0-3 | 32 | 29 | 0 | 3 |
| maelstrom-go-test | 0.14.0-3 | 32 | 29 | 0 | 3 |
| maelstrom-pytest | 0.14.0-3 | 32 | 29 | 0 | 3 |
| maelstrom-run | 0.14.0-3 | 32 | 29 | 0 | 3 |
| maelstrom-worker | 0.14.0-3 | 32 | 29 | 0 | 3 |
| mariadb-clients | 13.1.2-1 | 34 | 31 | 2 | 1 |
| mariadb-lts-libs | 12.3.4-1 | 49 | 43 | 4 | 2 |
| monero | 0.18.5.5-1 | 38 | 34 | 2 | 2 |
| monero-gui | 0.18.5.5-1 | 36 | 32 | 2 | 2 |
| mumble | 1.5.939-5 | 8 | 7 | 0 | 1 |
| mumble-server | 1.5.939-5 | 8 | 7 | 0 | 1 |
| mutt | 2.5-1 | 33 | 28 | 4 | 1 |
| mympd | 27.0.0-1 | 23 | 22 | 1 | 0 |
| mysql-workbench | 8.0.47-6 | 45 | 35 | 3 | 7 |
| openpgp-ca | 0.14.1-2 | 30 | 27 | 0 | 3 |
| openssl | 4.1.1-1 | 247 | 96 | 30 | 121 |
| pacman-bintrans | 0.5.0-3 | 31 | 28 | 0 | 3 |
| pacman-bintrans-tools | 0.5.0-3 | 31 | 28 | 0 | 3 |
| postgresql-old-upgrade | 17.12-1 | 51 | 46 | 5 | 0 |
| python-hf-xet | 1.8.2-1 | 34 | 31 | 0 | 3 |
| release-plz | 0.5.1-1 | 1 | 1 | 0 | 0 |
| rqbit | 9.1.0-1 | 1 | 1 | 0 | 0 |
| rqbit-desktop | 9.1.0-1 | 1 | 1 | 0 | 0 |
| rust | 1:1.101.0-1 | 1 | 1 | 0 | 0 |
| sequoia-chameleon-gnupg | 0.13.1-3 | 32 | 29 | 0 | 3 |
| sequoia-sq | 1.4.1-2 | 32 | 29 | 0 | 3 |
| sh4d0wup | 0.11.1-2 | 32 | 29 | 0 | 3 |
| socat | 1.8.1.3-2 | 38 | 31 | 1 | 6 |
| sudo | 1.9.17.p2-7 | 35 | 26 | 5 | 4 |
| typst | 1:0.15.1-3 | 30 | 26 | 1 | 3 |
| virtualbox | 7.2.24-1 | 43 | 33 | 8 | 2 |
| worker-build | 0.9.0-1 | 29 | 26 | 0 | 3 |
| xbuild | 0.2.0-3 | 30 | 27 | 0 | 3 |
| xh | 0.26.3-2 | 34 | 31 | 0 | 3 |
| xlinks | 2.30-3 | 34 | 30 | 2 | 2 |
| xmrig | 6.27.0-1 | 27 | 25 | 2 | 0 |
| xrootd | 6.1.1-2 | 42 | 38 | 2 | 2 |
| zerotier-one | 1.16.2-2 | 136 | 86 | 16 | 34 |
| zerotier-one-full | 1.16.2-2 | 136 | 86 | 16 | 34 |

## 2. Union vs OpenSSL 4.1.1 exports (Question 2)

`/tmp/blazessl-research/openssl-4.1.1/util/libssl.num` has **628** exports, all under node `4_0_0` (`OPENSSL_4.0.0`).

| Scope | used | real | stub | missing | unused of 628 |
|---|---:|---:|---:|---:|---:|
| all measured libssl.so.4 consumers (requested 38 + other 68) | 467 | 162 | 57 | 248 | 161 |
| requested consumer list only (38 rows) | 387 | 158 | 55 | 174 | 241 |

- All 467 symbols imported across the measured libssl.so.4 ELFs are valid 4.1.1 exports (no imported symbol absent from `libssl.num`).
- Nobody uses **161** of the 628 OpenSSL 4.1.1 exports (in the all-measured scope); 241 unused when restricted to the requested list. Full unused list:

```
DTLS_get_data_mtu, DTLS_set_timer_cb, OSSL_ECHSTORE_flush_keys, OSSL_ECHSTORE_set1_key_and_read_pem,
OSSL_QUIC_client_thread_method, OSSL_QUIC_method, OSSL_QUIC_server_method, OSSL_default_cipher_list,
OSSL_default_ciphersuites, PEM_read_SSL_SESSION, PEM_write_SSL_SESSION, SRP_Calc_A_param,
SSL_COMP_set0_compression_methods, SSL_CONF_CTX_clear_flags, SSL_CONF_CTX_set1_prefix, SSL_CONF_CTX_set_ssl,
SSL_CONF_cmd_argv, SSL_CTX_SRP_CTX_free, SSL_CTX_SRP_CTX_init, SSL_CTX_add1_to_CA_list, SSL_CTX_add_server_custom_ext,
SSL_CTX_ct_is_enabled, SSL_CTX_dane_clear_flags, SSL_CTX_dane_set_flags, SSL_CTX_get0_CA_list, SSL_CTX_get0_alpn_protos,
SSL_CTX_get0_client_cert_type, SSL_CTX_get0_security_ex_data, SSL_CTX_get0_server_cert_type, SSL_CTX_get_client_cert_cb,
SSL_CTX_get_domain_flags, SSL_CTX_get_keylog_callback, SSL_CTX_get_record_padding_callback_arg,
SSL_CTX_get_recv_max_early_data, SSL_CTX_get_ssl_method, SSL_CTX_has_client_custom_ext, SSL_CTX_is_quic,
SSL_CTX_is_server, SSL_CTX_sess_get_get_cb, SSL_CTX_sess_get_new_cb, SSL_CTX_sess_get_remove_cb,
SSL_CTX_set0_ctlog_store, SSL_CTX_set1_compressed_cert, SSL_CTX_set_allow_early_data_cb, SSL_CTX_set_async_callback,
SSL_CTX_set_async_callback_arg, SSL_CTX_set_block_padding, SSL_CTX_set_block_padding_ex,
SSL_CTX_set_ct_validation_callback, SSL_CTX_set_domain_flags, SSL_CTX_set_new_pending_conn_cb,
SSL_CTX_set_record_padding_callback, SSL_CTX_set_record_padding_callback_arg, SSL_CTX_set_srp_password,
SSL_CTX_use_PrivateKey_ASN1, SSL_CTX_use_RSAPrivateKey_ASN1, SSL_CTX_use_certificate_ASN1, SSL_CTX_use_serverinfo,
SSL_CTX_use_serverinfo_ex, SSL_SESSION_get0_alpn_selected, SSL_SESSION_get0_hostname, SSL_SESSION_get0_peer_rpk,
SSL_SESSION_set1_alpn_selected, SSL_SESSION_set1_hostname, SSL_SESSION_set_max_early_data, SSL_SRP_CTX_free,
SSL_SRP_CTX_init, SSL_accept_connection, SSL_accept_stream, SSL_add1_host, SSL_add1_ipaddr, SSL_add1_to_CA_list,
SSL_add_ssl_module, SSL_alloc_buffers, SSL_compress_certs, SSL_config, SSL_dane_clear_flags,
SSL_ech_set1_outer_alpn_protos, SSL_ech_set1_server_names, SSL_ech_set_callback, SSL_enable_ct, SSL_extension_supported,
SSL_free_buffers, SSL_get0_CA_list, SSL_get0_alpn_protos, SSL_get0_client_cert_type, SSL_get0_connection, SSL_get0_dane,
SSL_get0_domain, SSL_get0_listener, SSL_get0_security_ex_data, SSL_get0_server_cert_type, SSL_get1_compressed_cert,
SSL_get_accept_connection_queue_len, SSL_get_accept_stream_queue_len, SSL_get_async_status, SSL_get_blocking_mode,
SSL_get_conn_close_info, SSL_get_default_passwd_cb, SSL_get_default_passwd_cb_userdata, SSL_get_domain_flags,
SSL_get_handshake_rtt, SSL_get_peer_addr, SSL_get_record_padding_callback_arg, SSL_get_recv_max_early_data, SSL_get_rfd,
SSL_get_rpoll_descriptor, SSL_get_security_callback, SSL_get_signature_type_nid, SSL_get_stream_id,
SSL_get_stream_read_error_code, SSL_get_stream_read_state, SSL_get_stream_type, SSL_get_stream_write_error_code,
SSL_get_stream_write_state, SSL_get_wfd, SSL_get_wpoll_descriptor, SSL_inject_net_dgram, SSL_is_connection,
SSL_is_domain, SSL_is_listener, SSL_is_stream_local, SSL_is_tls, SSL_listen, SSL_listen_ex, SSL_load_client_CA_file_ex,
SSL_new_domain, SSL_new_from_listener, SSL_new_listener, SSL_new_listener_from, SSL_new_session_ticket, SSL_new_stream,
SSL_poll, SSL_renegotiate_abbreviated, SSL_set0_CA_list, SSL_set0_security_ex_data, SSL_set0_tmp_dh_pkey,
SSL_set_allow_early_data_cb, SSL_set_async_callback, SSL_set_async_callback_arg, SSL_set_block_padding,
SSL_set_block_padding_ex, SSL_set_ct_validation_callback, SSL_set_debug, SSL_set_default_read_buffer_len,
SSL_set_default_stream_mode, SSL_set_generate_session_id, SSL_set_incoming_stream_policy,
SSL_set_not_resumable_session_callback, SSL_set_record_padding_callback, SSL_set_record_padding_callback_arg,
SSL_set_recv_max_early_data, SSL_set_security_callback, SSL_set_srp_server_param_pw, SSL_set_tlsext_max_fragment_length,
SSL_shutdown_ex, SSL_srp_server_param_with_username, SSL_stream_reset, SSL_test_functions, SSL_up_ref, SSL_write_ex2
```

## 3. Greedy order on libssl.so.4 by functions still to write (Question 3)

Cost per consumer = number of imported symbols that are **stub or missing** (stubs are not counted as done). Baseline already written = 168 real symbols. Ties broken alphabetically. Requested list order (38 rows):

| Step | Consumer | new functions | cumulative new | cumulative total (168 + new) | new functions written at this step |
|---:|---|---:|---:|---:|---|
| 1 | w3m | 1 | 1 | 169 | SSL_CTX_use_certificate_file |
| 2 | git (direct ELF: git-imap-send) | 2 | 3 | 171 | SSL_set_rfd, SSL_set_wfd |
| 3 | irssi | 2 | 5 | 173 | SSL_CTX_set_default_passwd_cb, SSL_CTX_set_default_passwd_cb_userdata |
| 4 | libpq5 | 1 | 6 | 174 | SSL_CTX_set_keylog_callback |
| 5 | librabbitmq | 1 | 7 | 175 | SSL_CTX_use_RSAPrivateKey |
| 6 | libevent-openssl | 2 | 9 | 177 | SSL_clear, SSL_renegotiate |
| 7 | mariadb client library | 2 | 11 | 179 | SSL_CTX_set_ciphersuites, SSL_get_ex_data_X509_STORE_CTX_idx |
| 8 | redis server (multicall) | 1 | 12 | 180 | SSL_CTX_set0_tmp_dh_pkey |
| 9 | valkey server | 0 | 12 | 180 |  |
| 10 | libmosquitto | 2 | 14 | 182 | SSL_CTX_set_psk_client_callback, SSL_get0_param |
| 11 | memcached | 2 | 16 | 184 | SSL_CTX_set_client_CA_list, SSL_load_client_CA_file |
| 12 | postgresql server | 1 | 17 | 185 | SSL_state_string_long |
| 13 | php openssl extension | 2 | 19 | 187 | SSL_copy_session_id, SSL_peek |
| 14 | tor | 2 | 21 | 189 | SSL_export_keying_material, SSL_set_ciphersuites |
| 15 | mariadb server | 3 | 24 | 192 | SSL_get_cipher_list, SSL_get_default_timeout, SSL_get_fd |
| 16 | mosquitto | 3 | 27 | 195 | SSL_CTX_set_psk_server_callback, SSL_CTX_use_psk_identity_hint, SSL_add_dir_cert_subjects_to_stack |
| 17 | libldap/openldap | 5 | 32 | 200 | SSL_CTX_get_client_CA_list, SSL_add_file_cert_subjects_to_stack, SSL_get_ciphers, SSL_get_finished, SSL_get_peer_finished |
| 18 | dovecot | 4 | 36 | 204 | SSL_COMP_get_name, SSL_client_hello_get0_ciphers, SSL_client_hello_get0_ext, SSL_client_hello_get1_extensions_present |
| 19 | libtorrent-rasterbar (qbittorrent) | 5 | 41 | 209 | DTLS_method, SSL_CTX_get_default_passwd_cb, SSL_CTX_get_default_passwd_cb_userdata, SSL_CTX_set_quiet_shutdown, SSL_set_tlsext_use_srtp |
| 20 | openvpn | 6 | 47 | 215 | SSL_CTX_add_client_CA, SSL_CTX_new_ex, SSL_CTX_set_cert_verify_callback, SSL_CTX_use_cert_and_key, SSL_get0_group_name, SSL_get1_supported_ciphers |
| 21 | libcurl4 (OpenSSL build) | 6 | 53 | 221 | SSL_CTX_set_default_read_buffer_len, SSL_CTX_set_post_handshake_auth, SSL_SESSION_get_max_early_data, SSL_set_quic_tls_early_data_enabled, SSL_set_session, SSL_write_early_data |
| 22 | neon | 5 | 58 | 226 | SSL_CTX_set_client_cert_cb, SSL_SESSION_dup, SSL_SESSION_is_resumable, SSL_get_client_CA_list, SSL_peek_ex |
| 23 | unbound | 5 | 63 | 231 | SSL_COMP_get_compression_methods, SSL_CTX_set_tlsext_ticket_key_evp_cb, SSL_get0_peername, SSL_set1_dnsname, SSL_set1_ipaddr |
| 24 | bind9 libs | 7 | 70 | 238 | SSL_CTX_get0_param, SSL_CTX_set1_cert_store, SSL_CTX_set_next_proto_select_cb, SSL_CTX_set_next_protos_advertised_cb, SSL_get0_next_proto_negotiated, SSL_read_ex, SSL_write_ex |
| 25 | squid-openssl | 6 | 76 | 244 | SSL_SESSION_get_master_key, SSL_dup_CA_list, SSL_get_client_random, SSL_get_security_level, SSL_get_verify_callback, SSL_state_string |
| 26 | exim4 | 8 | 84 | 252 | SSL_CTX_get_info_callback, SSL_SESSION_get_ticket_lifetime_hint, SSL_SESSION_has_ticket, SSL_SESSION_print_keylog, SSL_get_shared_ciphers, SSL_read_early_data, SSL_set_session_id_context, SSL_trace |
| 27 | apache2 mod_ssl | 8 | 92 | 260 | SSL_CTX_set_srp_cb_arg, SSL_CTX_set_srp_username_callback, SSL_SESSION_get_compress_id, SSL_SESSION_get_time_ex, SSL_get_srp_userinfo, SSL_get_srp_username, SSL_set_srp_server_param, SSL_verify_client_post_handshake |
| 28 | python3 _ssl module | 7 | 99 | 267 | SSL_CIPHER_get_cipher_nid, SSL_CIPHER_get_digest_nid, SSL_CIPHER_is_aead, SSL_CTX_get_security_level, SSL_get_client_ciphers, SSL_set_post_handshake_auth, SSL_set_read_ahead |
| 29 | Qt6 network TLS plugin (qt6-base) | 8 | 107 | 275 | DTLS_client_method, DTLS_server_method, DTLSv1_listen, SSL_CTX_set_cookie_generate_cb, SSL_CTX_set_cookie_verify_cb, SSL_set_psk_client_callback, SSL_set_psk_server_callback, SSL_set_psk_use_session_callback |
| 30 | lighttpd mod_openssl | 8 | 115 | 283 | OSSL_ECHSTORE_free, OSSL_ECHSTORE_new, OSSL_ECHSTORE_read_pem, SSL_CTX_set1_echstore, SSL_ech_get1_status, SSL_sendfile, SSL_set_client_CA_list, SSL_use_cert_and_key |
| 31 | nginx | 5 | 120 | 288 | OSSL_ECHSTORE_num_keys, SSL_CTX_compress_certs, SSL_CTX_remove_session, SSL_set_quic_tls_cbs, SSL_set_quic_tls_transport_params |
| 32 | haproxy | 6 | 126 | 294 | SSL_CTX_add_custom_ext, SSL_SESSION_set_time_ex, SSL_get_all_async_fds, SSL_get_changed_async_fds, SSL_get_server_random, SSL_waiting_for_async |
| 33 | ruby openssl extension | 9 | 135 | 303 | PEM_read_bio_SSL_SESSION, PEM_write_bio_SSL_SESSION, SSL_CTX_add_session, SSL_CTX_flush_sessions, SSL_CTX_get_ciphers, SSL_CTX_set_tmp_dh_callback, SSL_SESSION_get_protocol_version, SSL_SESSION_new, SSL_SESSION_print |
| 34 | freeradius | 9 | 144 | 312 | SSL_CTX_set_psk_find_session_callback, SSL_SESSION_set1_master_key, SSL_SESSION_set_cipher, SSL_SESSION_set_ex_data, SSL_SESSION_set_protocol_version, SSL_get_pending_cipher, SSL_get_psk_identity, SSL_use_certificate_chain_file, SSL_use_certificate_file |
| 35 | nodejs shared build | 10 | 154 | 322 | SSL_CTX_get1_compressed_cert, SSL_CTX_set1_cert_comp_preference, SSL_SESSION_get0_ticket, SSL_certs_clear, SSL_client_hello_get0_session_id, SSL_get_shared_sigalgs, SSL_set1_cert_comp_preference, SSL_set1_compressed_cert, SSL_set_cert_cb, SSL_use_psk_identity_hint |
| 36 | stunnel4 | 11 | 165 | 333 | SSL_COMP_get0_name, SSL_COMP_get_id, SSL_CTX_load_verify_store, SSL_CTX_set_session_ticket_cb, SSL_SESSION_get0_id_context, SSL_SESSION_get0_ticket_appdata, SSL_SESSION_get_ex_data, SSL_SESSION_set1_ticket_appdata, SSL_add_store_cert_subjects_to_stack, SSL_get_current_expansion, SSL_is_dtls |
| 37 | postfix | 16 | 181 | 349 | SSL_CTX_dane_enable, SSL_CTX_dane_mtype_set, SSL_CTX_set1_client_cert_type, SSL_CTX_set1_server_cert_type, SSL_add1_dnsname, SSL_dane_enable, SSL_dane_set_flags, SSL_dane_tlsa_add, SSL_get0_dane_authority, SSL_get0_dane_tlsa, SSL_get0_peer_rpk, SSL_get_negotiated_client_cert_type, SSL_get_negotiated_server_cert_type, SSL_set1_client_cert_type, SSL_set1_server_cert_type, SSL_set_hostflags |
| 38 | perl Net::SSLeay | 48 | 229 | 397 | BIO_new_buffer_ssl_connect, BIO_new_ssl, BIO_new_ssl_connect, BIO_ssl_copy_session_id, BIO_ssl_shutdown, SSL_CIPHER_get_handshake_digest, SSL_COMP_add_compression_method, SSL_CTX_get_quiet_shutdown, SSL_CTX_sessions, SSL_CTX_set1_param, SSL_CTX_set_psk_use_session_callback, SSL_CTX_set_purpose, SSL_CTX_set_ssl_version, SSL_CTX_set_trust, SSL_CTX_use_RSAPrivateKey_file, SSL_SESSION_get0_cipher, SSL_SESSION_print_fp, SSL_add_client_CA, SSL_callback_ctrl, SSL_client_hello_get0_compression_methods, SSL_client_hello_get0_legacy_version, SSL_client_hello_get0_random, SSL_client_hello_get_extension_order, SSL_client_hello_isv2, SSL_client_version, SSL_dup, SSL_get_quiet_shutdown, SSL_get_read_ahead, SSL_get_sigalgs, SSL_get_ssl_method, SSL_rstate_string, SSL_rstate_string_long, SSL_set1_param, SSL_set_default_passwd_cb, SSL_set_default_passwd_cb_userdata, SSL_set_psk_find_session_callback, SSL_set_purpose, SSL_set_session_secret_cb, SSL_set_session_ticket_ext, SSL_set_session_ticket_ext_cb, SSL_set_ssl_method, SSL_set_tmp_dh_callback, SSL_set_trust, SSL_use_PrivateKey_ASN1, SSL_use_RSAPrivateKey, SSL_use_RSAPrivateKey_ASN1, SSL_use_RSAPrivateKey_file, SSL_use_certificate_ASN1 |

Requested-list total: **229 new functions** to write (total 397 functions including 168 real). Extended order over all 106 measured consumers (includes 68 other direct dependents): **305 new functions** (total 473); full ordered steps/new-function lists are in JSON `greedy_all_measured` and appendix C.

## 4. Version nodes seen (Question 4)

- All libssl.so.4 imports in the Arch and Ubuntu scans use **OPENSSL_4.0.0** only (5,953 Arch symbol imports + Ubuntu fallback imports; zero `3.x` version nodes on libssl.so.4).
- Arch still ships `openssl-3` 3.5.10-1 (`/usr/lib/libssl.so.3`); in the scanned Arch packages only **dovecot** and **python** still link `libssl.so.3`: dovecot module = OPENSSL_3.0.0 (60 symbols); python `_ssl` = OPENSSL_3.0.0 + OPENSSL_3.3.0 (102 symbols). Ubuntu fallback for those consumers links `libssl.so.4` / OPENSSL_4.0.0.
- Debian 13 libssl.so.3 data (reclassified in §6) has nodes OPENSSL_3.0.0, OPENSSL_3.2.0, OPENSSL_3.3.0 (same as first report); no 3.4.0/3.5.0. Combined implementation must keep the libssl.so.3 nodes/version script and add OPENSSL_4.0.0 for libssl.so.4.

## 5. Feature-family consumers (Question 5)

Classification criteria are in `feature_criteria` in JSON (QUIC = QUIC tag or quic/stream/poll/event names; ECH = ECH tag or ech/ECHSTORE; PSK = PSK tag or psk name; raw public key = rpk; custom extension = custom_ext; async = async; SRP = SRP tag or srp; DTLS = dtls). Matching symbols per consumer are in JSON `openssl4.features`.

### QUIC

- **haproxy**: `SSL_set_quic_tls_cbs`, `SSL_set_quic_tls_early_data_enabled`, `SSL_set_quic_tls_transport_params`
- **libcurl4 (OpenSSL build)**: `SSL_set_quic_tls_early_data_enabled`
- **nginx**: `SSL_set_quic_tls_cbs`, `SSL_set_quic_tls_early_data_enabled`, `SSL_set_quic_tls_transport_params`
- **other:libcurl-compat**: `SSL_set_quic_tls_early_data_enabled`
- **other:libngtcp2**: `SSL_set_quic_tls_cbs`, `SSL_set_quic_tls_transport_params`
- **other:openssl**: `OSSL_QUIC_client_method`, `SSL_get_event_timeout`, `SSL_handle_events`, `SSL_is_quic`, `SSL_net_read_desired`, `SSL_net_write_desired`, `SSL_set_blocking_mode`, `SSL_stream_conclude`
- **other:zerotier-one**: `SSL_get_value_uint`
- **other:zerotier-one-full**: `SSL_get_value_uint`
- **unbound**: `SSL_set_quic_tls_early_data_enabled`

### ECH

- **lighttpd mod_openssl**: `OSSL_ECHSTORE_free`, `OSSL_ECHSTORE_new`, `OSSL_ECHSTORE_read_pem`, `SSL_CTX_set1_echstore`, `SSL_ech_get1_status`
- **nginx**: `OSSL_ECHSTORE_free`, `OSSL_ECHSTORE_new`, `OSSL_ECHSTORE_num_keys`, `OSSL_ECHSTORE_read_pem`, `SSL_CTX_set1_echstore`, `SSL_ech_get1_status`
- **other:openssl**: `OSSL_ECHSTORE_downselect`, `OSSL_ECHSTORE_free`, `OSSL_ECHSTORE_get1_info`, `OSSL_ECHSTORE_new`, `OSSL_ECHSTORE_new_config`, `OSSL_ECHSTORE_num_entries`, `OSSL_ECHSTORE_read_echconfiglist`, `OSSL_ECHSTORE_read_pem`, `OSSL_ECHSTORE_write_pem`, `SSL_CTX_ech_set1_outer_alpn_protos`, `SSL_CTX_ech_set_callback`, `SSL_CTX_get1_echstore`, `SSL_CTX_set1_echstore`, `SSL_ech_get1_retry_config`, `SSL_ech_get1_status`, `SSL_ech_set1_grease_suite`, `SSL_ech_set1_outer_server_name`, `SSL_ech_set_grease_type`, `SSL_get1_echstore`, `SSL_set1_ech_config_list`, `SSL_set1_echstore`

### PSK

- **Qt6 network TLS plugin (qt6-base)**: `SSL_CTX_use_psk_identity_hint`, `SSL_set_psk_client_callback`, `SSL_set_psk_server_callback`, `SSL_set_psk_use_session_callback`
- **freeradius**: `SSL_CTX_set_psk_client_callback`, `SSL_CTX_set_psk_find_session_callback`, `SSL_CTX_set_psk_server_callback`, `SSL_get_psk_identity`
- **libmosquitto**: `SSL_CTX_set_psk_client_callback`
- **mosquitto**: `SSL_CTX_set_psk_client_callback`, `SSL_CTX_set_psk_server_callback`, `SSL_CTX_use_psk_identity_hint`
- **nodejs shared build**: `SSL_set_psk_client_callback`, `SSL_set_psk_server_callback`, `SSL_use_psk_identity_hint`
- **other:openssl**: `SSL_CTX_set_psk_client_callback`, `SSL_CTX_set_psk_find_session_callback`, `SSL_CTX_set_psk_server_callback`, `SSL_CTX_set_psk_use_session_callback`, `SSL_CTX_use_psk_identity_hint`
- **other:zerotier-one**: `SSL_get_psk_identity`, `SSL_get_psk_identity_hint`
- **other:zerotier-one-full**: `SSL_get_psk_identity`, `SSL_get_psk_identity_hint`
- **perl Net::SSLeay**: `SSL_CTX_set_psk_client_callback`, `SSL_CTX_set_psk_find_session_callback`, `SSL_CTX_set_psk_server_callback`, `SSL_CTX_set_psk_use_session_callback`, `SSL_CTX_use_psk_identity_hint`, `SSL_set_psk_client_callback`, `SSL_set_psk_find_session_callback`, `SSL_set_psk_server_callback`, `SSL_set_psk_use_session_callback`, `SSL_use_psk_identity_hint`
- **python3 _ssl module**: `SSL_CTX_set_psk_client_callback`, `SSL_CTX_set_psk_server_callback`, `SSL_CTX_use_psk_identity_hint`
- **stunnel4**: `SSL_CTX_set_psk_client_callback`, `SSL_CTX_set_psk_server_callback`, `SSL_set_psk_server_callback`

### raw_public_key

- **other:openssl**: `SSL_add_expected_rpk`, `SSL_get0_peer_rpk`
- **postfix**: `SSL_get0_peer_rpk`

### custom_extension

- **haproxy**: `SSL_CTX_add_custom_ext`
- **other:openssl**: `SSL_CTX_add_client_custom_ext`

### async

- **haproxy**: `SSL_get_all_async_fds`, `SSL_get_changed_async_fds`, `SSL_waiting_for_async`
- **other:openssl**: `SSL_get_all_async_fds`, `SSL_waiting_for_async`

### SRP

- **apache2 mod_ssl**: `SSL_CTX_set_srp_cb_arg`, `SSL_CTX_set_srp_username_callback`, `SSL_get_srp_userinfo`, `SSL_get_srp_username`, `SSL_set_srp_server_param`
- **other:openssl**: `SSL_CTX_set_srp_cb_arg`, `SSL_CTX_set_srp_client_pwd_callback`, `SSL_CTX_set_srp_strength`, `SSL_CTX_set_srp_username`, `SSL_CTX_set_srp_username_callback`, `SSL_CTX_set_srp_verify_param_callback`, `SSL_get_srp_N`, `SSL_get_srp_g`, `SSL_get_srp_username`, `SSL_set_srp_server_param`

### DTLS

- **Qt6 network TLS plugin (qt6-base)**: `DTLS_client_method`, `DTLS_server_method`, `DTLSv1_listen`
- **libtorrent-rasterbar (qbittorrent)**: `DTLS_method`
- **other:openssl**: `DTLS_client_method`, `DTLS_server_method`, `DTLSv1_listen`, `SSL_is_dtls`
- **other:socat**: `DTLS_client_method`, `DTLS_server_method`
- **other:zerotier-one**: `DTLS_client_method`, `DTLS_method`, `DTLS_server_method`
- **other:zerotier-one-full**: `DTLS_client_method`, `DTLS_method`, `DTLS_server_method`
- **perl Net::SSLeay**: `SSL_is_dtls`
- **stunnel4**: `DTLS_client_method`, `DTLS_server_method`, `DTLSv1_listen`, `SSL_is_dtls`

Notes: ECH is new in OpenSSL 4.1 and is imported by nginx, lighttpd (and openssl CLI): 27 ECH symbols exist in 4.1.1; rustls has no ECH. QUIC on 4.1.1 still uses `OSSL_QUIC_*`/`SSL_set_quic_tls_*` + stream/poll APIs (haproxy, nginx, libcurl, unbound, libngtcp2, openssl, zerotier); raw public key (RFC 7250) appears in postfix/openssl; custom extension + async both in haproxy; SRP in apache2 mod_ssl; DTLS in Qt6, libtorrent, stunnel, socat, zerotier, perl. Across both builds the only extra Debian-only feature consumers are: `nginx` custom_extension (libssl.so.3 build) and `libcurl4` SRP (libssl.so.3 build); `libcurl4` QUIC is present in both builds (different API: OSSL_QUIC_* on 3.x, SSL_set_quic_tls_early_data_enabled on 4.1). See JSON `debian13.features`.

## 6. Debian 13 libssl.so.3 reclassification (real / stub / missing)

Reclassified from the original 33 consumer rows using the same 228-entry compat base: **392 used = 159 real + 59 stub + 174 missing**; 60 total stubs exist, 59 are used by Debian consumers (unused: SSL_CTX_set_default_verify_store). The old report's `exported by compat` column counted stubs as covered; the real column is smaller.

| Consumer | Package (version) | used | real | stub | missing |
|---|---|---:|---:|---:|---:|
| nginx | nginx (1.26.3-3+deb13u10) | 113 | 100 | 13 | 0 |
| libcurl4 (OpenSSL build) | libcurl4t64 (8.14.1-2+deb13u7) | 88 | 53 | 12 | 23 |
| apache2 mod_ssl | apache2-bin (2.4.71-1~deb13u1) | 118 | 91 | 27 | 0 |
| haproxy | haproxy (3.0.11-1+deb13u4) | 111 | 80 | 30 | 1 |
| python3 _ssl module | libpython3.13-minimal (3.13.5-2+deb13u5) | 101 | 69 | 11 | 21 |
| postgresql server | postgresql-17 (17.12-0+deb13u1) | 36 | 32 | 4 | 0 |
| libpq5 | libpq5 (17.12-0+deb13u1) | 40 | 38 | 2 | 0 |
| mariadb server | mariadb-server-core (1:11.8.9+ds-0+deb13u1) | 48 | 43 | 1 | 4 |
| mariadb client library | libmariadb3 (1:11.8.9+ds-0+deb13u1) | 34 | 31 | 2 | 1 |
| redis server (multicall) | redis-tools (5:8.0.2-3+deb13u3) | 34 | 30 | 4 | 0 |
| valkey server | valkey-tools (8.1.1+dfsg1-3+deb13u3) | 34 | 30 | 4 | 0 |
| php openssl extension | php8.4-cli (8.4.27-1~deb13u1) | 57 | 49 | 7 | 1 |
| ruby openssl extension | libruby3.3 (3.3.8-2) | 95 | 67 | 18 | 10 |
| perl Net::SSLeay | libnet-ssleay-perl (1.94-3) | 260 | 121 | 36 | 103 |
| libevent-openssl | libevent-openssl-2.1-7t64 (2.1.13-stable-1~deb13u1) | 16 | 14 | 1 | 1 |
| postfix | postfix (3.10.13-0+deb13u1) | 97 | 68 | 9 | 20 |
| dovecot | dovecot-core (1:2.4.1+dfsg1-6+deb13u7) | 59 | 47 | 9 | 3 |
| openvpn | openvpn (2.6.14-1+deb13u3) | 46 | 32 | 7 | 7 |
| stunnel4 | stunnel4 (3:5.74-2) | 112 | 80 | 9 | 23 |
| unbound | unbound (1.26.2-0+deb13u1) | 41 | 35 | 5 | 1 |
| bind9 libs | bind9-libs (1:9.20.30-1~deb13u1) | 49 | 35 | 9 | 5 |
| mosquitto | mosquitto (2.0.21-1) | 44 | 37 | 4 | 3 |
| squid-openssl | squid-openssl (6.13-2+deb13u4) | 78 | 61 | 12 | 5 |
| memcached | memcached (1.6.38-1) | 26 | 24 | 2 | 0 |
| libldap/openldap | libldap2 (2.6.10+dfsg-1) | 52 | 42 | 8 | 2 |
| nodejs shared build | libnode115 (20.19.2+dfsg-1+deb13u3) | 91 | 65 | 15 | 11 |
| freeradius | freeradius (3.2.7+dfsg-1+deb13u2) | 93 | 66 | 12 | 15 |
| lighttpd mod_openssl | lighttpd-mod-openssl (1.4.79-2) | 55 | 46 | 7 | 2 |
| tor | tor (0.4.9.15-0+deb13u1) | 34 | 31 | 1 | 2 |
| librabbitmq | librabbitmq4 (0.15.0-1+deb13u2) | 22 | 20 | 1 | 1 |
| libmosquitto | libmosquitto1 (2.0.21-1) | 37 | 33 | 3 | 1 |

Zero-libssl Debian rows (Qt6 libqopensslbackend.so in Debian 6.8 dlopened; exim4 GnuTLS) are retained in JSON with used=0. Full real/stub/missing symbol lists are in `debian13.consumers[].*_symbols`.

## 7. Combined greedy order over both builds (libssl.so.3 + libssl.so.4)

Rule: consumer requirement = union over every build it was seen on (Debian 13 libssl.so.3, Arch/Ubuntu libssl.so.4, plus Arch libssl.so.3 for python/dovecot) of its stub+missing symbols, **deduplicated by symbol name**; real symbols are already done. Starting written = 168 real functions. Consumers measured on both: most named rows; builds per consumer are in JSON `combined.builds_by_consumer`. Requested-list order (38 rows):

| Step | Consumer | new functions | cumulative new | cumulative total (168 + new) | new functions written at this step |
|---:|---|---:|---:|---:|---|
| 1 | w3m | 1 | 1 | 169 | SSL_CTX_use_certificate_file |
| 2 | git (direct ELF: git-imap-send) | 2 | 3 | 171 | SSL_set_rfd, SSL_set_wfd |
| 3 | irssi | 2 | 5 | 173 | SSL_CTX_set_default_passwd_cb, SSL_CTX_set_default_passwd_cb_userdata |
| 4 | libpq5 | 1 | 6 | 174 | SSL_CTX_set_keylog_callback |
| 5 | librabbitmq | 1 | 7 | 175 | SSL_CTX_use_RSAPrivateKey |
| 6 | libevent-openssl | 2 | 9 | 177 | SSL_clear, SSL_renegotiate |
| 7 | mariadb client library | 2 | 11 | 179 | SSL_CTX_set_ciphersuites, SSL_get_ex_data_X509_STORE_CTX_idx |
| 8 | redis server (multicall) | 1 | 12 | 180 | SSL_CTX_set0_tmp_dh_pkey |
| 9 | valkey server | 0 | 12 | 180 |  |
| 10 | libmosquitto | 2 | 14 | 182 | SSL_CTX_set_psk_client_callback, SSL_get0_param |
| 11 | memcached | 2 | 16 | 184 | SSL_CTX_set_client_CA_list, SSL_load_client_CA_file |
| 12 | postgresql server | 1 | 17 | 185 | SSL_state_string_long |
| 13 | php openssl extension | 2 | 19 | 187 | SSL_copy_session_id, SSL_peek |
| 14 | tor | 2 | 21 | 189 | SSL_export_keying_material, SSL_set_ciphersuites |
| 15 | mariadb server | 3 | 24 | 192 | SSL_get_cipher_list, SSL_get_default_timeout, SSL_get_fd |
| 16 | mosquitto | 3 | 27 | 195 | SSL_CTX_set_psk_server_callback, SSL_CTX_use_psk_identity_hint, SSL_add_dir_cert_subjects_to_stack |
| 17 | libldap/openldap | 5 | 32 | 200 | SSL_CTX_get_client_CA_list, SSL_add_file_cert_subjects_to_stack, SSL_get_ciphers, SSL_get_finished, SSL_get_peer_finished |
| 18 | dovecot | 4 | 36 | 204 | SSL_COMP_get_name, SSL_client_hello_get0_ciphers, SSL_client_hello_get0_ext, SSL_client_hello_get1_extensions_present |
| 19 | libtorrent-rasterbar (qbittorrent) | 5 | 41 | 209 | DTLS_method, SSL_CTX_get_default_passwd_cb, SSL_CTX_get_default_passwd_cb_userdata, SSL_CTX_set_quiet_shutdown, SSL_set_tlsext_use_srtp |
| 20 | openvpn | 6 | 47 | 215 | SSL_CTX_add_client_CA, SSL_CTX_new_ex, SSL_CTX_set_cert_verify_callback, SSL_CTX_use_cert_and_key, SSL_get0_group_name, SSL_get1_supported_ciphers |
| 21 | unbound | 6 | 53 | 221 | SSL_COMP_get_compression_methods, SSL_CTX_set_tlsext_ticket_key_evp_cb, SSL_get0_peername, SSL_set1_dnsname, SSL_set1_ipaddr, SSL_set_quic_tls_early_data_enabled |
| 22 | neon | 7 | 60 | 228 | SSL_CTX_set_client_cert_cb, SSL_CTX_set_post_handshake_auth, SSL_SESSION_dup, SSL_SESSION_is_resumable, SSL_get_client_CA_list, SSL_peek_ex, SSL_set_session |
| 23 | bind9 libs | 7 | 67 | 235 | SSL_CTX_get0_param, SSL_CTX_set1_cert_store, SSL_CTX_set_next_proto_select_cb, SSL_CTX_set_next_protos_advertised_cb, SSL_get0_next_proto_negotiated, SSL_read_ex, SSL_write_ex |
| 24 | squid-openssl | 6 | 73 | 241 | SSL_SESSION_get_master_key, SSL_dup_CA_list, SSL_get_client_random, SSL_get_security_level, SSL_get_verify_callback, SSL_state_string |
| 25 | apache2 mod_ssl | 9 | 82 | 250 | SSL_CTX_set_srp_cb_arg, SSL_CTX_set_srp_username_callback, SSL_SESSION_get_compress_id, SSL_SESSION_get_time_ex, SSL_get_srp_userinfo, SSL_get_srp_username, SSL_set_session_id_context, SSL_set_srp_server_param, SSL_verify_client_post_handshake |
| 26 | exim4 | 8 | 90 | 258 | SSL_CTX_get_info_callback, SSL_SESSION_get_ticket_lifetime_hint, SSL_SESSION_has_ticket, SSL_SESSION_print_keylog, SSL_get_shared_ciphers, SSL_read_early_data, SSL_trace, SSL_write_early_data |
| 27 | Qt6 network TLS plugin (qt6-base) | 9 | 99 | 267 | DTLS_client_method, DTLS_server_method, DTLSv1_listen, SSL_CTX_get_security_level, SSL_CTX_set_cookie_generate_cb, SSL_CTX_set_cookie_verify_cb, SSL_set_psk_client_callback, SSL_set_psk_server_callback, SSL_set_psk_use_session_callback |
| 28 | lighttpd mod_openssl | 9 | 108 | 276 | OSSL_ECHSTORE_free, OSSL_ECHSTORE_new, OSSL_ECHSTORE_read_pem, SSL_CTX_set1_echstore, SSL_ech_get1_status, SSL_sendfile, SSL_set_client_CA_list, SSL_set_read_ahead, SSL_use_cert_and_key |
| 29 | nginx | 8 | 116 | 284 | OSSL_ECHSTORE_num_keys, SSL_CTX_add_custom_ext, SSL_CTX_compress_certs, SSL_CTX_has_client_custom_ext, SSL_CTX_remove_session, SSL_SESSION_get0_hostname, SSL_set_quic_tls_cbs, SSL_set_quic_tls_transport_params |
| 30 | haproxy | 6 | 122 | 290 | SSL_SESSION_get_max_early_data, SSL_SESSION_set_time_ex, SSL_get_all_async_fds, SSL_get_changed_async_fds, SSL_get_server_random, SSL_waiting_for_async |
| 31 | python3 _ssl module | 8 | 130 | 298 | SSL_CIPHER_get_cipher_nid, SSL_CIPHER_get_digest_nid, SSL_CIPHER_is_aead, SSL_get_client_ciphers, SSL_set_post_handshake_auth, TLSv1_1_method, TLSv1_2_method, TLSv1_method |
| 32 | ruby openssl extension | 9 | 139 | 307 | PEM_read_bio_SSL_SESSION, PEM_write_bio_SSL_SESSION, SSL_CTX_add_session, SSL_CTX_flush_sessions, SSL_CTX_get_ciphers, SSL_CTX_set_tmp_dh_callback, SSL_SESSION_get_protocol_version, SSL_SESSION_new, SSL_SESSION_print |
| 33 | freeradius | 9 | 148 | 316 | SSL_CTX_set_psk_find_session_callback, SSL_SESSION_set1_master_key, SSL_SESSION_set_cipher, SSL_SESSION_set_ex_data, SSL_SESSION_set_protocol_version, SSL_get_pending_cipher, SSL_get_psk_identity, SSL_use_certificate_chain_file, SSL_use_certificate_file |
| 34 | nodejs shared build | 12 | 160 | 328 | SSL_CTX_get1_compressed_cert, SSL_CTX_get_keylog_callback, SSL_CTX_set1_cert_comp_preference, SSL_CTX_set_client_cert_engine, SSL_SESSION_get0_ticket, SSL_certs_clear, SSL_client_hello_get0_session_id, SSL_get_shared_sigalgs, SSL_set1_cert_comp_preference, SSL_set1_compressed_cert, SSL_set_cert_cb, SSL_use_psk_identity_hint |
| 35 | stunnel4 | 13 | 173 | 341 | SSL_COMP_add_compression_method, SSL_COMP_get0_name, SSL_COMP_get_id, SSL_COMP_set0_compression_methods, SSL_CTX_load_verify_store, SSL_CTX_set_session_ticket_cb, SSL_SESSION_get0_id_context, SSL_SESSION_get0_ticket_appdata, SSL_SESSION_get_ex_data, SSL_SESSION_set1_ticket_appdata, SSL_add_store_cert_subjects_to_stack, SSL_get_current_expansion, SSL_is_dtls |
| 36 | postfix | 17 | 190 | 358 | SSL_CTX_dane_enable, SSL_CTX_dane_mtype_set, SSL_CTX_set1_client_cert_type, SSL_CTX_set1_server_cert_type, SSL_add1_dnsname, SSL_add1_host, SSL_dane_enable, SSL_dane_set_flags, SSL_dane_tlsa_add, SSL_get0_dane_authority, SSL_get0_dane_tlsa, SSL_get0_peer_rpk, SSL_get_negotiated_client_cert_type, SSL_get_negotiated_server_cert_type, SSL_set1_client_cert_type, SSL_set1_server_cert_type, SSL_set_hostflags |
| 37 | libcurl4 (OpenSSL build) | 23 | 213 | 381 | OSSL_QUIC_client_method, SSL_CTX_set_default_read_buffer_len, SSL_CTX_set_srp_password, SSL_CTX_set_srp_username, SSL_accept_stream, SSL_get_event_timeout, SSL_get_stream_id, SSL_get_stream_read_error_code, SSL_get_stream_read_state, SSL_get_stream_type, SSL_get_value_uint, SSL_handle_events, SSL_net_read_desired, SSL_net_write_desired, SSL_new_stream, SSL_poll, SSL_set1_initial_peer_addr, SSL_set_blocking_mode, SSL_set_incoming_stream_policy, SSL_shutdown_ex, SSL_stream_conclude, SSL_stream_reset, SSL_write_ex2 |
| 38 | perl Net::SSLeay | 53 | 266 | 434 | BIO_new_buffer_ssl_connect, BIO_new_ssl, BIO_new_ssl_connect, BIO_ssl_copy_session_id, BIO_ssl_shutdown, SSL_CIPHER_get_handshake_digest, SSL_CTX_get_quiet_shutdown, SSL_CTX_sessions, SSL_CTX_set1_param, SSL_CTX_set_psk_use_session_callback, SSL_CTX_set_purpose, SSL_CTX_set_ssl_version, SSL_CTX_set_trust, SSL_CTX_use_RSAPrivateKey_file, SSL_SESSION_get0_cipher, SSL_SESSION_print_fp, SSL_add_client_CA, SSL_callback_ctrl, SSL_client_hello_get0_compression_methods, SSL_client_hello_get0_legacy_version, SSL_client_hello_get0_random, SSL_client_hello_get_extension_order, SSL_client_hello_isv2, SSL_client_version, SSL_dup, SSL_get_quiet_shutdown, SSL_get_read_ahead, SSL_get_sigalgs, SSL_get_ssl_method, SSL_rstate_string, SSL_rstate_string_long, SSL_set1_param, SSL_set_default_passwd_cb, SSL_set_default_passwd_cb_userdata, SSL_set_psk_find_session_callback, SSL_set_purpose, SSL_set_session_secret_cb, SSL_set_session_ticket_ext, SSL_set_session_ticket_ext_cb, SSL_set_ssl_method, SSL_set_tmp_dh_callback, SSL_set_trust, SSL_use_PrivateKey_ASN1, SSL_use_RSAPrivateKey, SSL_use_RSAPrivateKey_ASN1, SSL_use_RSAPrivateKey_file, SSL_use_certificate_ASN1, TLSv1_1_client_method, TLSv1_1_server_method, TLSv1_2_client_method, TLSv1_2_server_method, TLSv1_client_method, TLSv1_server_method |

Combined requested-list total: **266 new functions** (total 434). Combined all-106-consumer order: **332 new functions** (total 500); full steps in JSON `combined.greedy_all_measured`.

- Combined union across both builds uses **495 distinct symbol names**; 10 of these are present only in libssl.so.3 consumers and **absent from OpenSSL 4.1.1** (so libssl.so.4 cannot/need not export them, libssl.so.3 does): `SSL_CTX_set_client_cert_engine`, `TLSv1_1_client_method`, `TLSv1_1_method`, `TLSv1_1_server_method`, `TLSv1_2_client_method`, `TLSv1_2_method`, `TLSv1_2_server_method`, `TLSv1_client_method`, `TLSv1_method`, `TLSv1_server_method`.
- All 60 stubs are required by the combined union; combined need total = 332 distinct functions (60 stubs + 272 missing). The 168 real baseline includes `X509_check_private_key`, which is a libcrypto export not a libssl export.

## 8. Skipped consumers, .3 links, TLS choices, packaging notes

- **openssh**: Arch openssh binaries and Ubuntu openssh-client/server/common link libcrypto.so.4 only (ssh, sshd, ssh-keygen etc. DT_NEEDED libcrypto.so.4); no libssl.so.4 (package/version: openssh 10.6p2-1).
- **wget**: Arch and Ubuntu wget DT_NEEDED libgnutls.so.30 (GnuTLS); no libssl.so.4 (package/version: wget 1.25.0-6).
- **rsync**: Arch and Ubuntu rsync DT_NEEDED libcrypto.so.4 only; no libssl.so.4 (package/version: rsync 3.5.3-1).
- **weechat**: Arch weechat links libgnutls.so.30 + libcurl.so.4; Ubuntu weechat-curses/headless link libgnutls.so.30 + libcurl-gnutls.so.4; no direct libssl.so.4 (package/version: weechat 4.10.6-1).
- **transmission**: Arch and Ubuntu transmission binaries link libcrypto.so.4 + libcurl.so.4 (and Qt6 for -qt); no direct libssl.so.4 (package/version: transmission-cli / transmission-qt / transmission-daemon 4.1.4-2).
- **qbittorrent**: Arch/Ubuntu qbittorrent binary links libtorrent-rasterbar + Qt6Network + libcrypto.so.4; no direct libssl.so.4 (libtorrent-rasterbar itself imports libssl.so.4; see row) (package/version: qbittorrent 5.3.2-1).
- **openldap**: Arch slapd links libldap.so.2; Ubuntu slapd likewise; libldap is measured separately; no direct libssl.so.4 (package/version: openldap 2.7.2-3).
- **memcached-arch**: Arch memcached has no libssl.so.4 imports; Ubuntu memcached 1.6.45-1ubuntu1 links libssl.so.4 (27 symbols) and is used for the memcached row (package/version: memcached 1.6.47-1).
- **python-arch**: Arch python _ssl links libssl.so.3 (OPENSSL_3.0.0/3.3.0, 102 symbols), not libssl.so.4; Ubuntu libpython3.14-minimal _ssl links libssl.so.4 (98) and is used for the row (package/version: python 3.14.10-1).
- **dovecot-arch**: Arch dovecot libssl_iostream_openssl.so links libssl.so.3 (OPENSSL_3.0.0, 60 symbols), not libssl.so.4; Ubuntu dovecot-core module links libssl.so.4 (60) and is used for the row (package/version: dovecot 2.4.5-2).
- **Arch python/dovecot still link libssl.so.3**; Ubuntu fallbacks were measured for the libssl.so.4 table. Arch `openssl-3` 3.5.10 is installed alongside `openssl` 4.1.1; no other scanned Arch package imported libssl.so.3.
- **No requested consumer was seen bundling a static TLS stack** in ELF dependencies: no-libssl consumers use GnuTLS (wget, weechat), libcrypto only (openssh SSH, rsync), libcurl/libtorrent/Qt (transmission, qbittorrent), or libldap (openldap/slapd). `git` package only has `git-imap-send` importing libssl.so.4 directly (18); its libcurl HTTP helpers link `libcurl.so.4` (which links libssl.so.4). `qt6-base` 6.12.1 now links `libssl.so.4` directly in `libqopensslbackend.so` (82 symbols), unlike Debian Qt 6.8.
- `php` 8.5.14 `ftp.so` also imports 21 libssl.so.4 symbols (not the openssl extension; `php` CLI imports 57); `apache` package also has `ab` (35) in addition to `mod_ssl.so` (118); `postfix` union is 100 across `libpostfix-tls.so` (97), `tlsproxy` (8), `posttls-finger` (4); `unbound` union of 6 ELFs = 49 (main `unbound` 49; `libunbound` 27); `mariadb-libs` also has `libmariadbd.so.19` (39) besides `libmariadb.so.3` (34); `valkey` also has CLI/benchmark (22 each) beside `valkey-server` (36).
- Ubuntu fallback package versions: `libpython3.14-minimal` 3.14.8-1ubuntu1, `dovecot-core` 1:2.4.4+dfsg1-2ubuntu5, `memcached` 1.6.45-1ubuntu1, `redis-tools` 5:8.0.6-3. Arch package versions are in the per-consumer tables/JSON.

## Appendix A — Extended all-106 greedy order (counts and new functions)

Full machine-readable steps are in `consumer-usage-4.json`; here are the nonzero-new steps in order for (a) libssl.so.4 only and (b) combined builds.

### OpenSSL 4 only (all 106 consumers)

- Step 12: **other:adios2** (+1, cum 1/169): `SSL_get0_param`
- Step 13: **other:mumble** (+1, cum 2/170): `SSL_get_cipher_list`
- Step 15: **other:mympd** (+1, cum 3/171): `SSL_set_session_id_context`
- Step 16: **w3m** (+1, cum 4/172): `SSL_CTX_use_certificate_file`
- Step 17: **git (direct ELF: git-imap-send)** (+2, cum 6/174): `SSL_set_rfd`, `SSL_set_wfd`
- Step 18: **irssi** (+2, cum 8/176): `SSL_CTX_set_default_passwd_cb`, `SSL_CTX_set_default_passwd_cb_userdata`
- Step 19: **libpq5** (+1, cum 9/177): `SSL_CTX_set_keylog_callback`
- Step 20: **librabbitmq** (+1, cum 10/178): `SSL_CTX_use_RSAPrivateKey`
- Step 21: **libevent-openssl** (+2, cum 12/180): `SSL_clear`, `SSL_renegotiate`
- Step 22: **libmosquitto** (+2, cum 14/182): `SSL_CTX_set_ciphersuites`, `SSL_CTX_set_psk_client_callback`
- Step 23: **mariadb client library** (+1, cum 15/183): `SSL_get_ex_data_X509_STORE_CTX_idx`
- Step 25: **other:mariadb-lts-libs** (+1, cum 16/184): `SSL_get_fd`
- Step 26: **mariadb server** (+1, cum 17/185): `SSL_get_default_timeout`
- Step 27: **other:mutt** (+1, cum 18/186): `SSL_CTX_set1_param`
- Step 28: **other:xmrig** (+1, cum 19/187): `SSL_CTX_set0_tmp_dh_pkey`
- Step 31: **memcached** (+2, cum 21/189): `SSL_CTX_set_client_CA_list`, `SSL_load_client_CA_file`
- Step 32: **other:postgresql-old-upgrade** (+1, cum 22/190): `SSL_state_string_long`
- Step 34: **other:arch-repro-status** (+2, cum 24/192): `SSL_read_ex`, `SSL_write_ex`
- Step 67: **other:galera** (+1, cum 25/193): `SSL_CTX_get_default_passwd_cb_userdata`
- Step 68: **other:monero** (+1, cum 26/194): `SSL_get_verify_callback`
- Step 70: **other:libngtcp2** (+2, cum 28/196): `SSL_set_quic_tls_cbs`, `SSL_set_quic_tls_transport_params`
- Step 71: **php openssl extension** (+2, cum 30/198): `SSL_copy_session_id`, `SSL_peek`
- Step 72: **other:virtualbox** (+2, cum 32/200): `SSL_set_read_ahead`, `SSL_set_session`
- Step 73: **other:links** (+2, cum 34/202): `SSL_SESSION_is_resumable`, `SSL_use_certificate_file`
- Step 75: **other:freerdp** (+2, cum 36/204): `BIO_new_ssl_connect`, `SSL_get_info_callback`
- Step 76: **other:xrootd** (+2, cum 38/206): `SSL_CTX_flush_sessions_ex`, `SSL_CTX_set1_cert_store`
- Step 77: **tor** (+2, cum 40/208): `SSL_export_keying_material`, `SSL_set_ciphersuites`
- Step 78: **mosquitto** (+3, cum 43/211): `SSL_CTX_set_psk_server_callback`, `SSL_CTX_use_psk_identity_hint`, `SSL_add_dir_cert_subjects_to_stack`
- Step 79: **bind9 libs** (+4, cum 47/215): `SSL_CTX_get0_param`, `SSL_CTX_set_next_proto_select_cb`, `SSL_CTX_set_next_protos_advertised_cb`, `SSL_get0_next_proto_negotiated`
- Step 80: **other:mysql-workbench** (+3, cum 50/218): `PEM_read_bio_SSL_SESSION`, `PEM_write_bio_SSL_SESSION`, `SSL_CTX_get_security_level`
- Step 81: **libtorrent-rasterbar (qbittorrent)** (+4, cum 54/222): `DTLS_method`, `SSL_CTX_get_default_passwd_cb`, `SSL_CTX_set_quiet_shutdown`, `SSL_set_tlsext_use_srtp`
- Step 82: **libldap/openldap** (+5, cum 59/227): `SSL_CTX_get_client_CA_list`, `SSL_add_file_cert_subjects_to_stack`, `SSL_get_ciphers`, `SSL_get_finished`, `SSL_get_peer_finished`
- Step 83: **dovecot** (+4, cum 63/231): `SSL_COMP_get_name`, `SSL_client_hello_get0_ciphers`, `SSL_client_hello_get0_ext`, `SSL_client_hello_get1_extensions_present`
- Step 84: **neon** (+5, cum 68/236): `SSL_CTX_set_client_cert_cb`, `SSL_CTX_set_post_handshake_auth`, `SSL_SESSION_dup`, `SSL_get_client_CA_list`, `SSL_peek_ex`
- Step 85: **openvpn** (+6, cum 74/242): `SSL_CTX_add_client_CA`, `SSL_CTX_new_ex`, `SSL_CTX_set_cert_verify_callback`, `SSL_CTX_use_cert_and_key`, `SSL_get0_group_name`, `SSL_get1_supported_ciphers`
- Step 86: **libcurl4 (OpenSSL build)** (+4, cum 78/246): `SSL_CTX_set_default_read_buffer_len`, `SSL_SESSION_get_max_early_data`, `SSL_set_quic_tls_early_data_enabled`, `SSL_write_early_data`
- Step 88: **squid-openssl** (+5, cum 83/251): `SSL_SESSION_get_master_key`, `SSL_dup_CA_list`, `SSL_get_client_random`, `SSL_get_security_level`, `SSL_state_string`
- Step 89: **unbound** (+5, cum 88/256): `SSL_COMP_get_compression_methods`, `SSL_CTX_set_tlsext_ticket_key_evp_cb`, `SSL_get0_peername`, `SSL_set1_dnsname`, `SSL_set1_ipaddr`
- Step 90: **other:socat** (+5, cum 93/261): `DTLS_client_method`, `DTLS_server_method`, `SSL_CTX_set_tlsext_max_fragment_length`, `SSL_SESSION_get_max_fragment_length`, `SSL_get_current_expansion`
- Step 91: **Qt6 network TLS plugin (qt6-base)** (+7, cum 100/268): `DTLSv1_listen`, `SSL_CTX_set_cookie_generate_cb`, `SSL_CTX_set_cookie_verify_cb`, `SSL_SESSION_get_ticket_lifetime_hint`, `SSL_set_psk_client_callback`, `SSL_set_psk_server_callback`, `SSL_set_psk_use_session_callback`
- Step 92: **exim4** (+6, cum 106/274): `SSL_CTX_get_info_callback`, `SSL_SESSION_has_ticket`, `SSL_SESSION_print_keylog`, `SSL_get_shared_ciphers`, `SSL_read_early_data`, `SSL_trace`
- Step 93: **python3 _ssl module** (+7, cum 113/281): `SSL_CIPHER_get_cipher_nid`, `SSL_CIPHER_get_digest_nid`, `SSL_CIPHER_is_aead`, `SSL_SESSION_get_time_ex`, `SSL_get_client_ciphers`, `SSL_set_post_handshake_auth`, `SSL_verify_client_post_handshake`
- Step 94: **apache2 mod_ssl** (+6, cum 119/287): `SSL_CTX_set_srp_cb_arg`, `SSL_CTX_set_srp_username_callback`, `SSL_SESSION_get_compress_id`, `SSL_get_srp_userinfo`, `SSL_get_srp_username`, `SSL_set_srp_server_param`
- Step 95: **haproxy** (+7, cum 126/294): `SSL_CTX_add_custom_ext`, `SSL_SESSION_set_time_ex`, `SSL_get_all_async_fds`, `SSL_get_changed_async_fds`, `SSL_get_server_random`, `SSL_set_client_CA_list`, `SSL_waiting_for_async`
- Step 96: **lighttpd mod_openssl** (+7, cum 133/301): `OSSL_ECHSTORE_free`, `OSSL_ECHSTORE_new`, `OSSL_ECHSTORE_read_pem`, `SSL_CTX_set1_echstore`, `SSL_ech_get1_status`, `SSL_sendfile`, `SSL_use_cert_and_key`
- Step 97: **nginx** (+3, cum 136/304): `OSSL_ECHSTORE_num_keys`, `SSL_CTX_compress_certs`, `SSL_CTX_remove_session`
- Step 98: **ruby openssl extension** (+7, cum 143/311): `SSL_CTX_add_session`, `SSL_CTX_flush_sessions`, `SSL_CTX_get_ciphers`, `SSL_CTX_set_tmp_dh_callback`, `SSL_SESSION_get_protocol_version`, `SSL_SESSION_new`, `SSL_SESSION_print`
- Step 99: **freeradius** (+8, cum 151/319): `SSL_CTX_set_psk_find_session_callback`, `SSL_SESSION_set1_master_key`, `SSL_SESSION_set_cipher`, `SSL_SESSION_set_ex_data`, `SSL_SESSION_set_protocol_version`, `SSL_get_pending_cipher`, `SSL_get_psk_identity`, `SSL_use_certificate_chain_file`
- Step 100: **nodejs shared build** (+10, cum 161/329): `SSL_CTX_get1_compressed_cert`, `SSL_CTX_set1_cert_comp_preference`, `SSL_SESSION_get0_ticket`, `SSL_certs_clear`, `SSL_client_hello_get0_session_id`, `SSL_get_shared_sigalgs`, `SSL_set1_cert_comp_preference`, `SSL_set1_compressed_cert`, `SSL_set_cert_cb`, `SSL_use_psk_identity_hint`
- Step 101: **stunnel4** (+10, cum 171/339): `SSL_COMP_get0_name`, `SSL_COMP_get_id`, `SSL_CTX_load_verify_store`, `SSL_CTX_set_session_ticket_cb`, `SSL_SESSION_get0_id_context`, `SSL_SESSION_get0_ticket_appdata`, `SSL_SESSION_get_ex_data`, `SSL_SESSION_set1_ticket_appdata`, `SSL_add_store_cert_subjects_to_stack`, `SSL_is_dtls`
- Step 102: **postfix** (+16, cum 187/355): `SSL_CTX_dane_enable`, `SSL_CTX_dane_mtype_set`, `SSL_CTX_set1_client_cert_type`, `SSL_CTX_set1_server_cert_type`, `SSL_add1_dnsname`, `SSL_dane_enable`, `SSL_dane_set_flags`, `SSL_dane_tlsa_add`, `SSL_get0_dane_authority`, `SSL_get0_dane_tlsa`, `SSL_get0_peer_rpk`, `SSL_get_negotiated_client_cert_type`, `SSL_get_negotiated_server_cert_type`, `SSL_set1_client_cert_type`, `SSL_set1_server_cert_type`, `SSL_set_hostflags`
- Step 103: **other:zerotier-one** (+17, cum 204/372): `OPENSSL_cipher_name`, `SSL_CIPHER_get_handshake_digest`, `SSL_CTX_set_tlsext_use_srtp`, `SSL_add_client_CA`, `SSL_bytes_to_cipher_list`, `SSL_client_hello_get0_compression_methods`, `SSL_client_hello_get0_legacy_version`, `SSL_client_hello_get0_random`, `SSL_client_hello_isv2`, `SSL_export_keying_material_early`, `SSL_get_max_early_data`, `SSL_get_psk_identity_hint`, `SSL_get_selected_srtp_profile`, `SSL_get_srtp_profiles`, `SSL_get_value_uint`, `SSL_set_ssl_method`, `SSL_set_value_uint`
- Step 105: **perl Net::SSLeay** (+39, cum 243/411): `BIO_new_buffer_ssl_connect`, `BIO_new_ssl`, `BIO_ssl_copy_session_id`, `BIO_ssl_shutdown`, `SSL_COMP_add_compression_method`, `SSL_CTX_get_quiet_shutdown`, `SSL_CTX_sessions`, `SSL_CTX_set_psk_use_session_callback`, `SSL_CTX_set_purpose`, `SSL_CTX_set_ssl_version`, `SSL_CTX_set_trust`, `SSL_CTX_use_RSAPrivateKey_file`, `SSL_SESSION_get0_cipher`, `SSL_SESSION_print_fp`, `SSL_callback_ctrl`, `SSL_client_hello_get_extension_order`, `SSL_client_version`, `SSL_dup`, `SSL_get_quiet_shutdown`, `SSL_get_read_ahead`, `SSL_get_sigalgs`, `SSL_get_ssl_method`, `SSL_rstate_string`, `SSL_rstate_string_long`, `SSL_set1_param`, `SSL_set_default_passwd_cb`, `SSL_set_default_passwd_cb_userdata`, `SSL_set_psk_find_session_callback`, `SSL_set_purpose`, `SSL_set_session_secret_cb`, `SSL_set_session_ticket_ext`, `SSL_set_session_ticket_ext_cb`, `SSL_set_tmp_dh_callback`, `SSL_set_trust`, `SSL_use_PrivateKey_ASN1`, `SSL_use_RSAPrivateKey`, `SSL_use_RSAPrivateKey_ASN1`, `SSL_use_RSAPrivateKey_file`, `SSL_use_certificate_ASN1`
- Step 106: **other:openssl** (+62, cum 305/473): `OSSL_ECHSTORE_downselect`, `OSSL_ECHSTORE_get1_info`, `OSSL_ECHSTORE_new_config`, `OSSL_ECHSTORE_num_entries`, `OSSL_ECHSTORE_read_echconfiglist`, `OSSL_ECHSTORE_write_pem`, `OSSL_QUIC_client_method`, `SSL_CTX_add_client_custom_ext`, `SSL_CTX_config`, `SSL_CTX_ech_set1_outer_alpn_protos`, `SSL_CTX_ech_set_callback`, `SSL_CTX_enable_ct`, `SSL_CTX_get0_ctlog_store`, `SSL_CTX_get1_echstore`, `SSL_CTX_get_security_callback`, `SSL_CTX_set0_CA_list`, `SSL_CTX_set0_security_ex_data`, `SSL_CTX_set_ctlog_list_file`, `SSL_CTX_set_default_ctlog_list_file`, `SSL_CTX_set_default_verify_store`, `SSL_CTX_set_generate_session_id`, `SSL_CTX_set_not_resumable_session_callback`, `SSL_CTX_set_recv_max_early_data`, `SSL_CTX_set_security_callback`, `SSL_CTX_set_srp_client_pwd_callback`, `SSL_CTX_set_srp_strength`, `SSL_CTX_set_srp_username`, `SSL_CTX_set_srp_verify_param_callback`, `SSL_CTX_set_stateless_cookie_generate_cb`, `SSL_CTX_set_stateless_cookie_verify_cb`, `SSL_CTX_use_serverinfo_file`, `SSL_SESSION_get0_peer`, `SSL_add_expected_rpk`, `SSL_check_chain`, `SSL_ct_is_enabled`, `SSL_ech_get1_retry_config`, `SSL_ech_set1_grease_suite`, `SSL_ech_set1_outer_server_name`, `SSL_ech_set_grease_type`, `SSL_get0_peer_CA_list`, `SSL_get0_peer_scts`, `SSL_get0_shared_sigalg`, `SSL_get0_sigalg`, `SSL_get1_builtin_sigalgs`, `SSL_get1_echstore`, `SSL_get_event_timeout`, `SSL_get_key_update_type`, `SSL_get_srp_N`, `SSL_get_srp_g`, `SSL_handle_events`, `SSL_has_matching_session_id`, `SSL_is_quic`, `SSL_key_update`, `SSL_net_read_desired`, `SSL_net_write_desired`, `SSL_set1_ech_config_list`, `SSL_set1_echstore`, `SSL_set1_initial_peer_addr`, `SSL_set_blocking_mode`, `SSL_stateless`, `SSL_stream_conclude`, `d2i_SSL_SESSION_ex`

### Combined both builds (all 106 consumers)

- Step 12: **other:adios2** (+1, cum 1/169): `SSL_get0_param`
- Step 13: **other:mumble** (+1, cum 2/170): `SSL_get_cipher_list`
- Step 15: **other:mympd** (+1, cum 3/171): `SSL_set_session_id_context`
- Step 16: **w3m** (+1, cum 4/172): `SSL_CTX_use_certificate_file`
- Step 17: **git (direct ELF: git-imap-send)** (+2, cum 6/174): `SSL_set_rfd`, `SSL_set_wfd`
- Step 18: **irssi** (+2, cum 8/176): `SSL_CTX_set_default_passwd_cb`, `SSL_CTX_set_default_passwd_cb_userdata`
- Step 19: **libpq5** (+1, cum 9/177): `SSL_CTX_set_keylog_callback`
- Step 20: **librabbitmq** (+1, cum 10/178): `SSL_CTX_use_RSAPrivateKey`
- Step 21: **libevent-openssl** (+2, cum 12/180): `SSL_clear`, `SSL_renegotiate`
- Step 22: **mariadb client library** (+2, cum 14/182): `SSL_CTX_set_ciphersuites`, `SSL_get_ex_data_X509_STORE_CTX_idx`
- Step 24: **libmosquitto** (+1, cum 15/183): `SSL_CTX_set_psk_client_callback`
- Step 25: **other:mariadb-lts-libs** (+1, cum 16/184): `SSL_get_fd`
- Step 26: **mariadb server** (+1, cum 17/185): `SSL_get_default_timeout`
- Step 27: **other:mutt** (+1, cum 18/186): `SSL_CTX_set1_param`
- Step 28: **other:xmrig** (+1, cum 19/187): `SSL_CTX_set0_tmp_dh_pkey`
- Step 31: **memcached** (+2, cum 21/189): `SSL_CTX_set_client_CA_list`, `SSL_load_client_CA_file`
- Step 32: **other:postgresql-old-upgrade** (+1, cum 22/190): `SSL_state_string_long`
- Step 34: **other:arch-repro-status** (+2, cum 24/192): `SSL_read_ex`, `SSL_write_ex`
- Step 67: **other:galera** (+1, cum 25/193): `SSL_CTX_get_default_passwd_cb_userdata`
- Step 68: **other:monero** (+1, cum 26/194): `SSL_get_verify_callback`
- Step 70: **other:libngtcp2** (+2, cum 28/196): `SSL_set_quic_tls_cbs`, `SSL_set_quic_tls_transport_params`
- Step 71: **php openssl extension** (+2, cum 30/198): `SSL_copy_session_id`, `SSL_peek`
- Step 72: **other:virtualbox** (+2, cum 32/200): `SSL_set_read_ahead`, `SSL_set_session`
- Step 73: **other:links** (+2, cum 34/202): `SSL_SESSION_is_resumable`, `SSL_use_certificate_file`
- Step 75: **other:freerdp** (+2, cum 36/204): `BIO_new_ssl_connect`, `SSL_get_info_callback`
- Step 76: **other:xrootd** (+2, cum 38/206): `SSL_CTX_flush_sessions_ex`, `SSL_CTX_set1_cert_store`
- Step 77: **tor** (+2, cum 40/208): `SSL_export_keying_material`, `SSL_set_ciphersuites`
- Step 78: **mosquitto** (+3, cum 43/211): `SSL_CTX_set_psk_server_callback`, `SSL_CTX_use_psk_identity_hint`, `SSL_add_dir_cert_subjects_to_stack`
- Step 79: **bind9 libs** (+4, cum 47/215): `SSL_CTX_get0_param`, `SSL_CTX_set_next_proto_select_cb`, `SSL_CTX_set_next_protos_advertised_cb`, `SSL_get0_next_proto_negotiated`
- Step 80: **other:mysql-workbench** (+3, cum 50/218): `PEM_read_bio_SSL_SESSION`, `PEM_write_bio_SSL_SESSION`, `SSL_CTX_get_security_level`
- Step 81: **libtorrent-rasterbar (qbittorrent)** (+4, cum 54/222): `DTLS_method`, `SSL_CTX_get_default_passwd_cb`, `SSL_CTX_set_quiet_shutdown`, `SSL_set_tlsext_use_srtp`
- Step 82: **libldap/openldap** (+5, cum 59/227): `SSL_CTX_get_client_CA_list`, `SSL_add_file_cert_subjects_to_stack`, `SSL_get_ciphers`, `SSL_get_finished`, `SSL_get_peer_finished`
- Step 83: **dovecot** (+4, cum 63/231): `SSL_COMP_get_name`, `SSL_client_hello_get0_ciphers`, `SSL_client_hello_get0_ext`, `SSL_client_hello_get1_extensions_present`
- Step 84: **neon** (+5, cum 68/236): `SSL_CTX_set_client_cert_cb`, `SSL_CTX_set_post_handshake_auth`, `SSL_SESSION_dup`, `SSL_get_client_CA_list`, `SSL_peek_ex`
- Step 85: **openvpn** (+6, cum 74/242): `SSL_CTX_add_client_CA`, `SSL_CTX_new_ex`, `SSL_CTX_set_cert_verify_callback`, `SSL_CTX_use_cert_and_key`, `SSL_get0_group_name`, `SSL_get1_supported_ciphers`
- Step 86: **other:libcurl-compat** (+4, cum 78/246): `SSL_CTX_set_default_read_buffer_len`, `SSL_SESSION_get_max_early_data`, `SSL_set_quic_tls_early_data_enabled`, `SSL_write_early_data`
- Step 87: **squid-openssl** (+5, cum 83/251): `SSL_SESSION_get_master_key`, `SSL_dup_CA_list`, `SSL_get_client_random`, `SSL_get_security_level`, `SSL_state_string`
- Step 88: **unbound** (+5, cum 88/256): `SSL_COMP_get_compression_methods`, `SSL_CTX_set_tlsext_ticket_key_evp_cb`, `SSL_get0_peername`, `SSL_set1_dnsname`, `SSL_set1_ipaddr`
- Step 89: **other:socat** (+5, cum 93/261): `DTLS_client_method`, `DTLS_server_method`, `SSL_CTX_set_tlsext_max_fragment_length`, `SSL_SESSION_get_max_fragment_length`, `SSL_get_current_expansion`
- Step 90: **Qt6 network TLS plugin (qt6-base)** (+7, cum 100/268): `DTLSv1_listen`, `SSL_CTX_set_cookie_generate_cb`, `SSL_CTX_set_cookie_verify_cb`, `SSL_SESSION_get_ticket_lifetime_hint`, `SSL_set_psk_client_callback`, `SSL_set_psk_server_callback`, `SSL_set_psk_use_session_callback`
- Step 91: **exim4** (+6, cum 106/274): `SSL_CTX_get_info_callback`, `SSL_SESSION_has_ticket`, `SSL_SESSION_print_keylog`, `SSL_get_shared_ciphers`, `SSL_read_early_data`, `SSL_trace`
- Step 92: **apache2 mod_ssl** (+8, cum 114/282): `SSL_CTX_set_srp_cb_arg`, `SSL_CTX_set_srp_username_callback`, `SSL_SESSION_get_compress_id`, `SSL_SESSION_get_time_ex`, `SSL_get_srp_userinfo`, `SSL_get_srp_username`, `SSL_set_srp_server_param`, `SSL_verify_client_post_handshake`
- Step 93: **haproxy** (+8, cum 122/290): `SSL_CTX_add_custom_ext`, `SSL_CTX_has_client_custom_ext`, `SSL_SESSION_set_time_ex`, `SSL_get_all_async_fds`, `SSL_get_changed_async_fds`, `SSL_get_server_random`, `SSL_set_client_CA_list`, `SSL_waiting_for_async`
- Step 94: **lighttpd mod_openssl** (+7, cum 129/297): `OSSL_ECHSTORE_free`, `OSSL_ECHSTORE_new`, `OSSL_ECHSTORE_read_pem`, `SSL_CTX_set1_echstore`, `SSL_ech_get1_status`, `SSL_sendfile`, `SSL_use_cert_and_key`
- Step 95: **nginx** (+4, cum 133/301): `OSSL_ECHSTORE_num_keys`, `SSL_CTX_compress_certs`, `SSL_CTX_remove_session`, `SSL_SESSION_get0_hostname`
- Step 96: **ruby openssl extension** (+7, cum 140/308): `SSL_CTX_add_session`, `SSL_CTX_flush_sessions`, `SSL_CTX_get_ciphers`, `SSL_CTX_set_tmp_dh_callback`, `SSL_SESSION_get_protocol_version`, `SSL_SESSION_new`, `SSL_SESSION_print`
- Step 97: **python3 _ssl module** (+8, cum 148/316): `SSL_CIPHER_get_cipher_nid`, `SSL_CIPHER_get_digest_nid`, `SSL_CIPHER_is_aead`, `SSL_get_client_ciphers`, `SSL_set_post_handshake_auth`, `TLSv1_1_method`, `TLSv1_2_method`, `TLSv1_method`
- Step 98: **freeradius** (+8, cum 156/324): `SSL_CTX_set_psk_find_session_callback`, `SSL_SESSION_set1_master_key`, `SSL_SESSION_set_cipher`, `SSL_SESSION_set_ex_data`, `SSL_SESSION_set_protocol_version`, `SSL_get_pending_cipher`, `SSL_get_psk_identity`, `SSL_use_certificate_chain_file`
- Step 99: **nodejs shared build** (+12, cum 168/336): `SSL_CTX_get1_compressed_cert`, `SSL_CTX_get_keylog_callback`, `SSL_CTX_set1_cert_comp_preference`, `SSL_CTX_set_client_cert_engine`, `SSL_SESSION_get0_ticket`, `SSL_certs_clear`, `SSL_client_hello_get0_session_id`, `SSL_get_shared_sigalgs`, `SSL_set1_cert_comp_preference`, `SSL_set1_compressed_cert`, `SSL_set_cert_cb`, `SSL_use_psk_identity_hint`
- Step 100: **stunnel4** (+12, cum 180/348): `SSL_COMP_add_compression_method`, `SSL_COMP_get0_name`, `SSL_COMP_get_id`, `SSL_COMP_set0_compression_methods`, `SSL_CTX_load_verify_store`, `SSL_CTX_set_session_ticket_cb`, `SSL_SESSION_get0_id_context`, `SSL_SESSION_get0_ticket_appdata`, `SSL_SESSION_get_ex_data`, `SSL_SESSION_set1_ticket_appdata`, `SSL_add_store_cert_subjects_to_stack`, `SSL_is_dtls`
- Step 101: **other:zerotier-one** (+17, cum 197/365): `OPENSSL_cipher_name`, `SSL_CIPHER_get_handshake_digest`, `SSL_CTX_set_tlsext_use_srtp`, `SSL_add_client_CA`, `SSL_bytes_to_cipher_list`, `SSL_client_hello_get0_compression_methods`, `SSL_client_hello_get0_legacy_version`, `SSL_client_hello_get0_random`, `SSL_client_hello_isv2`, `SSL_export_keying_material_early`, `SSL_get_max_early_data`, `SSL_get_psk_identity_hint`, `SSL_get_selected_srtp_profile`, `SSL_get_srtp_profiles`, `SSL_get_value_uint`, `SSL_set_ssl_method`, `SSL_set_value_uint`
- Step 103: **postfix** (+17, cum 214/382): `SSL_CTX_dane_enable`, `SSL_CTX_dane_mtype_set`, `SSL_CTX_set1_client_cert_type`, `SSL_CTX_set1_server_cert_type`, `SSL_add1_dnsname`, `SSL_add1_host`, `SSL_dane_enable`, `SSL_dane_set_flags`, `SSL_dane_tlsa_add`, `SSL_get0_dane_authority`, `SSL_get0_dane_tlsa`, `SSL_get0_peer_rpk`, `SSL_get_negotiated_client_cert_type`, `SSL_get_negotiated_server_cert_type`, `SSL_set1_client_cert_type`, `SSL_set1_server_cert_type`, `SSL_set_hostflags`
- Step 104: **libcurl4 (OpenSSL build)** (+21, cum 235/403): `OSSL_QUIC_client_method`, `SSL_CTX_set_srp_password`, `SSL_CTX_set_srp_username`, `SSL_accept_stream`, `SSL_get_event_timeout`, `SSL_get_stream_id`, `SSL_get_stream_read_error_code`, `SSL_get_stream_read_state`, `SSL_get_stream_type`, `SSL_handle_events`, `SSL_net_read_desired`, `SSL_net_write_desired`, `SSL_new_stream`, `SSL_poll`, `SSL_set1_initial_peer_addr`, `SSL_set_blocking_mode`, `SSL_set_incoming_stream_policy`, `SSL_shutdown_ex`, `SSL_stream_conclude`, `SSL_stream_reset`, `SSL_write_ex2`
- Step 105: **perl Net::SSLeay** (+44, cum 279/447): `BIO_new_buffer_ssl_connect`, `BIO_new_ssl`, `BIO_ssl_copy_session_id`, `BIO_ssl_shutdown`, `SSL_CTX_get_quiet_shutdown`, `SSL_CTX_sessions`, `SSL_CTX_set_psk_use_session_callback`, `SSL_CTX_set_purpose`, `SSL_CTX_set_ssl_version`, `SSL_CTX_set_trust`, `SSL_CTX_use_RSAPrivateKey_file`, `SSL_SESSION_get0_cipher`, `SSL_SESSION_print_fp`, `SSL_callback_ctrl`, `SSL_client_hello_get_extension_order`, `SSL_client_version`, `SSL_dup`, `SSL_get_quiet_shutdown`, `SSL_get_read_ahead`, `SSL_get_sigalgs`, `SSL_get_ssl_method`, `SSL_rstate_string`, `SSL_rstate_string_long`, `SSL_set1_param`, `SSL_set_default_passwd_cb`, `SSL_set_default_passwd_cb_userdata`, `SSL_set_psk_find_session_callback`, `SSL_set_purpose`, `SSL_set_session_secret_cb`, `SSL_set_session_ticket_ext`, `SSL_set_session_ticket_ext_cb`, `SSL_set_tmp_dh_callback`, `SSL_set_trust`, `SSL_use_PrivateKey_ASN1`, `SSL_use_RSAPrivateKey`, `SSL_use_RSAPrivateKey_ASN1`, `SSL_use_RSAPrivateKey_file`, `SSL_use_certificate_ASN1`, `TLSv1_1_client_method`, `TLSv1_1_server_method`, `TLSv1_2_client_method`, `TLSv1_2_server_method`, `TLSv1_client_method`, `TLSv1_server_method`
- Step 106: **other:openssl** (+53, cum 332/500): `OSSL_ECHSTORE_downselect`, `OSSL_ECHSTORE_get1_info`, `OSSL_ECHSTORE_new_config`, `OSSL_ECHSTORE_num_entries`, `OSSL_ECHSTORE_read_echconfiglist`, `OSSL_ECHSTORE_write_pem`, `SSL_CTX_add_client_custom_ext`, `SSL_CTX_config`, `SSL_CTX_ech_set1_outer_alpn_protos`, `SSL_CTX_ech_set_callback`, `SSL_CTX_enable_ct`, `SSL_CTX_get0_ctlog_store`, `SSL_CTX_get1_echstore`, `SSL_CTX_get_security_callback`, `SSL_CTX_set0_CA_list`, `SSL_CTX_set0_security_ex_data`, `SSL_CTX_set_ctlog_list_file`, `SSL_CTX_set_default_ctlog_list_file`, `SSL_CTX_set_default_verify_store`, `SSL_CTX_set_generate_session_id`, `SSL_CTX_set_not_resumable_session_callback`, `SSL_CTX_set_recv_max_early_data`, `SSL_CTX_set_security_callback`, `SSL_CTX_set_srp_client_pwd_callback`, `SSL_CTX_set_srp_strength`, `SSL_CTX_set_srp_verify_param_callback`, `SSL_CTX_set_stateless_cookie_generate_cb`, `SSL_CTX_set_stateless_cookie_verify_cb`, `SSL_CTX_use_serverinfo_file`, `SSL_SESSION_get0_peer`, `SSL_add_expected_rpk`, `SSL_check_chain`, `SSL_ct_is_enabled`, `SSL_ech_get1_retry_config`, `SSL_ech_set1_grease_suite`, `SSL_ech_set1_outer_server_name`, `SSL_ech_set_grease_type`, `SSL_get0_peer_CA_list`, `SSL_get0_peer_scts`, `SSL_get0_shared_sigalg`, `SSL_get0_sigalg`, `SSL_get1_builtin_sigalgs`, `SSL_get1_echstore`, `SSL_get_key_update_type`, `SSL_get_srp_N`, `SSL_get_srp_g`, `SSL_has_matching_session_id`, `SSL_is_quic`, `SSL_key_update`, `SSL_set1_ech_config_list`, `SSL_set1_echstore`, `SSL_stateless`, `d2i_SSL_SESSION_ex`

## Appendix B — Artifacts

- `/tmp/blazessl-research/reports/consumer-usage-4.json` — full data: per consumer symbol lists, union/unused, feature maps, both build datasets, four greedy orders, skipped notes.
- `/tmp/blazessl-research/reports/pkgs4/` — Arch DBs/packages/extractions, Ubuntu DBs/packages; `/tmp/blazessl-research/reports/pkgs4/all-imports.json`, `ubuntu/imports.json`.
- `/tmp/blazessl-research/reports/elfimports/` — Go scanner (`-json`, `-lib`, `-needed`, `-versions`, `-allow` CI gate).
