# Compatibility

This chapter lists the differences between BlazeSSL and OpenSSL. It also lists the features that do not work. OpenSSL is the reference for each difference.

## Protocols

BlazeSSL does not support these features. A program that asks for one of them gets an error. The first three are refused by design. The [plan](https://kreatoo.github.io/BlazeSSL/ssl/manual/plan/index.html#filling-the-gaps-in-rustls) says which of the others are planned:

- TLS 1.0 and TLS 1.1.
- Renegotiation.
- Custom extensions, except the one for [Certificate Transparency](#certificate-transparency) on a server.
- DTLS.
- SRP.
- Server-side Encrypted Client Hello. This is on the rustls roadmap.
- The QUIC connection API of OpenSSL. See the [QUIC](#quic) section.

Other differences in the handshake and in the records:

- `SSL_get_client_random` and `SSL_get_server_random` may return zeros inside a callback. On a client, this can happen in a verify callback, while the client reads the ServerHello. On a server, this can happen in a callback that runs before the connection exists. OpenSSL may return the random in these cases.
- A client's callback for its certificate cannot ask to be called again later. The handshake fails.
- When one write sends both, a `KeyUpdate` that answers the peer and a `KeyUpdate` that the application asks for become two messages. OpenSSL sends one message.
- A repeated `SSL_write` may use another buffer, even without `SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER`.

## Fragments and Finished messages

- `SSL_get_finished` and `SSL_get_peer_finished` give 0 for a QUIC connection. BlazeSSL keeps these values only for TLS connections.
- `SSL_get_finished` and `SSL_get_peer_finished` give 0 for a `NULL` `SSL`, without a crash. OpenSSL 3.0 crashes here.
- For a `NULL` buffer with a length above 0, nothing is copied, and the length is returned. OpenSSL crashes here.
- `SSL_CTX_set_tlsext_max_fragment_length` gives 0 for a `NULL` context, without an error. OpenSSL crashes here.
- `SSL_SESSION_get_max_fragment_length` gives 0 for a `NULL` session. OpenSSL crashes here.
- `SSL_set_tlsext_max_fragment_length` gives 0 for a `NULL` `SSL`. OpenSSL 3.0 crashes here. OpenSSL 3.5 and 4.0 give 0.
- `SSL_set_tlsext_max_fragment_length` with a length other than 0 gives 0 for a QUIC connection, as OpenSSL does.
- When a client resumes a session and offers another fragment length, the server keeps the length of the session. OpenSSL does the same from 3.0.15, 3.1.7, 3.2.3 and 3.3.2 on. Older releases refuse the connection.
- An OpenSSL 3.0 client can fail with an internal error on a large write. This happens when its session was not resumed, and the new session has no fragment length. BlazeSSL sends the data.
- After a failed handshake, BlazeSSL does not show the resumed session in `SSL_session_reused` or `SSL_get_session`, although OpenSSL does.

## Ciphers

BlazeSSL's default lists of suites are shorter than OpenSSL's lists. BlazeSSL refuses these suites by design:

- CBC suites, except the eight ECDHE CBC suites below.
- Static RSA suites. In TLS 1.2, with an RSA certificate and no shared group, OpenSSL falls back to RSA key exchange and connects. BlazeSSL refuses.

The programs that need the refused suites fail in their TLS tests. See the [programs](https://kreatoo.github.io/BlazeSSL/ssl/manual/programs/index.html) chapter.

### ECDHE CBC suites

BlazeSSL has eight TLS 1.2 ECDHE CBC suites. They are off by default.

- `ECDHE-ECDSA-AES128-SHA` (`TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA`)
- `ECDHE-ECDSA-AES256-SHA` (`TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA`)
- `ECDHE-RSA-AES128-SHA` (`TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA`)
- `ECDHE-RSA-AES256-SHA` (`TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA`)
- `ECDHE-ECDSA-AES128-SHA256` (`TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256`)
- `ECDHE-ECDSA-AES256-SHA384` (`TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384`)
- `ECDHE-RSA-AES128-SHA256` (`TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256`)
- `ECDHE-RSA-AES256-SHA384` (`TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384`)

These rules apply to them:

- A cipher string selects a suite only when it names the suite, by its OpenSSL name or its standard name. The name may be in a list, as in `ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA384`.
- No alias adds them. `ALL`, `DEFAULT`, `HIGH`, `CBC`, `AES`, `SHA1`, `SHA256`, `ECDHE` and `ECDH` leave them out.
- Aliases and rules can still remove or order them. `!SHA1` and `-AES` remove them, and `@STRENGTH` sorts them.
- OpenSSL's aliases do add them. This is a difference. An application that wants them must name them.
- The suites are weaker than the AEAD suites. Enable them only when a peer needs them.
- Encrypt-then-MAC (RFC 7366) is not negotiated. OpenSSL can negotiate it. This is a difference.
- When a record cannot be decrypted, OpenSSL queues an error of libcrypto before its own. BlazeSSL queues only the error of libssl.
- A build with the crypto engine ring does not have these suites. A name for one of them gives no cipher match.

The differences in cipher strings are these:

- A cipher string that matches only suites that BlazeSSL lacks, or that are off by default, fails with "no cipher match". Examples are `MEDIUM`, `SHA` and `CBC`.
- BlazeSSL refuses Suite B strings.
- With an empty list for TLS 1.3, connections use TLS 1.2 if both sides allow it. OpenSSL fails in this case.
- At security levels 4 and 5, BlazeSSL lacks X448, which OpenSSL has, so a handshake can use another group. With TLS 1.2 at these levels, a refused handshake can have another error reason than in OpenSSL.
- `SSL_OP_PRIORITIZE_CHACHA` has no effect.
- Cipher strings accept standard names, such as `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`. OpenSSL 3.2 and later accept them. OpenSSL 3.0 does not.
- BlazeSSL accepts parameters for finite-field Diffie-Hellman, but they have no effect. BlazeSSL has no such cipher suites.

## Certificates

- A TLS 1.3 client never sends the names that `SSL_set0_CA_list` sets. With `SSL_CERT_FLAG_TLS_STRICT`, a client does not check its certificate against the names from the server.
- Certificates on curves other than P-256, P-384 and P-521 are not used.
- BlazeSSL refuses an empty `EVP_PKEY` as a private key. OpenSSL accepts it, and only `SSL_CTX_check_private_key` fails.
- BlazeSSL refuses Suite B mode.
- BlazeSSL refuses `SSL_CTX_build_cert_chain`.
- BlazeSSL refuses `SSL_check_chain`.
- `SSL_dup` copies the certificate settings of the new `SSL`. It does not share them with the original. A later change to one `SSL` does not reach the other one.

## Certificate compression

Certificate compression (RFC 8879) works in TLS 1.3 only, as in OpenSSL. The rules are in `src/cert_comp.rs`.

- BlazeSSL decompresses brotli, zlib and zstd, and it compresses with zlib only. Brotli has no encoder here. Debian 13 and Ubuntu 26.10 build OpenSSL without brotli. Arch builds it with brotli.
- `SSL_CTX_compress_certs`, `SSL_compress_certs` and `SSL_get1_compressed_cert` refuse brotli and zstd with the error "unsupported", and return 0. Asking for every algorithm (0) skips them. `SSL_CTX_set1_compressed_cert` and `SSL_set1_compressed_cert` accept ready-made brotli and zstd data, and a server sends it when the client offers the algorithm. OpenSSL compresses with zstd and brotli when it was built with them.
- The algorithms come from the crates `brotli-decompressor`, `zlib-rs` and `ruzstd`. All three are Rust code.
- A brotli stream may declare a window of up to 2^22 bytes, which is brotli's default. A larger window (2^23 or 2^24) is refused before the decoder allocates it. This is the one case where a valid stream of another encoder is refused.
- A zstd message may be followed by skippable frames, which are skipped. Any other data after the frame is refused. OpenSSL's one-shot decoder does the same.
- A zstd window is at most twice the message length plus 1 KiB. A message is at most 64 KiB, so the decoder's window is at most about 129 KiB.
- A server does not compress by itself. As in OpenSSL, it sends a compressed chain only after the application made one, with `SSL_compress_certs`, `SSL_CTX_compress_certs` or `SSL_CTX_set1_compressed_cert`.
- The compressed bytes differ from OpenSSL's, because the zlib compressors differ. The uncompressed length is the same.
- A certificate or chain that changes drops the compressed messages of its key. OpenSSL keeps them, because `ssl/ssl_rsa.c` (lines 304 and 1074) replaces a certificate without clearing `comp_cert`. OpenSSL then sends the old compressed chain with the new key.
- A chain that the application compressed with `SSL_compress_certs` is sent only with the chain that it was made from. If the chain is built from the certificate store, or the client asked for an OCSP response, the server sends the plain chain. OpenSSL sends its own copy, which was made before the handshake, without an OCSP response (`tls_construct_server_compressed_certificate` in `ssl/statem/statem_srvr.c`).
- Data that the application gave to `SSL_CTX_set1_compressed_cert` is sent as it is, and also when the server staples an OCSP response. OpenSSL does the same: `do_compressed_cert` in `ssl/statem/statem_srvr.c` looks at neither the stapling nor the data.
- Data that is empty is refused, as OpenSSL refuses it: `CRYPTO_malloc` gives NULL for 0 bytes (`crypto/mem.c`).
- A message whose uncompressed or compressed length does not fit 24 bits is never sent. As in OpenSSL, the server fails the handshake with `internal_error` (`tls_construct_server_compressed_certificate`).
- Making a compressed chain does not ask the security callback about the chain. OpenSSL does (`ssl_add_cert_chain` in `ssl/statem/statem_lib.c`).
- A chain that the security callback refuses at the handshake is not sent: the handshake fails. OpenSSL sends its prepared copy without asking again (`tls_construct_server_compressed_certificate`).
- With an empty preference list, OpenSSL accepts any algorithm that it has (`tls_comp_in_pref` in `ssl/statem/extensions.c`). BlazeSSL refuses every compressed certificate then.
- A compressed message is subject to the same limits as a plain one. rustls's limit of 64 KiB applies first, so a larger message is refused even when `SSL_CTX_set_max_cert_list` allows it. The refusal gives `EXCESSIVE_MESSAGE_SIZE`, as OpenSSL does over `max_cert_list`. The uncompressed length must match exactly, and nothing is allocated for a larger one.
- `SSL_trace` expands a compressed certificate only up to the connection's `max_cert_list`. A larger one prints nothing more, as a failed expansion does in OpenSSL. For zlib it prints nothing more either: OpenSSL expands zlib with its stateful method, which fails at the end of the stream (`zlib_stateful_expand_block` in `crypto/comp/c_zlib.c`, and `ssl_print_compressed_certificates` in `ssl/t1_trce.c`).
- The default preferences depend on the libcrypto at run time. From 3.2 on they are brotli, zlib and zstd. OpenSSL 3.0 and 3.1 have no certificate compression, so BlazeSSL has none by default there either.
- A ready-made message is kept with its key. A later change of the certificate or key drops it.
- A client checks the server's certificate when it reads the CertificateVerify message. OpenSSL checks it when it reads the Certificate message. So the message callback gets one message more when the check fails.
- The client hello callback is not called for the second ClientHello after a HelloRetryRequest. OpenSSL calls it again (`tls_early_post_process_client_hello` in `ssl/statem/statem_srvr.c`, line 1737).
- An SSL that was made before `SSL_CTX_set_client_hello_cb` has no callback. OpenSSL reads the callback from the context when a ClientHello arrives (`ssl/statem/statem_srvr.c`, line 1737).

## Sessions

Saved sessions and session tickets are not interchangeable with OpenSSL.

- A client's session works only inside the process that made it. rustls 0.23 cannot write a session to bytes.
- `i2d_SSL_SESSION` writes a name for a copy that BlazeSSL keeps in memory. `d2i_SSL_SESSION` accepts that name, in the same process. It accepts the name until the session expires, or until 20480 later sessions are encoded.
- `PEM_write_bio_SSL_SESSION` writes the same name.
- A server's encoded session is a DER SEQUENCE, as OpenSSL's is, but its body has BlazeSSL's own format, not OpenSSL's format.
- `SSL_SESSION_get_master_key` and `SSL_SESSION_print` know the master key in two cases only. The first case is a server's TLS 1.2 session, unless it was resumed from a ticket that stays valid. The second case is a session that the application gave a key to with `SSL_SESSION_set1_master_key`. For other sessions, the length is 0, and the printed key is empty.
- A client offers a session only for the host names, the address, the email and the host flags that its certificate was checked for.
- A ticket that arrives after `SSL_set_session` belongs to the connection that received it.
- After a TLS 1.3 session is resumed with the client cache on, a second use of the same session object makes a full handshake. OpenSSL does the same. With the cache off, the same object is offered again, as in OpenSSL.
- The session that the new session callback gets for a TLS 1.3 ticket has the ticket's ID, data and application data. Its creation time and lifetime are those of the connection, not of the ticket.
- A server does not resume a TLS 1.2 or TLS 1.3 session for another server name, or a TLS 1.2 session for another cipher suite. OpenSSL resumes these. Its client then fails in the TLS 1.2 cipher case.
- After a TLS 1.3 resumption that is refused for another cipher suite, the connection sends no new ticket, as OpenSSL 3.0 does. OpenSSL 3.5 and 4.0 send them.
- A server does not resume a session without a client certificate when one is now required. OpenSSL does resume it, within one session id context.
- A TLS 1.2 ticket keeps its first lifetime, as in OpenSSL. This happens with the built-in keys and with a key callback.
- A resumed TLS 1.3 connection sends one new ticket, as in OpenSSL. It sends none if the ticket is not replaced, for example when a key callback answers 1. A full handshake sends as many tickets as `SSL_CTX_set_num_tickets` says.
- A server that verifies clients, but has no session id context, sends no tickets. This is as in OpenSSL 4.1. Older OpenSSL releases send tickets, and refuse them later.
- The server's session cache holds as many sessions as its size says. OpenSSL holds one fewer.
- BlazeSSL refuses `SSL_CTX_sessions`, `SSL_new_session_ticket`, `SSL_set_session_secret_cb`, `SSL_set_session_ticket_ext` and `SSL_set_session_ticket_ext_cb`. Each of them fails with "not supported". `SSL_CTX_sessions` would need an OpenSSL hash table that stays in step with the cache. `SSL_new_session_ticket` needs the TLS 1.3 resumption secret after the handshake, which rustls 0.23 does not keep. The two session secret and ticket extension functions are for EAP-FAST, and need rustls to take a master secret from the application.
- A TLS 1.2 server asks the application for a session ID with `SSL_CTX_set_generate_session_id`, as OpenSSL does. It does not ask when the session has a ticket. A TLS 1.3 server never asks, but OpenSSL asks for each TLS 1.3 ticket.
- The session ID callback runs after the not-resumable callback. OpenSSL makes the session ID before the certificate callback, and asks the not-resumable question after it. The order of the callbacks differs.
- With the session cache off, the session ID callback is still called, but ServerHello has an empty session ID, as in OpenSSL.
- The session that the ticket decrypt callback gets has no session ID. OpenSSL gives it the session ID of the ClientHello.
- The session that the ticket generate callback gets has no session ID. `SSL_get_session` gives that session while the callback runs.
- `SSL_TICKET_RETURN_IGNORE` on a TLS 1.2 ticket does not look in the session cache. OpenSSL does look there.
- A TLS 1.3 ticket that is empty is not shown to the decrypt callback. OpenSSL shows it.
- The application data and the session ID of a ticket are part of the encrypted ticket. A ticket that an older BlazeSSL made has neither, so it is refused, and the client makes a full handshake.
- A TLS 1.3 connection that resumes a session and sends a new ticket shows the session ID of the session it resumed. OpenSSL shows the ID of the new ticket.
- `i2d_SSL_SESSION` keeps the application data, as OpenSSL does.
- Without early data, neither OpenSSL nor BlazeSSL keeps TLS 1.3 tickets in the server's cache. `SSL_CTX_sess_number` is 0 after a handshake in both. With early data and anti-replay, both keep them.
- A session that the application refuses to resume is not stored, and no ticket is sent for it. `SSL_get_session` gives a session that is not resumable, as in OpenSSL.

## Early data

- A client sends early data with each offer of a TLS 1.3 ticket, as OpenSSL does. With the client cache on, a session that was resumed is not offered again, so it sends no early data again, as in OpenSSL.
- Offering a ticket again makes the connections linkable, as RFC 8446 C.4 warns, and lets early data be replayed if the server does not check for replay. The application must accept this, as with OpenSSL.
- A client cannot send early data with a session from `SSL_set_psk_use_session_callback`.
- There is no early data with QUIC.
- When `SSL_write_early_data` must be repeated, BlazeSSL goes on where it stopped. OpenSSL counts the data again for each attempt, and can fail with "too much early data".
- A server that asks for a client certificate can call `SSL_write_early_data`. BlazeSSL sends this data only after it has checked the certificate, and accepts at most 64 KiB. OpenSSL sends it at once.
- `SSL_export_keying_material_early` is refused.
- Some early releases of OpenSSL 3.0, such as 3.0.13, can accept the same early data twice. This happens when an external session cache gives out a session again after its removal. BlazeSSL refuses it, as later releases do.
- OpenSSL 3.0 does not offer a ticket when the session time is in the future. BlazeSSL counts the age as zero, as later releases do.

## Pre-shared keys

- A TLS 1.2 connection with a pre-shared key has no certificate. It does not resume. It makes no session that can be resumed. The server sends no session ID and no ticket, and the client keeps none. OpenSSL makes a session object for such a connection.
- BlazeSSL supports four TLS 1.2 PSK suites: `TLS_PSK_WITH_AES_128_GCM_SHA256`, `TLS_PSK_WITH_AES_256_GCM_SHA384`, `TLS_PSK_WITH_CHACHA20_POLY1305_SHA256`, and `TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256`. The other TLS 1.2 PSK suites are not supported.
- A client cannot send early data with a session from `SSL_set_psk_use_session_callback`. `SSL_write_early_data` fails, where OpenSSL sends the data.
- With an external pre-shared key, `SSL_get_session` returns the session of the handshake. It does not return the session that held the key. OpenSSL returns the session that held the key.
- For TLS 1.3, `SSL_get_psk_identity` and `SSL_get_psk_identity_hint` return `NULL`. OpenSSL does the same.
- A ticket that the client offers with a pre-shared key is not counted as used.
- A TLS 1.3 server asks for a pre-shared key after the server name callback and the certificate callback. OpenSSL asks before them.
- A client does not offer an external pre-shared key whose hash fits none of its cipher suites. OpenSSL offers it, but no server can choose it.
- BlazeSSL refuses a session without a master key as an external pre-shared key. OpenSSL uses an empty key in this case.

## Post-handshake client authentication

A server asks for a client certificate after the handshake when `SSL_verify_client_post_handshake` is called, and the client sent the extension. The request is sent by the next `SSL_do_handshake`, `SSL_read` or `SSL_write`, and the answer is read by `SSL_read`. `SSL_VERIFY_POST_HANDSHAKE` keeps the request out of the handshake. These are the differences that remain:

- While a client reads the request, its message callback sees `SSL_in_init` as 0. OpenSSL sees 1. The client certificate callback sees 1, as OpenSSL does.
- The info callback gets no state events (`SSL_CB_LOOP` and `SSL_CB_EXIT`) while the request is answered.

## QUIC

These differences apply to `SSL_set_quic_tls_cbs`:

- A server may set its transport parameters until the `EncryptedExtensions` message, as OpenSSL allows. BlazeSSL gives them out when it makes the `ServerHello`. If the application takes none of the `ServerHello` at that moment, the parameters that it has set by then are used. OpenSSL waits.
- Early data is refused on QUIC connections, including with `SSL_set_quic_tls_early_data_enabled`. OpenSSL allows it there.
- The peer must send transport parameters. If either side has ALPN, both sides must agree on a protocol. OpenSSL leaves both checks to the QUIC implementation.
- The application must enable `TLS_AES_128_GCM_SHA256`, even when it uses another suite.
- After a retry for another key exchange group, the callbacks for the client hello are not called again.
- `SSL_get_client_random` and `SSL_get_server_random` return 0.
- BlazeSSL refuses `SSL_key_update`.

## Threads

One thread can read from an `SSL` while another writes to it. These are the limits:

- A read from an application's own `BIO` gives the connection back while it waits for the peer. This happens for an established connection. A write in another thread goes on meanwhile. A read from a socket works the same way.
- If such a `BIO` once gave a retry, it is expected not to wait. Then a read gives the connection back only after a second thread has used the connection.
- A callback of that read cannot use the `SSL`. The call fails with an error, as before.
- While one thread reads, a read in another thread waits. OpenSSL does not allow two readers either.
- A read during the handshake holds the connection. So does the read that `SSL_shutdown` makes while it waits for the peer's `close_notify`. A write in another thread waits until that read returns. If the peer waits for the write, the program hangs.
- A write that blocks in the application's own `BIO` holds the connection. A read in another thread waits until the write returns. If both sides block in writes at once, the program can hang. Sockets do not have this limit.
- The information callback and the callbacks of the handshake run while the connection is held. A call from another thread waits until they return.

## Settings

- A list of groups or signature algorithms may name groups that rustls lacks. These are X448, FFDHE, Ed448 and SHA-1. BlazeSSL leaves them out. The call fails only when the list has no group or algorithm left.
- The groups offered by default are those of OpenSSL 3.5 and later. This is also true for the library of the older 3.x releases.
- The shared signature algorithms come from the table that BlazeSSL signs with. So SHA-224, SHA-1, DSA and Ed448 never appear in them, even where OpenSSL's default list has them.
- The shared list follows the configuration and the version at the time of the call. It does not follow the values at the ClientHello.
- A client's list of peer signature algorithms is the list in the CertificateRequest. rustls passes it to the certificate resolver. Schemes that rustls drops for the version are missing from it.
- `SSL_get_extms_support` returns 0 for TLS 1.2. rustls does not report this value.
- On a server, the OCSP callback also runs when a session is resumed.
- BlazeSSL refuses to export the peer's temporary key.
- BlazeSSL accepts debug callbacks, read-ahead, split fragments and pipelines. They have no effect.
- The message callback gets the same calls as OpenSSL's, in the same order. BlazeSSL calls it at the end of a step, after the step's other callbacks. If the message callback calls the library, the order can change.
- The message callback gets no event for a HelloRequest that a server sends during a handshake.
- With a message callback, BlazeSSL sends each handshake message in its own records, as OpenSSL does. Without a callback, a server can put several messages in one record. When only the peer has a callback, its record counts can differ from OpenSSL's.
- `SSL_trace` prints the same text as OpenSSL for TLS 1.2 and TLS 1.3 messages. The text depends on the libcrypto version at run time. Before 3.5, a record header reads "Sent Record" and an extension of a compressed certificate type is printed as bytes. From 3.5 on, it reads "Sent TLS Record" and decodes those extensions. The "UNPARSABLE" spelling starts with 3.0.19, 3.3.6, 3.4.4, 3.5.5, 3.6.1 and 4.0.0. Earlier releases print "UNPARSEABLE".
- `SSL_trace` does not print DTLS messages, because BlazeSSL has no DTLS. It does not decode a raw public key in a Certificate message.
- `SSL_trace` with a zero-length inner content type prints 0 as the type. OpenSSL reads one byte past the length it is given.
- `SSL_trace` with a NULL BIO writes nothing. OpenSSL crashes.
- Before a cipher is chosen, the key exchange is "UNKNOWN". OpenSSL crashes when it prints a key exchange then.
- `SSL_trace` for a QUIC object prints the TLS form. OpenSSL uses its QUIC form.
- `SSL_trace` parses certificates with libcrypto's default library context. OpenSSL uses the context of the `SSL_CTX`.
- The trace of a live handshake differs in its details from OpenSSL's, because BlazeSSL and OpenSSL send different handshake messages.
- The record padding callback works for TLS 1.3 only. OpenSSL 3.5 and 4.0 call it for the records made with keys that were installed while it was set. A callback that is set later applies only after the next change of keys. OpenSSL before 3.5 calls it for every record while it is set. BlazeSSL does the same as the OpenSSL that it is built against.
- OpenSSL before 3.5 does not report a TLS 1.3 middlebox change_cipher_spec that it reads to the message callback. BlazeSSL does not either, for the same builds. The builds from 3.0 to 3.4 are the ones that follow this rule.
- The record padding callback replaces the block padding, as in OpenSSL. The padding that it gives is cut short so that the record stays within the largest one.
- While the padding callback runs, `SSL_get_version` and `SSL_get_current_cipher` answer from the cipher suite of the record. `SSL_get_peer_certificate` and the peer chain getters return NULL then, because the connection is busy. OpenSSL answers them.
- `SSL_set_block_padding` applies at once to the records that follow. OpenSSL 3.5 and 4.1 apply it at the next change of keys, as they do for the padding callback.
- `SSL_set_record_padding_callback` returns 0 for a QUIC object, as OpenSSL 4 does. OpenSSL 3.0 sets the callback and returns 1 for a QUIC object.
- A NULL `SSL` in `SSL_set_msg_callback`, or in `SSL_set_record_padding_callback` for OpenSSL 3.0, crashes OpenSSL. BlazeSSL does nothing then.
- Next protocol negotiation (`SSL_CTX_set_next_protos_advertised_cb` and `SSL_CTX_set_next_proto_select_cb`) is refused.
- `SSL_CTX_new_ex` accepts a property query only if the default provider of OpenSSL meets it, for example `fips!=yes`. It refuses `fips=yes` and all queries that it does not know. The providers do not supply the algorithms of BlazeSSL.
- There are no compression methods. OpenSSL lists zlib when it is built with zlib, but it does not use zlib by default. `SSL_COMP_get_compression_methods` returns a list that the application set. No connection uses the list.
- `SSL_config`, `SSL_CTX_config` and the `system_default` set of `SSL_CTX_new` take their sets from libcrypto's `ssl_conf` module, as OpenSSL does. With OpenSSL 3.0 to 3.x and 4.0 or 4.1, that is the module that libcrypto loaded. Other 4.x releases read the file that `OPENSSL_CONF` names, or the default file, once, at first use. The two differ if that file changed after that.
- `SSL_set_read_ahead` only stores its value.

## Configuration commands

`SSL_CONF_cmd` has the commands of OpenSSL's table for the release that is loaded. The names of the options and the values are those of OpenSSL 3.0 to 4.1, and the system's `openssl.cnf` has the same effect in `SSL_CTX_new`. These are the differences that remain:

- A command for a finite-field group does not work, as BlazeSSL has no such group. A cipher string with only suites that BlazeSSL lacks, or that are off by default, fails here, and OpenSSL accepts it. `SHA` is one example.
- `DHParameters` checks that the file can be read. It does not check its contents, and the parameters have no effect. A missing file gives the errors that OpenSSL queues for it.
- `ServerInfoFile` fails for a context, as `SSL_CTX_use_serverinfo_file` is not supported. A missing file gives the errors of OpenSSL. For an SSL it has no effect.
- The CA store commands (`VerifyCAPath`, `VerifyCAFile`, `VerifyCAStore`, `ChainCA*`) give an SSL a store of its own, as OpenSSL does. The SSL checks its own store before the context's.
- `VerifyMode` keeps the `Once` bit, which OpenSSL keeps too. BlazeSSL does not act on it.
- `SSL_CONF_CTX_finish` reads the key of a certificate from its file when the context has none. It keeps the file of the last `Certificate` command only. OpenSSL keeps one file for each key type.
- The option bits for renegotiation are stored and read back. They have no effect.
- `RecordPadding` from OpenSSL 3.0 to 3.4 sets the handshake padding too. The call `SSL_CTX_set_block_padding` does the same in BlazeSSL. OpenSSL sets only the record padding.
- The commands run in libcrypto's default library context. OpenSSL uses the library context of the `SSL_CTX`. Stores and CA names are loaded with no property query.
- `MinProtocol` and `MaxProtocol` take every name of OpenSSL, as the protocol list of the release. `SSLv3` is refused from OpenSSL 4.0. BlazeSSL refuses it from 4.0 too, and accepts it before, as it accepts `TLSv1` and `TLSv1.1`. A connection uses TLS 1.2 and TLS 1.3 only.
- Without a context or SSL, `Groups` and `Curves` give 0 and queue no error, as OpenSSL 3.5 and later do. OpenSSL 3.0 to 3.4 crash there. `SignatureAlgorithms` and `ClientSignatureAlgorithms` with valid lists give 0 on OpenSSL 3.5, and 2 on 3.0 and 4.0. BlazeSSL gives 2, as 3.0 and 4.0 do, so the difference stays for OpenSSL 3.5.
- With a context, an unknown group name raises `ERR_R_PASSED_INVALID_ARGUMENT` before OpenSSL 3.5, and nothing after. An unknown signature algorithm queues nothing in any release, and BlazeSSL does the same.

## Errors and status texts

- In TLS 1.3, when the two sides have no group in common, OpenSSL's server sends the alert `protocol_version` (70). BlazeSSL's server sends `handshake_failure` (40).
- The info callback gets the start and the end of a handshake, and alerts. It does not get the state events, `SSL_CB_LOOP` and `SSL_CB_EXIT`.
- When the info callback is told that a TLS 1.3 handshake is done on a server, `SSL_is_init_finished` is 1. With OpenSSL it is 0, because OpenSSL sends its tickets after that.
- `SSL_state_string` knows only the first state of a handshake, the end of a handshake, and errors.
- `SSL_rstate_string` always says "read header".
- When a connection ends without a `close_notify`, OpenSSL still sends an alert. rustls cannot do that. The application sees the same error.
- BlazeSSL refuses a handshake message over 64 KiB. This is a limit in rustls. OpenSSL accepts certificate chains of 100 KiB by default. The refusal of a certificate message gives `EXCESSIVE_MESSAGE_SIZE`, as OpenSSL does, but the alert is `decode_error` (50), where OpenSSL sends `illegal_parameter` (47).
- A record whose length is over rustls's limit is refused with `record_overflow` (22), as OpenSSL refuses a record that is too long. This is the case for every handshake message, not only for the records in the previous bullet.
- A record that is not TLS is checked as OpenSSL 3.0, 3.5 and 4.0 check it, for the records of the peer's first message and for a record after a TLS 1.3 handshake. The reason and the alert depend on the libcrypto at run time, and `refuse_header` in `src/libcrypto/bio.rs` has the table. A record after a TLS 1.2 handshake, or one in the middle of a handshake, is checked by rustls. It gives `unexpected_message`, `protocol_version` or `record_overflow` for a bad content type, version or length, and `decode_error` otherwise.
- A record longer than 16640 bytes after a TLS 1.3 handshake is refused by its header, as OpenSSL 3.5 and 4.0 refuse it. OpenSSL 3.0 reads such a record up to 16704 bytes. For a length between those two limits, BlazeSSL leaves the record to rustls, which may refuse a record that OpenSSL 3.0 reads.
- For some malformed messages, the reason code is the nearest one, not the same one as in OpenSSL.
- After something that is not TLS, such as an HTTP request, OpenSSL 3 lets the application go on with the handshake. The handshake fails later. BlazeSSL stays failed, as OpenSSL 4 does.
- Where OpenSSL 3.0 and 3.1 differ from 3.2 and later, BlazeSSL follows the later releases. There are three cases:
  - The result of `SSL_want` when nothing waits.
  - The result of `SSL_has_pending` after the peer closed the connection.
  - `SSL_shutdown` with a write that is not finished. OpenSSL 3.0 breaks the connection in this case. The later releases only refuse the call.

## Security callback

- BlazeSSL asks the security callback about ciphers, groups, signature algorithms, TLS versions, session tickets, compression and the certificates that the application loads. The arguments are the ones OpenSSL gives.
- A client asks before its first message. A server asks after it reads the client hello and before it answers. rustls chooses the suite, group and signature while the connection is borrowed, so the answers are used from the list that rustls gets. A refused item is never chosen.
- BlazeSSL asks about every item that it may use, not only about the one that the peer chose. A callback that counts its calls sees more calls than with OpenSSL.
- Each answer is kept for one handshake. BlazeSSL asks again after a certificate callback. The level, the callback or its answers can also change at another moment, for example in a message callback. Then the handshake goes on with the old answers. OpenSSL asks at each step.
- The peer's signature scheme is checked against the refused schemes. The callback is asked about every scheme that BlazeSSL has, before the handshake starts.
- A refused TLS version is removed from the versions that are offered. If no version is left, the handshake fails.
- When `SSL_CTX_set_client_cert_cb`'s callback gives a certificate that is refused, the handshake goes on without it. OpenSSL also leaves an error on the queue, so `SSL_get_error` reports a failure there. BlazeSSL does not.
- The callback is not asked about the peer's certificates. OpenSSL 3.0 to 4.1 does not ask either. The key sizes of the peer's certificates are checked by libcrypto, as before.
- The callback is asked about the certificates that the application loads, with `SSL_CTX_use_certificate`, `SSL_use_certificate`, the file and ASN.1 functions, and the `cert_and_key` functions. `SSL_CTX_add1_chain_cert`, `SSL_CTX_add0_chain_cert` and the `set_chain` functions are checked when they are called, as OpenSSL does. `SSL_CTX_add_extra_chain_cert` is not checked when it is called, as in OpenSSL. BlazeSSL checks every chain that it can send when the connection is made. The leaf gets the end-entity check, and the other certificates get the CA check. OpenSSL makes that check when it sends the Certificate message, so a refused chain fails BlazeSSL earlier, before the ServerHello. The chains are checked again after a certificate callback.
- At the default level 2, a certificate with a key of 80 bits or less is refused when it is loaded. An RSA key of 1024 bits is refused. OpenSSL does the same.
- `SSL_CTX_get_security_callback` and `SSL_get_security_callback` give the default callback when none was set. A NULL callback sets the default too. OpenSSL would call a NULL pointer.
- `SSL_get_security_callback(NULL)` and `SSL_get0_security_ex_data(NULL)` give NULL. OpenSSL dereferences NULL.
- The default callback for `SSL_SECOP_VERSION` with a NULL `SSL` gives 0. OpenSSL 3.0 and 3.1 crash. OpenSSL 3.2 and later give 0.
- `SSL_get1_supported_ciphers` asks the callback for each suite, as OpenSSL does.
- A client asks `SSL_SECOP_CIPHER_CHECK` about the suite that the server chose, and fails if it is refused. The check comes when the ServerHello is read, before the client sends anything else. `SSL_SECOP_TMP_DH` is not asked, because BlazeSSL has no Diffie-Hellman suites. `SSL_SECOP_SIGALG_MASK` is asked: a TLS 1.2 suite whose authentication has no allowed signature is not offered. `SSL_SECOP_CA_MD` is asked for OpenSSL 3.0 to 3.4, and not for 3.5 and later.

## Sendfile and extensions

- `SSL_sendfile` fails in every case, with -1 and the "uninitialized" error, as OpenSSL does for a connection without kernel TLS. BlazeSSL has no kernel TLS.
- `SSL_extension_supported` gives OpenSSL's table for the version of libcrypto that is loaded. BlazeSSL does not handle all of these types. Examples are `encrypt_then_mac`, `next_proto_neg`, `srp`, `use_srtp` and `compress_certificate`.
- `SSL_check_chain` is not supported. OpenSSL's answer depends on the state of the handshake, the peer's algorithms and curves, and the purpose of each certificate. BlazeSSL cannot give that answer yet.
- BlazeSSL does not implement the FFDHE, SM2 and X448 groups. OpenSSL's default list has them, and BlazeSSL does not ask the callback about them.
- The callback is asked about each group once. OpenSSL asks about some groups more than once.

## Certificate Transparency

A client can check signed certificate timestamps (SCTs), as OpenSSL does. It takes them from the TLS extension, the stapled OCSP response and the certificate. A server sends the TLS extension when the application registers extension 18 with `SSL_CTX_add_server_custom_ext` or `SSL_CTX_add_custom_ext`.

- Extension 18 is the only custom extension that BlazeSSL accepts. BlazeSSL refuses all others with an error.
- A server calls the parse callback before it looks for a session. So the callback also runs when the client resumes a TLS 1.2 session. OpenSSL does not call it then, if the registration has `SSL_EXT_IGNORE_ON_RESUMPTION`.
- A client does not send extension 18 for the application. Client connections of a context with such a registration fail.
- BlazeSSL refuses `SSL_CTX_use_serverinfo`, `SSL_CTX_use_serverinfo_ex` and `SSL_CTX_use_serverinfo_file`.
- In TLS 1.3, BlazeSSL checks the SCTs before the signature of the server's CertificateVerify. OpenSSL checks them after the server's Finished. Only the alert differs, and only if both are bad.
- With `SSL_VERIFY_NONE`, a failed check sends a `handshake_failure` alert, and the handshake goes on, as in OpenSSL. OpenSSL also leaves an error on the queue while the handshake waits. BlazeSSL does not.
- If an `SSL` is used again after `SSL_clear` and resumes a session, OpenSSL can check the SCTs again. BlazeSSL does not.
- `SSL_CTX_set0_ctlog_store` with a NULL store makes each check fail. OpenSSL crashes.
- A server reads the registrations when a connection starts. OpenSSL copies them in `SSL_new`.
- `SSL_dup` always copies the CT callback. OpenSSL forgets it before 3.5.8, 3.6.5 and 4.0.2, and the copy then does not check.
- An extension 18 callback that sets no alert when it fails gives `internal_error`. If the callback gives a NULL buffer with a length, the handshake fails. OpenSSL reads from the NULL pointer.
- If the extensions of a TLS 1.2 ServerHello are longer than 65535 bytes together, BlazeSSL sends an `internal_error` alert. OpenSSL fails without an alert.

## DANE

- BlazeSSL checks the chain as OpenSSL does. libcrypto matches the TLSA records, through `X509_STORE_CTX_set0_dane`. BlazeSSL keeps the records in the structs of OpenSSL's `include/internal/dane.h`. `SSL_CTX_dane_enable` and `SSL_dane_enable` refuse any libcrypto outside OpenSSL 3.0 to 4.1, with an "unsupported" error. The range is one constant, in `src/dane.rs`.
- libcrypto has a bug in its DANE check, CVE-2026-84786. A program with DANE can crash when a server's certificate is also in the trust store. OpenSSL crashes in the same place. The fix is in OpenSSL 3.5.10, 4.0.4 and 4.1.1.
- A session is offered only for the same TLSA records. A session made without DANE, or with other records, is not offered to a connection with DANE, and a DANE session is not offered to a connection without DANE. OpenSSL offers these sessions. A resumed connection has no DANE result. `SSL_get0_dane_authority` and `SSL_get0_dane_tlsa` give -1 on it, as in OpenSSL, and the peer is not checked again. In the same way, OpenSSL does not check a resumed connection against the records.
- `SSL_dane_enable` with a NULL name gives 1, and it sets no SNI name. With an empty name, or a name longer than 255 bytes, it gives -1.
- rustls removes a trailing dot from an SNI name, where OpenSSL keeps the text as it was given (`ssl/s3_lib.c`, the `SSL_CTRL_SET_TLSEXT_HOSTNAME` case). So `SSL_get_servername` gives `example.com` for `example.com.`. A name that rustls cannot hold, such as `*.example.com` or `sni.0`, is kept and sent as it was given, as OpenSSL does. OpenSSL 4.0 refuses a wildcard name in `SSL_dane_enable`, and BlazeSSL does too, because that check is libcrypto's.
- `SSL_dane_tlsa_add`, `SSL_dane_enable`, `SSL_get0_dane` and the other DANE functions accept a NULL `SSL` and give 0, -1 or NULL, as OpenSSL 3.5 and later do. OpenSSL 3.0.22 dereferences a NULL `SSL` in `SSL_dane_tlsa_add` (`ssl/ssl_lib.c:1139`).
- `SSL_CTX_dane_mtype_set` with the full certificate (type 0) and no digest, on a context without DANE, works in BlazeSSL. OpenSSL writes through a NULL pointer there (`ssl/ssl_lib.c`, `dane_mtype_set`).
- `SSL_set_SSL_CTX` keeps the DANE settings of the old context, while the connection has records. BlazeSSL keeps that context alive, so the settings stay valid. OpenSSL releases the old context, and its DANE pointer can then dangle.
- A failed `SSL_dane_enable` may leave the SNI name set, as in OpenSSL.
- The records, the certificates and the matched certificate are freed once, by `SSL_free`. `SSL_clear` frees the matched certificate, and keeps the records.

## Crypto engines

The ring build (`make ENGINE=ring`) differs from the default AWS-LC build in these ways.

- It has no post-quantum groups and no P-521 group. Its default groups are X25519, P-256 and P-384. OpenSSL 3.5 and later offer X25519MLKEM768 by default, so a handshake can use another group. A list with only post-quantum groups fails.
- It cannot use an ECDSA key with P-521. Handshakes with such a key fail.
- It cannot sign ECDSA with SHA-512 for a P-256 or P-384 key. A TLS 1.2 handshake that needs this fails.

## Raw public keys

BlazeSSL supports raw public keys (RFC 7250) on both sides, in TLS 1.2 and TLS 1.3. These are the differences:

- On OpenSSL 3.0 and 3.1, the raw key functions refuse. They return 0 and put an error on the queue. Those releases have no `X509_STORE_CTX_init_rpk`.
- A session that was made with a raw key is never resumed, and no session is offered while raw keys are configured. The server issues no ticket and no session ID then. OpenSSL resumes such a session and keeps the key in it.
- A session keeps the peer's raw key in memory. `i2d_SSL_SESSION` and `d2i_SSL_SESSION` do not write it, so a session read from bytes has no key. OpenSSL writes it as `peer_rpk`.
- While an application callback runs, `SSL_get_negotiated_client_cert_type` and `SSL_get_negotiated_server_cert_type` return 0. OpenSSL gives the chosen types.
- After a server refuses the handshake while it accepts it, `SSL_get_negotiated_server_cert_type` returns 0. OpenSSL keeps the type it chose. The choice is made in rustls, which consumes the connection in that step, so BlazeSSL cannot read it.

## Encrypted Client Hello

Only `libssl.so.4` has Encrypted Client Hello (ECH). BlazeSSL has the client side.

- A server cannot use ECH. `SSL_CTX_set1_echstore`, `SSL_set1_echstore` and `SSL_set1_ech_config_list` return 0 with an error there. If the context got a store before it was known to be a server, the handshake fails.
- A connection with a configuration uses TLS 1.3 only. If TLS 1.3 is switched off, it fails before it sends anything. OpenSSL fails after the handshake.
- A connection with an empty store fails before it sends anything. OpenSSL sends the inner name in clear.
- After `SSL_clear`, the next connection of the `SSL` uses ECH too. With OpenSSL 4.0.4, that connection fails.
- After a rejection, the public name counts for this connection only. OpenSSL leaves it in the verify parameters of the `SSL`.
- With `SSL_VERIFY_NONE`, there are no retry configurations if the check of the certificate failed. This also counts for GREASE. OpenSSL gives them.
- A request for no outer server name is refused. `SSL_ech_set_grease_type` is refused.
- ECH does not work with an external pre-shared key or with QUIC. These connections fail.
- BlazeSSL skips a configuration that has the same extension twice. OpenSSL uses it.
- If a server rejects ECH and chooses a protocol from the outer ALPN list, BlazeSSL gives the retry configurations. OpenSSL 4.0.4 fails with a decode error.
- The ring engine has no ECH. A connection with a configuration fails. `SSL_OP_ECH_GREASE` sends nothing.

## Ephemeral keys

- The key from `SSL_get_tmp_key` has only the public part. It has the type, the size and the encoded public key that OpenSSL gives, but it cannot sign or derive.
- While a callback runs, `SSL_get_tmp_key` and `SSL_get_peer_tmp_key` give none.
