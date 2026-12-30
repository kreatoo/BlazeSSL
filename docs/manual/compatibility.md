# Compatibility

This chapter lists the differences between BlazeSSL and OpenSSL. It also lists the features that do not work. OpenSSL is the reference for each difference.

## Protocols

BlazeSSL does not support these features. A program that asks for one of them gets an error. The first three are refused by design. The [plan](https://kreatoo.github.io/BlazeSSL/ssl/manual/plan/index.html#filling-the-gaps-in-rustls) says which of the others are planned:

- TLS 1.0 and TLS 1.1.
- Renegotiation.
- Custom extensions.
- DTLS.
- SRP.
- Post-handshake client authentication.
- Early data, also called 0-RTT.
- Server-side Encrypted Client Hello. This is on the rustls roadmap.
- The QUIC connection API of OpenSSL. See the [QUIC](#quic) section.

Other differences in the handshake and in the records:

- `SSL_get_client_random` and `SSL_get_server_random` may return zeros inside a callback. On a client, this can happen in a verify callback, while the client reads the ServerHello. On a server, this can happen in a callback that runs before the connection exists. OpenSSL may return the random in these cases.
- A client's callback for its certificate cannot ask to be called again later. The handshake fails.
- When one write sends both, a `KeyUpdate` that answers the peer and a `KeyUpdate` that the application asks for become two messages. OpenSSL sends one message.
- A repeated `SSL_write` may use another buffer, even without `SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER`.

## Ciphers

BlazeSSL has nine cipher suites. Its lists of suites are shorter than OpenSSL's lists. BlazeSSL refuses these suites by design:

- CBC suites.
- Static RSA suites.

The programs that need them fail in their TLS tests. See the [programs](https://kreatoo.github.io/BlazeSSL/ssl/manual/programs/index.html) chapter.

The differences in cipher strings are these:

- A cipher string that matches only suites that BlazeSSL lacks fails with "no cipher match". Examples are `MEDIUM` and `SHA`.
- BlazeSSL refuses Suite B strings.
- With an empty list for TLS 1.3, connections use TLS 1.2 if both sides allow it. OpenSSL fails in this case.
- At security levels 4 and 5, BlazeSSL refuses every connection.
- `SSL_OP_PRIORITIZE_CHACHA` has no effect.
- Cipher strings accept standard names, such as `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`. OpenSSL 3.2 and later accept them. OpenSSL 3.0 does not.
- The cipher settings in the system's `openssl.cnf` are not applied.
- BlazeSSL accepts parameters for finite-field Diffie-Hellman, but they have no effect. BlazeSSL has no such cipher suites.

## Certificates

- A TLS 1.3 client never sends the names that `SSL_set0_CA_list` sets. With `SSL_CERT_FLAG_TLS_STRICT`, a client does not check its certificate against the names from the server.
- Certificates on curves other than P-256, P-384 and P-521 are not used.
- A TLS 1.2 client cannot use a server that has only a P-521 certificate.
- BlazeSSL refuses an empty `EVP_PKEY` as a private key. OpenSSL accepts it, and only `SSL_CTX_check_private_key` fails.
- BlazeSSL refuses Suite B mode.
- BlazeSSL refuses `SSL_CTX_build_cert_chain`.
- BlazeSSL refuses `SSL_check_chain`.
- `SSL_dup` copies the certificate settings of the new `SSL`. It does not share them with the original. A later change to one `SSL` does not reach the other one.

## Sessions

Saved sessions and session tickets are not interchangeable with OpenSSL.

- A client's session works only inside the process that made it. rustls 0.23 cannot write a session to bytes.
- `i2d_SSL_SESSION` writes a name for a copy that BlazeSSL keeps in memory. `d2i_SSL_SESSION` accepts that name, in the same process. It accepts the name until the session expires, or until 20480 later sessions are encoded.
- `PEM_write_bio_SSL_SESSION` writes the same name.
- A server's encoded session has BlazeSSL's own format, not OpenSSL's format.
- `SSL_SESSION_get_master_key` and `SSL_SESSION_print` know the master key in two cases only. The first case is a server's TLS 1.2 session. The second case is a session that the application gave a key to with `SSL_SESSION_set1_master_key`. For other sessions, the length is 0, and the printed key is empty.
- A client offers a session only for the host names, the address, the email and the host flags that its certificate was checked for.
- A ticket that arrives after `SSL_set_session` belongs to the connection that received it.
- A TLS 1.3 session can be used once. A second use makes a full handshake.
- A server does not resume a session without a client certificate when one is now required. OpenSSL does resume it, within one session id context.
- A TLS 1.2 ticket keeps its first lifetime, as in OpenSSL. This happens with the built-in keys and with a key callback.
- With a key callback that answers 1, a server's TLS 1.3 resumption sends no new ticket. OpenSSL behaves the same way. Otherwise, the server sends as many tickets as after a full handshake. OpenSSL sends one ticket.
- A server that verifies clients, but has no session id context, sends no tickets. This is as in OpenSSL 4.1. Older OpenSSL releases send tickets, and refuse them later.
- The server's session cache holds as many sessions as its size says. OpenSSL holds one fewer.
- BlazeSSL refuses `SSL_CTX_sessions` and `SSL_SESSION_set1_ticket_appdata`.
- An application cannot choose session ids.
- An application cannot decide during a handshake that its session may not be resumed.

## Pre-shared keys

- A TLS 1.2 connection with a pre-shared key has no certificate. It does not resume. It makes no session that can be resumed. The server sends no session ID and no ticket, and the client keeps none. OpenSSL makes a session object for such a connection.
- BlazeSSL supports four TLS 1.2 PSK suites: `TLS_PSK_WITH_AES_128_GCM_SHA256`, `TLS_PSK_WITH_AES_256_GCM_SHA384`, `TLS_PSK_WITH_CHACHA20_POLY1305_SHA256`, and `TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256`. The other TLS 1.2 PSK suites are not supported.
- Early data with pre-shared keys is not supported.
- With an external pre-shared key, `SSL_get_session` returns the session of the handshake. It does not return the session that held the key. OpenSSL returns the session that held the key.
- For TLS 1.3, `SSL_get_psk_identity` and `SSL_get_psk_identity_hint` return `NULL`. OpenSSL does the same.
- A ticket that the client offers with a pre-shared key is not counted as used.
- A client does not offer an external pre-shared key whose hash fits none of its cipher suites. OpenSSL offers it, but no server can choose it.
- BlazeSSL refuses a session without a master key as an external pre-shared key. OpenSSL uses an empty key in this case.

## QUIC

These differences apply to `SSL_set_quic_tls_cbs`:

- A server must set its transport parameters before it answers the client hello. For example, it sets them in the callback that gives it the client's parameters. OpenSSL allows this until the `EncryptedExtensions` message.
- There is no early data. A server may enable early data, but BlazeSSL accepts none.
- The peer must send transport parameters. If either side has ALPN, both sides must agree on a protocol. OpenSSL leaves both checks to the QUIC implementation.
- The application must enable `TLS_AES_128_GCM_SHA256`, even when it uses another suite.
- After a retry for another key exchange group, the callbacks for the client hello are not called again.
- `SSL_get_client_random` and `SSL_get_server_random` return 0.
- BlazeSSL refuses `SSL_key_update`.

## Settings

- A list of groups or signature algorithms may name groups that rustls lacks. These are X448, P-521, FFDHE, Ed448 and SHA-1. BlazeSSL leaves them out. The call fails only when the list has no group or algorithm left.
- The groups offered by default are those of OpenSSL 3.5 and later. This is also true for the library of the older 3.x releases.
- The shared signature algorithms come from the table that BlazeSSL signs with. So SHA-224, SHA-1, DSA and Ed448 never appear in them, even where OpenSSL's default list has them.
- The shared list follows the configuration and the version at the time of the call. It does not follow the values at the ClientHello.
- A client's list of peer signature algorithms is the list in the CertificateRequest. rustls passes it to the certificate resolver. Schemes that rustls drops for the version are missing from it.
- `SSL_get_extms_support` returns 0 for TLS 1.2. rustls does not report this value.
- A client always asks the server for a stapled OCSP response. On a server, the OCSP callback also runs when a session is resumed.
- BlazeSSL refuses to export the peer's temporary key.
- BlazeSSL accepts message callbacks, debug callbacks, read-ahead, split fragments and pipelines. They have no effect.
- BlazeSSL does not support record padding callbacks. It makes the record while the connection is borrowed, so it cannot call the application there. `SSL_set_record_padding_callback` returns 0. `SSL_CTX_set_record_padding_callback` returns nothing, and handshakes fail.
- `SSL_CTX_new_ex` refuses a property query. The providers do not supply the algorithms of BlazeSSL.
- There are no compression methods. OpenSSL lists zlib when it is built with zlib, but it does not use zlib by default. `SSL_COMP_get_compression_methods` returns a list that the application set. No connection uses the list.
- `SSL_config` and `SSL_CTX_config` read the file that `OPENSSL_CONF` names, or the default file, when they are called. OpenSSL uses the file that it loaded at start. The two differ if that file changed after start.
- `SSL_set_read_ahead` only stores its value.

## Errors and status texts

- `SSL_state_string` knows only the first state of a handshake, the end of a handshake, and errors.
- `SSL_rstate_string` always says "read header".
- When a connection ends without a `close_notify`, OpenSSL still sends an alert. rustls cannot do that. The application sees the same error.
- BlazeSSL refuses a handshake message over 64 KiB. This is a limit in rustls. OpenSSL accepts certificate chains of 100 KiB by default.
- For some malformed messages, the reason code is the nearest one, not the same one as in OpenSSL.
- After something that is not TLS, such as an HTTP request, OpenSSL 3 lets the application go on with the handshake. The handshake fails later. BlazeSSL stays failed, as OpenSSL 4 does.
- Where OpenSSL 3.0 and 3.1 differ from 3.2 and later, BlazeSSL follows the later releases. There are three cases:
  - The result of `SSL_want` when nothing waits.
  - The result of `SSL_has_pending` after the peer closed the connection.
  - `SSL_shutdown` with a write that is not finished. OpenSSL 3.0 breaks the connection in this case. The later releases only refuse the call.
