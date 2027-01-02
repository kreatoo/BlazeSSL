/**
 * The server's side of resumption: its caches, callbacks and tickets.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

struct pair {
  SSL *client, *server;
};

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

static int exchange(struct pair p) {
  char buffer[8] = {0};
  int ok = SSL_write(p.client, "ping", 4) == 4 &&
           SSL_read(p.server, buffer, sizeof(buffer)) == 4 &&
           SSL_write(p.server, "pong", 4) == 4 &&
           SSL_read(p.client, buffer, sizeof(buffer)) == 4 &&
           SSL_read(p.client, buffer, sizeof(buffer)) <= 0;
  ERR_clear_error();
  return ok;
}

static void close_pair(struct pair p) {
  SSL_shutdown(p.client);
  SSL_shutdown(p.server);
  SSL_shutdown(p.client);
  SSL_free(p.client);
  SSL_free(p.server);
  ERR_clear_error();
}

/* 3.4 added the `time_t` form. */
static void flush(SSL_CTX *ctx) {
#if OPENSSL_VERSION_NUMBER >= 0x30400000L
  SSL_CTX_flush_sessions_ex(ctx, 0);
#else
  SSL_CTX_flush_sessions(ctx, 0);
#endif
}

/* Application data, which shows when sessions are freed */

static int data_index, freed, probed;
static char kept_data[] = "kept", probe_data[] = "probe";

static void data_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx,
                      long argl, void *argp) {
  (void)ad;
  (void)argl;
  (void)argp;
  if (ptr == kept_data) {
    freed++;
  } else if (ptr == probe_data) {
    /* The session can still be used here. */
    unsigned int len = 0;
    SSL_SESSION_get_id(parent, &len);
    probed += 1 + 10 * (SSL_SESSION_get_ex_data(parent, idx) == probe_data) +
              100 * (SSL_SESSION_get_protocol_version(parent) == 0);
  }
}

/* Callbacks */

static SSL_SESSION *stored;
static int new_calls, get_calls, copy_answer, describe_new;

static void describe(const char *name, SSL_SESSION *session) {
  const unsigned char *selected;
  size_t selected_len = 0;
  SSL_SESSION_get0_alpn_selected(session, &selected, &selected_len);
  printf("    %s: version %x, cipher %d, host %s, alpn %.*s, peer %d\n", name,
         (unsigned)SSL_SESSION_get_protocol_version(session),
         SSL_SESSION_get0_cipher(session) != NULL,
         SSL_SESSION_get0_hostname(session) ? SSL_SESSION_get0_hostname(session)
                                            : "(none)",
         (int)selected_len, selected ? (const char *)selected : "",
         SSL_SESSION_get0_peer(session) != NULL);
}

/** Write `session` out and read it back. */
static SSL_SESSION *round_trip(SSL_SESSION *session) {
  unsigned char *encoded = NULL;
  int len = i2d_SSL_SESSION(session, &encoded);
  check(len > 0 && len == i2d_SSL_SESSION(session, NULL), "i2d");
  const unsigned char *from = encoded;
  SSL_SESSION *read = d2i_SSL_SESSION(NULL, &from, len);
  check(read != NULL && from == encoded + len, "d2i");
  OPENSSL_free(encoded);
  return read;
}

static int new_session(SSL *ssl, SSL_SESSION *session) {
  (void)ssl;
  new_calls++;
  if (describe_new) {
    describe("new", session);
    SSL_SESSION *read = round_trip(session);
    describe("read back", read);
    SSL_SESSION_free(read);
  }
  if (stored != NULL) {
    return 0;
  }
  SSL_SESSION_set_ex_data(session, data_index, kept_data);
  stored = session;
  return 1;
}

static SSL_SESSION *get_session(SSL *ssl, const unsigned char *id, int len,
                                int *copy) {
  (void)ssl;
  (void)id;
  (void)len;
  get_calls++;
  if (stored == NULL) {
    return NULL;
  }
  *copy = copy_answer;
  if (!copy_answer) {
    /* give the library a reference of its own */
    SSL_SESSION_up_ref(stored);
  }
  return stored;
}

static void forget(void) {
  SSL_SESSION_free(stored);
  stored = NULL;
  new_calls = get_calls = 0;
}

/* The ticket key callback */

static int encrypt_answer = 1, decrypt_answer = 1;
static int encrypt_calls, decrypt_calls;

static int ticket_key(SSL *ssl, unsigned char *name, unsigned char *iv,
                      EVP_CIPHER_CTX *cipher, EVP_MAC_CTX *mac, int enc) {
  static const unsigned char key[32] = "0123456789abcdef0123456789abcde";
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA256", 0),
      OSSL_PARAM_construct_end()};
  (void)ssl;
  if (enc) {
    encrypt_calls++;
    if (encrypt_answer <= 0) {
      return encrypt_answer;
    }
    memset(name, 'n', 16);
    check(RAND_bytes(iv, 16), "IV");
  } else {
    decrypt_calls++;
    if (decrypt_answer <= 0) {
      return decrypt_answer;
    }
  }
  check(EVP_MAC_init(mac, key, sizeof(key), params), "MAC");
  check(EVP_CipherInit_ex(cipher, EVP_aes_256_cbc(), NULL, key, iv, enc),
        "cipher");
  return enc ? encrypt_answer : decrypt_answer;
}

/* Contexts and connections */

static SSL_CTX *switch_to;

static int servername(SSL *ssl, int *alert, void *arg) {
  (void)alert;
  (void)arg;
  if (switch_to != NULL) {
    SSL_set_SSL_CTX(ssl, switch_to);
  }
  return SSL_TLSEXT_ERR_OK;
}

static int alpn(SSL *ssl, const unsigned char **out, unsigned char *out_len,
                const unsigned char *in, unsigned int in_len, void *arg) {
  (void)ssl;
  (void)in_len;
  (void)arg;
  *out = in + 1;
  *out_len = in[0];
  return SSL_TLSEXT_ERR_OK;
}

static SSL_CTX *server_context(const char *id_context) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert"),
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM),
        "key");
  check(SSL_CTX_load_verify_locations(ctx, "test-ca/rsa/ca.cert", NULL), "CA");
  SSL_CTX_set_tlsext_servername_callback(ctx, servername);
  SSL_CTX_set_alpn_select_cb(ctx, alpn, NULL);
  if (id_context != NULL) {
    check(SSL_CTX_set_session_id_context(ctx, (const unsigned char *)id_context,
                                         strlen(id_context)),
          "session id context");
  }
  return ctx;
}

static SSL_CTX *client_context(int version) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  check(ctx != NULL, "SSL_CTX_new");
  SSL_CTX_set_min_proto_version(ctx, version);
  SSL_CTX_set_max_proto_version(ctx, version);
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/client.cert"),
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/client.key",
                                    SSL_FILETYPE_PEM),
        "key");
  return ctx;
}

static struct pair new_pair(SSL_CTX *client_ctx, SSL_CTX *server_ctx,
                            SSL_SESSION *session) {
  struct pair p = {SSL_new(client_ctx), SSL_new(server_ctx)};
  BIO *client_bio, *server_bio;
  check(p.client && p.server, "SSL_new");
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(p.client, client_bio, client_bio);
  SSL_set_bio(p.server, server_bio, server_bio);
  SSL_set_connect_state(p.client);
  SSL_set_accept_state(p.server);
  check(SSL_set_tlsext_host_name(p.client, "localhost"), "host name");
  check(SSL_set_alpn_protos(p.client, (const unsigned char *)"\x02h2", 3) == 0,
        "ALPN");
  if (session != NULL) {
    check(SSL_set_session(p.client, session), "SSL_set_session");
  }
  return p;
}

/** Run the handshake, and return the reason of the server's first error. */
static int server_handshake(struct pair p, int *done) {
  int client_done = 0, server_done = 0, reason = 0;
  for (int i = 0; i < 10 && !(client_done && server_done); i++) {
    client_done = client_done || SSL_do_handshake(p.client) == 1;
    ERR_clear_error();
    server_done = server_done || SSL_do_handshake(p.server) == 1;
    if (reason == 0) {
      reason = ERR_GET_REASON(ERR_peek_error());
    }
    ERR_clear_error();
  }
  *done = client_done && server_done;
  return reason;
}

/**
 * Connect, offering `*session`, and replace it with what the client has
 * afterwards. Returns whether the session was resumed, or minus the reason of
 * the server's error.
 */
static int connect_to(SSL_CTX *client_ctx, SSL_CTX *server_ctx,
                      SSL_SESSION **session, int server_verify) {
  struct pair p = new_pair(client_ctx, server_ctx, *session);
  int done, result;
  if (server_verify >= 0) {
    SSL_set_verify(p.server, server_verify, NULL);
  }
  int reason = server_handshake(p, &done);
  if (done) {
    check(exchange(p), "exchange");
    result = SSL_session_reused(p.server);
    check(result == SSL_session_reused(p.client), "both sides agree");
    SSL_SESSION_free(*session);
    *session = SSL_get1_session(p.client);
  } else {
    result = reason ? -reason : -1;
  }
  close_pair(p);
  return result;
}

/* Scenarios */

static void get_callback(int copy, int mode) {
  printf("get callback, copy %d, mode %#x\n", copy, mode);
  SSL_CTX *server_ctx = server_context("test");
  SSL_CTX *client_ctx = client_context(TLS1_2_VERSION);
  SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);
  SSL_CTX_set_session_cache_mode(server_ctx, mode);
  SSL_CTX_sess_set_new_cb(server_ctx, new_session);
  SSL_CTX_sess_set_get_cb(server_ctx, get_session);
  copy_answer = copy;
  freed = 0;

  SSL_SESSION *session = NULL;
  connect_to(client_ctx, server_ctx, &session, -1);
  check(stored != NULL, "stored");
  if (!(mode & SSL_SESS_CACHE_NO_INTERNAL_STORE)) {
    /* take it out of the cache, without spoiling it */
    flush(server_ctx);
    SSL_SESSION_free(stored);
    stored = NULL;
    freed = 0;
    SSL_SESSION_free(session);
    session = NULL;
    SSL_CTX_set_session_cache_mode(server_ctx,
                                   mode | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    connect_to(client_ctx, server_ctx, &session, -1);
    SSL_CTX_set_session_cache_mode(server_ctx, mode);
  }
  for (int i = 0; i < 3; i++) {
    printf("  resumed %d", connect_to(client_ctx, server_ctx, &session, -1));
    printf(", asked %d, cached %ld, freed %d\n", get_calls,
           SSL_CTX_sess_number(server_ctx), freed);
  }
  printf("  callback hits %ld\n", SSL_CTX_sess_cb_hits(server_ctx));
  SSL_SESSION_free(session);
  SSL_CTX_free(server_ctx);
  forget();
  printf("  freed at the end %d\n", freed);
  SSL_CTX_free(client_ctx);
}

enum way { TICKET, SESSION_ID, CALLBACK };

static void missing_context(int version, enum way way) {
  printf("no session id context, %x, way %d\n", version, way);
  SSL_CTX *server_ctx = server_context(NULL);
  SSL_CTX *client_ctx = client_context(version);
  if (way != TICKET) {
    SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);
  }
  if (way == CALLBACK) {
    SSL_CTX_set_session_cache_mode(server_ctx, SSL_SESS_CACHE_SERVER |
                                                   SSL_SESS_CACHE_NO_INTERNAL);
    SSL_CTX_sess_set_new_cb(server_ctx, new_session);
    SSL_CTX_sess_set_get_cb(server_ctx, get_session);
    copy_answer = 1;
  }

  /* A session made without asking for a certificate. */
  SSL_SESSION *session = NULL;
  connect_to(client_ctx, server_ctx, &session, SSL_VERIFY_NONE);
  printf("  offered to a verifying server: %d\n",
         connect_to(client_ctx, server_ctx, &session, SSL_VERIFY_PEER));
  forget();

  /* A verifying server does not keep the sessions it makes. */
  flush(server_ctx);
  SSL_SESSION_free(session);
  session = NULL;
  connect_to(client_ctx, server_ctx, &session, SSL_VERIFY_PEER);
  printf("  kept: %ld", SSL_CTX_sess_number(server_ctx));
  if (way != TICKET || version == TLS1_2_VERSION) {
    printf(", told %d", new_calls);
  }
  printf("\n");
  int again = connect_to(client_ctx, server_ctx, &session, SSL_VERIFY_PEER);
  /* Before 4.1, OpenSSL sends a ticket here, only to refuse it now. */
  if (way != TICKET || OpenSSL_version_num() >= 0x40100000L) {
    printf("  again: %d\n", again);
  }
  SSL_SESSION_free(session);
  SSL_CTX_free(server_ctx);
  forget();
  SSL_CTX_free(client_ctx);
}

/** What a server's session says, to the callback and afterwards. */
static void server_sessions(void) {
  printf("server sessions\n");
  SSL_CTX *server_ctx = server_context("test");
  SSL_CTX *client_ctx = client_context(TLS1_2_VERSION);
  SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);
  SSL_CTX_set_verify(server_ctx, SSL_VERIFY_PEER, NULL);
  SSL_CTX_sess_set_new_cb(server_ctx, new_session);
  describe_new = 1;
  struct pair p = new_pair(client_ctx, server_ctx, NULL);
  int done;
  server_handshake(p, &done);
  check(done, "handshake");
  describe("connection", SSL_get_session(p.server));
  close_pair(p);
  describe_new = 0;
  SSL_CTX_free(server_ctx);
  forget();
  SSL_CTX_free(client_ctx);
}

/** A TLS 1.2 server that sends a ticket does not cache the session. */
static void ticket_sessions(void) {
  printf("ticket sessions\n");
  SSL_CTX *server_ctx = server_context("test");
  SSL_CTX *client_ctx = client_context(TLS1_2_VERSION);
  SSL_CTX_sess_set_new_cb(server_ctx, new_session);
  SSL_SESSION *session = NULL;
  struct pair p = new_pair(client_ctx, server_ctx, NULL);
  int done;
  server_handshake(p, &done);
  check(done, "handshake");
  unsigned int len = 99;
  SSL_SESSION_get_id(SSL_get_session(p.server), &len);
  printf("  told %d, cached %ld, id %u\n", new_calls,
         SSL_CTX_sess_number(server_ctx), len);
  session = SSL_get1_session(p.client);
  close_pair(p);
  printf("  resumed %d\n", connect_to(client_ctx, server_ctx, &session, -1));
  SSL_SESSION_free(session);
  SSL_CTX_free(server_ctx);
  forget();
  SSL_CTX_free(client_ctx);
}

/** A TLS 1.3 session that a ticket resumes has a session ID, as nginx's
 * $ssl_session_id shows. */
static void tls13_ticket_ids(void) {
  printf("tls 1.3 ticket ids\n");
  SSL_CTX *server_ctx = server_context("test");
  SSL_CTX *client_ctx = client_context(TLS1_3_VERSION);
  int done;
  struct pair p = new_pair(client_ctx, server_ctx, NULL);
  server_handshake(p, &done);
  check(done, "handshake");
  check(exchange(p), "exchange");
  unsigned int len = 99;
  SSL_SESSION_get_id(SSL_get_session(p.server), &len);
  printf("  first id %u\n", len);
  SSL_SESSION *session = SSL_get1_session(p.client);
  close_pair(p);

  p = new_pair(client_ctx, server_ctx, session);
  server_handshake(p, &done);
  check(done, "resumed handshake");
  check(exchange(p), "resumed exchange");
  len = 99;
  SSL_SESSION_get_id(SSL_get_session(p.server), &len);
  printf("  resumed %d, id %u\n", SSL_session_reused(p.server), len);
  close_pair(p);
  SSL_SESSION_free(session);
  SSL_CTX_free(server_ctx);
  forget();
  SSL_CTX_free(client_ctx);
}

static const char *ticket_of(SSL_SESSION *session, unsigned char *copy,
                             size_t *len) {
  const unsigned char *ticket;
  SSL_SESSION_get0_ticket(session, &ticket, len);
  check(*len <= 4096, "ticket length");
  memcpy(copy, ticket, *len);
  return (const char *)copy;
}

static void callback_answers(int version, int encrypt, int decrypt) {
  printf("ticket key callback, %x, encrypt %d, decrypt %d\n", version, encrypt,
         decrypt);
  SSL_CTX *server_ctx = server_context("test");
  SSL_CTX *client_ctx = client_context(version);
  SSL_CTX_set_tlsext_ticket_key_evp_cb(server_ctx, ticket_key);
  encrypt_answer = 1;
  decrypt_answer = 1;

  SSL_SESSION *session = NULL;
  encrypt_calls = decrypt_calls = 0;
  if (encrypt > 0) {
    connect_to(client_ctx, server_ctx, &session, -1);
    printf("  first: encrypted %d, decrypted %d\n", encrypt_calls > 0,
           decrypt_calls);
  }
  encrypt_answer = encrypt;
  decrypt_answer = decrypt;
  static unsigned char before[4096], after[4096];
  size_t before_len = 0, after_len = 0;
  if (session != NULL) {
    ticket_of(session, before, &before_len);
  }
  encrypt_calls = decrypt_calls = 0;
  int result = connect_to(client_ctx, server_ctx, &session, -1);
  printf("  then: %d, encrypted %d, decrypted %d", result, encrypt_calls > 0,
         decrypt_calls);
  if (result >= 0 && version == TLS1_2_VERSION) {
    ticket_of(session, after, &after_len);
    printf(", ticket %d, new %d", after_len > 0,
           after_len != before_len || memcmp(before, after, after_len) != 0);
  }
  printf("\n");
  SSL_SESSION_free(session);
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
}

/** What each side sees when the server cannot make a ticket. */
static void failed_ticket(int version, int closed_first) {
  printf("failed ticket, %x, closed first %d\n", version, closed_first);
  SSL_CTX *server_ctx = server_context("test");
  SSL_CTX *client_ctx = client_context(version);
  SSL_CTX_set_tlsext_ticket_key_evp_cb(server_ctx, ticket_key);
  encrypt_answer = -1;
  struct pair p = new_pair(client_ctx, server_ctx, NULL);
  ERR_clear_error();
  SSL_do_handshake(p.client);
  SSL_do_handshake(p.server);
  int client = SSL_do_handshake(p.client);
  if (closed_first && client == 1) {
    printf("  client shutdown %d\n", SSL_shutdown(p.client));
  }
  int server = SSL_do_handshake(p.server);
  printf("  server %d, reason %d\n", server, ERR_GET_REASON(ERR_peek_error()));
  ERR_clear_error();
  char byte;
  int ret = closed_first && client == 1 ? SSL_shutdown(p.client)
                                        : SSL_read(p.client, &byte, 1);
  printf("  client %d, then %d, reason %d\n", client, ret,
         ERR_GET_REASON(ERR_peek_error()));
  ERR_clear_error();
  SSL_free(p.client);
  SSL_free(p.server);
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
  encrypt_answer = 1;
}

/** `SSL_set_SSL_CTX` leaves the ticket keys and the cache of the first one. */
static void switched_context(int version, int tickets) {
  printf("switched context, %x, tickets %d\n", version, tickets);
  SSL_CTX *server_ctx = server_context("test");
  SSL_CTX *other_ctx = server_context("test");
  SSL_CTX *client_ctx = client_context(version);
  if (!tickets) {
    SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);
  }
  switch_to = other_ctx;
  SSL_SESSION *session = NULL;
  connect_to(client_ctx, server_ctx, &session, -1);
  switch_to = NULL;
  printf("  resumed without switching %d\n",
         connect_to(client_ctx, server_ctx, &session, -1));
  SSL_SESSION_free(session);
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(other_ctx);
  SSL_CTX_free(client_ctx);
}

static void print_counts(const char *name, SSL_CTX *ctx) {
  printf("  %s: number %ld, connect %ld/%ld/%ld, accept %ld/%ld/%ld, hits %ld, "
         "cb hits %ld, misses %ld, timeouts %ld, full %ld\n",
         name, SSL_CTX_sess_number(ctx), SSL_CTX_sess_connect(ctx),
         SSL_CTX_sess_connect_good(ctx), SSL_CTX_sess_connect_renegotiate(ctx),
         SSL_CTX_sess_accept(ctx), SSL_CTX_sess_accept_good(ctx),
         SSL_CTX_sess_accept_renegotiate(ctx), SSL_CTX_sess_hits(ctx),
         SSL_CTX_sess_cb_hits(ctx), SSL_CTX_sess_misses(ctx),
         SSL_CTX_sess_timeouts(ctx), SSL_CTX_sess_cache_full(ctx));
}

static void counts(void) {
  printf("counts\n");
  SSL_CTX *server_ctx = server_context("test");
  SSL_CTX *client_ctx = client_context(TLS1_2_VERSION);
  SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);
  SSL_SESSION *first = NULL;
  connect_to(client_ctx, server_ctx, &first, -1);
  connect_to(client_ctx, server_ctx, &first, -1);
  for (int i = 0; i < 2; i++) {
    SSL_SESSION *other = NULL;
    connect_to(client_ctx, server_ctx, &other, -1);
    SSL_SESSION_free(other);
  }
  connect_to(client_ctx, server_ctx, &first, -1);
  print_counts("server", server_ctx);
  print_counts("client", client_ctx);
  SSL_SESSION_free(first);
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
}

/** A client that keeps its sessions encoded, as proxies do. */
static void client_encoding(int version) {
  printf("encoded client session, %x\n", version);
  SSL_CTX *server_ctx = server_context("test");
  SSL_CTX *client_ctx = client_context(version);
  SSL_SESSION *session = NULL;
  for (int i = 0; i < 3; i++) {
    printf("  resumed %d\n", connect_to(client_ctx, server_ctx, &session, -1));
    SSL_SESSION *read = round_trip(session);
    SSL_SESSION_free(session);
    session = read;
  }
  describe("read", session);
  SSL_SESSION_free(session);
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
}

static void data_in_free(void) {
  printf("application data while a session is freed\n");
  probed = 0;
  SSL_SESSION *session = SSL_SESSION_new();
  check(SSL_SESSION_set_ex_data(session, data_index, probe_data), "set");
  SSL_SESSION_free(session);
  printf("  %d\n", probed);
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  data_index = SSL_SESSION_get_ex_new_index(0, NULL, NULL, NULL, data_free);
  check(data_index >= 0, "index");

  data_in_free();
  for (int copy = 0; copy <= 1; copy++) {
    get_callback(copy, SSL_SESS_CACHE_SERVER);
    get_callback(copy,
                 SSL_SESS_CACHE_SERVER | SSL_SESS_CACHE_NO_INTERNAL_STORE);
  }
  missing_context(TLS1_2_VERSION, TICKET);
  missing_context(TLS1_3_VERSION, TICKET);
  missing_context(TLS1_2_VERSION, SESSION_ID);
  missing_context(TLS1_3_VERSION, SESSION_ID);
  missing_context(TLS1_2_VERSION, CALLBACK);
  server_sessions();
  ticket_sessions();
  tls13_ticket_ids();
  const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};
  for (int i = 0; i < 2; i++) {
    const int answers[] = {1, 2, 0, -1};
    for (int j = 0; j < 4; j++) {
      callback_answers(versions[i], 1, answers[j]);
    }
    callback_answers(versions[i], -1, 1);
    callback_answers(versions[i], 0, 1);
    failed_ticket(versions[i], 0);
    failed_ticket(versions[i], 1);
    switched_context(versions[i], 1);
    switched_context(versions[i], 0);
    client_encoding(versions[i]);
  }
  counts();
  return 0;
}
