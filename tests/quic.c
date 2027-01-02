/**
 * The handshake for another QUIC implementation: `SSL_set_quic_tls_cbs`.
 *
 * Client and server exchange handshake data through the callbacks, and every
 * callback is written down. How messages are split between callbacks may
 * differ, so data is shown as the messages in it.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>

#if OPENSSL_VERSION_NUMBER >= 0x30500000L

#include <openssl/core_dispatch.h>

#include "engine_gaps.h"

#define LEN(a) (sizeof(a) / sizeof((a)[0]))
#define LEVELS 4

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

struct buffer {
  unsigned char data[65536];
  size_t len, used;
};

enum fault { NO_FAULT, SEND, RECEIVE, RELEASE, SECRET, PARAMS };

struct options {
  /* the most that one callback takes or gives, or 0 */
  size_t piece;
  /* the server sets its transport parameters when it sees the client's */
  int late_params;
  int no_params;
  /* the server sends other transport parameters than usual */
  int other_params;
  /* the server sets its transport parameters when it makes the handshake
   * secret for writing, which is after its ServerHello */
  int secret_params;
  /* the first thing that the server sends takes at most this many bytes, or 0
   */
  size_t first_piece;
  enum fault client_fault, server_fault;
  int client_certificate;
  int untrusted;
  const char *client_alpn, *client_groups, *server_groups;
  const char *client_ciphers, *server_ciphers;
  int wait_for_certificate;
  int max_version;
};

struct end {
  const char *name;
  SSL *ssl;
  struct end *peer;
  const struct options *options;
  enum fault fault;
  int server;
  /* handshake data for this end, by level */
  struct buffer in[LEVELS];
  int read_level, write_level;
  unsigned char secrets[LEVELS][2][64];
  size_t secret_len[LEVELS][2];
  /* the messages sent and not shown yet */
  struct buffer unseen;
  size_t outstanding;
  int alert, done, stalled;
  /* OpenSSL repeats some callbacks, for the second client hello after a retry
   * and while it frees the SSL. Ours does not, so only show the first. */
  int told_params, asked_name, asked_protocol, refused;
  /* the server's first send was cut short already */
  int cut;
};

static const char *message_name(int type) {
  switch (type) {
  case SSL3_MT_CLIENT_HELLO:
    return "ClientHello";
  case SSL3_MT_SERVER_HELLO:
    return "ServerHello";
  case SSL3_MT_NEWSESSION_TICKET:
    return "NewSessionTicket";
  case SSL3_MT_ENCRYPTED_EXTENSIONS:
    return "EncryptedExtensions";
  case SSL3_MT_CERTIFICATE:
    return "Certificate";
  case SSL3_MT_CERTIFICATE_REQUEST:
    return "CertificateRequest";
  case SSL3_MT_CERTIFICATE_VERIFY:
    return "CertificateVerify";
  case SSL3_MT_FINISHED:
    return "Finished";
  default:
    return "another message";
  }
}

/* What a server can ask about the connection in its callbacks. nginx asks for
 * the protocol when it sends the ServerHello. */
static void look(SSL *ssl, const struct end *end) {
  if (!end->server) {
    return;
  }
  const unsigned char *protocol = NULL;
  unsigned int len = 0;
  SSL_get0_alpn_selected(ssl, &protocol, &len);
  const char *name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
  printf("    sees protocol %.*s, group %d, %s, reused %d, name %s\n", (int)len,
         protocol ? (const char *)protocol : "",
         (int)SSL_get_negotiated_group(ssl), SSL_get_version(ssl),
         SSL_session_reused(ssl), name ? name : "(none)");
}

static int send_data(SSL *ssl, const unsigned char *data, size_t len,
                     size_t *consumed, void *arg) {
  struct end *end = arg;
  check(ssl == end->ssl, "the SSL");
  if (end->fault == SEND) {
    printf("  %s: refuses to send\n", end->name);
    return 0;
  }
  if (end->server && end->options->first_piece != 0 && !end->cut) {
    end->cut = 1;
    if (len > end->options->first_piece) {
      len = end->options->first_piece;
    }
  }
  if (end->options->piece != 0) {
    /* take nothing every other time */
    end->stalled = !end->stalled;
    len = end->stalled                ? 0
          : len < end->options->piece ? len
                                      : end->options->piece;
  }
  struct buffer *to = &end->peer->in[end->write_level];
  check(to->len + len <= sizeof(to->data), "space");
  memcpy(to->data + to->len, data, len);
  to->len += len;
  *consumed = len;

  struct buffer *unseen = &end->unseen;
  memcpy(unseen->data + unseen->len, data, len);
  unseen->len += len;
  while (unseen->len - unseen->used >= 4) {
    const unsigned char *message = unseen->data + unseen->used;
    size_t size = 4 + ((size_t)message[1] << 16 | message[2] << 8 | message[3]);
    if (unseen->len - unseen->used < size) {
      break;
    }
    printf("  %s: sends %s at level %d\n", end->name, message_name(message[0]),
           end->write_level);
    look(ssl, end);
    unseen->used += size;
  }
  if (unseen->used == unseen->len) {
    unseen->used = unseen->len = 0;
  }
  return 1;
}

static int receive_data(SSL *ssl, const unsigned char **data, size_t *len,
                        void *arg) {
  struct end *end = arg;
  check(ssl == end->ssl, "the SSL");
  check(end->outstanding == 0, "released before the next");
  if (end->fault == RECEIVE) {
    printf("  %s: refuses to receive\n", end->name);
    return 0;
  }
  struct buffer *from = &end->in[end->read_level];
  *data = from->data + from->used;
  *len = from->len - from->used;
  if (end->options->piece != 0 && *len > end->options->piece) {
    *len = end->options->piece;
  }
  end->outstanding = *len;
  return 1;
}

static int release_data(SSL *ssl, size_t len, void *arg) {
  struct end *end = arg;
  check(ssl == end->ssl, "the SSL");
  check(len == end->outstanding, "all of it is released");
  if (end->fault == RELEASE) {
    if (!end->refused++) {
      printf("  %s: refuses to release\n", end->name);
    }
    return 0;
  }
  end->in[end->read_level].used += len;
  end->outstanding = 0;
  return 1;
}

static const unsigned char secret_params[] = {4, 1, 11};

static int yield_secret(SSL *ssl, uint32_t level, int direction,
                        const unsigned char *secret, size_t len, void *arg) {
  struct end *end = arg;
  check(ssl == end->ssl, "the SSL");
  check(level < LEVELS && len <= 64, "level");
  const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
  printf("  %s: %s secret of level %u, %zu bytes, for %s\n", end->name,
         direction ? "write" : "read", level, len,
         cipher ? SSL_CIPHER_get_name(cipher) : "(none)");
  look(ssl, end);
  /* level 2 is the handshake, and the write secret is made after the
   * ServerHello. The parameters may be set here, before the
   * EncryptedExtensions. */
  if (end->server && end->options->secret_params && level == 2 && direction) {
    printf("  server: sets its own %d\n",
           SSL_set_quic_tls_transport_params(ssl, secret_params,
                                             sizeof(secret_params)));
  }
  if (end->fault == SECRET) {
    return 0;
  }
  memcpy(end->secrets[level][direction], secret, len);
  end->secret_len[level][direction] = len;
  if (direction) {
    end->write_level = level;
  } else {
    end->read_level = level;
  }
  return 1;
}

static const unsigned char client_params[] = {1, 2, 0x40, 0x64, 4, 1, 7};
static const unsigned char server_params[] = {4, 1, 9};
static const unsigned char other_params[] = {4, 1, 8};

static void show_params(const char *who, const unsigned char *params,
                        size_t len) {
  printf("  %s: parameters of the peer:", who);
  for (size_t i = 0; i < len; i++) {
    printf(" %02x", params[i]);
  }
  printf("\n");
}

static int got_params(SSL *ssl, const unsigned char *params, size_t len,
                      void *arg) {
  struct end *end = arg;
  check(ssl == end->ssl, "the SSL");
  if (!end->told_params++) {
    show_params(end->name, params, len);
  }
  if (end->fault == PARAMS) {
    return 0;
  }
  if (end->server && end->options->late_params) {
    printf("  server: sets its own %d\n",
           SSL_set_quic_tls_transport_params(ssl, server_params,
                                             sizeof(server_params)));
  }
  return 1;
}

static int send_alert(SSL *ssl, unsigned char alert, void *arg) {
  struct end *end = arg;
  check(ssl == end->ssl, "the SSL");
  printf("  %s: alert %d\n", end->name, alert);
  end->alert = alert;
  return 1;
}

static const OSSL_DISPATCH callbacks[] = {
    {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND, (void (*)(void))send_data},
    {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD, (void (*)(void))receive_data},
    {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD, (void (*)(void))release_data},
    {OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET, (void (*)(void))yield_secret},
    {OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS, (void (*)(void))got_params},
    {OSSL_FUNC_SSL_QUIC_TLS_ALERT, (void (*)(void))send_alert},
    {0, NULL}};

static struct end client, server;

static int server_name(SSL *ssl, int *alert, void *arg) {
  (void)alert;
  (void)arg;
  const char *name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
  if (!server.asked_name++) {
    printf("  server: asked for %s\n", name ? name : "(none)");
  }
  return SSL_TLSEXT_ERR_OK;
}

static int choose_alpn(SSL *ssl, const unsigned char **out,
                       unsigned char *outlen, const unsigned char *in,
                       unsigned int inlen, void *arg) {
  (void)ssl;
  (void)arg;
  static const unsigned char ours[] = "\x02h3";
  unsigned char *chosen;
  int found = SSL_select_next_proto(&chosen, outlen, ours, 3, in, inlen);
  if (!server.asked_protocol++) {
    printf("  server: common protocol %d\n", found == OPENSSL_NPN_NEGOTIATED);
  }
  if (found != OPENSSL_NPN_NEGOTIATED) {
    return SSL_TLSEXT_ERR_ALERT_FATAL;
  }
  *out = chosen;
  return SSL_TLSEXT_ERR_OK;
}

static int waits;

static int choose_certificate(SSL *ssl, void *arg) {
  (void)ssl;
  (void)arg;
  if (waits > 0) {
    waits--;
    printf("  server: no certificate yet\n");
    return -1;
  }
  return 1;
}

static SSL_CTX *new_context(int is_server) {
  SSL_CTX *ctx =
      SSL_CTX_new(is_server ? TLS_server_method() : TLS_client_method());
  check(ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_load_verify_locations(ctx, "test-ca/rsa/ca.cert", NULL), "CA");
  if (is_server) {
    check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert"),
          "certificate");
    check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                      SSL_FILETYPE_PEM),
          "key");
    SSL_CTX_set_tlsext_servername_callback(ctx, server_name);
    SSL_CTX_set_alpn_select_cb(ctx, choose_alpn, NULL);
    SSL_CTX_set_num_tickets(ctx, 1);
    check(SSL_CTX_set_session_id_context(ctx, (void *)"quic", 4), "context");
  } else {
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    /* The client does not compress its own certificate, which this test does
     * not check. */
    SSL_CTX_set_options(ctx, SSL_OP_NO_TX_CERTIFICATE_COMPRESSION);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
  }
  if (engine_lacks("post-quantum")) {
    /* The default groups differ then, and the callbacks print the group. */
    check(SSL_CTX_set1_groups_list(ctx, "X25519:P-256"), "groups");
  }
  return ctx;
}

static void start(struct end *end, SSL_CTX *ctx, const struct options *options,
                  int is_server) {
  memset(end, 0, sizeof(*end));
  end->name = is_server ? "server" : "client";
  end->server = is_server;
  end->options = options;
  end->fault = is_server ? options->server_fault : options->client_fault;
  end->alert = -1;
  end->ssl = SSL_new(ctx);
  check(end->ssl != NULL, "SSL_new");
  if (is_server) {
    SSL_set_accept_state(end->ssl);
  } else {
    SSL_set_connect_state(end->ssl);
  }
  check(SSL_set_quic_tls_cbs(end->ssl, callbacks, end), "callbacks");
  if (!options->no_params &&
      !(is_server && (options->late_params || options->secret_params))) {
    check(SSL_set_quic_tls_transport_params(
              end->ssl,
              !is_server              ? client_params
              : options->other_params ? other_params
                                      : server_params,
              is_server ? sizeof(server_params) : sizeof(client_params)),
          "parameters");
  }
}

static void show_errors(const struct end *end) {
  unsigned long error = ERR_peek_error();
  printf("  %s: failed, an error is queued %d\n", end->name, error != 0);
  ERR_clear_error();
}

/* Returns 0 if it cannot go on. */
static int step(struct end *end) {
  ERR_clear_error();
  int ret =
      end->done ? SSL_read(end->ssl, NULL, 0) : SSL_do_handshake(end->ssl);
  if (ret == 1 && !end->done) {
    printf("  %s: finished, %d\n", end->name, SSL_is_init_finished(end->ssl));
    end->done = 1;
    return 1;
  }
  int error = SSL_get_error(end->ssl, ret);
  switch (error) {
  case SSL_ERROR_WANT_READ:
  case SSL_ERROR_WANT_WRITE:
    return 1;
  case SSL_ERROR_WANT_X509_LOOKUP:
    printf("  %s: waits for a certificate\n", end->name);
    return 1;
  default:
    printf("  %s: returned %d, error %d\n", end->name, ret, error);
    show_errors(end);
    return 0;
  }
}

static int all_read(const struct end *end) {
  for (int i = 0; i < LEVELS; i++) {
    if (end->in[i].used != end->in[i].len) {
      return 0;
    }
  }
  return 1;
}

static SSL_SESSION *last_session;

static int new_session(SSL *ssl, SSL_SESSION *session) {
  (void)ssl;
  printf("  client: a session, resumable %d\n",
         SSL_SESSION_is_resumable(session));
  SSL_SESSION_free(last_session);
  last_session = session;
  return 1;
}

static void connection(const char *title, const struct options *options,
                       SSL_CTX *client_ctx, SSL_CTX *server_ctx,
                       SSL_SESSION *session) {
  printf("%s\n", title);
  waits = options->wait_for_certificate;
  start(&client, client_ctx, options, 0);
  start(&server, server_ctx, options, 1);
  client.peer = &server;
  server.peer = &client;

  const char *alpn = options->client_alpn ? options->client_alpn : "\x02h3";
  check(SSL_set_alpn_protos(client.ssl, (const unsigned char *)alpn,
                            strlen(alpn)) == 0,
        "ALPN");
  SSL_set_tlsext_host_name(client.ssl, "testserver.com");
  if (options->client_groups) {
    check(SSL_set1_groups_list(client.ssl, options->client_groups), "groups");
  }
  if (options->server_groups) {
    check(SSL_set1_groups_list(server.ssl, options->server_groups), "groups");
  }
  if (options->client_ciphers) {
    check(SSL_set_ciphersuites(client.ssl, options->client_ciphers), "suites");
  }
  if (options->server_ciphers) {
    check(SSL_set_ciphersuites(server.ssl, options->server_ciphers), "suites");
  }
  if (options->max_version) {
    SSL_set_max_proto_version(client.ssl, options->max_version);
  }
  if (options->client_certificate) {
    SSL_set_verify(server.ssl,
                   SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    if (options->client_certificate > 1) {
      BIO *file = BIO_new_file("test-ca/rsa/client.cert", "r");
      X509 *cert = PEM_read_bio_X509(file, NULL, NULL, NULL);
      check(SSL_use_certificate(client.ssl, cert), "certificate");
      X509_free(cert);
      BIO_free(file);
      check(SSL_use_PrivateKey_file(client.ssl, "test-ca/rsa/client.key",
                                    SSL_FILETYPE_PEM),
            "key");
    }
  }
  if (options->untrusted) {
    X509_STORE *store = X509_STORE_new();
    check(SSL_set1_verify_cert_store(client.ssl, store), "store");
    X509_STORE_free(store);
  }
  if (session != NULL) {
    check(SSL_set_session(client.ssl, session), "session");
  }

  int going = 1;
  for (int i = 0; i < 20000 && going; i++) {
    going = step(&client) && step(&server);
    if (client.done && server.done && all_read(&client) && all_read(&server)) {
      break;
    }
  }

  if (client.done && server.done) {
    int same = 1;
    for (int level = 2; level < LEVELS; level++) {
      for (int direction = 0; direction < 2; direction++) {
        size_t len = client.secret_len[level][direction];
        same &= len != 0 && len == server.secret_len[level][!direction] &&
                memcmp(client.secrets[level][direction],
                       server.secrets[level][!direction], len) == 0;
      }
    }
    const unsigned char *protocol;
    unsigned int protocol_len;
    SSL_get0_alpn_selected(client.ssl, &protocol, &protocol_len);
    X509 *peer = SSL_get0_peer_certificate(server.ssl);
    printf("  connected: same secrets %d, %s, protocol %.*s, resumed %d %d, "
           "client certificate %d, is QUIC %d\n",
           same, SSL_get_version(client.ssl), (int)protocol_len, protocol,
           SSL_session_reused(client.ssl), SSL_session_reused(server.ssl),
           peer != NULL, SSL_is_quic(client.ssl));
    printf("  too late for parameters %d\n",
           SSL_set_quic_tls_transport_params(server.ssl, server_params, 1));
    for (int i = 0; i < 2; i++) {
      ERR_clear_error();
      int ret = SSL_shutdown(client.ssl);
      printf("  client: shutdown %d, error %d, state %d\n", ret,
             ret < 0 ? SSL_get_error(client.ssl, ret) : 0,
             SSL_get_shutdown(client.ssl));
    }
  }
  SSL_free(client.ssl);
  SSL_free(server.ssl);
  ERR_clear_error();
}

static void mistakes(void) {
  printf("mistakes\n");
  SSL_CTX *ctx = new_context(0);
  SSL *ssl = SSL_new(ctx);
  SSL_set_connect_state(ssl);
  printf("  parameters first %d",
         SSL_set_quic_tls_transport_params(ssl, client_params, 1));
  printf(", reason %d\n", ERR_GET_REASON(ERR_get_error()));
  printf("  early data first %d", SSL_set_quic_tls_early_data_enabled(ssl, 1));
  printf(", reason %d\n", ERR_GET_REASON(ERR_get_error()));
  for (size_t missing = 0; missing < LEN(callbacks) - 1; missing++) {
    OSSL_DISPATCH some[LEN(callbacks)];
    size_t count = 0;
    for (size_t i = 0; i < LEN(callbacks); i++) {
      if (i != missing) {
        some[count++] = callbacks[i];
      }
    }
    SSL *other = SSL_new(ctx);
    printf("  without callback %zu: %d", missing,
           SSL_set_quic_tls_cbs(other, some, NULL));
    printf(", reason %d\n", ERR_GET_REASON(ERR_get_error()));
    SSL_free(other);
  }
  printf("  callbacks %d", SSL_set_quic_tls_cbs(ssl, callbacks, NULL));
  printf(", again %d\n", SSL_set_quic_tls_cbs(ssl, callbacks, NULL));
  printf("  least version %x, BIO %d\n", (int)SSL_get_min_proto_version(ssl),
         SSL_get_rbio(ssl) != NULL);
  printf("  early data off %d, on %d\n",
         SSL_set_quic_tls_early_data_enabled(ssl, 0),
         SSL_set_quic_tls_early_data_enabled(ssl, 1));
  ERR_clear_error();
  SSL_free(ssl);
  SSL_CTX_free(ctx);

  ctx = new_context(1);
  ssl = SSL_new(ctx);
  SSL_set_accept_state(ssl);
  check(SSL_set_quic_tls_cbs(ssl, callbacks, NULL), "callbacks");
  printf("  server's early data off %d, on %d\n",
         SSL_set_quic_tls_early_data_enabled(ssl, 0),
         SSL_set_quic_tls_early_data_enabled(ssl, 1));
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  mistakes();

  SSL_CTX *client_ctx = new_context(0);
  SSL_CTX *server_ctx = new_context(1);
  SSL_CTX_sess_set_new_cb(client_ctx, new_session);

#define CONNECT(title, ...)                                                    \
  do {                                                                         \
    struct options options = {__VA_ARGS__};                                    \
    connection(title, &options, client_ctx, server_ctx, NULL);                 \
  } while (0)

  CONNECT("plain", 0);
  struct options other = {.other_params = 1};
  SSL_SESSION *session = last_session;
  last_session = NULL;
  connection("resumed", &other, client_ctx, server_ctx, session);
  SSL_SESSION_free(session);
  /* not to be mistaken for the parameters in the session */
  other.piece = 5;
  other.other_params = 0;
  session = last_session;
  last_session = NULL;
  connection("resumed in pieces", &other, client_ctx, server_ctx, session);
  SSL_SESSION_free(session);
  /* the resumed server sets its parameters in the handshake secret */
  struct options late = {.secret_params = 1};
  session = last_session;
  last_session = NULL;
  connection("resumed, parameters set late", &late, client_ctx, server_ctx,
             session);
  SSL_SESSION_free(session);

  CONNECT("in small pieces", .piece = 100);
  CONNECT("byte by byte", .piece = 1);
  CONNECT("parameters set late", .late_params = 1);
  CONNECT("parameters set in the handshake secret", .secret_params = 1);
  CONNECT("parameters set late, and again", .late_params = 1,
          .secret_params = 1);
  CONNECT("ServerHello in pieces, parameters set late", .secret_params = 1,
          .first_piece = 10);
  CONNECT("retry, parameters set late", .client_groups = "X25519:P-256",
          .server_groups = "P-256", .secret_params = 1);
  CONNECT("retry for another group", .client_groups = "X25519:P-256",
          .server_groups = "P-256");
  CONNECT("retry in pieces", .client_groups = "X25519:P-256",
          .server_groups = "P-256", .piece = 7);
  CONNECT("SHA-256 suite", .server_ciphers = "TLS_AES_128_GCM_SHA256");
  CONNECT(
      "ChaCha20",
      .client_ciphers = "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
      .server_ciphers = "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256");
  CONNECT("client certificate", .client_certificate = 2);
  CONNECT("client certificate missing", .client_certificate = 1);
  CONNECT("untrusted server", .untrusted = 1);
  CONNECT("no common protocol", .client_alpn = "\x02h2");
  CONNECT("no common group", .client_groups = "X25519",
          .server_groups = "P-256");
  CONNECT("client without TLS 1.3", .max_version = TLS1_2_VERSION);

  SSL_CTX_set_cert_cb(server_ctx, choose_certificate, NULL);
  CONNECT("certificate chosen later", .wait_for_certificate = 2);
  SSL_CTX_set_cert_cb(server_ctx, NULL, NULL);

  CONNECT("server fails after setting its parameters", .secret_params = 1,
          .server_fault = SECRET);

  static const char *const faults[] = {"",        "send",   "receive",
                                       "release", "secret", "params"};
  for (int fault = SEND; fault <= PARAMS; fault++) {
    char title[64];
    snprintf(title, sizeof(title), "client callback fails: %s", faults[fault]);
    CONNECT(title, .client_fault = fault);
    snprintf(title, sizeof(title), "server callback fails: %s", faults[fault]);
    CONNECT(title, .server_fault = fault);
  }

  SSL_SESSION_free(last_session);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
  return 0;
}

#else

int main(void) {
  printf("not in this version of OpenSSL\n");
  return 0;
}

#endif
