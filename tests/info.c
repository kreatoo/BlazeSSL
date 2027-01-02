/**
 * Calls the functions that report or accept settings without changing the
 * handshake, and prints what each returns and the errors it queues. The output
 * must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/comp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

/* Some of these are deprecated, and that is what is being tested. */
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

/** Print the errors on the queue, which is then empty. */
static void queued(const char *what) {
  unsigned long e;
  int n = 0;
  while ((e = ERR_get_error()) != 0) {
    printf("  %s: lib %d reason %d\n", what, ERR_GET_LIB(e), ERR_GET_REASON(e));
    n++;
  }
  printf("%s queued %d\n", what, n);
}

static void info_a(const SSL *ssl, int type, int val) {
  (void)ssl;
  (void)type;
  (void)val;
}

static void info_b(const SSL *ssl, int type, int val) {
  (void)ssl;
  (void)type;
  (void)val;
}

static void info_callbacks(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  check(ctx != NULL, "ctx");
  printf("ctx callback at start %d\n", SSL_CTX_get_info_callback(ctx) == NULL);
  SSL_CTX_set_info_callback(ctx, info_a);
  printf("ctx callback %d\n", SSL_CTX_get_info_callback(ctx) == info_a);

  /* made after the callback was set, so it has it */
  SSL *made = SSL_new(ctx);
  check(made != NULL, "made");
  printf("new ssl has ctx callback %d\n",
         SSL_get_info_callback(made) == info_a);
  SSL_set_info_callback(made, info_b);
  printf("ssl callback %d, ctx still %d\n",
         SSL_get_info_callback(made) == info_b,
         SSL_CTX_get_info_callback(ctx) == info_a);

#if OPENSSL_VERSION_NUMBER >= 0x30200000L /* older ones crash */
  printf("null ssl callback %d\n", SSL_get_info_callback(NULL) == NULL);
  queued("null ssl callback");
#endif

  SSL_free(made);
  SSL_CTX_free(ctx);
}

static void read_ahead(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(ctx);
  check(ssl != NULL, "ssl");
  printf("read ahead at start %d\n", SSL_get_read_ahead(ssl));
  SSL_set_read_ahead(ssl, 1);
  printf("read ahead set %d\n", SSL_get_read_ahead(ssl));
  SSL_set_read_ahead(ssl, 0);
  printf("read ahead cleared %d\n", SSL_get_read_ahead(ssl));
#if OPENSSL_VERSION_NUMBER >= 0x30200000L /* older ones crash */
  printf("read ahead null ssl %d\n", SSL_get_read_ahead(NULL));
  SSL_set_read_ahead(NULL, 1);
  queued("read ahead null ssl");
#endif
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

static void record_state(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(ctx);
  printf("rstate %s / %s\n", SSL_rstate_string(ssl),
         SSL_rstate_string_long(ssl));
#if OPENSSL_VERSION_NUMBER >= 0x30200000L /* older ones crash */
  printf("rstate null %d %d\n", SSL_rstate_string(NULL) == NULL,
         SSL_rstate_string_long(NULL) == NULL);
  queued("rstate null");
#endif
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

static void buffers(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(ctx);
  SSL_set_debug(ssl, 1);
  SSL_CTX_set_default_read_buffer_len(ctx, 4096);
  SSL_set_default_read_buffer_len(ssl, 4096);
  queued("debug and buffer length");
  printf("read ahead after them %d\n", SSL_get_read_ahead(ssl));
  printf("alloc %d, free %d\n", SSL_alloc_buffers(ssl), SSL_free_buffers(ssl));
#if OPENSSL_VERSION_NUMBER >= 0x30200000L /* older ones crash */
  printf("alloc null %d, free null %d\n", SSL_alloc_buffers(NULL),
         SSL_free_buffers(NULL));
  queued("buffers null");
#endif
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

/** Connect two SSL objects over a BIO pair, which needs the certificate from
 * test-ca. */
static void connect_pair(SSL **client, SSL **server, SSL_CTX *cctx,
                         SSL_CTX *sctx) {
  BIO *cbio = NULL, *sbio = NULL;
  check(BIO_new_bio_pair(&cbio, 0, &sbio, 0), "BIO pair");
  *client = SSL_new(cctx);
  *server = SSL_new(sctx);
  check(*client && *server, "pair objects");
  SSL_set_bio(*client, cbio, cbio);
  SSL_set_bio(*server, sbio, sbio);
  SSL_set_connect_state(*client);
  SSL_set_accept_state(*server);
  for (int i = 0; i < 20; i++) {
    int c = SSL_do_handshake(*client);
    int s = SSL_do_handshake(*server);
    if (c == 1 && s == 1)
      return;
  }
  printf("handshake did not finish\n");
  exit(1);
}

/** Print the alerts that the connection sends or receives. */
static void alerts(const SSL *ssl, int where, int value) {
  (void)ssl;
  if (where & SSL_CB_ALERT) {
    printf("  alert %s %d\n", (where & SSL_CB_WRITE) ? "sent" : "received",
           value);
  }
}

/**
 * A client that does not trust the server's certificate fails, and sends an
 * alert, which the info callback reports once it is written.
 */
static void client_alert_sent(void) {
  printf("client alert sent\n");
  SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
  check(cctx && sctx, "contexts");
  SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
  SSL_CTX_set_info_callback(cctx, alerts);
  check(SSL_CTX_use_certificate_chain_file(sctx, "test-ca/rsa/server.cert"),
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(sctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM),
        "key");
  BIO *cbio = NULL, *sbio = NULL;
  check(BIO_new_bio_pair(&cbio, 0, &sbio, 0), "BIO pair");
  SSL *client = SSL_new(cctx);
  SSL *server = SSL_new(sctx);
  check(client && server, "objects");
  SSL_set_bio(client, cbio, cbio);
  SSL_set_bio(server, sbio, sbio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  int failed = 0;
  for (int i = 0; i < 20 && !failed; i++) {
    if (SSL_do_handshake(client) <= 0) {
      failed = 1;
    }
    SSL_do_handshake(server);
  }
  printf("client failed %d\n", failed);
  ERR_clear_error();
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

/** Print the start and the end of a handshake, with what the callback can ask.
 */
static void handshakes(const SSL *ssl, int where, int value) {
  if (where & (SSL_CB_HANDSHAKE_START | SSL_CB_HANDSHAKE_DONE)) {
    printf("  %s: handshake %s, where %d, value %d, in init %d\n",
           SSL_is_server(ssl) ? "server" : "client",
           (where & SSL_CB_HANDSHAKE_START) ? "starts" : "is done", where,
           value, SSL_in_init(ssl));
    /* A documented difference: a server of TLS 1.3 has sent its tickets by
     * now with BlazeSSL, and has not with OpenSSL. */
    if (!SSL_is_server(ssl) || SSL_version(ssl) != TLS1_3_VERSION) {
      printf("    finished %d\n", SSL_is_init_finished(ssl));
    }
  }
  if (where & SSL_CB_HANDSHAKE_DONE) {
    printf("    %s, %s, resumed %d\n", SSL_get_version(ssl),
           SSL_CIPHER_get_name(SSL_get_current_cipher(ssl)),
           SSL_session_reused((SSL *)ssl));
  }
}

static void handshake_events(int version) {
  printf("handshake events, version %x\n", version);
  SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
  check(SSL_CTX_use_certificate_chain_file(sctx, "test-ca/rsa/server.cert"),
        "cert");
  check(SSL_CTX_use_PrivateKey_file(sctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM),
        "key");
  check(SSL_CTX_set_max_proto_version(cctx, version), "version");
  check(SSL_CTX_set_cipher_list(cctx, "ECDHE-RSA-AES128-GCM-SHA256"), "cipher");
  check(SSL_CTX_set_ciphersuites(cctx, "TLS_AES_128_GCM_SHA256"), "suite");
  SSL_CTX_set_info_callback(cctx, handshakes);
  SSL_CTX_set_info_callback(sctx, handshakes);
  SSL *client, *server;
  connect_pair(&client, &server, cctx, sctx);
  printf("  again: %d\n", SSL_do_handshake(client));
  char buf[8];
  SSL_write(server, "data", 4);
  printf("  read %d\n", SSL_read(client, buf, sizeof buf));
  SSL_SESSION *session = SSL_get1_session(client);
  SSL_shutdown(client);
  SSL_shutdown(server);
  SSL_free(server);
  SSL_free(client);

  BIO *cbio = NULL, *sbio = NULL;
  check(BIO_new_bio_pair(&cbio, 0, &sbio, 0), "BIO pair");
  client = SSL_new(cctx);
  server = SSL_new(sctx);
  SSL_set_bio(client, cbio, cbio);
  SSL_set_bio(server, sbio, sbio);
  SSL_set_session(client, session);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  /* the handshake runs inside SSL_read and SSL_write too */
  for (int i = 0; i < 4; i++) {
    SSL_read(client, buf, sizeof buf);
    SSL_read(server, buf, sizeof buf);
  }
  ERR_clear_error();
  SSL_SESSION_free(session);
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

static void free_with_pending_data(void) {
  SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
  check(SSL_CTX_use_certificate_chain_file(sctx, "test-ca/rsa/server.cert"),
        "cert");
  check(SSL_CTX_use_PrivateKey_file(sctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM),
        "key");
  SSL *client, *server;
  connect_pair(&client, &server, cctx, sctx);

  check(SSL_write(client, "hello", 5) == 5, "write");
  char buf[8] = {0};
  check(SSL_read(server, buf, 1) == 1, "first byte");
  printf("pending after one byte %d\n", SSL_pending(server));
  printf("free with data waiting %d\n", SSL_free_buffers(server));
  queued("free with data waiting");
  check(SSL_read(server, buf + 1, 4) == 4, "rest");
  printf("free when drained %d\n", SSL_free_buffers(server));
  queued("free when drained");

  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

static void compression(void) {
  printf("add with NULL method %d\n",
         SSL_COMP_add_compression_method(200, NULL));
  queued("add with NULL method");
  const COMP_METHOD *zlib = COMP_zlib();
  printf("zlib is there %d\n", zlib != NULL);
  printf("name of NULL %d\n", SSL_COMP_get_name(NULL) == NULL);
  if (zlib != NULL)
    printf("name of zlib %s\n", SSL_COMP_get_name(zlib));
#if OPENSSL_VERSION_NUMBER >= 0x30200000L /* older ones crash */
  printf("current expansion %d\n", SSL_get_current_expansion(NULL) == NULL);
#endif
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(ctx);
  printf("current expansion of ssl %d\n",
         SSL_get_current_expansion(ssl) == NULL);
  queued("current expansion");
  SSL_add_ssl_module();
  queued("add ssl module");
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

static void new_ex(void) {
  SSL_CTX *ctx = SSL_CTX_new_ex(NULL, NULL, NULL);
  printf("new_ex with no method %d\n", ctx == NULL);
  queued("new_ex with no method");
  ctx = SSL_CTX_new_ex(NULL, "", TLS_method());
  printf("new_ex with empty query %d\n", ctx != NULL);
  SSL_CTX_free(ctx);
  /* stunnel asks for this */
  ctx = SSL_CTX_new_ex(NULL, "fips!=yes", TLS_method());
  printf("new_ex without FIPS %d\n", ctx != NULL);
  SSL_CTX_free(ctx);
  ctx = SSL_CTX_new_ex(NULL, "provider=default", TLS_method());
  printf("new_ex with the default provider %d\n", ctx != NULL);
  printf("its method is TLS_method %d\n",
         SSL_CTX_get_ssl_method(ctx) == TLS_method());
  SSL_CTX_free(ctx);
}

static void set_version(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL *before = SSL_new(ctx);
  /* the count itself differs, as the lists differ; only the relations are
   * compared */
  int default_ciphers = sk_SSL_CIPHER_num(SSL_get_ciphers(before));
  check(SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES128-GCM-SHA256"),
        "cipher list");
  SSL *narrow = SSL_new(ctx);
  printf("narrowed below default %d\n",
         sk_SSL_CIPHER_num(SSL_get_ciphers(narrow)) < default_ciphers);

  printf("set version %d\n", SSL_CTX_set_ssl_version(ctx, TLS_client_method()));
  printf("ctx method is client %d\n",
         SSL_CTX_get_ssl_method(ctx) == TLS_client_method());
  SSL *after = SSL_new(ctx);
  printf("cipher count back to default %d\n",
         sk_SSL_CIPHER_num(SSL_get_ciphers(after)) == default_ciphers);
  queued("set version");

  SSL_free(before);
  SSL_free(narrow);
  SSL_free(after);
  SSL_CTX_free(ctx);
}

static void set_method(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  SSL *ssl = SSL_new(ctx);
#if OPENSSL_VERSION_NUMBER >= 0x30200000L /* older ones crash */
  printf("set method on NULL ssl %d\n", SSL_set_ssl_method(NULL, TLS_method()));
  queued("set method on NULL ssl");
#endif
  printf("client before %d\n", SSL_is_server(ssl));
  /* the same version: the role stays, as OpenSSL does not work it out again */
  printf("set server method %d\n",
         SSL_set_ssl_method(ssl, TLS_server_method()));
  printf("server after same version %d\n", SSL_is_server(ssl));
  printf("method is server %d\n",
         SSL_get_ssl_method(ssl) == TLS_server_method());
  queued("set method");
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

static void conf_argv(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL_CONF_CTX *cctx = SSL_CONF_CTX_new();
  SSL_CONF_CTX_set_flags(cctx, SSL_CONF_FLAG_CLIENT | SSL_CONF_FLAG_SERVER);
  SSL_CONF_CTX_set_ssl_ctx(cctx, ctx);

  char *args[] = {"-min_protocol", "TLSv1.2", "-max_protocol",
                  "TLSv1.3",       "left",    NULL};
  char **p = args;
  int argc = 5;
  int rv = SSL_CONF_cmd_argv(cctx, &argc, &p);
  printf("min_protocol: %d, %d left, next %s\n", rv, argc, *p);
  rv = SSL_CONF_cmd_argv(cctx, &argc, &p);
  printf("max_protocol: %d, %d left, next %s\n", rv, argc, *p);
  rv = SSL_CONF_cmd_argv(cctx, &argc, &p);
  printf("unknown: %d, %d left, next %s\n", rv, argc, *p);

  char *flag[] = {"-no_ticket", NULL};
  char **q = flag;
  rv = SSL_CONF_cmd_argv(cctx, NULL, &q);
  printf("flag without a count: %d, now %s\n", rv,
         q == flag ? "same" : "moved");

  int none = 0;
  char **r = args;
  printf("no arguments left: %d, %d\n", SSL_CONF_cmd_argv(cctx, &none, &r),
         none);
  int negative = -1;
  printf("negative count: %d\n", SSL_CONF_cmd_argv(cctx, &negative, &r));

  char *bad[] = {"-min_protocol", "not-a-version", NULL};
  char **s = bad;
  int bad_count = 2;
  rv = SSL_CONF_cmd_argv(cctx, &bad_count, &s);
  printf("bad value: %d, %d left\n", rv, bad_count);
  queued("bad value");

  SSL_CONF_CTX_free(cctx);
  SSL_CTX_free(ctx);
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  info_callbacks();
  client_alert_sent();
  handshake_events(TLS1_2_VERSION);
  handshake_events(TLS1_3_VERSION);
  read_ahead();
  record_state();
  buffers();
  free_with_pending_data();
  compression();
  new_ex();
  set_version();
  set_method();
  conf_argv();
  return 0;
}
