/**
 * Calls SSL_dup, SSL_config, SSL_CTX_config, the renegotiation refusals and the
 * compression list, and prints what they return and the reasons queued. The
 * output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/safestack.h>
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

static const char config_text[] = "openssl_conf = openssl_init\n"
                                  "\n"
                                  "[openssl_init]\n"
                                  "ssl_conf = ssl_sect\n"
                                  "\n"
                                  "[ssl_sect]\n"
                                  "server = server_sect\n"
                                  "client = client_sect\n"
                                  "\n"
                                  "[server_sect]\n"
                                  "MinProtocol = TLSv1.2\n"
                                  "MaxProtocol = TLSv1.3\n"
                                  "Options = NoTicket\n"
                                  "\n"
                                  "[client_sect]\n"
                                  "MaxProtocol = TLSv1.2\n";

static int verify_cb(int ok, X509_STORE_CTX *store) {
  (void)store;
  return ok;
}

static void info_cb(const SSL *ssl, int where, int ret) {
  (void)ssl;
  (void)where;
  (void)ret;
}

static int ex_index = -1, fail_index = -1, dup_calls = 0;
static int stored = 42;

static int copy_ex(CRYPTO_EX_DATA *to, const CRYPTO_EX_DATA *from,
                   void **from_d, int idx, long argl, void *argp) {
  (void)to;
  (void)from;
  (void)from_d;
  (void)idx;
  (void)argl;
  (void)argp;
  dup_calls++;
  return 1;
}

static int refuse_ex(CRYPTO_EX_DATA *to, const CRYPTO_EX_DATA *from,
                     void **from_d, int idx, long argl, void *argp) {
  (void)to;
  (void)from;
  (void)from_d;
  (void)idx;
  (void)argl;
  (void)argp;
  dup_calls++;
  return 0;
}

/* The reason of the error at the front of the queue, which is then taken. */
static void reason(const char *what) {
  unsigned long e = ERR_get_error();
  printf("%s reason %d\n", what, ERR_GET_REASON(e));
  ERR_clear_error();
}

static void duplicate_settings(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  check(ctx != NULL, "ctx");
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, verify_cb);
  SSL_CTX_set_security_level(ctx, 2);
  SSL *ssl = SSL_new(ctx);
  check(ssl != NULL, "ssl");
  SSL_set_verify(ssl, SSL_VERIFY_PEER, verify_cb);
  SSL_set_verify_depth(ssl, 3);
  SSL_set_options(ssl, SSL_OP_NO_TICKET);
  SSL_set_mode(ssl, SSL_MODE_AUTO_RETRY);
  SSL_set_read_ahead(ssl, 1);
  SSL_set_max_cert_list(ssl, 40000);
  SSL_set_security_level(ssl, 1);
  SSL_set_info_callback(ssl, info_cb);
  SSL_set_min_proto_version(ssl, TLS1_2_VERSION);
  check(SSL_set_ex_data(ssl, ex_index, &stored), "ex data");

  SSL *dup = SSL_dup(ssl);
  check(dup != NULL, "dup");
  printf("dup is new %d\n", dup != ssl);
  printf("same ctx %d\n", SSL_get_SSL_CTX(dup) == ctx);
  printf("verify mode %d\n",
         SSL_get_verify_mode(dup) == SSL_get_verify_mode(ssl));
  printf("verify depth %d\n", SSL_get_verify_depth(dup));
  printf("verify callback %d\n", SSL_get_verify_callback(dup) == verify_cb);
  printf("options %d\n", SSL_get_options(dup) == SSL_get_options(ssl));
  printf("mode %d\n", SSL_get_mode(dup) == SSL_get_mode(ssl));
  printf("read ahead %d\n", SSL_get_read_ahead(dup));
  printf("max cert list %d\n",
         SSL_get_max_cert_list(dup) == SSL_get_max_cert_list(ssl));
  printf("security level %d\n", SSL_get_security_level(dup));
  printf("min version %x\n", (unsigned)SSL_get_min_proto_version(dup));
  printf("info callback %d\n", SSL_get_info_callback(dup) == info_cb);
  printf("ex data %d\n", SSL_get_ex_data(dup, ex_index) == &stored);
  printf("dup calls %d\n", dup_calls);
  SSL_free(dup);

  /* A duplication callback that refuses makes the copy fail. */
  fail_index = SSL_get_ex_new_index(0, NULL, NULL, refuse_ex, NULL);
  check(fail_index >= 0, "fail index");
  check(SSL_set_ex_data(ssl, fail_index, &stored), "fail ex data");
  dup_calls = 0;
  printf("refused copy is null %d\n", SSL_dup(ssl) == NULL);
  printf("refusing callback ran %d\n", dup_calls > 0);

  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

static void started_handshake(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  SSL *ssl = SSL_new(ctx);
  BIO *mem = BIO_new(BIO_s_mem());
  check(ssl != NULL && mem != NULL, "started");
  SSL_set_bio(ssl, mem, mem);
  SSL_set_connect_state(ssl);
  int rc = SSL_do_handshake(ssl);
  printf("handshake waits %d\n", rc <= 0);
  printf("waits for read %d\n", SSL_get_error(ssl, rc) == SSL_ERROR_WANT_READ);

  SSL *again = SSL_dup(ssl);
  printf("started is shared %d\n", again == ssl);
  printf("still in init %d\n", SSL_in_init(ssl));
  SSL_free(again);
  printf("after one free in init %d\n", SSL_in_init(ssl));
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

static void bio_copy(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  BIO *bio = BIO_new_ssl(ctx, 1);
  check(bio != NULL, "BIO_new_ssl");
  BIO *copy = BIO_dup_chain(bio);
  printf("chain copied %d\n", copy != NULL);
  SSL *ssl = NULL;
  BIO_get_ssl(copy, &ssl);
  printf("copy has ssl %d\n", ssl != NULL);
  printf("copy same ctx %d\n", ssl != NULL && SSL_get_SSL_CTX(ssl) == ctx);
  BIO_free_all(copy);
  BIO_free_all(bio);
  SSL_CTX_free(ctx);
}

static int finish(SSL *client, SSL *server) {
  for (int i = 0; i < 20; i++) {
    int c = SSL_do_handshake(client);
    int s = SSL_do_handshake(server);
    if (c == 1 && s == 1) {
      return 1;
    }
  }
  return 0;
}

static SSL_CTX *server_ctx(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(ctx != NULL, "server ctx");
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert"),
        "server certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM),
        "server key");
  return ctx;
}

/* Connects a client and a server with the given versions, over a BIO pair. */
static void connect_pair(int max_version, SSL **client_out, SSL **server_out,
                         SSL_CTX **client_ctx_out, SSL_CTX **server_ctx_out) {
  SSL_CTX *sctx = server_ctx();
  SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
  check(cctx != NULL, "client ctx");
  SSL_CTX_set_max_proto_version(sctx, max_version);
  SSL_CTX_set_max_proto_version(cctx, max_version);
  SSL *client = SSL_new(cctx);
  SSL *server = SSL_new(sctx);
  BIO *cbio, *sbio;
  check(client != NULL && server != NULL, "pair");
  check(BIO_new_bio_pair(&cbio, 0, &sbio, 0), "bio pair");
  SSL_set_bio(client, cbio, cbio);
  SSL_set_bio(server, sbio, sbio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  check(finish(client, server), "handshake");
  *client_out = client;
  *server_out = server;
  *client_ctx_out = cctx;
  *server_ctx_out = sctx;
}

static void renegotiation(void) {
  SSL *client, *server;
  SSL_CTX *cctx, *sctx;

  connect_pair(TLS1_3_VERSION, &client, &server, &cctx, &sctx);
  printf("tls 1.3 version %x\n", SSL_version(client));
  ERR_clear_error();
  int rc = SSL_renegotiate(client);
  printf("renegotiate %d\n", rc);
  reason("tls 1.3 renegotiate");
  rc = SSL_renegotiate_abbreviated(client);
  printf("abbreviated %d\n", rc);
  reason("tls 1.3 abbreviated");
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);

  connect_pair(TLS1_2_VERSION, &client, &server, &cctx, &sctx);
  printf("tls 1.2 version %x\n", SSL_version(client));
  SSL_set_options(client, SSL_OP_NO_RENEGOTIATION);
  ERR_clear_error();
  rc = SSL_renegotiate(client);
  printf("no renegotiation %d\n", rc);
  reason("no renegotiation");
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

static void compression(void) {
  void *first = OPENSSL_sk_new_null();
  void *second = OPENSSL_sk_new_null();
  check(first != NULL && second != NULL, "stacks");
  (void)SSL_COMP_set0_compression_methods(first);
  printf("get is first %d\n",
         (void *)SSL_COMP_get_compression_methods() == first);
  void *previous = SSL_COMP_set0_compression_methods(second);
  printf("previous was first %d\n", previous == first);
  printf("get is second %d\n",
         (void *)SSL_COMP_get_compression_methods() == second);
}

static void configuration(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  check(ctx != NULL, "config ctx");
  ERR_clear_error();
  int configured = SSL_CTX_config(ctx, "server");
  printf("ctx config %d\n", configured);
  ERR_print_errors_fp(stdout);
  printf("ctx min %x max %x\n", (unsigned)SSL_CTX_get_min_proto_version(ctx),
         (unsigned)SSL_CTX_get_max_proto_version(ctx));
  printf("ctx no ticket %d\n",
         (SSL_CTX_get_options(ctx) & SSL_OP_NO_TICKET) != 0);

  SSL *ssl = SSL_new(ctx);
  check(ssl != NULL, "config ssl");
  printf("config client %d\n", SSL_config(ssl, "client"));
  printf("ssl max %x\n", (unsigned)SSL_get_max_proto_version(ssl));
  ERR_clear_error();
  printf("unknown name %d\n", SSL_config(ssl, "missing"));
  reason("unknown name");
  printf("ctx unknown name %d\n", SSL_CTX_config(ctx, "missing"));
  reason("ctx unknown name");
  printf("null ssl %d\n", SSL_config(NULL, "server"));
  reason("null ssl");

  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);

  /* Written before OpenSSL loads its configuration, which it does on first use.
   */
  char path[64];
  snprintf(path, sizeof path, "/tmp/blazessl-dup-%d.cnf", (int)getpid());
  FILE *file = fopen(path, "w");
  check(file != NULL, "config file");
  check(fputs(config_text, file) >= 0, "write config");
  check(fclose(file) == 0, "close config");
  check(setenv("OPENSSL_CONF", path, 1) == 0, "setenv");

  ex_index = SSL_get_ex_new_index(0, NULL, NULL, copy_ex, NULL);
  check(ex_index >= 0, "ex index");
  duplicate_settings();
  started_handshake();
  bio_copy();
  renegotiation();
  compression();
  configuration();

  unlink(path);
  return 0;
}
