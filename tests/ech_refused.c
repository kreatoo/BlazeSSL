/*
 * Encrypted Client Hello, the parts that BlazeSSL refuses. OpenSSL does these,
 * so this program is run with BlazeSSL only, and the test checks its output.
 * Each refusal gives 0 (or nothing, for the settings with no result) and an
 * error on the queue, with reason ERR_R_UNSUPPORTED (268) or the reason that
 * OpenSSL gives for the argument, and nothing is changed.
 *
 * With OpenSSL 3 the program prints one line and stops.
 */
#include <openssl/ssl.h>
#include <stdio.h>
#include <string.h>

#if OPENSSL_VERSION_NUMBER < 0x40000000L
int main(void) {
  printf("skipped: ECH is in OpenSSL 4 only\n");
  return 0;
}
#else
#include <openssl/bio.h>
#include <openssl/ech.h>
#include <openssl/err.h>

static const unsigned char cfg[] = {
    0x00, 0x3e, 0xfe, 0x0d, 0x00, 0x3a, 0x4d, 0x00, 0x20, 0x00, 0x20,
    0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d,
    0xdc, 0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38,
    0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a, 0x00,
    0x04, 0x00, 0x01, 0x00, 0x01, 0x00, 0x0b, 'e',  'x',  'a',  'm',
    'p',  'l',  'e',  '.',  'c',  'o',  'm',  0x00, 0x00};

static void reason(const char *what, int rv) {
  unsigned long e = ERR_peek_error();
  printf("%s %d reason %d\n", what, rv, (int)ERR_GET_REASON(e));
  ERR_clear_error();
}

static OSSL_ECHSTORE *store(void) {
  OSSL_ECHSTORE *es = OSSL_ECHSTORE_new(NULL, NULL);
  BIO *in = BIO_new_mem_buf(cfg, (int)sizeof(cfg));
  OSSL_ECHSTORE_read_echconfiglist(es, in);
  BIO_free(in);
  return es;
}

static void server_side(void) {
  SSL_CTX *server = SSL_CTX_new(TLS_server_method());
  SSL *ssl = SSL_new(server);
  OSSL_ECHSTORE *es = store();
  char *inner = NULL, *outer = NULL;
  reason("server ctx set1_echstore", SSL_CTX_set1_echstore(server, es));
  reason("server ssl set1_echstore", SSL_set1_echstore(ssl, es));
  reason("server ssl set1_ech_config_list",
         SSL_set1_ech_config_list(ssl, cfg, sizeof(cfg)));
  printf("server ctx null clears %d\n", SSL_CTX_set1_echstore(server, NULL));
  printf("server status %d\n", SSL_ech_get1_status(ssl, &inner, &outer));
  printf("server names %s %s\n", inner ? inner : "(null)",
         outer ? outer : "(null)");
  OSSL_ECHSTORE_free(es);
  SSL_free(ssl);
  SSL_CTX_free(server);
}

/* A store on a context with no method yet: the connection is refused when it
 * starts as a server. */
static void accept_side(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  OSSL_ECHSTORE *es = store();
  SSL *ssl;
  BIO *a, *b;
  printf("generic ctx set1_echstore %d\n", SSL_CTX_set1_echstore(ctx, es));
  ssl = SSL_new(ctx);
  a = BIO_new(BIO_s_mem());
  b = BIO_new(BIO_s_mem());
  SSL_set_bio(ssl, a, b);
  SSL_set_accept_state(ssl);
  printf("accept %d error %d\n", SSL_do_handshake(ssl), SSL_get_error(ssl, -1));
  reason("accept queued", 0);
  printf("accept wrote %zu\n", (size_t)BIO_ctrl_pending(b));
  SSL_free(ssl);
  OSSL_ECHSTORE_free(es);
  SSL_CTX_free(ctx);
}

static unsigned int callback(SSL *s, const char *str) {
  (void)s;
  (void)str;
  return 0;
}

static void client_refusals(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  SSL *ssl = SSL_new(ctx);
  char *inner = NULL, *outer = NULL;
  reason("outer name",
         SSL_ech_set1_server_names(ssl, "inner.example", "outer.example", 0));
  printf("servername after refused names %s\n",
         SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name) ? "set" : "(null)");
  reason("no_outer", SSL_ech_set1_server_names(ssl, "inner.example", NULL, 1));
  reason("outer name only",
         SSL_ech_set1_outer_server_name(ssl, "outer.example", 0));
  reason("no outer only", SSL_ech_set1_outer_server_name(ssl, NULL, 1));
  reason("outer alpn", SSL_ech_set1_outer_alpn_protos(
                           ssl, (const unsigned char *)"\x02h2", 3));
  reason("outer alpn empty",
         SSL_ech_set1_outer_alpn_protos(ssl, (const unsigned char *)"h", 0));
  reason("ctx outer alpn", SSL_CTX_ech_set1_outer_alpn_protos(
                               ctx, (const unsigned char *)"\x02h2", 3));
  reason("grease type", SSL_ech_set_grease_type(ssl, 0xfe0d));
  SSL_ech_set_callback(ssl, NULL);
  printf("callback cleared, queued %d\n", ERR_peek_error() != 0);
  ERR_clear_error();
  SSL_ech_set_callback(ssl, callback);
  reason("callback set", 0);
  SSL_CTX_ech_set_callback(ctx, callback);
  reason("ctx callback set", 0);
  printf("status %d names %s\n", SSL_ech_get1_status(ssl, &inner, &outer),
         inner ? inner : "(null)");
  ERR_clear_error();
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

static void client_no_handshake(void) {
  /* TLS 1.2 only, with a configuration: the offer is refused before anything is
   * sent. */
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  SSL *ssl;
  BIO *a, *b;
  OSSL_ECHSTORE *es = store();
  int rv;
  SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
  SSL_CTX_set1_echstore(ctx, es);
  ssl = SSL_new(ctx);
  SSL_set_tlsext_host_name(ssl, "inner.example");
  a = BIO_new(BIO_s_mem());
  b = BIO_new(BIO_s_mem());
  SSL_set_bio(ssl, a, b);
  SSL_set_connect_state(ssl);
  rv = SSL_do_handshake(ssl);
  printf("tls12 only %d error %d wrote %zu\n", rv, SSL_get_error(ssl, rv),
         (size_t)BIO_ctrl_pending(b));
  reason("tls12 only", rv);
  SSL_free(ssl);
  OSSL_ECHSTORE_free(es);
  SSL_CTX_free(ctx);

  /* An empty store: nothing is offered, and no clear hello is sent with the
   * inner name. */
  ctx = SSL_CTX_new(TLS_client_method());
  es = OSSL_ECHSTORE_new(NULL, NULL);
  SSL_CTX_set1_echstore(ctx, es);
  ssl = SSL_new(ctx);
  SSL_set_tlsext_host_name(ssl, "inner.example");
  a = BIO_new(BIO_s_mem());
  b = BIO_new(BIO_s_mem());
  SSL_set_bio(ssl, a, b);
  SSL_set_connect_state(ssl);
  rv = SSL_do_handshake(ssl);
  printf("empty store %d wrote %zu\n", rv, (size_t)BIO_ctrl_pending(b));
  reason("empty store", rv);
  SSL_free(ssl);
  OSSL_ECHSTORE_free(es);
  SSL_CTX_free(ctx);
}

int main(void) {
  server_side();
  accept_side();
  client_refusals();
  client_no_handshake();
  return 0;
}
#endif
