/**
 * What a client hello callback finds with the `SSL_client_hello_*` functions.
 *
 * The client hello is a fixed one, so that it is the same for every library.
 * The output must be the same with OpenSSL's libssl and with ours.
 */

/* SSL_client_hello_isv2 */
#define OPENSSL_SUPPRESS_DEPRECATED

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

static const unsigned char hello[] = {
    /* record and message header; the lengths are filled in */
    22, 3, 1, 0, 0, 1, 0, 0, 0,
    /* version and random */
    3, 3, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
    20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
    /* session id, cipher suites, compression methods */
    3, 0xaa, 0xbb, 0xcc, 0, 6, 0x13, 0x01, 0xc0, 0x2f, 0x12, 0x34, 1, 0,
    /* extensions */
    0, 77,
    /* one that nobody knows */
    0x3a, 0x3a, 0, 1, 0,
    /* server_name: a.example */
    0, 0, 0, 14, 0, 12, 0, 0, 9, 'a', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e',
    /* extended_master_secret, which is empty */
    0, 23, 0, 0,
    /* supported_versions */
    0, 43, 0, 5, 4, 3, 4, 3, 3,
    /* signature_algorithms */
    0, 13, 0, 6, 0, 4, 8, 4, 4, 1,
    /* supported_groups */
    0, 10, 0, 4, 0, 2, 0, 23,
    /* quic_transport_parameters, without QUIC */
    0, 57, 0, 1, 7,
    /* ALPN: h2 */
    0, 16, 0, 5, 0, 3, 2, 'h', '2',
    /* renegotiation_info */
    0xff, 1, 0, 1, 0,
    /* encrypt_then_mac */
    0, 22, 0, 0};

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

static void show(const char *name, const unsigned char *data, size_t len) {
  printf("  %s (%zu):", name, len);
  for (size_t i = 0; i < len; i++) {
    printf(" %02x", data[i]);
  }
  printf("\n");
}

static void inspect(SSL *ssl) {
  const unsigned char *data = NULL;
  size_t len;
  printf("  SSLv2 %d, version %x\n", SSL_client_hello_isv2(ssl),
         SSL_client_hello_get0_legacy_version(ssl));
  len = SSL_client_hello_get0_random(ssl, &data);
  show("random", data, len);
  len = SSL_client_hello_get0_session_id(ssl, &data);
  show("session id", data, len);
  len = SSL_client_hello_get0_ciphers(ssl, &data);
  show("ciphers", data, len);
  len = SSL_client_hello_get0_compression_methods(ssl, &data);
  show("compression", data, len);
  printf("  without a place for it %zu\n",
         SSL_client_hello_get0_ciphers(ssl, NULL));

  static const unsigned int types[] = {0,  10, 13, 16,     22,     23,     35,
                                       43, 51, 57, 0x3a3a, 0xff01, 0x10000};
  for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
    data = NULL;
    len = 0;
    int found = SSL_client_hello_get0_ext(ssl, types[i], &data, &len);
    printf("  extension %x: %d", types[i], found);
    show("", data, len);
  }
  printf("  only whether it is there %d\n",
         SSL_client_hello_get0_ext(ssl, 0, NULL, NULL));

  int *present = NULL;
  len = 0;
  printf("  present %d:",
         SSL_client_hello_get1_extensions_present(ssl, &present, &len));
  for (size_t i = 0; i < len; i++) {
    printf(" %x", present[i]);
  }
  printf("\n");
  OPENSSL_free(present);
}

/* this is newer than 3.0 */
static void order(SSL *ssl) {
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
  uint16_t types[32];
  size_t len = 0;
  int ret = SSL_client_hello_get_extension_order(ssl, NULL, &len);
  printf("  order %d, %zu\n", ret, len);
  size_t all = len;
  len = 2;
  ret = SSL_client_hello_get_extension_order(ssl, types, &len);
  printf("  too small %d\n", ret);
  len = 32;
  ret = SSL_client_hello_get_extension_order(ssl, types, &len);
  printf("  order %d:", ret);
  for (size_t i = 0; ret == 1 && i < all; i++) {
    printf(" %x", types[i]);
  }
  printf("\n");
#else
  (void)ssl;
#endif
}

static int calls;

static int callback(SSL *ssl, int *alert, void *arg) {
  (void)arg;
  calls++;
  printf("call %d\n", calls);
  if (calls == 1) {
    /* ask to be called again */
    return -1;
  }
  inspect(ssl);
  order(ssl);
  *alert = SSL_AD_UNRECOGNIZED_NAME;
  return SSL_CLIENT_HELLO_ERROR;
}

int main(void) {
  unsigned char record[sizeof(hello)];
  memcpy(record, hello, sizeof(hello));
  record[4] = sizeof(hello) - 5;
  record[8] = sizeof(hello) - 9;

  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert"),
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM),
        "key");
  SSL_CTX_set_client_hello_cb(ctx, callback, NULL);

  SSL *ssl = SSL_new(ctx);
  BIO *in = BIO_new(BIO_s_mem());
  BIO *out = BIO_new(BIO_s_mem());
  SSL_set_bio(ssl, in, out);
  SSL_set_accept_state(ssl);

  printf("before\n");
  printf("  version %x, extension %d\n",
         SSL_client_hello_get0_legacy_version(ssl),
         SSL_client_hello_get0_ext(ssl, 0, NULL, NULL));

  check(BIO_write(in, record, sizeof(record)) == (int)sizeof(record), "write");
  int ret = SSL_do_handshake(ssl);
  printf("asked again: %d\n",
         SSL_get_error(ssl, ret) == SSL_ERROR_WANT_CLIENT_HELLO_CB);
  ret = SSL_do_handshake(ssl);
  printf("returned %d, error %d\n", ret, SSL_get_error(ssl, ret));

  unsigned char alert[16];
  int len = BIO_read(out, alert, sizeof(alert));
  show("sent", alert, len > 0 ? len : 0);

  SSL_free(ssl);
  SSL_CTX_free(ctx);
  return 0;
}
