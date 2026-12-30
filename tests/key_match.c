/**
 * Whether a private key belongs to a certificate.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include "certs.h"

#include <openssl/pem.h>

static void result(const char *what, int ret) {
  unsigned long e = ERR_peek_error();
  printf("  %s: %d", what, ret);
  if (e != 0) {
    printf(", error %d:%d", ERR_GET_LIB(e), ERR_GET_REASON(e));
  }
  printf("\n");
  ERR_clear_error();
}

static struct identity ids[5];
static const char *const names[] = {"RSA", "other RSA", "EC", "P-384",
                                    "Ed25519"};

static void state_ctx(SSL_CTX *ctx) {
  result("check", SSL_CTX_check_private_key(ctx));
  const X509 *cert = SSL_CTX_get0_certificate(ctx);
  const EVP_PKEY *key = SSL_CTX_get0_privatekey(ctx);
  int cert_index = -1, key_index = -1;
  for (int i = 0; i < 5; i++) {
    if (cert && X509_cmp(cert, ids[i].cert) == 0) {
      cert_index = i;
    }
    if (key && EVP_PKEY_eq(key, ids[i].key) == 1) {
      key_index = i;
    }
  }
  printf("  has %s and %s\n", cert_index < 0 ? "none" : names[cert_index],
         key_index < 0 ? "none" : names[key_index]);
}

static void pairs(void) {
  for (int c = 0; c < 5; c++) {
    for (int k = 0; k < 5; k++) {
      printf("certificate %s, key %s\n", names[c], names[k]);
      SSL_CTX *ctx = SSL_CTX_new(TLS_method());
      result("certificate", SSL_CTX_use_certificate(ctx, ids[c].cert));
      state_ctx(ctx);
      result("key", SSL_CTX_use_PrivateKey(ctx, ids[k].key));
      state_ctx(ctx);
      SSL_CTX_free(ctx);

      printf("key %s, certificate %s\n", names[k], names[c]);
      ctx = SSL_CTX_new(TLS_method());
      result("key", SSL_CTX_use_PrivateKey(ctx, ids[k].key));
      state_ctx(ctx);
      result("certificate", SSL_CTX_use_certificate(ctx, ids[c].cert));
      state_ctx(ctx);
      SSL_CTX_free(ctx);
    }
  }
}

static void replacing(void) {
  printf("replacing both\n");
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  result("certificate", SSL_CTX_use_certificate(ctx, ids[0].cert));
  result("key", SSL_CTX_use_PrivateKey(ctx, ids[0].key));
  state_ctx(ctx);
  result("wrong key", SSL_CTX_use_PrivateKey(ctx, ids[1].key));
  state_ctx(ctx);
  result("new certificate", SSL_CTX_use_certificate(ctx, ids[1].cert));
  state_ctx(ctx);
  result("new key", SSL_CTX_use_PrivateKey(ctx, ids[1].key));
  state_ctx(ctx);

  SSL *ssl = SSL_new(ctx);
  result("SSL check", SSL_check_private_key(ssl));
  result("SSL wrong key", SSL_use_PrivateKey(ssl, ids[0].key));
  result("SSL certificate", SSL_use_certificate(ssl, ids[0].cert));
  result("SSL check", SSL_check_private_key(ssl));
  result("SSL key", SSL_use_PrivateKey(ssl, ids[0].key));
  result("SSL check", SSL_check_private_key(ssl));
  state_ctx(ctx);
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

/** Keys that TLS has no use for. OpenSSL takes an empty one, which we refuse.
 */
static void useless(void) {
  printf("useless\n");
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  EVP_PKEY *x25519 = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
  result("X25519", SSL_CTX_use_PrivateKey(ctx, x25519));
  result("null", SSL_CTX_check_private_key(NULL));
  result("null SSL", SSL_check_private_key(NULL));
  state_ctx(ctx);
  EVP_PKEY_free(x25519);
  SSL_CTX_free(ctx);
}

static void files(void) {
  printf("files\n");
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  result("certificate",
         SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert"));
  result("wrong key", SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/client.key",
                                                  SSL_FILETYPE_PEM));
  result("check", SSL_CTX_check_private_key(ctx));
  result("no key", SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.cert",
                                               SSL_FILETYPE_PEM));
  result("key", SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                            SSL_FILETYPE_PEM));
  result("check", SSL_CTX_check_private_key(ctx));
  SSL_CTX_free(ctx);
}

int main(void) {
  ids[0].key = EVP_RSA_gen(2048);
  ids[1].key = EVP_RSA_gen(2048);
  ids[2].key = EVP_EC_gen("P-256");
  ids[3].key = EVP_EC_gen("P-384");
  ids[4].key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
  for (int i = 0; i < 5; i++) {
    ids[i].cert =
        make_cert(names[i], ids[i].key, i ? ids[0].cert : NULL, ids[0].key, 3);
  }
  pairs();
  replacing();
  useless();
  files();
  for (int i = 0; i < 5; i++) {
    X509_free(ids[i].cert);
    EVP_PKEY_free(ids[i].key);
  }
  return 0;
}
