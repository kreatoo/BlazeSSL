/**
 * Private keys, certificates and chains from DER, RSA objects and files, and
 * the handshakes that use them.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

/* What happened, and the last reason on the queue. */
static void result(const char *what, int ret) {
  unsigned long error = ERR_peek_last_error();
  printf("  %s: %d", what, ret);
  if (error != 0) {
    printf(", library %d, reason %d", ERR_GET_LIB(error),
           ERR_GET_REASON(error));
  }
  printf("\n");
  ERR_clear_error();
}

static char directory[] = "/tmp/blaze-load-keys-XXXXXX";

static const char *path(const char *name) {
  static char out[8][160];
  static int next;
  next = (next + 1) % 8;
  snprintf(out[next], sizeof(out[next]), "%s/%s", directory, name);
  return out[next];
}

static int password(char *buffer, int size, int writing, void *data) {
  (void)writing;
  printf("  asked for a password\n");
  if (data == NULL) {
    return 0;
  }
  snprintf(buffer, size, "%s", (const char *)data);
  return (int)strlen(buffer);
}

static X509 *load_cert(const char *file) {
  BIO *bio = BIO_new_file(file, "r");
  check(bio != NULL, file);
  X509 *cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
  BIO_free(bio);
  check(cert != NULL, file);
  return cert;
}

static EVP_PKEY *load_key(const char *file) {
  BIO *bio = BIO_new_file(file, "r");
  check(bio != NULL, file);
  EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
  BIO_free(bio);
  check(key != NULL, file);
  return key;
}

/* DER encodings, allocated for the caller. */
static unsigned char *der_cert(X509 *cert, int *len) {
  *len = i2d_X509(cert, NULL);
  unsigned char *out = malloc((size_t)*len), *p = out;
  check(i2d_X509(cert, &p) == *len, "i2d_X509");
  return out;
}

static unsigned char *der_key(EVP_PKEY *key, int *len) {
  *len = i2d_PrivateKey(key, NULL);
  unsigned char *out = malloc((size_t)*len), *p = out;
  check(i2d_PrivateKey(key, &p) == *len, "i2d_PrivateKey");
  return out;
}

static unsigned char *der_rsa(EVP_PKEY *key, int *len) {
  RSA *rsa = EVP_PKEY_get1_RSA(key);
  check(rsa != NULL, "EVP_PKEY_get1_RSA");
  *len = i2d_RSAPrivateKey(rsa, NULL);
  unsigned char *out = malloc((size_t)*len), *p = out;
  check(i2d_RSAPrivateKey(rsa, &p) == *len, "i2d_RSAPrivateKey");
  RSA_free(rsa);
  return out;
}

static X509 *rsa_cert, *rsa_ca, *inter_cert, *client_cert, *ec_cert,
    *other_cert;
static EVP_PKEY *rsa_key, *ec_key, *client_key, *other_key;
static unsigned char *rsa_cert_der, *rsa_key_der, *rsa_pkcs1, *ec_key_der,
    *ec_cert_der, *client_cert_der, *client_key_der;
static int rsa_cert_len, rsa_key_len, rsa_pkcs1_len, ec_key_len, ec_cert_len,
    client_cert_len, client_key_len;

static void load_all(void) {
  rsa_cert = load_cert("test-ca/rsa/server.cert");
  rsa_ca = load_cert("test-ca/rsa/ca.cert");
  rsa_key = load_key("test-ca/rsa/server.key");
  inter_cert = load_cert("test-ca/rsa/inter.cert");
  client_cert = load_cert("test-ca/rsa/client.cert");
  client_key = load_key("test-ca/rsa/client.key");
  other_cert = load_cert("test-ca/rsa/end.cert");
  other_key = load_key("test-ca/rsa/end.key");
  ec_cert = load_cert("test-ca/ecdsa-p256/server.cert");
  ec_key = load_key("test-ca/ecdsa-p256/server.key");
  rsa_cert_der = der_cert(rsa_cert, &rsa_cert_len);
  rsa_key_der = der_key(rsa_key, &rsa_key_len);
  rsa_pkcs1 = der_rsa(rsa_key, &rsa_pkcs1_len);
  ec_key_der = der_key(ec_key, &ec_key_len);
  ec_cert_der = der_cert(ec_cert, &ec_cert_len);
  client_cert_der = der_cert(client_cert, &client_cert_len);
  client_key_der = der_key(client_key, &client_key_len);
}

static void state_ctx(SSL_CTX *ctx) {
  result("check", SSL_CTX_check_private_key(ctx));
}

static void state_ssl(SSL *ssl) { result("check", SSL_check_private_key(ssl)); }

static void asn1_keys(void) {
  printf("private key from DER\n");
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  result(
      "key before certificate",
      SSL_CTX_use_PrivateKey_ASN1(EVP_PKEY_RSA, ctx, rsa_key_der, rsa_key_len));
  result("certificate",
         SSL_CTX_use_certificate_ASN1(ctx, rsa_cert_len, rsa_cert_der));
  state_ctx(ctx);
  SSL_CTX_free(ctx);

  ctx = SSL_CTX_new(TLS_method());
  result("wrong type", SSL_CTX_use_PrivateKey_ASN1(EVP_PKEY_EC, ctx,
                                                   rsa_key_der, rsa_key_len));
  result("garbage", SSL_CTX_use_PrivateKey_ASN1(
                        EVP_PKEY_RSA, ctx, (const unsigned char *)"junk", 4));
  result("truncated", SSL_CTX_use_PrivateKey_ASN1(
                          EVP_PKEY_RSA, ctx, rsa_key_der, rsa_key_len - 1));
  result("negative length",
         SSL_CTX_use_PrivateKey_ASN1(EVP_PKEY_RSA, ctx, rsa_key_der, -1));
  result("empty",
         SSL_CTX_use_PrivateKey_ASN1(EVP_PKEY_RSA, ctx, rsa_key_der, 0));
  result("certificate", SSL_CTX_use_certificate(ctx, rsa_cert));
  result("other key",
         SSL_CTX_use_PrivateKey_ASN1(EVP_PKEY_EC, ctx, ec_key_der, ec_key_len));
  state_ctx(ctx);
  SSL_CTX_free(ctx);

  printf("private key from DER, for an SSL\n");
  ctx = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(ctx);
  result("key",
         SSL_use_PrivateKey_ASN1(EVP_PKEY_RSA, ssl, rsa_key_der, rsa_key_len));
  result("certificate",
         SSL_use_certificate_ASN1(ssl, rsa_cert_der, rsa_cert_len));
  state_ssl(ssl);
  result("EC key on RSA certificate",
         SSL_use_PrivateKey_ASN1(EVP_PKEY_EC, ssl, ec_key_der, ec_key_len));
  state_ssl(ssl);
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

static void asn1_certs(void) {
  printf("certificate from DER\n");
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  result("certificate",
         SSL_CTX_use_certificate_ASN1(ctx, rsa_cert_len, rsa_cert_der));
  result("certificate again",
         SSL_CTX_use_certificate_ASN1(ctx, ec_cert_len, ec_cert_der));
  result("garbage",
         SSL_CTX_use_certificate_ASN1(ctx, 4, (const unsigned char *)"junk"));
  result("truncated",
         SSL_CTX_use_certificate_ASN1(ctx, rsa_cert_len - 1, rsa_cert_der));
  result("negative length",
         SSL_CTX_use_certificate_ASN1(ctx, -1, rsa_cert_der));
  result("key", SSL_CTX_use_PrivateKey(ctx, rsa_key));
  state_ctx(ctx);
  SSL_CTX_free(ctx);

  SSL_CTX *server = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(server);
  result("SSL certificate",
         SSL_use_certificate_ASN1(ssl, rsa_cert_der, rsa_cert_len));
  result("SSL garbage",
         SSL_use_certificate_ASN1(ssl, (const unsigned char *)"junk", 4));
  result("SSL key", SSL_use_PrivateKey(ssl, rsa_key));
  state_ssl(ssl);
  SSL_free(ssl);
  SSL_CTX_free(server);
}

static void rsa_keys(void) {
  printf("RSA objects and DER\n");
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  result("certificate", SSL_CTX_use_certificate(ctx, rsa_cert));
  RSA *rsa = EVP_PKEY_get1_RSA(rsa_key);
  check(rsa != NULL, "RSA");
  result("RSA object", SSL_CTX_use_RSAPrivateKey(ctx, rsa));
  state_ctx(ctx);
  result("NULL RSA object", SSL_CTX_use_RSAPrivateKey(ctx, NULL));
  RSA_free(rsa);
  result("PKCS#1 DER",
         SSL_CTX_use_RSAPrivateKey_ASN1(ctx, rsa_pkcs1, rsa_pkcs1_len));
  result("PKCS#8 DER as RSA",
         SSL_CTX_use_RSAPrivateKey_ASN1(ctx, rsa_key_der, rsa_key_len));
  result("garbage",
         SSL_CTX_use_RSAPrivateKey_ASN1(ctx, (const unsigned char *)"junk", 4));
  result("negative length", SSL_CTX_use_RSAPrivateKey_ASN1(ctx, rsa_pkcs1, -1));
  SSL_CTX_free(ctx);

  SSL *ssl = SSL_new(SSL_CTX_new(TLS_method()));
  result("SSL certificate", SSL_use_certificate(ssl, rsa_cert));
  rsa = EVP_PKEY_get1_RSA(rsa_key);
  result("SSL RSA object", SSL_use_RSAPrivateKey(ssl, rsa));
  RSA_free(rsa);
  result("SSL NULL RSA object", SSL_use_RSAPrivateKey(ssl, NULL));
  result("SSL PKCS#1 DER",
         SSL_use_RSAPrivateKey_ASN1(ssl, rsa_pkcs1, rsa_pkcs1_len));
  result("SSL garbage",
         SSL_use_RSAPrivateKey_ASN1(ssl, (const unsigned char *)"junk", 4));
  state_ssl(ssl);
  SSL_free(ssl);

  printf("RSA keys from files\n");
  BIO *bio = BIO_new_file(path("rsa.pem"), "w");
  check(bio != NULL, "rsa.pem");
  rsa = EVP_PKEY_get1_RSA(rsa_key);
  check(PEM_write_bio_RSAPrivateKey(bio, rsa, NULL, NULL, 0, NULL, NULL) == 1,
        "write PEM");
  BIO_free(bio);
  bio = BIO_new_file(path("rsa.der"), "w");
  check(bio != NULL, "rsa.der");
  check(i2d_RSAPrivateKey_bio(bio, rsa) == 1, "write DER");
  BIO_free(bio);
  bio = BIO_new_file(path("rsa-enc.pem"), "w");
  check(bio != NULL, "rsa-enc.pem");
  check(PEM_write_bio_RSAPrivateKey(bio, rsa, EVP_aes_256_cbc(),
                                    (unsigned char *)"secret", 6, NULL,
                                    NULL) == 1,
        "write encrypted PEM");
  BIO_free(bio);
  RSA_free(rsa);

  ctx = SSL_CTX_new(TLS_method());
  SSL_CTX_set_default_passwd_cb(ctx, password);
  result("certificate", SSL_CTX_use_certificate(ctx, rsa_cert));
  result("PEM", SSL_CTX_use_RSAPrivateKey_file(ctx, path("rsa.pem"),
                                               SSL_FILETYPE_PEM));
  state_ctx(ctx);
  result("DER", SSL_CTX_use_RSAPrivateKey_file(ctx, path("rsa.der"),
                                               SSL_FILETYPE_ASN1));
  result("PKCS#8 PEM", SSL_CTX_use_RSAPrivateKey_file(
                           ctx, "test-ca/rsa/server.key", SSL_FILETYPE_PEM));
  result("PKCS#8 PEM as DER",
         SSL_CTX_use_RSAPrivateKey_file(ctx, "test-ca/rsa/server.key",
                                        SSL_FILETYPE_ASN1));
  result("bad type", SSL_CTX_use_RSAPrivateKey_file(ctx, path("rsa.pem"), 7));
  result("missing file", SSL_CTX_use_RSAPrivateKey_file(
                             ctx, path("missing.pem"), SSL_FILETYPE_PEM));
#if OPENSSL_VERSION_NUMBER >= 0x30200000L /* another reason before */
  result("NULL file",
         SSL_CTX_use_RSAPrivateKey_file(ctx, NULL, SSL_FILETYPE_PEM));
#endif
  SSL_CTX_free(ctx);

  ctx = SSL_CTX_new(TLS_method());
  SSL_CTX_set_default_passwd_cb(ctx, password);
  SSL_CTX_set_default_passwd_cb_userdata(ctx, "secret");
  result("encrypted with password",
         SSL_CTX_use_RSAPrivateKey_file(ctx, path("rsa-enc.pem"),
                                        SSL_FILETYPE_PEM));
  SSL_CTX_free(ctx);

  ctx = SSL_CTX_new(TLS_method());
  SSL_CTX_set_default_passwd_cb(ctx, password);
  result("encrypted, no password",
         SSL_CTX_use_RSAPrivateKey_file(ctx, path("rsa-enc.pem"),
                                        SSL_FILETYPE_PEM));
  SSL_CTX_free(ctx);

  ssl = SSL_new(SSL_CTX_new(TLS_method()));
  SSL_set_default_passwd_cb(ssl, password);
  SSL_set_default_passwd_cb_userdata(ssl, "secret");
  result(
      "SSL encrypted with password",
      SSL_use_RSAPrivateKey_file(ssl, path("rsa-enc.pem"), SSL_FILETYPE_PEM));
  result("SSL DER",
         SSL_use_RSAPrivateKey_file(ssl, path("rsa.der"), SSL_FILETYPE_ASN1));
  SSL_free(ssl);
}

static void cert_and_key(void) {
  printf("certificate and key\n");
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  result("set", SSL_CTX_use_cert_and_key(ctx, rsa_cert, rsa_key, NULL, 0));
  state_ctx(ctx);
  result("again, without override",
         SSL_CTX_use_cert_and_key(ctx, rsa_cert, rsa_key, NULL, 0));
  result("again, with override",
         SSL_CTX_use_cert_and_key(ctx, rsa_cert, rsa_key, NULL, 1));
  result("mismatched key, with override",
         SSL_CTX_use_cert_and_key(ctx, rsa_cert, other_key, NULL, 1));
  state_ctx(ctx);
  result("mismatched certificate, with override",
         SSL_CTX_use_cert_and_key(ctx, other_cert, rsa_key, NULL, 1));
  state_ctx(ctx);
  result("EC key for RSA certificate",
         SSL_CTX_use_cert_and_key(ctx, rsa_cert, ec_key, NULL, 1));
  result("certificate and key again",
         SSL_CTX_use_cert_and_key(ctx, rsa_cert, rsa_key, NULL, 1));
  SSL_CTX_free(ctx);

  ctx = SSL_CTX_new(TLS_method());
  result("NULL key", SSL_CTX_use_cert_and_key(ctx, rsa_cert, NULL, NULL, 0));
  state_ctx(ctx);
  SSL_CTX_free(ctx);

  ctx = SSL_CTX_new(TLS_method());
  result("NULL certificate",
         SSL_CTX_use_cert_and_key(ctx, NULL, rsa_key, NULL, 1));
  state_ctx(ctx);
  SSL_CTX_free(ctx);

  ctx = SSL_CTX_new(TLS_method());
  STACK_OF(X509) *chain = sk_X509_new_null();
  check(chain != NULL, "stack");
  check(sk_X509_push(chain, inter_cert) > 0, "push");
  result("with chain",
         SSL_CTX_use_cert_and_key(ctx, rsa_cert, rsa_key, chain, 0));
  STACK_OF(X509) *got = NULL;
  printf("  chain length %ld\n", SSL_CTX_get0_chain_certs(ctx, &got) > 0
                                     ? (long)sk_X509_num(got)
                                     : -1L);
  result("with chain again, without override",
         SSL_CTX_use_cert_and_key(ctx, rsa_cert, rsa_key, NULL, 0));
  sk_X509_free(chain);
  state_ctx(ctx);
  SSL_CTX_free(ctx);

  ctx = SSL_CTX_new(TLS_method());
  result("EC", SSL_CTX_use_cert_and_key(ctx, ec_cert, ec_key, NULL, 0));
  state_ctx(ctx);
  SSL_CTX_free(ctx);

  SSL *ssl = SSL_new(SSL_CTX_new(TLS_method()));
  result("SSL", SSL_use_cert_and_key(ssl, rsa_cert, rsa_key, NULL, 0));
  state_ssl(ssl);
  result("SSL again, without override",
         SSL_use_cert_and_key(ssl, rsa_cert, rsa_key, NULL, 0));
  result("SSL NULL key", SSL_use_cert_and_key(ssl, other_cert, NULL, NULL, 1));
  state_ssl(ssl);
  SSL_free(ssl);
}

static void certs_clear(void) {
  printf("clearing certificates\n");
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  check(SSL_CTX_use_cert_and_key(ctx, rsa_cert, rsa_key, NULL, 0) == 1, "set");
  SSL *ssl = SSL_new(ctx);
  printf("  before: certificate %d, key %d\n", SSL_get_certificate(ssl) != NULL,
         SSL_get_privatekey(ssl) != NULL);
  SSL_certs_clear(ssl);
  printf("  after: certificate %d, key %d\n", SSL_get_certificate(ssl) != NULL,
         SSL_get_privatekey(ssl) != NULL);
  state_ssl(ssl);
  SSL_certs_clear(ssl);
#if OPENSSL_VERSION_NUMBER >= 0x30200000L /* older ones crash */
  SSL_certs_clear(NULL);
#endif
  printf("  no error on the queue: %d\n", ERR_peek_error() == 0);
  state_ctx(ctx);
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

/* One step of a handshake: 0 while it goes on, 1 when it succeeded and -1 when
 * it failed. */
static int step(SSL *ssl, int *state) {
  if (*state != 0) {
    return *state;
  }
  int ret = SSL_do_handshake(ssl);
  if (ret == 1) {
    *state = 1;
  } else if (SSL_get_error(ssl, ret) != SSL_ERROR_WANT_READ) {
    *state = -1;
  }
  return *state;
}

static void handshake_pair(const char *label, SSL *client, SSL *server) {
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  int client_state = 0, server_state = 0;
  for (int i = 0; i < 20; i++) {
    step(client, &client_state);
    step(server, &server_state);
    ERR_clear_error();
  }
  printf("%s: connected %d\n", label, client_state == 1 && server_state == 1);
  if (client_state == 1 && server_state == 1) {
    printf("  verify result %ld\n", SSL_get_verify_result(client));
    printf("  version %s\n", SSL_get_version(client));
  }
}

static void check_server_key(const char *what, SSL *server, EVP_PKEY *want) {
  EVP_PKEY *used = SSL_get_privatekey(server);
  printf("  %s: key is ours %d\n", what,
         used != NULL && want != NULL && EVP_PKEY_eq(used, want) == 1);
}

static int server_calls, client_calls;

/* The certificate callbacks load what they need into the SSL, as applications
 * do. */
static int server_cert_cb(SSL *ssl, void *arg) {
  (void)arg;
  server_calls++;
  return SSL_use_certificate_ASN1(ssl, rsa_cert_der, rsa_cert_len) == 1 &&
                 SSL_use_RSAPrivateKey_ASN1(ssl, rsa_pkcs1, rsa_pkcs1_len) == 1
             ? 1
             : 0;
}

static int client_cert_cb(SSL *ssl, void *arg) {
  (void)arg;
  client_calls++;
  return SSL_use_certificate_ASN1(ssl, client_cert_der, client_cert_len) == 1 &&
                 SSL_use_PrivateKey_ASN1(EVP_PKEY_RSA, ssl, client_key_der,
                                         client_key_len) == 1
             ? 1
             : 0;
}

static void handshakes(void) {
  printf("handshakes\n");
  /* The leaves are issued by intermediates, which the server and the client
   * send. */
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
  check(SSL_CTX_load_verify_locations(client_ctx, "test-ca/rsa/ca.cert",
                                      NULL) == 1,
        "CA");
  check(SSL_CTX_add_extra_chain_cert(client_ctx, X509_dup(inter_cert)) == 1,
        "client chain");
  /* The ECDSA leaf's intermediate is not in test-ca, so this one does not
   * verify. */
  SSL_CTX *unverified_ctx = SSL_CTX_new(TLS_client_method());

  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  check(SSL_CTX_add_extra_chain_cert(server_ctx, X509_dup(inter_cert)) == 1,
        "server chain");
  check(SSL_CTX_use_certificate_ASN1(server_ctx, rsa_cert_len, rsa_cert_der) ==
            1,
        "certificate");
  check(SSL_CTX_use_PrivateKey_ASN1(EVP_PKEY_RSA, server_ctx, rsa_key_der,
                                    rsa_key_len) == 1,
        "key");
  SSL *server = SSL_new(server_ctx), *client = SSL_new(client_ctx);
  handshake_pair("DER key and certificate", client, server);
  check_server_key("server", server, rsa_key);
  SSL_free(server);
  SSL_free(client);
  SSL_CTX_free(server_ctx);

  server_ctx = SSL_CTX_new(TLS_server_method());
  check(SSL_CTX_add_extra_chain_cert(server_ctx, X509_dup(inter_cert)) == 1,
        "server chain");
  check(SSL_CTX_use_certificate(server_ctx, rsa_cert) == 1, "certificate");
  check(SSL_CTX_use_RSAPrivateKey_file(server_ctx, path("rsa.pem"),
                                       SSL_FILETYPE_PEM) == 1,
        "RSA file");
  server = SSL_new(server_ctx);
  client = SSL_new(client_ctx);
  handshake_pair("RSA file", client, server);
  check_server_key("server", server, rsa_key);
  SSL_free(server);
  SSL_free(client);
  SSL_CTX_free(server_ctx);

  server_ctx = SSL_CTX_new(TLS_server_method());
  check(SSL_CTX_use_cert_and_key(server_ctx, ec_cert, ec_key, NULL, 0) == 1,
        "cert and key");
  server = SSL_new(server_ctx);
  client = SSL_new(unverified_ctx);
  handshake_pair("certificate and key, EC", client, server);
  check_server_key("server", server, ec_key);
  SSL_free(server);
  SSL_free(client);
  SSL_CTX_free(server_ctx);

  server_ctx = SSL_CTX_new(TLS_server_method());
  check(SSL_CTX_use_cert_and_key(server_ctx, rsa_cert, NULL, NULL, 0) == 1,
        "cert with no key");
  server = SSL_new(server_ctx);
  client = SSL_new(unverified_ctx);
  /* Both fail: the reasons differ from OpenSSL's, which are about the missing
   * key. */
  handshake_pair("certificate with no key", client, server);
  SSL_free(server);
  SSL_free(client);
  SSL_CTX_free(server_ctx);

  printf("set by the certificate callback of the server\n");
  server_ctx = SSL_CTX_new(TLS_server_method());
  check(SSL_CTX_add_extra_chain_cert(server_ctx, X509_dup(inter_cert)) == 1,
        "server chain");
  server = SSL_new(server_ctx);
  SSL_set_cert_cb(server, server_cert_cb, NULL);
  client = SSL_new(client_ctx);
  handshake_pair("server callback", client, server);
  check_server_key("server", server, rsa_key);
  printf("  callback calls %d\n", server_calls);
  SSL_free(server);
  SSL_free(client);
  SSL_CTX_free(server_ctx);

  printf("client certificate from the client's callback\n");
  SSL_CTX *verify_ctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX_set_verify(verify_ctx, SSL_VERIFY_PEER, NULL);
  check(SSL_CTX_use_certificate(verify_ctx, rsa_cert) == 1, "certificate");
  check(SSL_CTX_use_PrivateKey(verify_ctx, rsa_key) == 1, "key");
  check(SSL_CTX_add_extra_chain_cert(verify_ctx, X509_dup(inter_cert)) == 1,
        "server chain");
  check(SSL_CTX_load_verify_locations(verify_ctx, "test-ca/rsa/ca.cert",
                                      NULL) == 1,
        "CA");
  check(SSL_CTX_add_client_CA(verify_ctx, rsa_ca) == 1, "client CA");
  server = SSL_new(verify_ctx);
  client = SSL_new(client_ctx);
  SSL_set_cert_cb(client, client_cert_cb, NULL);
  handshake_pair("client callback", client, server);
  printf("  callback calls %d\n", client_calls);
  X509 *peer = SSL_get1_peer_certificate(server);
  printf("  server got the client certificate %d\n",
         peer != NULL && X509_cmp(peer, client_cert) == 0);
  X509_free(peer);
  SSL_free(server);
  SSL_free(client);
  SSL_CTX_free(verify_ctx);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(unverified_ctx);
}

static void remove_files(void) {
  const char *names[] = {"rsa.pem", "rsa.der", "rsa-enc.pem"};
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    unlink(path(names[i]));
  }
  rmdir(directory);
}

int main(void) {
  check(mkdtemp(directory) != NULL, "directory");
  load_all();
  asn1_keys();
  asn1_certs();
  rsa_keys();
  cert_and_key();
  certs_clear();
  handshakes();
  remove_files();
  return 0;
}
