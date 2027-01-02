/**
 * What nginx does with certificates that it chooses during the handshake: a
 * certificate callback that sets the certificate and key on the connection, a
 * server name callback that switches the context with SSL_set_SSL_CTX, and an
 * OCSP status callback that finds its certificate by pointer.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

/* The certificate of a kind of test CA, read from its file, as nginx reads it.
 */
static X509 *read_cert(const char *kind) {
  char path[64];
  snprintf(path, sizeof(path), "test-ca/%s/server.cert", kind);
  FILE *f = fopen(path, "r");
  check(f != NULL, path);
  X509 *cert = PEM_read_X509(f, NULL, NULL, NULL);
  fclose(f);
  check(cert != NULL, path);
  return cert;
}

static EVP_PKEY *read_key(const char *kind) {
  char path[64];
  snprintf(path, sizeof(path), "test-ca/%s/server.key", kind);
  FILE *f = fopen(path, "r");
  check(f != NULL, path);
  EVP_PKEY *key = PEM_read_PrivateKey(f, NULL, NULL, NULL);
  fclose(f);
  check(key != NULL, path);
  return key;
}

/* The certificate callback. Its argument is the kind, as nginx's is its
 * configuration. */
static int choose_certificate(SSL *ssl, void *arg) {
  const char *kind = arg;
  X509 *cert = read_cert(kind);
  EVP_PKEY *key = read_key(kind);
  check(SSL_use_certificate(ssl, cert) == 1, "SSL_use_certificate");
  X509_free(cert);
  check(SSL_use_PrivateKey(ssl, key) == 1, "SSL_use_PrivateKey");
  EVP_PKEY_free(key);
  return 1;
}

static SSL_CTX *virtual_ctx;

/* Switches to the context of the virtual server, as nginx does for its SNI
 * name. */
static int servername(SSL *ssl, int *ad, void *arg) {
  (void)ad;
  (void)arg;
  const char *name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
  if (name != NULL && strcmp(name, "virtual") == 0) {
    check(SSL_set_SSL_CTX(ssl, virtual_ctx) == virtual_ctx, "SSL_set_SSL_CTX");
  }
  return SSL_TLSEXT_ERR_OK;
}

/* One step of a handshake. Returns 0 for a failure that is not a wait. */
static int step(SSL *ssl, int *done) {
  if (*done) {
    return 1;
  }
  int ret = SSL_do_handshake(ssl);
  if (ret == 1) {
    *done = 1;
    return 1;
  }
  int error = SSL_get_error(ssl, ret);
  return error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE;
}

static int handshake(SSL *client, SSL *server) {
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);

  int client_done = 0, server_done = 0;
  for (int i = 0; i < 20 && !(client_done && server_done); i++) {
    if (!step(client, &client_done) || !step(server, &server_done)) {
      break;
    }
  }
  ERR_clear_error();
  return client_done && server_done;
}

static void show_peer(SSL *client) {
  X509 *cert = SSL_get0_peer_certificate(client);
  if (cert == NULL) {
    printf("  no peer certificate\n");
    return;
  }
  char *subject = X509_NAME_oneline(X509_get_subject_name(cert), NULL, 0);
  printf("  peer %s, key %d\n", subject,
         EVP_PKEY_get_base_id(X509_get0_pubkey(cert)));
  OPENSSL_free(subject);
}

/* The client trusts nothing: the test only shows which certificate came. */
static SSL_CTX *new_client(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  check(ctx != NULL, "SSL_CTX_new");
  return ctx;
}

/* A certificate callback on each context, and a switch by name. */
static void sni_switch(void) {
  printf("sni switch\n");
  SSL_CTX *client_ctx = new_client();
  SSL_CTX *default_ctx = SSL_CTX_new(TLS_server_method());
  virtual_ctx = SSL_CTX_new(TLS_server_method());
  check(default_ctx != NULL && virtual_ctx != NULL, "SSL_CTX_new");
  SSL_CTX_set_cert_cb(default_ctx, choose_certificate, "rsa");
  SSL_CTX_set_cert_cb(virtual_ctx, choose_certificate, "ecdsa-p256");
  SSL_CTX_set_tlsext_servername_callback(default_ctx, servername);

  static const char *const names[] = {"virtual", "other"};
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    SSL *client = SSL_new(client_ctx);
    SSL *server = SSL_new(default_ctx);
    check(SSL_set_tlsext_host_name(client, names[i]) == 1, "SNI");
    printf("%s\n", names[i]);
    if (handshake(client, server)) {
      show_peer(client);
    } else {
      printf("  no connection\n");
    }
    SSL_free(client);
    SSL_free(server);
  }
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(default_ctx);
  SSL_CTX_free(virtual_ctx);
}

/* The certificate that the application gave is the one that the connection
 * reports, as in nginx's stapling lookup, which compares the pointers. */
static void identity(void) {
  printf("identity\n");
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(ctx != NULL, "SSL_CTX_new");
  X509 *cert = read_cert("rsa");
  EVP_PKEY *key = read_key("rsa");
  check(SSL_CTX_use_certificate(ctx, cert) == 1, "SSL_CTX_use_certificate");
  check(SSL_CTX_use_PrivateKey(ctx, key) == 1, "SSL_CTX_use_PrivateKey");
  printf("  context: same %d\n", SSL_CTX_get0_certificate(ctx) == cert);
  SSL *ssl = SSL_new(ctx);
  check(ssl != NULL, "SSL_new");
  printf("  connection: same %d\n", SSL_get_certificate(ssl) == cert);
  SSL_free(ssl);
  SSL_CTX_free(ctx);
  X509_free(cert);
  EVP_PKEY_free(key);
}

/* A whole OCSP response, "try later": OpenSSL 4 staples only what it can parse.
 */
static const unsigned char staple[5] = {0x30, 0x03, 0x0a, 0x01, 0x03};
static int found;

/* The status callback finds its certificate by pointer, and staples only for
 * it. The argument is the certificate, as nginx keeps it in its list. */
static int server_status(SSL *ssl, void *arg) {
  found = SSL_get_certificate(ssl) == arg;
  if (!found) {
    return SSL_TLSEXT_ERR_NOACK;
  }
  unsigned char *copy = OPENSSL_malloc(sizeof(staple));
  check(copy != NULL, "OPENSSL_malloc");
  memcpy(copy, staple, sizeof(staple));
  check(SSL_set_tlsext_status_ocsp_resp(ssl, copy, sizeof(staple)) == 1,
        "SSL_set_tlsext_status_ocsp_resp");
  return SSL_TLSEXT_ERR_OK;
}

static void stapling(void) {
  printf("stapling\n");
  SSL_CTX *client_ctx = new_client();
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  check(server_ctx != NULL, "SSL_CTX_new");
  X509 *cert = read_cert("rsa");
  EVP_PKEY *key = read_key("rsa");
  check(SSL_CTX_use_certificate(server_ctx, cert) == 1, "use certificate");
  check(SSL_CTX_use_PrivateKey(server_ctx, key) == 1, "use key");
  check(SSL_CTX_select_current_cert(server_ctx, cert) == 1, "select");
  SSL_CTX_set_tlsext_status_cb(server_ctx, server_status);
  SSL_CTX_set_tlsext_status_arg(server_ctx, cert);

  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  check(SSL_set_tlsext_status_type(client, TLSEXT_STATUSTYPE_ocsp) == 1,
        "status type");
  int connected = handshake(client, server);
  const unsigned char *response = NULL;
  long length = (long)SSL_get_tlsext_status_ocsp_resp(client, &response);
  printf("  connected %d, server found %d, staple length %ld\n", connected,
         found, length);
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
  X509_free(cert);
  EVP_PKEY_free(key);
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  identity();
  sni_switch();
  stapling();
  return 0;
}
