/**
 * Certificates of X.509 version 1, and the text of errors.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>
#include <stdlib.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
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

static void print_error(const char *who) {
  unsigned long e = ERR_peek_error();
  if (e == 0) {
    printf("  %s: no error\n", who);
    return;
  }
  char text[256];
  ERR_error_string_n(e, text, sizeof(text));
  const char *reason = ERR_reason_error_string(e);
  printf("  %s: %s (%s)\n", who, text, reason ? reason : "no text");
  ERR_clear_error();
}

/** All the text we have. Older releases know fewer codes. */
static void reasons(void) {
  printf("reasons\n");
  static const int old[] = {134, 193, 199, 207, 258, 267, 281, 294, 407};
  for (size_t i = 0; i < sizeof(old) / sizeof(old[0]); i++) {
    const char *text =
        ERR_reason_error_string(ERR_PACK(ERR_LIB_SSL, 0, old[i]));
    printf("  %d: %s\n", old[i], text ? text : "no text");
  }
  if (OpenSSL_version_num() < 0x30500000L) {
    return;
  }
  for (int i = 1; i < 1500; i++) {
    const char *text = ERR_reason_error_string(ERR_PACK(ERR_LIB_SSL, 0, i));
    if (text) {
      printf("  %d: %s\n", i, text);
    }
  }
}

static X509 *make_cert(const char *name, EVP_PKEY *key, X509 *issuer,
                       EVP_PKEY *issuer_key, int version) {
  X509 *cert = X509_new();
  check(cert != NULL, "X509_new");
  check(X509_set_version(cert, version - 1), "version");
  ASN1_INTEGER_set(X509_get_serialNumber(cert), issuer ? 2 : 1);
  X509_gmtime_adj(X509_getm_notBefore(cert), -3600);
  X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
  X509_NAME *subject = X509_NAME_new();
  X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                             (const unsigned char *)name, -1, -1, 0);
  X509_set_subject_name(cert, subject);
  X509_set_issuer_name(cert, issuer ? X509_get_subject_name(issuer) : subject);
  X509_NAME_free(subject);
  X509_set_pubkey(cert, key);
  check(X509_sign(cert, issuer_key, EVP_sha256()) > 0, "sign");
  return cert;
}

struct identity {
  EVP_PKEY *key;
  X509 *cert;
};

static SSL_CTX *context(const SSL_METHOD *method, int version,
                        const struct identity *own, X509 *trusted) {
  SSL_CTX *ctx = SSL_CTX_new(method);
  check(ctx != NULL, "SSL_CTX_new");
  SSL_CTX_set_min_proto_version(ctx, version);
  SSL_CTX_set_max_proto_version(ctx, version);
  check(SSL_CTX_use_certificate(ctx, own->cert), "certificate");
  check(SSL_CTX_use_PrivateKey(ctx, own->key), "key");
  if (trusted) {
    X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), trusted);
  }
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                     NULL);
  return ctx;
}

static void handshake(const char *label, int version,
                      const struct identity *server_id,
                      const struct identity *client_id, X509 *server_trusts,
                      X509 *client_trusts) {
  printf("%s, TLS 1.%d\n", label, version - TLS1_VERSION);
  SSL_CTX *server_ctx =
      context(TLS_server_method(), version, server_id, server_trusts);
  SSL_CTX *client_ctx =
      context(TLS_client_method(), version, client_id, client_trusts);
  SSL *server = SSL_new(server_ctx);
  SSL *client = SSL_new(client_ctx);
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);

  int client_ret = -1, server_ret = -1;
  int client_stop = 0, server_stop = 0;
  for (int i = 0; i < 10; i++) {
    if (!client_stop) {
      client_ret = SSL_do_handshake(client);
      int e = SSL_get_error(client, client_ret);
      client_stop = client_ret == 1 || e != SSL_ERROR_WANT_READ;
      if (client_stop) {
        print_error("client");
      }
    }
    if (!server_stop) {
      server_ret = SSL_do_handshake(server);
      int e = SSL_get_error(server, server_ret);
      server_stop = server_ret == 1 || e != SSL_ERROR_WANT_READ;
      if (server_stop) {
        print_error("server");
      }
    }
  }
  printf("  client %d, verified %ld\n", client_ret,
         SSL_get_verify_result(client));
  printf("  server %d, verified %ld\n", server_ret,
         SSL_get_verify_result(server));

  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
  ERR_clear_error();
}

int main(void) {
  OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS, NULL);
  reasons();

  static const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};
  static const char *kinds[] = {"EC", "RSA"};
  for (int k = 0; k < 2; k++) {
    EVP_PKEY *keys[3];
    for (int i = 0; i < 3; i++) {
      keys[i] = k == 0 ? EVP_EC_gen("P-256") : EVP_RSA_gen(2048);
      check(keys[i] != NULL, "generate key");
    }
    for (int version = 1; version <= 3; version += 2) {
      X509 *ca = make_cert("test CA", keys[0], NULL, keys[0], version);
      struct identity server = {
          keys[1], make_cert("server", keys[1], ca, keys[0], version)};
      struct identity client = {
          keys[2], make_cert("client", keys[2], ca, keys[0], version)};
      for (int i = 0; i < 2; i++) {
        char label[64];
        snprintf(label, sizeof(label), "%s version %d", kinds[k], version);
        handshake(label, versions[i], &server, &client, ca, ca);
        snprintf(label, sizeof(label), "%s version %d, server not trusted",
                 kinds[k], version);
        handshake(label, versions[i], &server, &client, ca, NULL);
        snprintf(label, sizeof(label), "%s version %d, client not trusted",
                 kinds[k], version);
        handshake(label, versions[i], &server, &client, NULL, ca);
      }
      X509_free(server.cert);
      X509_free(client.cert);
      X509_free(ca);
    }
    for (int i = 0; i < 3; i++) {
      EVP_PKEY_free(keys[i]);
    }
  }
  return 0;
}
