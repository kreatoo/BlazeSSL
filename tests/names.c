/**
 * The names and addresses that a certificate has to be for.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#define OPENSSL_SUPPRESS_DEPRECATED

#include "certs.h"

#include <string.h>

#include <openssl/bio.h>
#include <openssl/x509v3.h>

static SSL_CTX *server_ctx, *client_ctx;

/** Connect and free `client`. */
static void verify(SSL *client) {
  SSL *server = SSL_new(server_ctx);
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  int done = 0;
  for (int i = 0; i < 4; i++) {
    done = done || SSL_do_handshake(client) == 1;
    SSL_do_handshake(server);
  }
  const char *name = SSL_get0_peername(client);
  printf("  connected %d, result %ld, name %s\n", done,
         SSL_get_verify_result(client), name ? name : "(none)");
  ERR_clear_error();
  SSL_free(client);
  SSL_free(server);
}

static void step(const char *what, const char *name, int ret) {
  printf("  %s %s: %d, reason %d\n", what, name ? name : "(null)", ret,
         ERR_GET_REASON(ERR_peek_error()));
  ERR_clear_error();
}

typedef int (*setter)(SSL *, const char *);

struct call {
  const char *label;
  setter function;
  const char *name;
};

static void calls(const struct call *list, size_t count) {
  printf("names\n");
  SSL *ssl = SSL_new(client_ctx);
  for (size_t i = 0; i < count; i++) {
    step(list[i].label, list[i].name, list[i].function(ssl, list[i].name));
  }
  verify(ssl);
}

// clang-format versions disagree about the spaces here
// clang-format off
#define CALL(function, name) {#function, SSL_##function, name}
// clang-format on
#define CALLS(...)                                                             \
  do {                                                                         \
    static const struct call list[] = {__VA_ARGS__};                           \
    calls(list, sizeof(list) / sizeof(list[0]));                               \
  } while (0)

int main(void) {
  EVP_PKEY *key = EVP_EC_gen("P-256");
  X509 *cert = make_cert("server", key, NULL, key, 3);
  X509_EXTENSION *names =
      X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name,
                          "DNS:a.test,DNS:b.test,IP:127.0.0.1,IP:10.0.0.1");
  check(names != NULL, "names");
  X509_add_ext(cert, names, -1);
  X509_EXTENSION_free(names);
  check(X509_sign(cert, key, EVP_sha256()) > 0, "sign");
  server_ctx = SSL_CTX_new(TLS_server_method());
  client_ctx = SSL_CTX_new(TLS_client_method());
  check(SSL_CTX_use_certificate(server_ctx, cert), "certificate");
  check(SSL_CTX_use_PrivateKey(server_ctx, key), "key");
  X509_STORE_add_cert(SSL_CTX_get_cert_store(client_ctx), cert);
  SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);

  CALLS(CALL(set1_host, "a.test"));
  CALLS(CALL(set1_host, "c.test"));
  CALLS(CALL(set1_host, "10.0.0.1"));
  CALLS(CALL(set1_host, "10.0.0.2"));
  CALLS(CALL(set1_host, NULL));
  CALLS(CALL(add1_host, "c.test"), CALL(add1_host, "b.test"));
  CALLS(CALL(add1_host, "c.test"), CALL(add1_host, "d.test"));
  CALLS(CALL(add1_host, "a.test"), CALL(add1_host, "10.0.0.1"));
  CALLS(CALL(add1_host, "a.test"), CALL(add1_host, "10.0.0.2"));
  CALLS(CALL(add1_host, NULL));
  if (OpenSSL_version_num() >= 0x30500000L) {
    CALLS(CALL(add1_host, "10.0.0.1"), CALL(add1_host, "10.0.0.2"));
    CALLS(CALL(set1_host, "c.test"), CALL(set1_host, "10.0.0.1"));
    CALLS(CALL(set1_host, "10.0.0.2"), CALL(set1_host, "a.test"));
    CALLS(CALL(set1_host, "10.0.0.2"), CALL(set1_host, NULL));
  }
#if OPENSSL_VERSION_MAJOR >= 4
  CALLS(CALL(set1_dnsname, "a.test"), CALL(set1_ipaddr, "127.0.0.1"));
  CALLS(CALL(set1_dnsname, "a.test"), CALL(set1_ipaddr, "10.0.0.2"));
  CALLS(CALL(set1_dnsname, "c.test"), CALL(add1_dnsname, "b.test"));
  CALLS(CALL(set1_dnsname, "10.0.0.1"));
  CALLS(CALL(set1_dnsname, "c.test"), CALL(set1_dnsname, NULL));
  CALLS(CALL(set1_ipaddr, "10.0.0.2"), CALL(add1_ipaddr, "10.0.0.1"));
  CALLS(CALL(add1_ipaddr, "10.0.0.2"), CALL(add1_ipaddr, "10.0.0.3"));
  CALLS(CALL(add1_ipaddr, "10.0.0.1"), CALL(set1_ipaddr, "10.0.0.3"));
  CALLS(CALL(set1_ipaddr, "10.0.0.2"), CALL(set1_ipaddr, NULL));
  CALLS(CALL(set1_ipaddr, "a.test"), CALL(add1_ipaddr, "a.test"));

  printf("lists\n");
  static const unsigned char protos[] = {2, 'h', '2', 3, 'f', 'o', 'o'};
  const unsigned char *data = protos;
  unsigned int len = 99;
  SSL_CTX_get0_alpn_protos(client_ctx, &data, &len);
  printf("  before %d %u\n", data == NULL, len);
  SSL_CTX_set_alpn_protos(client_ctx, protos, sizeof(protos));
  SSL_CTX_get0_alpn_protos(client_ctx, &data, &len);
  printf("  context %d\n", len == sizeof(protos) && !memcmp(data, protos, len));
  SSL *ssl = SSL_new(client_ctx);
  SSL_get0_alpn_protos(ssl, &data, &len);
  printf("  inherited %d\n",
         len == sizeof(protos) && !memcmp(data, protos, len));
  SSL_set_alpn_protos(ssl, protos, 3);
  SSL_get0_alpn_protos(ssl, NULL, &len);
  SSL_CTX_get0_alpn_protos(NULL, &data, NULL);
  printf("  own %u, null %d\n", len, data == NULL);
  SSL_free(ssl);
  printf("  servers %d %d, QUIC %d\n", SSL_CTX_is_server(server_ctx),
         SSL_CTX_is_server(client_ctx), SSL_CTX_is_quic(client_ctx));
#endif

  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
  X509_free(cert);
  EVP_PKEY_free(key);
  return 0;
}
