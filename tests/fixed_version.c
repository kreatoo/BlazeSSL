/**
 * Methods for one version of TLS, which OpenSSL 4 does not have.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#define OPENSSL_SUPPRESS_DEPRECATED

#include "certs.h"

#include <openssl/bio.h>

static void handshake(const char *label, const SSL_METHOD *client_method,
                      const SSL_METHOD *server_method, int bound,
                      const struct identity *id, X509 *ca) {
  printf("%s, bound %x\n", label, bound);
  SSL_CTX *client_ctx = SSL_CTX_new(client_method);
  SSL_CTX *server_ctx = SSL_CTX_new(server_method);
  check(client_ctx != NULL && server_ctx != NULL, "SSL_CTX_new");
  if (bound) {
    printf("  set %d", (int)SSL_CTX_set_min_proto_version(client_ctx, bound));
    printf(" %d", (int)SSL_CTX_set_max_proto_version(server_ctx, bound));
    printf(", get %x", (int)SSL_CTX_get_min_proto_version(client_ctx));
    printf(" %x\n", (int)SSL_CTX_get_max_proto_version(server_ctx));
  }
  check(SSL_CTX_use_certificate(server_ctx, id->cert), "certificate");
  check(SSL_CTX_use_PrivateKey(server_ctx, id->key), "key");
  X509_STORE_add_cert(SSL_CTX_get_cert_store(client_ctx), ca);
  SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);

  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  if (bound) {
    printf("  on SSL %d", (int)SSL_set_min_proto_version(client, bound));
    printf(", get %x\n", (int)SSL_get_min_proto_version(client));
  }
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  int client_ret = -1, server_ret = -1;
  for (int i = 0; i < 5; i++) {
    ERR_clear_error();
    if (client_ret != 1) {
      client_ret = SSL_do_handshake(client);
      if (client_ret == 0) {
        printf("  client: error %d, reason %d\n", SSL_get_error(client, 0),
               ERR_GET_REASON(ERR_peek_error()));
      }
    }
    ERR_clear_error();
    if (server_ret != 1) {
      server_ret = SSL_do_handshake(server);
      if (server_ret == 0) {
        printf("  server: error %d, reason %d\n", SSL_get_error(server, 0),
               ERR_GET_REASON(ERR_peek_error()));
      }
    }
  }
  printf("  client %d, server %d", client_ret, server_ret);
  if (client_ret == 1) {
    printf(", %s", SSL_get_version(client));
  }
  printf("\n");
  ERR_clear_error();
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

int main(void) {
  EVP_PKEY *key = EVP_EC_gen("P-256");
  struct identity id = {key, make_cert("server", key, NULL, key, 1)};
  const SSL_METHOD *any = TLS_method();
#if OPENSSL_VERSION_MAJOR < 4
  const SSL_METHOD *both = TLSv1_2_method();
  const SSL_METHOD *client = TLSv1_2_client_method();
  const SSL_METHOD *server = TLSv1_2_server_method();
  static const int bounds[] = {0, TLS1_2_VERSION, TLS1_3_VERSION};
  for (int i = 0; i < 3; i++) {
    handshake("TLS 1.2 only", client, server, bounds[i], &id, id.cert);
    handshake("one method", both, both, bounds[i], &id, id.cert);
  }
  handshake("only the client", both, any, 0, &id, id.cert);
  handshake("only the server", any, both, 0, &id, id.cert);
  handshake("wrong role", server, client, 0, &id, id.cert);
#else
  const SSL_METHOD *both = any;
#endif
  handshake("any version", any, any, TLS1_3_VERSION, &id, id.cert);
  handshake("wrong role, any version", TLS_server_method(), TLS_client_method(),
            0, &id, id.cert);

  SSL_CTX *ctx = SSL_CTX_new(both);
  SSL *ssl = SSL_new(ctx);
  printf("the method is kept %d %d\n", SSL_CTX_get_ssl_method(ctx) == both,
         SSL_get_ssl_method(ssl) == both);
  SSL_free(ssl);
  SSL_CTX_free(ctx);
  X509_free(id.cert);
  EVP_PKEY_free(key);
  return 0;
}
