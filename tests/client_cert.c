/**
 * Callbacks for the certificate of a client.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include "certs.h"

#include <openssl/bio.h>

static struct identity client_id;
static int cert_calls, cert_answer, cert_sets;
static int old_calls, old_answer;

static int cert_callback(SSL *ssl, void *arg) {
  cert_calls++;
  const STACK_OF(X509_NAME) *names = SSL_get0_peer_CA_list(ssl);
  printf("  cert callback: argument %s, server %d, %d names, has one %d\n",
         (const char *)arg, SSL_is_server(ssl),
         names ? sk_X509_NAME_num(names) : 0, SSL_get_certificate(ssl) != NULL);
  if (cert_sets) {
    check(SSL_use_certificate(ssl, client_id.cert), "certificate");
    check(SSL_use_PrivateKey(ssl, client_id.key), "key");
  }
  return cert_answer;
}

static int old_callback(SSL *ssl, X509 **cert, EVP_PKEY **key) {
  (void)ssl;
  old_calls++;
  if (old_answer == 1) {
    X509_up_ref(client_id.cert);
    EVP_PKEY_up_ref(client_id.key);
    *cert = client_id.cert;
    *key = client_id.key;
  }
  return old_answer;
}

struct setup {
  const char *label;
  /** Whether the server asks for a certificate. */
  int asks;
  /** Whether the client has one from the start. */
  int has;
  int cert, answer, sets;
  int old, old_answer;
};

static void connect_with(const struct setup *setup, X509 *ca,
                         const struct identity *server_id, int version) {
  printf("%s, TLS 1.%d\n", setup->label, version - TLS1_VERSION);
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX_set_max_proto_version(server_ctx, version);
  check(SSL_CTX_use_certificate(server_ctx, server_id->cert), "certificate");
  check(SSL_CTX_use_PrivateKey(server_ctx, server_id->key), "key");
  X509_STORE_add_cert(SSL_CTX_get_cert_store(server_ctx), ca);
  if (setup->asks) {
    SSL_CTX_set_verify(server_ctx, SSL_VERIFY_PEER, NULL);
    check(SSL_CTX_add_client_CA(server_ctx, ca), "client CA");
  }
  if (setup->has) {
    check(SSL_CTX_use_certificate(client_ctx, client_id.cert), "certificate");
    check(SSL_CTX_use_PrivateKey(client_ctx, client_id.key), "key");
  }
  if (setup->cert) {
    SSL_CTX_set_cert_cb(client_ctx, cert_callback, "here");
  }
  if (setup->old) {
    SSL_CTX_set_client_cert_cb(client_ctx, old_callback);
    printf("  old callback set %d\n",
           SSL_CTX_get_client_cert_cb(client_ctx) == old_callback);
  }
  cert_answer = setup->answer;
  cert_sets = setup->sets;
  old_answer = setup->old_answer;
  cert_calls = old_calls = 0;

  SSL *server = SSL_new(server_ctx), *client = SSL_new(client_ctx);
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  int client_ret = -1, server_ret = -1, client_stop = 0, server_stop = 0;
  for (int i = 0; i < 10; i++) {
    if (!client_stop) {
      client_ret = SSL_do_handshake(client);
      client_stop = SSL_get_error(client, client_ret) != SSL_ERROR_WANT_READ;
      if (client_stop) {
        printf("  client %d, reason %d\n", client_ret,
               ERR_GET_REASON(ERR_peek_error()));
      }
      ERR_clear_error();
    }
    if (!server_stop) {
      server_ret = SSL_do_handshake(server);
      server_stop = SSL_get_error(server, server_ret) != SSL_ERROR_WANT_READ;
      if (server_stop) {
        printf("  server %d, reason %d\n", server_ret,
               ERR_GET_REASON(ERR_peek_error()));
      }
      ERR_clear_error();
    }
  }
  X509 *peer = SSL_get1_peer_certificate(server);
  printf("  calls %d %d, server got the certificate %d\n", cert_calls,
         old_calls, peer != NULL && X509_cmp(peer, client_id.cert) == 0);
  X509_free(peer);
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

int main(void) {
  EVP_PKEY *ca_key = EVP_EC_gen("P-256");
  X509 *ca = make_cert("test CA", ca_key, NULL, ca_key, 1);
  struct identity server_id = {EVP_EC_gen("P-256"), NULL};
  server_id.cert = make_cert("server", server_id.key, ca, ca_key, 3);
  client_id.key = EVP_EC_gen("P-256");
  client_id.cert = make_cert("client", client_id.key, ca, ca_key, 3);

  static const struct setup setups[] = {
      {"not asked", 0, 1, 1, 1, 0, 1, 1},
      {"only told", 1, 0, 1, 1, 0, 0, 0},
      {"has one", 1, 1, 1, 1, 0, 1, 1},
      {"set by the callback", 1, 0, 1, 1, 1, 0, 0},
      {"set by the old callback", 1, 0, 0, 0, 0, 1, 1},
      {"both callbacks", 1, 0, 1, 1, 0, 1, 1},
      {"old callback has none", 1, 0, 0, 0, 0, 1, 0},
      {"callback fails", 1, 1, 1, 0, 0, 0, 0},
  };
  for (size_t i = 0; i < sizeof(setups) / sizeof(setups[0]); i++) {
    connect_with(&setups[i], ca, &server_id, TLS1_2_VERSION);
    connect_with(&setups[i], ca, &server_id, TLS1_3_VERSION);
  }
  X509_free(client_id.cert);
  EVP_PKEY_free(client_id.key);
  X509_free(server_id.cert);
  EVP_PKEY_free(server_id.key);
  X509_free(ca);
  EVP_PKEY_free(ca_key);
  return 0;
}
