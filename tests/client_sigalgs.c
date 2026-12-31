/**
 * Signature schemes of the peer, with lists on the two sides that differ. The
 * server's client list
 * (`SSL_CTX_set1_client_sigalgs_list`) is the one that a client certificate is
 * checked against, and the server's own list only signs for the server. Each
 * scenario runs over TLS 1.2 and TLS 1.3. The output must be the same with
 * OpenSSL's libssl and with ours.
 */

#include "certs.h"

#include <openssl/bio.h>

/* The reason of the last error of a side, as the handshake loop leaves it. */
static int reason[2];

static void run(const char *label, int version, const char *server_sigalgs,
                const char *server_client_sigalgs, const char *client_sigalgs,
                const struct identity *server_id,
                const struct identity *client_id, X509 *ca, int ask,
                int fail_without) {
  printf("%s, TLS 1.%d\n", label, version - TLS1_VERSION);
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX_set_min_proto_version(server_ctx, version);
  SSL_CTX_set_max_proto_version(server_ctx, version);
  SSL_CTX_set_min_proto_version(client_ctx, version);
  SSL_CTX_set_max_proto_version(client_ctx, version);
  check(SSL_CTX_use_certificate(server_ctx, server_id->cert),
        "server certificate");
  check(SSL_CTX_use_PrivateKey(server_ctx, server_id->key), "server key");
  check(SSL_CTX_use_certificate(client_ctx, client_id->cert),
        "client certificate");
  check(SSL_CTX_use_PrivateKey(client_ctx, client_id->key), "client key");
  X509_STORE_add_cert(SSL_CTX_get_cert_store(server_ctx), ca);
  X509_STORE_add_cert(SSL_CTX_get_cert_store(client_ctx), ca);
  if (server_sigalgs != NULL) {
    check(SSL_CTX_set1_sigalgs_list(server_ctx, server_sigalgs) == 1,
          "server sigalgs");
  }
  if (server_client_sigalgs != NULL) {
    check(SSL_CTX_set1_client_sigalgs_list(server_ctx, server_client_sigalgs) ==
              1,
          "server client sigalgs");
  }
  if (client_sigalgs != NULL) {
    check(SSL_CTX_set1_sigalgs_list(client_ctx, client_sigalgs) == 1,
          "client sigalgs");
  }
  SSL_CTX_set_verify(
      server_ctx,
      ask ? (SSL_VERIFY_PEER |
             (fail_without ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0))
          : SSL_VERIFY_NONE,
      NULL);
  if (ask) {
    check(SSL_CTX_add_client_CA(server_ctx, ca), "client CA");
  }

  SSL *server = SSL_new(server_ctx), *client = SSL_new(client_ctx);
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  int cret = -1, sret = -1, cstop = 0, sstop = 0;
  reason[0] = reason[1] = 0;
  for (int i = 0; i < 12; i++) {
    if (!cstop) {
      cret = SSL_do_handshake(client);
      cstop = SSL_get_error(client, cret) != SSL_ERROR_WANT_READ;
      if (cstop && cret != 1) {
        reason[0] = ERR_GET_REASON(ERR_peek_last_error());
      }
      ERR_clear_error();
    }
    if (!sstop) {
      sret = SSL_do_handshake(server);
      sstop = SSL_get_error(server, sret) != SSL_ERROR_WANT_READ;
      if (sstop && sret != 1) {
        reason[1] = ERR_GET_REASON(ERR_peek_last_error());
      }
      ERR_clear_error();
    }
  }
  printf("  client %d, server %d\n", cret, sret);
  printf("  reasons: client %d, server %d\n", reason[0], reason[1]);
  printf("  verify result: client %ld, server %ld\n",
         SSL_get_verify_result(client), SSL_get_verify_result(server));
  X509 *peer = SSL_get1_peer_certificate(server);
  printf("  server sees a client certificate: %d\n", peer != NULL);
  X509_free(peer);
  SSL_free(client);
  SSL_free(server);
}

int main(void) {
  EVP_PKEY *ca_key = EVP_EC_gen("P-256");
  X509 *ca = make_cert("test CA", ca_key, NULL, ca_key, 1);
  struct identity server_id = {EVP_EC_gen("P-256"), NULL};
  server_id.cert = make_cert("server", server_id.key, ca, ca_key, 3);
  /* The client's certificate is RSA, and OpenSSL makes it. */
  struct identity client_id = {EVP_RSA_gen(2048), NULL};
  client_id.cert = make_cert("client", client_id.key, ca, ca_key, 3);

  for (int version = TLS1_2_VERSION; version <= TLS1_3_VERSION;
       version += TLS1_3_VERSION - TLS1_2_VERSION) {
    /* The server's client list names RSA-PSS: the client signs with it,
     * whatever the server signs with. */
    run("server's client list names RSA-PSS", version, NULL, "RSA-PSS+SHA256",
        NULL, &server_id, &client_id, ca, 1, 1);
    /* The server's own list names ECDSA only, and its client list RSA-PSS: N2.
     */
    run("server's own list ECDSA, client list RSA-PSS", version, "ECDSA+SHA256",
        "RSA-PSS+SHA256", NULL, &server_id, &client_id, ca, 1, 1);
    /* The client list names ECDSA only: the client has no key for it, so no
     * certificate. */
    run("server's client list ECDSA, optional client certificate", version,
        NULL, "ECDSA+SHA256", NULL, &server_id, &client_id, ca, 1, 0);
    run("server's client list ECDSA, required client certificate", version,
        NULL, "ECDSA+SHA256", NULL, &server_id, &client_id, ca, 1, 1);
    /* The client's own list names RSA-PSS only, so it refuses the server's
     * ECDSA signature. */
    run("client's own list RSA-PSS, server signs ECDSA", version, NULL, NULL,
        "RSA-PSS+SHA256", &server_id, &client_id, ca, 0, 0);
    /* The client's own list names both. */
    run("client's own list both, server signs ECDSA", version, NULL, NULL,
        "RSA-PSS+SHA256:ECDSA+SHA256", &server_id, &client_id, ca, 0, 0);
  }

  X509_free(client_id.cert);
  EVP_PKEY_free(client_id.key);
  X509_free(server_id.cert);
  EVP_PKEY_free(server_id.key);
  X509_free(ca);
  EVP_PKEY_free(ca_key);
  return 0;
}
