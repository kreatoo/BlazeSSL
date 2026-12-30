/**
 * RSA keys that are limited to PSS signatures.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include "certs.h"

#include <openssl/bio.h>
#include <openssl/rsa.h>

/** An RSA-PSS key, which may name the digest it is for. */
static EVP_PKEY *pss_key(const EVP_MD *md) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA_PSS, NULL);
  EVP_PKEY *key = NULL;
  check(EVP_PKEY_keygen_init(ctx) == 1, "keygen init");
  check(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) == 1, "bits");
  if (md) {
    check(EVP_PKEY_CTX_set_rsa_pss_keygen_md(ctx, md) == 1, "digest");
    check(EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md(ctx, md) == 1, "MGF1");
    check(EVP_PKEY_CTX_set_rsa_pss_keygen_saltlen(ctx, EVP_MD_get_size(md)) ==
              1,
          "salt length");
  }
  check(EVP_PKEY_keygen(ctx, &key) == 1, "keygen");
  EVP_PKEY_CTX_free(ctx);
  return key;
}

static void use(SSL_CTX *ctx, const struct identity *id) {
  check(SSL_CTX_use_certificate(ctx, id->cert), "certificate");
  check(SSL_CTX_use_PrivateKey(ctx, id->key), "key");
  check(SSL_CTX_check_private_key(ctx), "key and certificate match");
}

struct setup {
  const char *label;
  /** Two certificates at most for the server. */
  const struct identity *server[2];
  const struct identity *client;
  const char *server_sigalgs;
  const char *client_sigalgs;
};

static void print_result(const char *who, SSL *ssl, int ret) {
  printf("  %s: %d, verified %ld", who, ret, SSL_get_verify_result(ssl));
  unsigned long e = ERR_peek_error();
  if (ret != 1) {
    printf(", error %d", ERR_GET_REASON(e));
  }
  int type = 0, digest = 0;
  if (ret == 1 && SSL_get_peer_signature_type_nid(ssl, &type)) {
    SSL_get_peer_signature_nid(ssl, &digest);
    printf(", peer signed with %s and %s", OBJ_nid2sn(type),
           OBJ_nid2sn(digest));
  }
  X509 *peer = SSL_get1_peer_certificate(ssl);
  if (ret == 1 && peer) {
    printf(", peer key %s", EVP_PKEY_get0_type_name(X509_get0_pubkey(peer)));
  }
  X509_free(peer);
  printf("\n");
}

static void handshake(const struct setup *setup, X509 *ca, int version) {
  printf("%s, TLS 1.%d\n", setup->label, version - TLS1_VERSION);
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX_set_max_proto_version(server_ctx, version);
  for (int i = 0; i < 2; i++) {
    if (setup->server[i]) {
      use(server_ctx, setup->server[i]);
    }
  }
  X509_STORE_add_cert(SSL_CTX_get_cert_store(server_ctx), ca);
  X509_STORE_add_cert(SSL_CTX_get_cert_store(client_ctx), ca);
  SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
  if (setup->client) {
    use(client_ctx, setup->client);
    SSL_CTX_set_verify(server_ctx,
                       SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
  }
  if (setup->server_sigalgs) {
    check(SSL_CTX_set1_sigalgs_list(server_ctx, setup->server_sigalgs),
          "server sigalgs");
  }
  if (setup->client_sigalgs) {
    check(SSL_CTX_set1_sigalgs_list(client_ctx, setup->client_sigalgs),
          "client sigalgs");
  }

  SSL *server = SSL_new(server_ctx);
  SSL *client = SSL_new(client_ctx);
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
        print_result("client", client, client_ret);
      }
      ERR_clear_error();
    }
    if (!server_stop) {
      server_ret = SSL_do_handshake(server);
      server_stop = SSL_get_error(server, server_ret) != SSL_ERROR_WANT_READ;
      if (server_stop) {
        print_result("server", server, server_ret);
      }
      ERR_clear_error();
    }
  }

  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

int main(void) {
  EVP_PKEY *ca_key = EVP_RSA_gen(2048);
  X509 *ca = make_cert("test CA", ca_key, NULL, ca_key, 1);

  struct identity rsa = {EVP_RSA_gen(2048), NULL};
  struct identity any = {pss_key(NULL), NULL};
  struct identity sha256 = {pss_key(EVP_sha256()), NULL};
  struct identity sha384 = {pss_key(EVP_sha384()), NULL};
  struct identity client = {pss_key(NULL), NULL};
  struct identity *all[] = {&rsa, &any, &sha256, &sha384, &client};
  for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
    all[i]->cert = make_cert("someone", all[i]->key, ca, ca_key, 3);
  }

  printf("two certificates\n");
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  use(ctx, &rsa);
  use(ctx, &any);
  printf("  current is RSA-PSS: %d\n",
         X509_cmp(SSL_CTX_get0_certificate(ctx), any.cert) == 0);
  SSL_CTX_free(ctx);

  const struct setup setups[] = {
      {"any digest", {&any}, NULL, NULL, NULL},
      {"SHA-256 only", {&sha256}, NULL, NULL, NULL},
      {"SHA-384 only", {&sha384}, NULL, NULL, NULL},
      {"client certificate", {&rsa}, &client, NULL, NULL},
      {"both sides", {&any}, &client, NULL, NULL},
      {"client certificate, SHA-384 only", {&rsa}, &sha384, NULL, NULL},
      {"RSA too", {&any, &rsa}, NULL, NULL, NULL},
      {"RSA too, client wants RSA",
       {&any, &rsa},
       NULL,
       NULL,
       "rsa_pss_rsae_sha256"},
      {"RSA too, client wants RSA-PSS",
       {&any, &rsa},
       NULL,
       NULL,
       "rsa_pss_pss_sha512:rsa_pkcs1_sha256"},
      {"client chooses SHA-512",
       {&any},
       NULL,
       NULL,
       "rsa_pss_pss_sha512:rsa_pkcs1_sha256"},
      {"server chooses SHA-384",
       {&any},
       NULL,
       "rsa_pss_pss_sha384:rsa_pkcs1_sha256",
       NULL},
      {"client cannot",
       {&any},
       NULL,
       NULL,
       "rsa_pss_rsae_sha256:rsa_pkcs1_sha256"},
      {"client cannot, plain RSA",
       {&rsa},
       NULL,
       NULL,
       "rsa_pss_pss_sha256:ecdsa_secp256r1_sha256"},
      {"client cannot, digest",
       {&sha384},
       NULL,
       NULL,
       "rsa_pss_pss_sha256:ecdsa_secp256r1_sha256"},
      {"client certificate, server cannot",
       {&rsa},
       &client,
       "rsa_pss_rsae_sha256:rsa_pkcs1_sha256",
       NULL},
      {"no certificate", {NULL}, NULL, NULL, NULL},
  };
  for (size_t i = 0; i < sizeof(setups) / sizeof(setups[0]); i++) {
    handshake(&setups[i], ca, TLS1_2_VERSION);
    handshake(&setups[i], ca, TLS1_3_VERSION);
  }

  for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
    X509_free(all[i]->cert);
    EVP_PKEY_free(all[i]->key);
  }
  X509_free(ca);
  EVP_PKEY_free(ca_key);
  return 0;
}
