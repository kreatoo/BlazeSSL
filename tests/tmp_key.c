/**
 * The temporary keys of a connection: SSL_get_tmp_key and SSL_get_peer_tmp_key
 * on both sides, over TLS 1.2 and TLS 1.3, for a full handshake and a resumed
 * one. The ECDHE groups run on both versions, and the hybrid ML-KEM groups run
 * on TLS 1.3 only. The output must be the same with OpenSSL's libssl and with
 * ours.
 *
 * Each key is printed by its type name, its bits and the length of its encoded
 * public key. The two keys of a pair are compared with EVP_PKEY_eq, which only
 * needs the public parts. Every key is freed.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>

#include "engine_gaps.h"

/* A key that a call gave. `ok` is the return value of the call. */
struct key {
  int ok;
  EVP_PKEY *pkey;
};

struct keys {
  struct key client_tmp, client_peer, server_tmp, server_peer;
};

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

static const char *text(const char *s) { return s != NULL ? s : "(null)"; }

static void get_client(SSL *client, struct keys *k) {
  k->client_tmp.ok = SSL_get_tmp_key(client, &k->client_tmp.pkey) == 1;
  k->client_peer.ok = SSL_get_peer_tmp_key(client, &k->client_peer.pkey) == 1;
}

static void get_server(SSL *server, struct keys *k) {
  k->server_tmp.ok = SSL_get_tmp_key(server, &k->server_tmp.pkey) == 1;
  k->server_peer.ok = SSL_get_peer_tmp_key(server, &k->server_peer.pkey) == 1;
}

static void release(struct keys *k) {
  EVP_PKEY_free(k->client_tmp.pkey);
  EVP_PKEY_free(k->client_peer.pkey);
  EVP_PKEY_free(k->server_tmp.pkey);
  EVP_PKEY_free(k->server_peer.pkey);
}

/* One key: "0" when the call gave none, else its type, bits and public length.
 */
static void show(const char *label, const struct key *k) {
  if (!k->ok || k->pkey == NULL) {
    printf("  %s: 0\n", label);
    return;
  }
  unsigned char *encoded = NULL;
  size_t len = EVP_PKEY_get1_encoded_public_key(k->pkey, &encoded);
  printf("  %s: %s, bits %d, public %zu\n", label,
         text(EVP_PKEY_get0_type_name(k->pkey)), EVP_PKEY_get_bits(k->pkey),
         len);
  OPENSSL_free(encoded);
}

/* Two keys, compared with EVP_PKEY_eq when both are there. */
static void compare_keys(const char *label, const struct key *a,
                         const struct key *b) {
  if (!a->ok || !b->ok || a->pkey == NULL || b->pkey == NULL) {
    printf("%s: not both present\n", label);
    return;
  }
  printf("%s: %s\n", label,
         EVP_PKEY_eq(a->pkey, b->pkey) == 1 ? "equal" : "not equal");
}

/* Prints the four keys of a connection and the checks on them, then frees. */
static void report(const char *title, SSL *client, SSL *server, int hybrid) {
  struct keys k;
  memset(&k, 0, sizeof(k));
  get_client(client, &k);
  get_server(server, &k);
  printf("%s\n", title);
  show("client tmp", &k.client_tmp);
  show("client peer tmp", &k.client_peer);
  show("server tmp", &k.server_tmp);
  show("server peer tmp", &k.server_peer);
  compare_keys("  client tmp and server peer tmp", &k.client_tmp,
               &k.server_peer);
  compare_keys("  server tmp and client peer tmp", &k.server_tmp,
               &k.client_peer);
  if (hybrid) {
    printf("  peer and server keys absent: %s\n",
           !k.client_peer.ok && !k.server_tmp.ok ? "yes" : "no");
  }
  release(&k);
  ERR_clear_error();
}

/* The client's keys only, after SSL_clear. */
static void report_client(const char *title, SSL *client) {
  struct keys k;
  memset(&k, 0, sizeof(k));
  get_client(client, &k);
  printf("%s\n", title);
  show("client tmp", &k.client_tmp);
  show("client peer tmp", &k.client_peer);
  release(&k);
  ERR_clear_error();
}

/* Connects the two objects with a BIO pair, and sets their roles. */
static void wire(SSL *client, SSL *server) {
  BIO *client_bio = NULL, *server_bio = NULL;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) == 1, "bio pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
}

/* Returns 1 when both sides finish. */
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
  int client_done = 0, server_done = 0;
  for (int i = 0; i < 20 && !(client_done && server_done); i++) {
    if (!step(client, &client_done) || !step(server, &server_done)) {
      break;
    }
  }
  ERR_clear_error();
  return client_done && server_done;
}

/* One group on one version: a full handshake, then a resumed one. */
static void scenarios(const char *group, int version, int hybrid) {
  const char *label = version == TLS1_2_VERSION ? "TLS 1.2" : "TLS 1.3";
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  check(client_ctx != NULL && server_ctx != NULL, "contexts");
  /* An RSA certificate: in TLS 1.2, an ECDSA one needs its own curve in the
   * group list. */
  check(SSL_CTX_use_certificate_chain_file(server_ctx,
                                           "test-ca/rsa/server.cert") == 1,
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(server_ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM) == 1,
        "key");
  check(SSL_CTX_set_min_proto_version(client_ctx, version) == 1 &&
            SSL_CTX_set_max_proto_version(client_ctx, version) == 1 &&
            SSL_CTX_set_min_proto_version(server_ctx, version) == 1 &&
            SSL_CTX_set_max_proto_version(server_ctx, version) == 1,
        "versions");
  check(SSL_CTX_set1_groups_list(client_ctx, group) == 1 &&
            SSL_CTX_set1_groups_list(server_ctx, group) == 1,
        "groups");
  printf("%s, %s\n", group, label);

  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  check(client != NULL && server != NULL, "objects");
  wire(client, server);
  report("before handshake", client, server, 0);
  check(handshake(client, server), "handshake");
  report("full handshake", client, server, hybrid);

  /* TLS 1.3 sends the session ticket after the handshake. Reading is what
   * takes it in. */
  char byte[1];
  (void)SSL_read(client, byte, sizeof(byte));
  ERR_clear_error();
  SSL_SESSION *session = SSL_get1_session(client);
  check(session != NULL, "session");

  SSL *client2 = SSL_new(client_ctx), *server2 = SSL_new(server_ctx);
  check(client2 != NULL && server2 != NULL, "resumed objects");
  check(SSL_set_session(client2, session) == 1, "set session");
  wire(client2, server2);
  check(handshake(client2, server2), "resumed handshake");
  printf("resumed: reused %d\n", SSL_session_reused(client2));
  report("resumed", client2, server2, hybrid);

  check(SSL_clear(client) == 1, "clear");
  report_client("after SSL_clear on the client", client);

  SSL_SESSION_free(session);
  SSL_free(client);
  SSL_free(server);
  SSL_free(client2);
  SSL_free(server2);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

int main(void) {
  /* The ECDHE groups that both libraries have. BlazeSSL has no P-521. */
  static const char *const groups[] = {"X25519", "P-256", "P-384"};
  static const char *const hybrid[] = {"X25519MLKEM768", "SecP256r1MLKEM768"};
  static const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};

  for (size_t g = 0; g < sizeof(groups) / sizeof(groups[0]); g++) {
    for (size_t v = 0; v < sizeof(versions) / sizeof(versions[0]); v++) {
      scenarios(groups[g], versions[v], 0);
    }
  }
  /* The hybrid groups exist in TLS 1.3 only, and came with OpenSSL 3.5. */
  if (OpenSSL_version_num() < 0x30500000L || engine_lacks("post-quantum")) {
    return 0;
  }
  for (size_t g = 0; g < sizeof(hybrid) / sizeof(hybrid[0]); g++) {
    scenarios(hybrid[g], TLS1_3_VERSION, 1);
  }
  return 0;
}
