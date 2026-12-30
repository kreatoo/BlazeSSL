/**
 * External pre-shared keys in TLS 1.3, with OpenSSL's PSK callbacks. The output
 * must be the same with OpenSSL's libssl and with ours.
 *
 * Only results that do not depend on the library version are printed. Random
 * values are not.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/opensslv.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#define KEY_LEN 32
#define CLIENT_ID "client-id"
#define KEY_TEXT "0123456789abcdef0123456789abcdef"
#define WRONG_KEY_TEXT "fedcba9876543210fedcba9876543210"

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

/* What the callbacks saw and did, reset before each scenario. */
static struct {
  int client_psk, server_psk, use_session, find, tickets;
  char md[4][8];
} n;
static struct {
  int use_session_fails, find_fails, client_psk_too_long, client_psk_refuses;
} f;
static const char *client_id;
static const char *client_key;
static const char *server_key;
static SSL_SESSION *saved;

static void reset(void) {
  memset(&n, 0, sizeof(n));
  memset(&f, 0, sizeof(f));
  client_id = CLIENT_ID;
  client_key = KEY_TEXT;
  server_key = KEY_TEXT;
  if (saved != NULL) {
    SSL_SESSION_free(saved);
    saved = NULL;
  }
}

/* A session of TLS 1.3 whose master key is the PSK, as an application makes
 * one. */
static SSL_SESSION *make_session(SSL *ssl, const char *key) {
  const unsigned char id[2] = {0x13, 0x01};
  SSL_SESSION *sess = SSL_SESSION_new();
  const SSL_CIPHER *cipher = SSL_CIPHER_find(ssl, id);
  check(sess != NULL && cipher != NULL, "session and cipher");
  check(SSL_SESSION_set1_master_key(sess, (const unsigned char *)key,
                                    KEY_LEN) == 1,
        "set1_master_key");
  check(SSL_SESSION_set_cipher(sess, cipher) == 1, "set_cipher");
  check(SSL_SESSION_set_protocol_version(sess, TLS1_3_VERSION) == 1,
        "set_protocol_version");
  return sess;
}

static unsigned int client_psk(SSL *ssl, const char *hint, char *identity,
                               unsigned int max_identity_len,
                               unsigned char *psk, unsigned int max_psk_len) {
  (void)ssl;
  (void)hint;
  n.client_psk++;
  if (f.client_psk_too_long) {
    return max_psk_len + 1;
  }
  if (f.client_psk_refuses) {
    return 0;
  }
  snprintf(identity, (size_t)max_identity_len + 1, "%s", client_id);
  memcpy(psk, client_key, KEY_LEN);
  return KEY_LEN;
}

static unsigned int server_psk(SSL *ssl, const char *identity,
                               unsigned char *psk, unsigned int max_psk_len) {
  (void)ssl;
  (void)max_psk_len;
  n.server_psk++;
  if (strcmp(identity, CLIENT_ID) != 0) {
    return 0;
  }
  memcpy(psk, server_key, KEY_LEN);
  return KEY_LEN;
}

static int client_use_session(SSL *ssl, const EVP_MD *md,
                              const unsigned char **id, size_t *idlen,
                              SSL_SESSION **sess) {
  if (n.use_session < 4) {
    const char *which = "none";
    if (md != NULL) {
      which = EVP_MD_get_type(md) == NID_sha256 ? "sha256" : "other";
    }
    snprintf(n.md[n.use_session], sizeof(n.md[0]), "%s", which);
  }
  n.use_session++;
  if (f.use_session_fails) {
    return 0;
  }
  *sess = make_session(ssl, client_key);
  *id = (const unsigned char *)client_id;
  *idlen = strlen(client_id);
  return 1;
}

static int server_find(SSL *ssl, const unsigned char *identity,
                       size_t identity_len, SSL_SESSION **sess) {
  n.find++;
  if (f.find_fails) {
    return 0;
  }
  if (identity_len != strlen(CLIENT_ID) ||
      memcmp(identity, CLIENT_ID, identity_len) != 0) {
    return 1; /* not found: the old-style callback is asked next */
  }
  *sess = make_session(ssl, server_key);
  return 1;
}

static int new_session(SSL *ssl, SSL_SESSION *sess) {
  (void)ssl;
  n.tickets++;
  if (saved == NULL) {
    saved = sess;
    return 1;
  }
  return 0;
}

static SSL_CTX *make_ctx(int server, int max_version, const char *suites) {
  SSL_CTX *ctx =
      SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
  check(ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_set_max_proto_version(ctx, max_version) == 1, "max version");
  if (suites != NULL) {
    check(SSL_CTX_set_ciphersuites(ctx, suites) == 1, "ciphersuites");
  }
  return ctx;
}

static void add_certificate(SSL_CTX *ctx) {
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert") == 1,
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM) == 1,
        "key");
}

/* One TLS connection, over two BIO pairs so that no BIO is given twice. */
static void connect_pair(SSL_CTX *cctx, SSL_CTX *sctx, SSL **c, SSL **s) {
  BIO *c2s_c, *c2s_s, *s2c_s, *s2c_c;
  check(BIO_new_bio_pair(&c2s_c, 0, &c2s_s, 0) == 1, "bio pair");
  check(BIO_new_bio_pair(&s2c_s, 0, &s2c_c, 0) == 1, "bio pair");
  *c = SSL_new(cctx);
  *s = SSL_new(sctx);
  check(*c != NULL && *s != NULL, "SSL_new");
  SSL_set_bio(*c, s2c_c, c2s_c);
  SSL_set_bio(*s, c2s_s, s2c_s);
  SSL_set_connect_state(*c);
  SSL_set_accept_state(*s);
}

struct side {
  SSL *ssl;
  int status; /* 1 ok, -1 failed, 0 still waiting */
  int reason;
};

static void step(struct side *side) {
  int ret, err;
  if (side->status != 0) {
    return;
  }
  ERR_clear_error();
  ret = SSL_do_handshake(side->ssl);
  if (ret == 1) {
    side->status = 1;
    return;
  }
  err = SSL_get_error(side->ssl, ret);
  if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
    return;
  }
  side->status = -1;
  side->reason = ERR_GET_REASON(ERR_peek_error());
}

static void run(SSL *c, SSL *s, struct side *client, struct side *server) {
  int i;
  client->ssl = c;
  client->status = 0;
  client->reason = 0;
  server->ssl = s;
  server->status = 0;
  server->reason = 0;
  for (i = 0; i < 20; i++) {
    step(client);
    step(server);
  }
}

static const char *word(int status) {
  if (status > 0) {
    return "ok";
  }
  return status < 0 ? "failed" : "waiting";
}

static void print_side(const char *name, const struct side *side,
                       int with_reason) {
  printf("  %s: %s", name, word(side->status));
  if (with_reason && side->status < 0) {
    printf(" (reason %d)", side->reason);
  }
  printf("\n");
}

static void print_connected(SSL *c, SSL *s) {
  X509 *cert;
  printf("  version %s\n", SSL_get_version(c));
  printf("  reused client %d server %d\n", SSL_session_reused(c),
         SSL_session_reused(s));
  cert = SSL_get1_peer_certificate(c);
  printf("  client sees peer certificate: %s\n", cert ? "yes" : "no");
  X509_free(cert);
  cert = SSL_get1_peer_certificate(s);
  printf("  server sees peer certificate: %s\n", cert ? "yes" : "no");
  X509_free(cert);
  printf("  verify result %ld\n", SSL_get_verify_result(c));
  printf("  psk identity: client %s, server %s\n",
         SSL_get_psk_identity(c) ? "set" : "none",
         SSL_get_psk_identity(s) ? "set" : "none");
  printf("  psk identity hint: client %s, server %s\n",
         SSL_get_psk_identity_hint(c) ? "set" : "none",
         SSL_get_psk_identity_hint(s) ? "set" : "none");
  printf("  session: client %s, server %s\n", SSL_get_session(c) ? "yes" : "no",
         SSL_get_session(s) ? "yes" : "no");
}

/* A full handshake, with the outcome printed under `title`. */
/* `show` is 0 for nothing, 1 for the server's reason, 2 for the client's and no
 * server line. */
static void scenario(const char *title, SSL_CTX *cctx, SSL_CTX *sctx,
                     int show) {
  SSL *c, *s;
  struct side client, server;
  connect_pair(cctx, sctx, &c, &s);
  run(c, s, &client, &server);
  printf("%s\n", title);
  if (show == 2) {
    print_side("client", &client, 1);
  } else {
    print_side("client", &client, 0);
    print_side("server", &server, show == 1);
  }
  if (client.status > 0 && server.status > 0) {
    print_connected(c, s);
  }
  SSL_free(c);
  SSL_free(s);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

int main(void) {
  SSL_CTX *cc, *sc;

  /* 1. Old-style callbacks, the server has no certificate. */
  reset();
  cc = make_ctx(0, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  sc = make_ctx(1, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  SSL_CTX_set_psk_client_callback(cc, client_psk);
  SSL_CTX_set_psk_server_callback(sc, server_psk);
  scenario("old style, no certificate", cc, sc, 0);
  printf("  callbacks: client %d, server %d\n", n.client_psk, n.server_psk);

  /* 2. The same, with a certificate, which the PSK makes unnecessary. */
  reset();
  cc = make_ctx(0, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  sc = make_ctx(1, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  add_certificate(sc);
  SSL_CTX_set_psk_client_callback(cc, client_psk);
  SSL_CTX_set_psk_server_callback(sc, server_psk);
  scenario("old style, with certificate", cc, sc, 0);

  /* 3. The PSK's hash does not fit the chosen suite, so the certificate is
   * used. */
  reset();
  cc = make_ctx(0, TLS1_3_VERSION, "TLS_AES_256_GCM_SHA384");
  sc = make_ctx(1, TLS1_3_VERSION,
                "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256");
  add_certificate(sc);
  SSL_CTX_set_psk_client_callback(cc, client_psk);
  SSL_CTX_set_psk_server_callback(sc, server_psk);
  scenario("wrong hash, with certificate", cc, sc, 0);
  printf("  callbacks: client %d\n", n.client_psk);

  /* 4. Session-based callbacks, with the server finding the session. */
  reset();
  cc = make_ctx(0, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  sc = make_ctx(1, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  SSL_CTX_set_psk_use_session_callback(cc, client_use_session);
  SSL_CTX_set_psk_find_session_callback(sc, server_find);
  scenario("sessions, no certificate", cc, sc, 0);
  printf("  callbacks: use session %d, find %d\n", n.use_session, n.find);

  /* 5. Unknown identity: nothing matches, and there is no certificate. */
  reset();
  client_id = "other-id";
  cc = make_ctx(0, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  sc = make_ctx(1, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  SSL_CTX_set_psk_client_callback(cc, client_psk);
  SSL_CTX_set_psk_server_callback(sc, server_psk);
  scenario("unknown identity", cc, sc, 0);

  /* 6. Wrong key: the binder does not verify, and the server does not fall
   * back. */
  reset();
  server_key = WRONG_KEY_TEXT;
  cc = make_ctx(0, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  sc = make_ctx(1, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  SSL_CTX_set_psk_client_callback(cc, client_psk);
  SSL_CTX_set_psk_server_callback(sc, server_psk);
  scenario("wrong key", cc, sc, 0);

  /* 7. The client's use-session callback fails. */
  reset();
  f.use_session_fails = 1;
  cc = make_ctx(0, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  sc = make_ctx(1, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  SSL_CTX_set_psk_use_session_callback(cc, client_use_session);
  SSL_CTX_set_psk_server_callback(sc, server_psk);
  scenario("client callback fails", cc, sc, 2);

  /* 8. The client's old-style callback returns a key that is too long. */
  reset();
  f.client_psk_too_long = 1;
  cc = make_ctx(0, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  sc = make_ctx(1, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  SSL_CTX_set_psk_client_callback(cc, client_psk);
  SSL_CTX_set_psk_server_callback(sc, server_psk);
  /* OpenSSL sends an alert for this without a hello, and we do not. */
  scenario("client key too long", cc, sc, 2);

  /* 9. The server's find-session callback fails. */
  reset();
  f.find_fails = 1;
  cc = make_ctx(0, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  sc = make_ctx(1, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  SSL_CTX_set_psk_use_session_callback(cc, client_use_session);
  SSL_CTX_set_psk_find_session_callback(sc, server_find);
  scenario("server callback fails", cc, sc, 1);

  /* 10. A hello retry request: the client offers X25519, the server wants
   * P-256. */
  reset();
  cc = make_ctx(0, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  sc = make_ctx(1, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  add_certificate(sc);
  check(SSL_CTX_set1_groups_list(cc, "X25519:P-256") == 1, "client groups");
  check(SSL_CTX_set1_groups_list(sc, "P-256") == 1, "server groups");
  SSL_CTX_set_psk_use_session_callback(cc, client_use_session);
  SSL_CTX_set_psk_find_session_callback(sc, server_find);
  scenario("hello retry request", cc, sc, 0);
  printf("  use session calls %d, digests", n.use_session);
  for (int i = 0; i < n.use_session && i < 4; i++) {
    printf(" %s", n.md[i]);
  }
  printf("\n");

  /* 11. A TLS 1.2 server with a certificate: the PSK is not used. */
  reset();
  cc = make_ctx(0, TLS1_3_VERSION, NULL);
  sc = make_ctx(1, TLS1_2_VERSION, NULL);
  add_certificate(sc);
  SSL_CTX_set_psk_client_callback(cc, client_psk);
  scenario("TLS 1.2 server with certificate", cc, sc, 0);

  /* 13. Tickets after a PSK handshake, and a resumption with one of them. */
  reset();
  cc = make_ctx(0, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  sc = make_ctx(1, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  add_certificate(sc);
  SSL_CTX_set_psk_client_callback(cc, client_psk);
  SSL_CTX_set_psk_server_callback(sc, server_psk);
  SSL_CTX_set_session_cache_mode(cc, SSL_SESS_CACHE_CLIENT);
  SSL_CTX_sess_set_new_cb(cc, new_session);
  {
    SSL *c, *s;
    struct side client, server;
    char buf[1];
    int i;
    connect_pair(cc, sc, &c, &s);
    run(c, s, &client, &server);
    for (i = 0; i < 3; i++) {
      SSL_read(c, buf, sizeof(buf));
    }
    printf("ticket after PSK\n");
    print_side("client", &client, 0);
    print_side("server", &server, 0);
    printf("  ticket kept: %s\n", saved != NULL ? "yes" : "no");
    /* or else the session is not used again */
    SSL_shutdown(c);
    SSL_shutdown(s);
    SSL_free(c);
    SSL_free(s);
  }
  {
    SSL_CTX *cc2 = make_ctx(0, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
    SSL *c, *s;
    struct side client, server;
    check(saved != NULL, "a ticket");
    connect_pair(cc2, sc, &c, &s);
    check(SSL_set_session(c, saved) == 1, "set_session");
    run(c, s, &client, &server);
    printf("resumed with ticket\n");
    print_side("client", &client, 0);
    print_side("server", &server, 0);
    printf("  reused client %d server %d\n", SSL_session_reused(c),
           SSL_session_reused(s));
    SSL_free(c);
    SSL_free(s);
    SSL_CTX_free(cc2);
  }
  SSL_CTX_free(cc);
  SSL_CTX_free(sc);

  /* 14. The server verifies peers, but a PSK needs no certificate. */
  reset();
  cc = make_ctx(0, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  sc = make_ctx(1, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  SSL_CTX_set_psk_client_callback(cc, client_psk);
  SSL_CTX_set_psk_server_callback(sc, server_psk);
  check(SSL_CTX_set_session_id_context(sc, (const unsigned char *)"psk", 3) ==
            1,
        "sid ctx");
  SSL_CTX_set_verify(sc, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                     NULL);
  scenario("verify peer, PSK", cc, sc, 0);

  /* 15. Callbacks set on each SSL, and an identity hint, which TLS 1.3 never
   * sends. */
  reset();
  cc = make_ctx(0, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  sc = make_ctx(1, TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256");
  check(SSL_CTX_use_psk_identity_hint(sc, "hint") == 1, "hint");
  {
    SSL *c, *s;
    struct side client, server;
    connect_pair(cc, sc, &c, &s);
    SSL_set_psk_client_callback(c, client_psk);
    SSL_set_psk_server_callback(s, server_psk);
    check(SSL_use_psk_identity_hint(s, "hint") == 1, "ssl hint");
    run(c, s, &client, &server);
    printf("callbacks on the SSL\n");
    print_side("client", &client, 0);
    print_side("server", &server, 0);
    printf("  callbacks: client %d, server %d\n", n.client_psk, n.server_psk);
    SSL_free(c);
    SSL_free(s);
  }
  SSL_CTX_free(cc);
  SSL_CTX_free(sc);

  printf("done\n");
  reset();
  return 0;
}
