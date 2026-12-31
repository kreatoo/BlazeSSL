/**
 * Raw public keys, RFC 7250. Each scenario runs over TLS 1.2 and TLS 1.3, and
 * prints what happens. The output must be the same with OpenSSL 3.2 or later
 * and with ours. It follows OpenSSL's test/rpktest.c, with more failure cases.
 * OpenSSL before 3.2 has none of this: see rpk_old.c.
 */

#include "certs.h"

#include <openssl/bio.h>
#include <openssl/x509_vfy.h>

#if OPENSSL_VERSION_NUMBER >= 0x30200000L

/* The lists of certificate types. */
static const unsigned char list_rpk[] = {2};
static const unsigned char list_x509[] = {0};
static const unsigned char list_x509_rpk[] = {0, 2};
static const unsigned char list_rpk_x509[] = {2, 0};

struct list {
  const unsigned char *bytes;
  size_t len;
};

static const struct list only_rpk = {list_rpk, sizeof(list_rpk)};
static const struct list only_x509 = {list_x509, sizeof(list_x509)};
static const struct list x509_then_rpk = {list_x509_rpk, sizeof(list_x509_rpk)};
static const struct list rpk_then_x509 = {list_rpk_x509, sizeof(list_rpk_x509)};

/* Which key a side adds as expected, or which key it presents. */
enum key { KEY_NONE, KEY_OWN, KEY_OTHER };

struct scenario {
  const char *label;
  /* The server: its key, and its certificate, and its lists. */
  int srv_key, srv_cert;
  struct list srv_send;   /* SSL_set1_server_cert_type: what it can send */
  struct list srv_accept; /* SSL_set1_client_cert_type: what it accepts from the
                             client */
  /* The client: the same. */
  int cli_key, cli_cert;
  struct list cli_accept; /* SSL_set1_server_cert_type: what it accepts from the
                             server */
  struct list cli_send;   /* SSL_set1_client_cert_type: what it can send */
  /* Verification. */
  int srv_verify;      /* 0 none, 1 peer, 2 peer and fail without one */
  int cli_verify;      /* 0 none, 1 peer */
  enum key cli_expect; /* the server key that the client expects */
  enum key srv_expect; /* the client key that the server expects */
  int dane;            /* DANE on both sides */
  int cb;              /* 0 none, 1 accepts what libcrypto refuses, 2 refuses */
};

static X509 *ca_cert;
static EVP_PKEY *ca_key;
static struct identity server_id, client_id, other_id;

static int verify_cb(int ok, X509_STORE_CTX *ctx) {
  printf("  verify callback: ok %d, error %d, depth %d\n", ok,
         X509_STORE_CTX_get_error(ctx), X509_STORE_CTX_get_error_depth(ctx));
  return ok;
}

static int accept_cb(int ok, X509_STORE_CTX *ctx) {
  verify_cb(ok, ctx);
  return 1;
}

static int refuse_cb(int ok, X509_STORE_CTX *ctx) {
  verify_cb(ok, ctx);
  return 0;
}

static void show_list(const char *what, const unsigned char *bytes,
                      size_t len) {
  printf("  %s:", what);
  if (bytes == NULL) {
    printf(" none\n");
    return;
  }
  for (size_t i = 0; i < len; i++) {
    printf(" %d", bytes[i]);
  }
  printf("\n");
}

/* How a peer's expected or presented key compares with the key we know. */
static const char *match_key(const EVP_PKEY *got, EVP_PKEY *want) {
  if (got == NULL) {
    return "none";
  }
  unsigned char *a = NULL, *b = NULL;
  int alen = i2d_PUBKEY((EVP_PKEY *)got, &a);
  int blen = i2d_PUBKEY(want, &b);
  const char *result = (alen == blen && alen > 0 && memcmp(a, b, alen) == 0)
                           ? "the server key"
                           : "another key";
  OPENSSL_free(a);
  OPENSSL_free(b);
  return result;
}

static const char *match_client_key(const EVP_PKEY *got, EVP_PKEY *want) {
  return match_key(got, want);
}

static void add_expected(SSL *ssl, enum key which, EVP_PKEY *own,
                         EVP_PKEY *other) {
  if (which == KEY_NONE) {
    return;
  }
  EVP_PKEY *key = which == KEY_OWN ? own : other;
  int added = SSL_add_expected_rpk(ssl, key);
  printf("  add expected key %s: %d\n", which == KEY_OWN ? "own" : "other",
         added);
  check(added, "add expected");
}

/* Makes the two SSL objects of a scenario and runs the handshake, as
 * client_cert.c does. */
static void run(const struct scenario *sc, int version) {
  printf("%s, TLS 1.%d\n", sc->label, version - TLS1_VERSION);
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX_set_min_proto_version(server_ctx, version);
  SSL_CTX_set_max_proto_version(server_ctx, version);
  SSL_CTX_set_min_proto_version(client_ctx, version);
  SSL_CTX_set_max_proto_version(client_ctx, version);
  /* DANE is set on the contexts first, as rpktest.c does, and then on each SSL.
   */
  if (sc->dane || sc->cli_expect != KEY_NONE || sc->srv_expect != KEY_NONE) {
    check(SSL_CTX_dane_enable(server_ctx) > 0, "server context dane");
    check(SSL_CTX_dane_enable(client_ctx) > 0, "client context dane");
  }
  SSL *server = SSL_new(server_ctx), *client = SSL_new(client_ctx);
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);

  if (sc->srv_send.bytes) {
    check(
        SSL_set1_server_cert_type(server, sc->srv_send.bytes, sc->srv_send.len),
        "srv send");
  }
  if (sc->srv_accept.bytes) {
    check(SSL_set1_client_cert_type(server, sc->srv_accept.bytes,
                                    sc->srv_accept.len),
          "srv accept");
  }
  if (sc->cli_accept.bytes) {
    check(SSL_set1_server_cert_type(client, sc->cli_accept.bytes,
                                    sc->cli_accept.len),
          "cli accept");
  }
  if (sc->cli_send.bytes) {
    check(
        SSL_set1_client_cert_type(client, sc->cli_send.bytes, sc->cli_send.len),
        "cli send");
  }

  if (sc->srv_key) {
    check(SSL_use_PrivateKey(server, server_id.key), "server key");
  }
  if (sc->srv_cert) {
    check(SSL_use_certificate(server, server_id.cert), "server cert");
  }
  if (sc->cli_key) {
    check(SSL_use_PrivateKey(client, client_id.key), "client key");
  }
  if (sc->cli_cert) {
    check(SSL_use_certificate(client, client_id.cert), "client cert");
  }

  int srv_mode = sc->srv_verify == 0 ? SSL_VERIFY_NONE
                 : sc->srv_verify == 1
                     ? SSL_VERIFY_PEER
                     : SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
  int cli_mode = sc->cli_verify ? SSL_VERIFY_PEER : SSL_VERIFY_NONE;
  SSL_set_verify(server, srv_mode,
                 sc->cb == 1   ? accept_cb
                 : sc->cb == 2 ? refuse_cb
                               : NULL);
  SSL_set_verify(client, cli_mode,
                 sc->cb == 1   ? accept_cb
                 : sc->cb == 2 ? refuse_cb
                               : NULL);

  /* An expected key needs DANE on that side, as OpenSSL's SSL_add_expected_rpk
   * does. */
  if (sc->dane || sc->cli_expect != KEY_NONE || sc->srv_expect != KEY_NONE) {
    check(SSL_dane_enable(client, "example.com") > 0, "client dane");
    check(SSL_dane_enable(server, NULL) > 0, "server dane");
  }
  add_expected(client, sc->cli_expect, server_id.key, other_id.key);
  add_expected(server, sc->srv_expect, client_id.key, other_id.key);

  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  int client_ret = -1, server_ret = -1, client_stop = 0, server_stop = 0;
  int client_err = 0, server_err = 0;
  for (int i = 0; i < 12; i++) {
    if (!client_stop) {
      client_ret = SSL_do_handshake(client);
      client_err = SSL_get_error(client, client_ret);
      client_stop = client_err != SSL_ERROR_WANT_READ;
      ERR_clear_error();
    }
    if (!server_stop) {
      server_ret = SSL_do_handshake(server);
      server_err = SSL_get_error(server, server_ret);
      server_stop = server_err != SSL_ERROR_WANT_READ;
      ERR_clear_error();
    }
  }
  printf("  client %d, error %d\n", client_ret, client_err);
  printf("  server %d, error %d\n", server_ret, server_err);
  printf("  verify result: client %ld, server %ld\n",
         SSL_get_verify_result(client), SSL_get_verify_result(server));
  /* The server's own types are not compared after a failed handshake: OpenSSL
   * keeps them, and BlazeSSL cannot read them once rustls has refused the
   * connection in the accept step. */
  if (server_ret == 1) {
    printf("  negotiated: server cert type %d, client cert type %d (client "
           "view %d %d)\n",
           SSL_get_negotiated_server_cert_type(server),
           SSL_get_negotiated_client_cert_type(server),
           SSL_get_negotiated_server_cert_type(client),
           SSL_get_negotiated_client_cert_type(client));
  } else {
    printf("  negotiated: client view %d %d\n",
           SSL_get_negotiated_server_cert_type(client),
           SSL_get_negotiated_client_cert_type(client));
  }
  printf("  client peer rpk: %s\n",
         match_key(SSL_get0_peer_rpk(client), server_id.key));
  printf("  server peer rpk: %s\n",
         match_client_key(SSL_get0_peer_rpk(server), client_id.key));
  X509 *peer = SSL_get1_peer_certificate(client);
  printf("  client peer certificate: %d\n", peer != NULL);
  if (client_ret == 1) {
    printf("  client peer chain: %d\n",
           SSL_get_peer_cert_chain(client) != NULL);
  }
  X509_free(peer);
  peer = SSL_get1_peer_certificate(server);
  printf("  server peer certificate: %d\n", peer != NULL);
  X509_free(peer);
  SSL_SESSION *sess = SSL_get1_session(client);
  if (sess != NULL) {
    printf("  session peer rpk: %s\n",
           match_key(SSL_SESSION_get0_peer_rpk(sess), server_id.key));
    SSL_SESSION_free(sess);
  } else {
    printf("  session: none\n");
  }
  SSL_free(client);
  SSL_free(server);
}

/* The setters and getters, with lists that OpenSSL refuses. */
static void lists(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(ctx);
  static const unsigned char dup_rpk[] = {2, 2};
  static const unsigned char dup_x509[] = {0, 0};
  static const unsigned char unknown[] = {1};
  static const unsigned char mixed[] = {0, 2, 3};
  static const unsigned char pgp[] = {0, 1};
  struct {
    const char *label;
    const unsigned char *bytes;
    size_t len;
  } tries[] = {
      {"empty", list_rpk, 0},    {"two rpk", dup_rpk, 2},
      {"two x509", dup_x509, 2}, {"unknown", unknown, 1},
      {"mixed", mixed, 3},       {"pgp", pgp, 2},
      {"rpk", list_rpk, 1},      {"x509 then rpk", list_x509_rpk, 2},
  };
  for (size_t i = 0; i < sizeof(tries) / sizeof(tries[0]); i++) {
    int ret = SSL_set1_client_cert_type(ssl, tries[i].bytes, tries[i].len);
    printf("set1 client %s: %d\n", tries[i].label, ret);
    ERR_clear_error();
  }
  printf("set1 client null: %d\n", SSL_set1_client_cert_type(ssl, NULL, 0));
  printf("set1 client null with length: %d\n",
         SSL_set1_client_cert_type(ssl, NULL, 1));
  printf("set1 server rpk: %d\n", SSL_set1_server_cert_type(ssl, list_rpk, 1));
  printf("set1 server null null: %d\n",
         SSL_set1_server_cert_type(NULL, NULL, 0));
  printf("ctx set1 server rpk: %d\n",
         SSL_CTX_set1_server_cert_type(ctx, list_rpk, 1));
  printf("ctx set1 client x509 rpk: %d\n",
         SSL_CTX_set1_client_cert_type(ctx, list_x509_rpk, 2));
  unsigned char *out = NULL;
  size_t out_len = 0;
  int got = SSL_get0_client_cert_type(ssl, &out, &out_len);
  printf("get0 client: %d\n", got);
  show_list("client list", out, out_len);
  got = SSL_get0_server_cert_type(ssl, &out, &out_len);
  printf("get0 server: %d\n", got);
  show_list("server list", out, out_len);
  got = SSL_CTX_get0_client_cert_type(ctx, &out, &out_len);
  printf("ctx get0 client: %d\n", got);
  show_list("ctx client list", out, out_len);
  got = SSL_CTX_get0_server_cert_type(ctx, &out, &out_len);
  printf("ctx get0 server: %d\n", got);
  show_list("ctx server list", out, out_len);
  printf("get0 null: %d\n", SSL_get0_client_cert_type(ssl, NULL, NULL));
  printf("ctx get0 null: %d\n", SSL_CTX_get0_server_cert_type(ctx, NULL, NULL));
  printf("negotiated before handshake: %d %d\n",
         SSL_get_negotiated_client_cert_type(ssl),
         SSL_get_negotiated_server_cert_type(ssl));
  printf("negotiated null: %d %d\n", SSL_get_negotiated_client_cert_type(NULL),
         SSL_get_negotiated_server_cert_type(NULL));
  printf("peer rpk before handshake: %d\n", SSL_get0_peer_rpk(ssl) == NULL);
  /* Without DANE, expected keys are refused: OpenSSL returns 0 and reports
   * nothing. */
  printf("expected without dane: %d\n",
         SSL_add_expected_rpk(ssl, server_id.key));
  printf("expected null key: %d\n", SSL_add_expected_rpk(ssl, NULL));
  ERR_clear_error();
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

static const struct scenario scenarios[] = {
    {.label = "x509 baseline, no lists",
     .srv_key = 1,
     .srv_cert = 1,
     .cli_verify = 1},
    {.label = "server rpk, client verifies with the key",
     .srv_key = 1,
     .srv_send = only_rpk,
     .cli_accept = only_rpk,
     .cli_verify = 1,
     .cli_expect = KEY_OWN},
    {.label = "server rpk, client verifies without expected key",
     .srv_key = 1,
     .srv_send = only_rpk,
     .cli_accept = only_rpk,
     .cli_verify = 1},
    {.label = "server rpk, client does not verify",
     .srv_key = 1,
     .srv_send = only_rpk,
     .cli_accept = only_rpk},
    {.label = "server rpk, client expects another key",
     .srv_key = 1,
     .srv_send = only_rpk,
     .cli_accept = only_rpk,
     .cli_verify = 1,
     .cli_expect = KEY_OTHER},
    {.label = "server rpk, another key expected, callback accepts",
     .srv_key = 1,
     .srv_send = only_rpk,
     .cli_accept = only_rpk,
     .cli_verify = 1,
     .cli_expect = KEY_OTHER,
     .cb = 1},
    {.label = "server rpk, callback refuses",
     .srv_key = 1,
     .srv_send = only_rpk,
     .cli_accept = only_rpk,
     .cli_verify = 1,
     .cli_expect = KEY_OWN,
     .cb = 2},
    {.label = "server rpk and x509, client takes rpk",
     .srv_key = 1,
     .srv_cert = 1,
     .srv_send = rpk_then_x509,
     .cli_accept = only_rpk,
     .cli_verify = 1,
     .cli_expect = KEY_OWN},
    {
        .label = "server x509 only, client takes only rpk",
        .srv_key = 1,
        .srv_cert = 1,
        .cli_accept = only_rpk,
        .cli_verify = 1,
    },
    {.label = "server x509 only, client takes only rpk, with expected key",
     .srv_key = 1,
     .srv_cert = 1,
     .cli_accept = only_rpk,
     .cli_verify = 1,
     .cli_expect = KEY_OWN},
    {.label = "server rpk, client takes x509 then rpk",
     .srv_key = 1,
     .srv_send = only_rpk,
     .cli_accept = x509_then_rpk,
     .cli_verify = 1,
     .cli_expect = KEY_OWN},
    {.label = "server rpk, client sends no list",
     .srv_key = 1,
     .srv_send = only_rpk,
     .cli_verify = 1,
     .cli_expect = KEY_OWN},
    {.label = "server sends no list, client takes rpk",
     .srv_key = 1,
     .cli_accept = only_rpk,
     .cli_verify = 1,
     .cli_expect = KEY_OWN},
    {.label = "server list has no overlap with client",
     .srv_key = 1,
     .srv_cert = 1,
     .srv_send = only_x509,
     .cli_accept = only_rpk,
     .cli_verify = 1,
     .cli_expect = KEY_OWN},
    {.label = "client auth with raw keys",
     .srv_key = 1,
     .srv_send = only_rpk,
     .srv_accept = only_rpk,
     .cli_key = 1,
     .cli_accept = only_rpk,
     .cli_send = only_rpk,
     .srv_verify = 1,
     .cli_verify = 1,
     .cli_expect = KEY_OWN,
     .srv_expect = KEY_OWN},
    {.label = "client auth, server expects another key",
     .srv_key = 1,
     .srv_send = only_rpk,
     .srv_accept = only_rpk,
     .cli_key = 1,
     .cli_accept = only_rpk,
     .cli_send = only_rpk,
     .srv_verify = 1,
     .cli_verify = 1,
     .cli_expect = KEY_OWN,
     .srv_expect = KEY_OTHER},
    {.label = "client auth required, client has no key",
     .srv_key = 1,
     .srv_send = only_rpk,
     .srv_accept = only_rpk,
     .cli_accept = only_rpk,
     .cli_send = only_rpk,
     .srv_verify = 2,
     .cli_verify = 1,
     .cli_expect = KEY_OWN},
    {.label = "client auth optional, client has no key",
     .srv_key = 1,
     .srv_send = only_rpk,
     .srv_accept = only_rpk,
     .cli_accept = only_rpk,
     .cli_send = only_rpk,
     .srv_verify = 1,
     .cli_verify = 1,
     .cli_expect = KEY_OWN},
    {.label = "client auth, server accepts only x509",
     .srv_key = 1,
     .srv_send = only_rpk,
     .srv_accept = only_x509,
     .cli_key = 1,
     .cli_accept = only_rpk,
     .cli_send = only_rpk,
     .srv_verify = 1,
     .cli_verify = 1,
     .cli_expect = KEY_OWN,
     .srv_expect = KEY_OWN},
    {.label = "dane with the expected key",
     .srv_key = 1,
     .srv_send = only_rpk,
     .cli_accept = only_rpk,
     .cli_verify = 1,
     .cli_expect = KEY_OWN,
     .dane = 1},
    {.label = "dane with another key",
     .srv_key = 1,
     .srv_send = only_rpk,
     .cli_accept = only_rpk,
     .cli_verify = 1,
     .cli_expect = KEY_OTHER,
     .dane = 1},
    {.label = "dane, no verification",
     .srv_key = 1,
     .srv_send = only_rpk,
     .cli_accept = only_rpk,
     .dane = 1},
    {.label = "dane with client auth",
     .srv_key = 1,
     .srv_send = only_rpk,
     .srv_accept = only_rpk,
     .cli_key = 1,
     .cli_accept = only_rpk,
     .cli_send = only_rpk,
     .srv_verify = 1,
     .cli_verify = 1,
     .cli_expect = KEY_OWN,
     .srv_expect = KEY_OWN,
     .dane = 1},
};

/* The peer key, named by the keys of this test. */
static const char *which_key(const EVP_PKEY *got) {
  if (got == NULL) {
    return "none";
  }
  if (strcmp(match_key(got, server_id.key), "the server key") == 0) {
    return "server key";
  }
  if (strcmp(match_key(got, other_id.key), "the server key") == 0) {
    return "other key";
  }
  return "unknown key";
}

/* Both sides, until they stop, as in `run`. The reason of the last error of
 * each side is kept, in `last_reason`, so that a failure shows what it was. */
static int last_reason[2];

static void pump(SSL *client, SSL *server, int *cret, int *sret) {
  int c = -1, s = -1, cstop = 0, sstop = 0;
  last_reason[0] = last_reason[1] = 0;
  for (int i = 0; i < 12; i++) {
    if (!cstop) {
      c = SSL_do_handshake(client);
      cstop = SSL_get_error(client, c) != SSL_ERROR_WANT_READ;
      if (cstop && c != 1) {
        last_reason[0] = ERR_GET_REASON(ERR_peek_last_error());
      }
      ERR_clear_error();
    }
    if (!sstop) {
      s = SSL_do_handshake(server);
      sstop = SSL_get_error(server, s) != SSL_ERROR_WANT_READ;
      if (sstop && s != 1) {
        last_reason[1] = ERR_GET_REASON(ERR_peek_last_error());
      }
      ERR_clear_error();
    }
  }
  *cret = c;
  *sret = s;
}

static void show_lists(const char *label, SSL *ssl) {
  unsigned char *out = NULL;
  size_t len = 0;
  printf("%s:\n", label);
  if (SSL_get0_client_cert_type(ssl, &out, &len)) {
    show_list("  client list", out, len);
  }
  if (SSL_get0_server_cert_type(ssl, &out, &len)) {
    show_list("  server list", out, len);
  }
}

/* SSL_dup and SSL_clear keep the lists as OpenSSL does them. */
static void copies(void) {
  printf("copies\n");
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(ctx);
  check(SSL_set1_client_cert_type(ssl, list_rpk_x509, 2), "set client");
  check(SSL_set1_server_cert_type(ssl, list_rpk, 1), "set server");
  SSL *dup = SSL_dup(ssl);
  printf("dup: %d\n", dup != NULL);
  if (dup != NULL) {
    show_lists("dup", dup);
    SSL_free(dup);
  }
  SSL_clear(ssl);
  show_lists("cleared", ssl);
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

/* A connection that is reused after SSL_clear, with another peer key. The old
 * key must not show. */
static void reuse(void) {
  printf("reuse after clear\n");
  SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
  check(SSL_CTX_dane_enable(sctx) > 0, "server context DANE");
  check(SSL_CTX_dane_enable(cctx) > 0, "client context DANE");
  SSL *server = SSL_new(sctx), *client = SSL_new(cctx);
  SSL_CTX_free(sctx);
  SSL_CTX_free(cctx);
  check(SSL_dane_enable(client, "example.com") > 0, "client DANE");
  check(SSL_dane_enable(server, NULL) > 0, "server DANE");
  check(SSL_set1_server_cert_type(client, list_rpk, 1) == 1, "client accepts");
  check(SSL_set1_server_cert_type(server, list_rpk, 1) == 1, "server sends");
  SSL_set_verify(client, SSL_VERIFY_PEER, NULL);
  check(SSL_add_expected_rpk(client, server_id.key) == 1, "expect server key");
  check(SSL_add_expected_rpk(client, other_id.key) == 1, "expect other key");
  check(SSL_use_PrivateKey(server, server_id.key) == 1, "server key");
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  int cret, sret;
  pump(client, server, &cret, &sret);
  printf("first: client %d, server %d, peer %s\n", cret, sret,
         which_key(SSL_get0_peer_rpk(client)));
  SSL_clear(client);
  SSL_clear(server);
  printf("after clear: peer %s, server peer %s\n",
         which_key(SSL_get0_peer_rpk(client)),
         which_key(SSL_get0_peer_rpk(server)));
  check(SSL_use_PrivateKey(server, other_id.key) == 1, "server other key");
  /* A new pipe: the first connection's tickets must not reach the second one.
   */
  BIO *client_bio2, *server_bio2;
  check(BIO_new_bio_pair(&client_bio2, 0, &server_bio2, 0), "second BIO pair");
  SSL_set_bio(client, client_bio2, client_bio2);
  SSL_set_bio(server, server_bio2, server_bio2);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  pump(client, server, &cret, &sret);
  printf("second: client %d, server %d, peer %s\n", cret, sret,
         which_key(SSL_get0_peer_rpk(client)));
  printf("  reasons: client %d, server %d\n", last_reason[0], last_reason[1]);
  SSL_free(client);
  SSL_free(server);
}

static void security_log(const SSL *ssl, int op, int bits, int nid) {
  (void)ssl;
  if (op == SSL_SECOP_EE_KEY || op == SSL_SECOP_CA_KEY) {
    printf("  security key op %d bits %d nid %d\n", op, bits, nid);
  }
}

static int security_cb(const SSL *ssl, const SSL_CTX *ctx, int op, int bits,
                       int nid, void *other, void *ex) {
  (void)ctx;
  (void)other;
  (void)ex;
  security_log(ssl, op, bits, nid);
  return 1;
}

static EVP_PKEY *rsa_key;

/* A 1024-bit RSA raw key, at a security level. OpenSSL checks its size in
 * libcrypto. */
static void rsa_case(const char *label, int version, int level, int accept,
                     int use_dane) {
  printf("%s, TLS 1.%d\n", label, version - TLS1_VERSION);
  SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX_set_min_proto_version(sctx, version);
  SSL_CTX_set_max_proto_version(sctx, version);
  SSL_CTX_set_min_proto_version(cctx, version);
  SSL_CTX_set_max_proto_version(cctx, version);
  check(SSL_CTX_dane_enable(cctx) > 0, "client context DANE");
  SSL *server = SSL_new(sctx), *client = SSL_new(cctx);
  SSL_CTX_free(sctx);
  SSL_CTX_free(cctx);
  check(SSL_use_PrivateKey(server, rsa_key) == 1, "RSA key");
  check(SSL_set1_server_cert_type(server, list_rpk, 1) == 1, "server sends");
  check(SSL_set1_server_cert_type(client, list_rpk, 1) == 1, "client accepts");
  SSL_set_security_level(client, level);
  SSL_set_security_level(server, level);
  SSL_set_security_callback(client, security_cb);
  SSL_set_security_callback(server, security_cb);
  SSL_set_verify(client, SSL_VERIFY_PEER, accept ? accept_cb : refuse_cb);
  if (use_dane) {
    check(SSL_dane_enable(client, "example.com") > 0, "client DANE");
    check(SSL_add_expected_rpk(client, rsa_key) == 1, "expect RSA key");
  }
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  int cret, sret;
  pump(client, server, &cret, &sret);
  printf("  client %d, server %d\n", cret, sret);
  printf("  reasons: client %d, server %d\n", last_reason[0], last_reason[1]);
  printf("  verify result: client %ld\n", SSL_get_verify_result(client));
  printf("  peer %s\n", which_key(SSL_get0_peer_rpk(client)));
  SSL_free(client);
  SSL_free(server);
}

/* What a verify callback sees: the session of the handshake, whose key must
 * stay valid. */
static SSL_SESSION *probe_session;
static int probe_cb(int ok, X509_STORE_CTX *ctx) {
  SSL *ssl =
      X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx());
  if (probe_session == NULL && ssl != NULL) {
    probe_session = SSL_get1_session(ssl);
    printf("  callback session key: %s\n",
           which_key(SSL_SESSION_get0_peer_rpk(probe_session)));
  }
  return ok;
}

/* A session pointer read in the callback, used after the handshake. */
static void session_probe(void) {
  printf("session key in the callback\n");
  SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
  check(SSL_CTX_dane_enable(cctx) > 0, "client context DANE");
  SSL *server = SSL_new(sctx), *client = SSL_new(cctx);
  SSL_CTX_free(sctx);
  SSL_CTX_free(cctx);
  check(SSL_set1_server_cert_type(server, list_rpk, 1) == 1, "server sends");
  check(SSL_set1_server_cert_type(client, list_rpk, 1) == 1, "client accepts");
  check(SSL_use_PrivateKey(server, server_id.key) == 1, "server key");
  SSL_set_verify(client, SSL_VERIFY_PEER, probe_cb);
  check(SSL_dane_enable(client, "example.com") > 0, "client DANE");
  check(SSL_add_expected_rpk(client, server_id.key) == 1, "expect server key");
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  int cret, sret;
  pump(client, server, &cret, &sret);
  printf("  client %d, server %d\n", cret, sret);
  printf("  session key after the handshake: %s\n",
         which_key(SSL_SESSION_get0_peer_rpk(probe_session)));
  SSL_SESSION_free(probe_session);
  probe_session = NULL;
  SSL_free(client);
  SSL_free(server);
}

/* Connections reused after SSL_clear: no key of the last peer may be seen by
 * the next one. */
static void stale(void) {
  printf("stale keys\n");
  SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
  SSL *server = SSL_new(sctx), *client = SSL_new(cctx);
  SSL_CTX_free(sctx);
  SSL_CTX_free(cctx);
  check(SSL_set1_server_cert_type(server, list_rpk, 1) == 1, "server sends");
  check(SSL_set1_server_cert_type(client, list_rpk, 1) == 1, "client accepts");
  check(SSL_set1_client_cert_type(server, list_rpk, 1) == 1, "server accepts");
  check(SSL_set1_client_cert_type(client, list_rpk, 1) == 1, "client sends");
  check(SSL_use_PrivateKey(server, server_id.key) == 1, "server key");
  check(SSL_use_PrivateKey(client, client_id.key) == 1, "client key");
  SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
  SSL_set_verify(client, SSL_VERIFY_NONE, NULL);
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  int cret, sret;
  pump(client, server, &cret, &sret);
  printf("raw key: client %d, server %d, client sees %s, server sees %s\n",
         cret, sret, which_key(SSL_get0_peer_rpk(client)),
         which_key(SSL_get0_peer_rpk(server)));

  /* Anonymous: the next client sends no key, so the server must not keep the
   * last one. */
  SSL_clear(client);
  SSL_clear(server);
  check(SSL_set1_client_cert_type(client, NULL, 0) == 1,
        "client drops its list");
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  pump(client, server, &cret, &sret);
  printf("anonymous client: client %d, server %d, server sees %s\n", cret, sret,
         which_key(SSL_get0_peer_rpk(server)));
  printf("  client sees %s\n", which_key(SSL_get0_peer_rpk(client)));

  /* X.509: the next handshake uses a certificate, so no raw key may show. */
  SSL_clear(client);
  SSL_clear(server);
  check(SSL_set1_server_cert_type(client, NULL, 0) == 1,
        "client drops its list");
  check(SSL_set1_server_cert_type(server, NULL, 0) == 1,
        "server drops its list");
  check(SSL_use_certificate(server, server_id.cert) == 1, "server certificate");
  SSL_set_verify(client, SSL_VERIFY_NONE, NULL);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  pump(client, server, &cret, &sret);
  X509 *peer = SSL_get1_peer_certificate(client);
  printf("x509 after clear: client %d, server %d, client sees %s, certificate "
         "%d\n",
         cret, sret, which_key(SSL_get0_peer_rpk(client)), peer != NULL);
  X509_free(peer);
  SSL_free(client);
  SSL_free(server);
}

/* A handshake that fails after the raw key was read: the client keeps the key,
 * as OpenSSL does. */
static void failed_then_get0(void) {
  printf("failed handshake, then get0\n");
  SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
  SSL *server = SSL_new(sctx), *client = SSL_new(cctx);
  SSL_CTX_free(sctx);
  SSL_CTX_free(cctx);
  check(SSL_set1_server_cert_type(server, list_rpk, 1) == 1, "server sends");
  check(SSL_set1_server_cert_type(client, list_rpk, 1) == 1, "client accepts");
  check(SSL_use_PrivateKey(server, server_id.key) == 1, "server key");
  SSL_set_verify(client, SSL_VERIFY_PEER, NULL);
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  int cret, sret;
  pump(client, server, &cret, &sret);
  printf("  client %d, server %d, reasons %d %d\n", cret, sret, last_reason[0],
         last_reason[1]);
  printf("  client sees %s, server sees %s\n",
         which_key(SSL_get0_peer_rpk(client)),
         which_key(SSL_get0_peer_rpk(server)));
  SSL_free(client);
  SSL_free(server);
}

int main(void) {
  ca_key = EVP_EC_gen("P-256");
  ca_cert = make_cert("test CA", ca_key, NULL, ca_key, 1);
  server_id.key = EVP_EC_gen("P-256");
  server_id.cert = make_cert("server", server_id.key, ca_cert, ca_key, 3);
  client_id.key = EVP_EC_gen("P-256");
  client_id.cert = make_cert("client", client_id.key, ca_cert, ca_key, 3);
  other_id.key = EVP_EC_gen("P-256");
  other_id.cert = make_cert("other", other_id.key, ca_cert, ca_key, 3);

  lists();
  copies();
  reuse();
  session_probe();
  stale();
  failed_then_get0();
  rsa_key = EVP_RSA_gen(1024);
  rsa_case("rsa 1024 at level 0", TLS1_3_VERSION, 0, 0, 0);
  rsa_case("rsa 1024 at level 1", TLS1_2_VERSION, 1, 0, 1);
  rsa_case("rsa 1024 at level 1, TLS 1.3", TLS1_3_VERSION, 1, 0, 1);
  rsa_case("rsa 1024 at level 2 refused", TLS1_2_VERSION, 2, 0, 1);
  rsa_case("rsa 1024 at level 2 refused", TLS1_3_VERSION, 2, 0, 1);
  rsa_case("rsa 1024 at level 2 accepted", TLS1_2_VERSION, 2, 1, 1);
  rsa_case("rsa 1024 at level 2 accepted", TLS1_3_VERSION, 2, 1, 1);
  rsa_case("rsa 1024 at level 2 without expected key", TLS1_3_VERSION, 2, 1, 0);
  EVP_PKEY_free(rsa_key);
  for (size_t i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
    run(&scenarios[i], TLS1_2_VERSION);
    run(&scenarios[i], TLS1_3_VERSION);
  }

  X509_free(client_id.cert);
  EVP_PKEY_free(client_id.key);
  X509_free(server_id.cert);
  EVP_PKEY_free(server_id.key);
  X509_free(other_id.cert);
  EVP_PKEY_free(other_id.key);
  X509_free(ca_cert);
  EVP_PKEY_free(ca_key);
  return 0;
}

#else

int main(void) {
  printf("raw public keys need OpenSSL 3.2\n");
  return 0;
}

#endif
