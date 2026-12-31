/**
 * TLS 1.2 pre-shared keys, with OpenSSL's PSK callbacks and the four suites
 * that use them. The output must be the same with OpenSSL's libssl and with
 * ours, for OpenSSL 3.0, 3.5 and 4.0.
 *
 * Both peers run in this process, so each scenario gives both the client's and
 * the server's side. Only what does not depend on the library version is
 * printed: the random values are never printed, and an error reason is printed
 * as found or not found, because the library may queue more errors than the
 * ones checked here.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/ssl.h>
#include <openssl/sslerr.h>
#include <openssl/x509.h>

/* Some of these are deprecated, and that is what is being tested. */
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

#define PSK_ID "id"
#define PSK_KEY "0123456789abcdef0123456789abcdef"
#define WRONG_KEY "fedcba9876543210fedcba9876543210"

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

/** What the callbacks saw and did, reset before each scenario. */
static struct {
  int calls;
  int zero;             /* the callback returns 0 */
  const char *identity; /* the identity it gives */
  const char *key;      /* the key it gives */
  char hint[64];        /* the hint it was given, "(null)" for NULL */
  char got_hint[64];    /* SSL_get_psk_identity_hint in the callback */
} client;

static struct {
  int calls;
  const char *key;   /* the key it gives for PSK_ID */
  char identity[64]; /* the identity it was given */
  char got[64];      /* SSL_get_psk_identity in the callback */
} server;

static const char *text(const char *s) { return s != NULL ? s : "(null)"; }

static unsigned int client_cb(SSL *ssl, const char *hint, char *identity,
                              unsigned int max_identity, unsigned char *psk,
                              unsigned int max_psk) {
  size_t len;
  client.calls++;
  strncpy(client.got_hint, text(SSL_get_psk_identity_hint(ssl)),
          sizeof(client.got_hint) - 1);
  strncpy(client.hint, hint != NULL ? hint : "(null)", sizeof(client.hint) - 1);
  if (client.zero) {
    return 0;
  }
  strncpy(identity, client.identity, max_identity);
  len = strlen(client.key);
  if (len > max_psk) {
    return 0;
  }
  memcpy(psk, client.key, len);
  return (unsigned int)len;
}

static unsigned int server_cb(SSL *ssl, const char *identity,
                              unsigned char *psk, unsigned int max_psk) {
  size_t len;
  server.calls++;
  strncpy(server.got, text(SSL_get_psk_identity(ssl)), sizeof(server.got) - 1);
  strncpy(server.identity, identity, sizeof(server.identity) - 1);
  if (strcmp(identity, PSK_ID) != 0) {
    return 0;
  }
  len = strlen(server.key);
  if (len > max_psk) {
    return 0;
  }
  memcpy(psk, server.key, len);
  return (unsigned int)len;
}

static void reset(void) {
  memset(&client, 0, sizeof(client));
  memset(&server, 0, sizeof(server));
  client.identity = PSK_ID;
  client.key = PSK_KEY;
  server.key = PSK_KEY;
}

/**
 * The reasons that the scenarios look for. The queue of a side is read as soon
 * as that side fails, because the next call to the library clears it. Alerts
 * that a side receives are queued as SSL_AD_REASON_OFFSET plus the alert, as in
 * OpenSSL.
 */
static const int reasons[] = {
    SSL_R_PSK_IDENTITY_NOT_FOUND,
    SSL_AD_REASON_OFFSET + SSL_AD_UNKNOWN_PSK_IDENTITY, /* has no name in 3.0 */
    SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC,
    SSL_AD_REASON_OFFSET + SSL_AD_BAD_RECORD_MAC,
    SSL_AD_REASON_OFFSET + SSL_AD_HANDSHAKE_FAILURE,
    SSL_R_NO_SHARED_CIPHER,
};
static const char *reason_names[] = {
    "psk identity not found", "alert unknown psk identity", "bad record mac",
    "alert bad record mac",   "alert handshake failure",    "no shared cipher",
};
#define REASONS (int)(sizeof(reasons) / sizeof(reasons[0]))

/** Empty the error queue into `found`, which keeps what it held before. */
static void drain(int *found) {
  unsigned long e;
  int k;
  while ((e = ERR_get_error()) != 0) {
    for (k = 0; k < REASONS; k++) {
      if (ERR_GET_LIB(e) == ERR_LIB_SSL && ERR_GET_REASON(e) == reasons[k]) {
        found[k] = 1;
      }
    }
  }
}

static void print_reasons(const char *side, const int *found) {
  int k, any = 0;
  printf("  %s errors:", side);
  for (k = 0; k < REASONS; k++) {
    if (found[k]) {
      printf("%s %s", any ? "," : "", reason_names[k]);
      any = 1;
    }
  }
  printf("%s\n", any ? "" : " none");
}

/* 0 pending, 1 finished, 2 failed */
static const char *status_name(int status) {
  switch (status) {
  case 1:
    return "ok";
  case 2:
    return "failed";
  default:
    return "pending";
  }
}

struct scenario {
  const char *name;
  const char *client_list; /* NULL keeps the default list */
  const char *server_list;
  const char *hint; /* the server's identity hint, NULL for none */
  int client_cb;
  int server_cb;
  int server_cert;
  int client_zero; /* the client callback returns 0 */
  const char *client_identity;
  const char *client_key;
  const char *server_key;
};

static void run(const struct scenario *t) {
  SSL_CTX *cctx, *sctx;
  SSL *c, *s;
  BIO *cbio, *sbio;
  int cstatus = 0, sstatus = 0, cerr = 0, serr = 0, i;
  int cfound[REASONS], sfound[REASONS], junk[REASONS];

  printf("%s\n", t->name);
  memset(cfound, 0, sizeof(cfound));
  memset(sfound, 0, sizeof(sfound));
  reset();
  client.identity = t->client_identity;
  client.key = t->client_key;
  server.key = t->server_key;
  client.zero = t->client_zero;

  cctx = SSL_CTX_new(TLS_client_method());
  sctx = SSL_CTX_new(TLS_server_method());
  check(cctx != NULL && sctx != NULL, "contexts");
  SSL_CTX_set_options(cctx, SSL_OP_NO_TLSv1_3);
  SSL_CTX_set_options(sctx, SSL_OP_NO_TLSv1_3);
  if (t->client_list != NULL) {
    int ok = SSL_CTX_set_cipher_list(cctx, t->client_list);
    printf("  client list %d\n", ok);
  }
  if (t->server_list != NULL) {
    int ok = SSL_CTX_set_cipher_list(sctx, t->server_list);
    printf("  server list %d\n", ok);
  }
  if (t->client_cb) {
    SSL_CTX_set_psk_client_callback(cctx, client_cb);
  }
  if (t->server_cb) {
    SSL_CTX_set_psk_server_callback(sctx, server_cb);
  }
  if (t->hint != NULL) {
    check(SSL_CTX_use_psk_identity_hint(sctx, t->hint) == 1, "hint");
  }
  if (t->server_cert) {
    check(SSL_CTX_use_certificate_chain_file(
              sctx, "test-ca/ecdsa-p256/server.cert") == 1,
          "certificate");
    check(SSL_CTX_use_PrivateKey_file(sctx, "test-ca/ecdsa-p256/server.key",
                                      SSL_FILETYPE_PEM) == 1,
          "private key");
  }

  c = SSL_new(cctx);
  s = SSL_new(sctx);
  check(c != NULL && s != NULL, "connections");
  check(BIO_new_bio_pair(&cbio, 0, &sbio, 0) == 1, "bio pair");
  SSL_set_bio(c, cbio, cbio);
  SSL_set_bio(s, sbio, sbio);
  SSL_set_connect_state(c);
  SSL_set_accept_state(s);

  for (i = 0; i < 50 && (cstatus == 0 || sstatus == 0); i++) {
    if (cstatus == 0) {
      int r = SSL_do_handshake(c);
      if (r == 1) {
        cstatus = 1;
      } else if (SSL_get_error(c, r) != SSL_ERROR_WANT_READ &&
                 SSL_get_error(c, r) != SSL_ERROR_WANT_WRITE) {
        cstatus = 2;
        cerr = SSL_get_error(c, r);
        drain(cfound);
      }
    }
    if (sstatus == 0) {
      int r = SSL_do_handshake(s);
      if (r == 1) {
        sstatus = 1;
      } else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ &&
                 SSL_get_error(s, r) != SSL_ERROR_WANT_WRITE) {
        sstatus = 2;
        serr = SSL_get_error(s, r);
        drain(sfound);
      }
    }
  }
  printf("  client %s, server %s\n", status_name(cstatus),
         status_name(sstatus));
  if (cstatus == 2) {
    printf("  client error %d\n", cerr);
  }
  if (sstatus == 2) {
    printf("  server error %d\n", serr);
  }

  if (cstatus == 1 && sstatus == 1) {
    const SSL_CIPHER *cc = SSL_get_current_cipher(c);
    const SSL_CIPHER *sc = SSL_get_current_cipher(s);
    /* With the list "PSK", OpenSSL 4 picks suites that are not ours, so only
     * the kind is printed. */
    if (strcmp(t->client_list, "PSK") == 0) {
      printf("  psk authenticated %d, server %d\n",
             SSL_CIPHER_get_auth_nid(cc) == NID_auth_psk,
             SSL_CIPHER_get_auth_nid(sc) == NID_auth_psk);
    } else {
      printf("  cipher %s, server %s\n", text(SSL_CIPHER_get_name(cc)),
             text(SSL_CIPHER_get_name(sc)));
    }
    printf("  reused %d\n", SSL_session_reused(c));
    {
      X509 *peer = SSL_get1_peer_certificate(c);
      printf("  peer certificate %s\n", peer != NULL ? "yes" : "no");
      X509_free(peer);
    }
    printf("  client identity %s, hint %s\n", text(SSL_get_psk_identity(c)),
           text(SSL_get_psk_identity_hint(c)));
    printf("  server identity %s, hint %s\n", text(SSL_get_psk_identity(s)),
           text(SSL_get_psk_identity_hint(s)));
  }
  printf("  client callback %d, hint %s, get %s\n", client.calls, client.hint,
         client.got_hint);
  printf("  server callback %d, identity %s, get %s\n", server.calls,
         server.identity, server.got);

  drain(junk);
  print_reasons("client", cfound);
  print_reasons("server", sfound);

  SSL_free(c);
  SSL_free(s);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

/** The cipher suites of a list, from `SSL_CTX_get_ciphers`, that this file
 * looks at. */
static int is_psk_suite(const char *name) {
  static const char *names[] = {
      "PSK-AES128-GCM-SHA256", "PSK-AES256-GCM-SHA384", "PSK-CHACHA20-POLY1305",
      "ECDHE-PSK-CHACHA20-POLY1305"};
  size_t k;
  for (k = 0; k < sizeof(names) / sizeof(names[0]); k++) {
    if (strcmp(name, names[k]) == 0) {
      return 1;
    }
  }
  return 0;
}

static void print_psk_names(const char *label, STACK_OF(SSL_CIPHER) * list) {
  int i, n = list != NULL ? sk_SSL_CIPHER_num(list) : 0;
  printf("  %s:", label);
  for (i = 0; i < n; i++) {
    const SSL_CIPHER *cipher = sk_SSL_CIPHER_value(list, i);
    const char *name = SSL_CIPHER_get_name(cipher);
    if (is_psk_suite(name)) {
      printf(" %s", name);
    }
  }
  printf("\n");
}

static void list_result(const char *list) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  int ok = SSL_CTX_set_cipher_list(ctx, list);
  printf("  set %s -> %d\n", list, ok);
  SSL_CTX_free(ctx);
}

/* The same names, in contexts that are limited to TLS 1.2 in two ways. */
static void list_result_limited(const char *list, int how) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  if (how == 0) {
    SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1_3);
  } else {
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
  }
  int ok = SSL_CTX_set_cipher_list(ctx, list);
  printf("  limited %d set %s -> %d\n", how, list, ok);
  SSL_CTX_free(ctx);
}

static void lists(void) {
  SSL_CTX *ctx;
  STACK_OF(SSL_CIPHER) * list;
  SSL *ssl;
  SSL *with_cb;
  printf("cipher lists\n");
  list_result("PSK");
  list_result("kPSK");
  list_result("aPSK");
  list_result("kECDHEPSK");
  list_result("ECDHE-PSK-CHACHA20-POLY1305");
  list_result("PSK-AES128-GCM-SHA256");
  list_result("PSK-AES256-GCM-SHA384");
  list_result("PSK-CHACHA20-POLY1305");
  list_result("NOT-A-SUITE");
  for (int how = 0; how < 2; how++) {
    list_result_limited("ECDHE-PSK-CHACHA20-POLY1305", how);
    list_result_limited("kECDHEPSK", how);
    list_result_limited("PSK-AES128-GCM-SHA256", how);
  }

  ctx = SSL_CTX_new(TLS_method());
  list = SSL_CTX_get_ciphers(ctx);
  print_psk_names("default context", list);
  SSL_CTX_free(ctx);

  ctx = SSL_CTX_new(TLS_method());
  check(SSL_CTX_set_cipher_list(ctx, "PSK") == 1, "PSK list");
  print_psk_names("context PSK", SSL_CTX_get_ciphers(ctx));
  ssl = SSL_new(ctx);
  list = SSL_get1_supported_ciphers(ssl);
  print_psk_names("supported without client callback", list);
  sk_SSL_CIPHER_free(list);
  SSL_free(ssl);
  SSL_CTX_set_psk_client_callback(ctx, client_cb);
  with_cb = SSL_new(ctx);
  list = SSL_get1_supported_ciphers(with_cb);
  print_psk_names("supported with client callback", list);
  sk_SSL_CIPHER_free(list);
  SSL_free(with_cb);
  SSL_CTX_free(ctx);
}

static void show_suite(SSL *ssl, unsigned int id) {
  unsigned char bytes[2];
  const SSL_CIPHER *cipher;
  const EVP_MD *md;
  int alg_bits = 0, bits;
  char description[256];

  bytes[0] = (unsigned char)(id >> 8);
  bytes[1] = (unsigned char)(id & 0xff);
  cipher = SSL_CIPHER_find(ssl, bytes);
  if (cipher == NULL) {
    printf("  %04x missing\n", id);
    return;
  }
  printf("  %s\n", SSL_CIPHER_get_name(cipher));
  printf("    protocol id %04x, version %s\n",
         (unsigned int)SSL_CIPHER_get_protocol_id(cipher),
         SSL_CIPHER_get_version(cipher));
  printf("    kx nid %d, auth nid %d\n", SSL_CIPHER_get_kx_nid(cipher),
         SSL_CIPHER_get_auth_nid(cipher));
  bits = SSL_CIPHER_get_bits(cipher, &alg_bits);
  printf("    bits %d, alg bits %d, aead %d\n", bits, alg_bits,
         SSL_CIPHER_is_aead(cipher));
  md = SSL_CIPHER_get_handshake_digest(cipher);
  printf("    handshake digest %s\n",
         md != NULL ? OBJ_nid2sn(EVP_MD_get_type(md)) : "(null)");
  printf("    cipher %s\n", OBJ_nid2sn(SSL_CIPHER_get_cipher_nid(cipher)));
  SSL_CIPHER_description(cipher, description, sizeof(description));
  printf("    %s", description);
}

static void suites(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(ctx);
  printf("suites\n");
  show_suite(ssl, 0x00a8);
  show_suite(ssl, 0x00a9);
  show_suite(ssl, 0xccab);
  show_suite(ssl, 0xccac);
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

static void null_and_fresh(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(ctx);
  printf("nulls and fresh connections\n");
  printf("  identity of NULL %s\n", text(SSL_get_psk_identity(NULL)));
  printf("  hint of NULL %s\n", text(SSL_get_psk_identity_hint(NULL)));
  printf("  identity before handshake %s\n", text(SSL_get_psk_identity(ssl)));
  printf("  hint before handshake %s\n", text(SSL_get_psk_identity_hint(ssl)));
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

static const struct scenario scenarios[] = {
    {"AES128-GCM, client and server callbacks", "PSK-AES128-GCM-SHA256",
     "PSK-AES128-GCM-SHA256", NULL, 1, 1, 0, 0, PSK_ID, PSK_KEY, PSK_KEY},
    {"AES256-GCM, client and server callbacks", "PSK-AES256-GCM-SHA384",
     "PSK-AES256-GCM-SHA384", NULL, 1, 1, 0, 0, PSK_ID, PSK_KEY, PSK_KEY},
    {"CHACHA20, client and server callbacks", "PSK-CHACHA20-POLY1305",
     "PSK-CHACHA20-POLY1305", NULL, 1, 1, 0, 0, PSK_ID, PSK_KEY, PSK_KEY},
    {"ECDHE-CHACHA20, client and server callbacks",
     "ECDHE-PSK-CHACHA20-POLY1305", "ECDHE-PSK-CHACHA20-POLY1305", NULL, 1, 1,
     0, 0, PSK_ID, PSK_KEY, PSK_KEY},
    {"AES128-GCM with a hint", "PSK-AES128-GCM-SHA256", "PSK-AES128-GCM-SHA256",
     "hint", 1, 1, 0, 0, PSK_ID, PSK_KEY, PSK_KEY},
    {"ECDHE-CHACHA20 with a hint", "ECDHE-PSK-CHACHA20-POLY1305",
     "ECDHE-PSK-CHACHA20-POLY1305", "hint", 1, 1, 0, 0, PSK_ID, PSK_KEY,
     PSK_KEY},
    {"AES128-GCM with an empty hint", "PSK-AES128-GCM-SHA256",
     "PSK-AES128-GCM-SHA256", "", 1, 1, 0, 0, PSK_ID, PSK_KEY, PSK_KEY},
    {"unknown identity", "PSK-AES128-GCM-SHA256", "PSK-AES128-GCM-SHA256", NULL,
     1, 1, 0, 0, "nobody", PSK_KEY, PSK_KEY},
    {"wrong key", "PSK-AES128-GCM-SHA256", "PSK-AES128-GCM-SHA256", NULL, 1, 1,
     0, 0, PSK_ID, PSK_KEY, WRONG_KEY},
    {"client callback returns 0", "PSK-AES128-GCM-SHA256",
     "PSK-AES128-GCM-SHA256", NULL, 1, 1, 0, 1, PSK_ID, PSK_KEY, PSK_KEY},
    {"client callback only, no server callback", "PSK", "PSK", NULL, 1, 0, 0, 0,
     PSK_ID, PSK_KEY, PSK_KEY},
    {"PSK on both, server with certificate and callback", "PSK", "PSK", NULL, 1,
     1, 1, 0, PSK_ID, PSK_KEY, PSK_KEY},
    {"PSK client, server with certificate only", "PSK", NULL, NULL, 1, 0, 1, 0,
     PSK_ID, PSK_KEY, PSK_KEY},
    {"PSK on both with a hint", "PSK", "PSK", "hint", 1, 1, 0, 0, PSK_ID,
     PSK_KEY, PSK_KEY},
};

static int switch_context(SSL *ssl, int *alert, void *arg) {
  (void)alert;
  SSL_set_SSL_CTX(ssl, arg);
  return SSL_TLSEXT_ERR_OK;
}

/** The hint is part of what SSL_set_SSL_CTX replaces, and the callback is not.
 */
static void other_context(void) {
  SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX *first = SSL_CTX_new(TLS_server_method());
  SSL_CTX *second = SSL_CTX_new(TLS_server_method());
  SSL_CTX *all[] = {cctx, first, second};
  BIO *cbio, *sbio;
  SSL *c, *s;
  int i, done = 0;

  reset();
  for (i = 0; i < 3; i++) {
    SSL_CTX_set_max_proto_version(all[i], TLS1_2_VERSION);
    check(SSL_CTX_set_cipher_list(all[i], "PSK-AES128-GCM-SHA256") == 1,
          "list");
  }
  SSL_CTX_set_psk_client_callback(cctx, client_cb);
  SSL_CTX_set_psk_server_callback(first, server_cb);
  check(SSL_CTX_use_psk_identity_hint(first, "first") == 1, "hint");
  check(SSL_CTX_use_psk_identity_hint(second, "second") == 1, "hint");
  SSL_CTX_set_tlsext_servername_callback(first, switch_context);
  SSL_CTX_set_tlsext_servername_arg(first, second);

  c = SSL_new(cctx);
  s = SSL_new(first);
  check(BIO_new_bio_pair(&cbio, 0, &sbio, 0) == 1, "bio pair");
  SSL_set_bio(c, cbio, cbio);
  SSL_set_bio(s, sbio, sbio);
  SSL_set_tlsext_host_name(c, "example.test");
  SSL_set_connect_state(c);
  SSL_set_accept_state(s);
  for (i = 0; i < 20 && !done; i++) {
    int r = SSL_do_handshake(c);
    done = SSL_do_handshake(s) == 1 && r == 1;
  }
  ERR_clear_error();
  printf("another context\n  connected %d, hint %s, server callback %d\n", done,
         client.hint, server.calls);
  SSL_free(c);
  SSL_free(s);
  for (i = 0; i < 3; i++) {
    SSL_CTX_free(all[i]);
  }
}

int main(void) {
  size_t k;
  for (k = 0; k < sizeof(scenarios) / sizeof(scenarios[0]); k++) {
    run(&scenarios[k]);
  }
  other_context();
  lists();
  suites();
  null_and_fresh();
  return 0;
}
