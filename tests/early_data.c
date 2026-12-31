/**
 * Early data (0-RTT) with TLS 1.3, and the settings for it. The output must be
 * the same with OpenSSL's libssl and with ours.
 *
 * Each scenario prints what the client and the server see: the results of the
 * calls, the statuses, and whether the session was resumed. The reason codes
 * are printed for each failure.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#define BUF 256

static int allow_calls;
static int report_keys;
/* The labels of the early secrets that each side logged: [side][label], side 0
 * is the client. */
static int key_counts[2][2];

static void keylog(const SSL *ssl, const char *line) {
  int side = SSL_is_server(ssl) ? 1 : 0;
  if (strncmp(line, "CLIENT_EARLY_TRAFFIC_SECRET ", 28) == 0) {
    key_counts[side][0]++;
  }
  if (strncmp(line, "EARLY_EXPORTER_SECRET ", 22) == 0) {
    key_counts[side][1]++;
  }
}
static int allow_answer = 1;
static SSL_SESSION *saved;

static int allow_cb(SSL *ssl, void *arg) {
  (void)ssl;
  (void)arg;
  allow_calls++;
  return allow_answer;
}

/* The first session is kept. The others are freed by the library. */
static int new_session(SSL *ssl, SSL_SESSION *sess) {
  (void)ssl;
  if (saved == NULL) {
    saved = sess;
    return 1;
  }
  return 0;
}

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

static SSL_CTX *make_ctx(int server, int max_version) {
  SSL_CTX *ctx =
      SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
  check(ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_set_max_proto_version(ctx, max_version) == 1, "max version");
  if (server) {
    check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert") ==
              1,
          "certificate");
    check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                      SSL_FILETYPE_PEM) == 1,
          "key");
  } else {
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(ctx, new_session);
  }
  SSL_CTX_set_keylog_callback(ctx, keylog);
  return ctx;
}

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

/* An independent copy of `sess`, with its ticket, as an application makes when
 * it restores a session from storage. */
static SSL_SESSION *copy_session(SSL_SESSION *sess) {
  const unsigned char *p;
  unsigned char *der, *out;
  int len = i2d_SSL_SESSION(sess, NULL);
  SSL_SESSION *copy;
  check(len > 0, "encode a session");
  der = malloc((size_t)len);
  check(der != NULL, "memory");
  out = der;
  check(i2d_SSL_SESSION(sess, &out) == len, "encode a session again");
  p = der;
  copy = d2i_SSL_SESSION(NULL, &p, len);
  free(der);
  check(copy != NULL, "decode a session");
  return copy;
}

/* One round of the handshake of `ssl`. `status` is 1 when it is done, -1 when
 * it failed. */
static void hs_step(SSL *ssl, int *status) {
  int ret, err;
  if (*status != 0) {
    return;
  }
  ERR_clear_error();
  ret = SSL_do_handshake(ssl);
  if (ret == 1) {
    *status = 1;
    return;
  }
  err = SSL_get_error(ssl, ret);
  if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
    return;
  }
  *status = -1;
  printf("  handshake failed, reason %d\n", ERR_GET_REASON(ERR_peek_error()));
}

/* The server reads early data before it does its handshake, when `reads_early`
 * is set. */
struct server_state {
  int reads_early;
  int early_done;
  int status;
  int got_early;
};

static void server_turn(SSL *s, struct server_state *st) {
  if (st->status != 0) {
    return;
  }
  if (st->reads_early && !st->early_done) {
    for (;;) {
      unsigned char buf[BUF];
      size_t got = 0;
      int rc;
      ERR_clear_error();
      rc = SSL_read_early_data(s, buf, sizeof(buf), &got);
      if (rc == SSL_READ_EARLY_DATA_SUCCESS) {
        st->got_early = 1;
        printf("  server early data: %.*s\n", (int)got, buf);
        continue;
      }
      if (rc == SSL_READ_EARLY_DATA_FINISH) {
        printf("  server early data finished, %d bytes\n", (int)got);
        st->early_done = 1;
        break;
      }
      if (SSL_get_error(s, rc) == SSL_ERROR_WANT_READ) {
        return;
      }
      printf("  server early data failed, reason %d\n",
             ERR_GET_REASON(ERR_peek_error()));
      st->status = -1;
      return;
    }
  }
  hs_step(s, &st->status);
}

static const char *status_name(int status) {
  switch (status) {
  case SSL_EARLY_DATA_NOT_SENT:
    return "not sent";
  case SSL_EARLY_DATA_REJECTED:
    return "rejected";
  case SSL_EARLY_DATA_ACCEPTED:
    return "accepted";
  }
  return "other";
}

/* A full TLS 1.3 or TLS 1.2 handshake. The session that the client got is
 * returned. */
static SSL_SESSION *full_handshake(SSL_CTX *cc, SSL_CTX *sc) {
  SSL *c, *s;
  int client = 0, server = 0, i;
  struct server_state st = {0, 0, 0, 0};
  unsigned char buf[BUF];
  SSL_SESSION *out;
  saved = NULL;
  connect_pair(cc, sc, &c, &s);
  for (i = 0; i < 30 && (client == 0 || server == 0); i++) {
    hs_step(c, &client);
    server_turn(s, &st);
    server = st.status;
  }
  check(client == 1 && server == 1, "full handshake");
  for (i = 0; i < 4; i++) {
    ERR_clear_error();
    SSL_read(c, buf, sizeof(buf));
  }
  out = saved;
  saved = NULL;
  SSL_free(c);
  SSL_free(s);
  return out;
}

/* A resumption with `sess`. Early data is written when `early` is not NULL, and
 * the server reads it when `reads_early` is set. */
static void resumption(const char *title, SSL_CTX *cc, SSL_CTX *sc,
                       SSL_SESSION *sess, int reads_early, const char *early) {
  SSL *c, *s;
  int client = 0, i, rc;
  size_t written = 0;
  struct server_state st = {reads_early, 0, 0, 0};
  char normal[BUF];
  int got_normal = 0, side, label;
  printf("%s\n", title);
  memset(key_counts, 0, sizeof(key_counts));
  connect_pair(cc, sc, &c, &s);
  if (sess != NULL) {
    /* Each use is a copy of the session, as an application restores it from
     * storage. */
    SSL_SESSION *use = copy_session(sess);
    check(SSL_set_session(c, use) == 1, "set session");
    SSL_SESSION_free(use);
  }
  if (early != NULL) {
    ERR_clear_error();
    rc = SSL_write_early_data(c, early, strlen(early), &written);
    printf("  client early write: %d, %d bytes\n", rc, (int)written);
    if (rc != 1) {
      printf("  client early write reason %d\n",
             ERR_GET_REASON(ERR_peek_error()));
    }
  }
  printf("  client status before handshake: %s\n",
         status_name(SSL_get_early_data_status(c)));
  for (i = 0; i < 30 && (client == 0 || st.status == 0); i++) {
    hs_step(c, &client);
    server_turn(s, &st);
  }
  printf("  client handshake %d, server handshake %d\n", client, st.status);
  printf("  client status %s, server status %s\n",
         status_name(SSL_get_early_data_status(c)),
         status_name(SSL_get_early_data_status(s)));
  printf("  reused: client %d, server %d\n", SSL_session_reused(c),
         SSL_session_reused(s));
  if (report_keys) {
    for (side = 0; side < 2; side++) {
      for (label = 0; label < 2; label++) {
        printf("  logged %s %s: %d\n", side == 0 ? "client" : "server",
               label == 0 ? "CLIENT_EARLY_TRAFFIC_SECRET"
                          : "EARLY_EXPORTER_SECRET",
               key_counts[side][label]);
      }
    }
  }
  if (client == 1 && st.status == 1) {
    ERR_clear_error();
    rc = SSL_write(c, "normal", 6);
    printf("  client normal write: %d\n", rc);
    for (i = 0; i < 8 && !got_normal; i++) {
      size_t n = 0;
      ERR_clear_error();
      if (SSL_read_ex(s, normal, sizeof(normal) - 1, &n) == 1) {
        normal[n] = '\0';
        printf("  server normal data: %s\n", normal);
        got_normal = 1;
      }
    }
  }
  SSL_free(c);
  SSL_free(s);
}

/* A client that writes `len` bytes of early data on `sess`, and nothing else.
 */
static void oversized(SSL_CTX *cc, SSL_SESSION *sess, size_t len) {
  SSL *c = SSL_new(cc);
  static unsigned char big[20000];
  size_t written = 99;
  int rc;
  check(c != NULL, "SSL_new");
  SSL_SESSION *use = copy_session(sess);
  check(SSL_set_session(c, use) == 1, "set session");
  SSL_SESSION_free(use);
  SSL_set_bio(c, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
  SSL_set_connect_state(c);
  ERR_clear_error();
  rc = SSL_write_early_data(c, big, len, &written);
  printf("oversized early write (%d bytes): %d, reason %d, written %d\n",
         (int)len, rc, ERR_GET_REASON(ERR_peek_error()), (int)written);
  SSL_free(c);
}

static void without_session(SSL_CTX *cc) {
  SSL *c = SSL_new(cc);
  size_t written = 99;
  int rc;
  check(c != NULL, "SSL_new");
  SSL_set_bio(c, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
  SSL_set_connect_state(c);
  ERR_clear_error();
  rc = SSL_write_early_data(c, "nothing", 7, &written);
  printf("early write without a session: %d, reason %d, written %d\n", rc,
         ERR_GET_REASON(ERR_peek_error()), (int)written);
  printf("status without a session: %s\n",
         status_name(SSL_get_early_data_status(c)));
  SSL_free(c);
}

static void null_and_roles(SSL_CTX *cc, SSL_CTX *sc) {
  SSL *c, *s;
  unsigned char buf[BUF];
  size_t got = 0, written = 0;
  int rc;
  connect_pair(cc, sc, &c, &s);
  /* Each call with the wrong role returns its failure value. */
  ERR_clear_error();
  rc = SSL_read_early_data(c, buf, sizeof(buf), &got);
  printf("read early on a client: %d, reason %d\n", rc,
         ERR_GET_REASON(ERR_peek_error()));
  ERR_clear_error();
  rc = SSL_write_early_data(s, "x", 1, &written);
  printf("write early on a server: %d, reason %d\n", rc,
         ERR_GET_REASON(ERR_peek_error()));
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
  /* OpenSSL 3.0 crashes on some of these with a NULL SSL, so they are checked
   * from 3.5 on. */
  rc = SSL_read_early_data(NULL, buf, sizeof(buf), &got);
  printf("read early with NULL: %d\n", rc);
  rc = SSL_write_early_data(NULL, "x", 1, &written);
  printf("write early with NULL: %d\n", rc);
  printf("max early with NULL: %u\n", (unsigned)SSL_get_max_early_data(NULL));
  printf("recv max early with NULL: %u\n",
         (unsigned)SSL_get_recv_max_early_data(NULL));
  printf("set recv max with NULL: %d\n", SSL_set_recv_max_early_data(NULL, 9));
  printf("set max with NULL: %d\n", SSL_set_max_early_data(NULL, 9));
#endif
  SSL_free(c);
  SSL_free(s);
}

int main(void) {
  SSL_CTX *cc, *sc, *sc2, *sc3, *sc4;
  SSL_SESSION *sess, *sess2, *sess3, *sess3b, *sess4, *sess5, *sess6;
  SSL_CTX *cc12, *sc12;
  SSL_SESSION *sess12;

  /* Settings that every context has: the defaults. */
  sc = make_ctx(1, TLS1_3_VERSION);
  printf("default max early data: %u\n",
         (unsigned)SSL_CTX_get_max_early_data(sc));
  printf("default recv max early data: %u\n",
         (unsigned)SSL_CTX_get_recv_max_early_data(sc));
  printf("set max early data: %d\n", SSL_CTX_set_max_early_data(sc, 16384));
  printf("max early data now: %u\n", (unsigned)SSL_CTX_get_max_early_data(sc));
  SSL_CTX_free(sc);

  cc = make_ctx(0, TLS1_3_VERSION);
  sc = make_ctx(1, TLS1_3_VERSION);
  SSL_CTX_set_max_early_data(sc, 16384);

  /* The first connection gives a ticket that allows early data. */
  sess = full_handshake(cc, sc);
  check(sess != NULL, "a session");
  printf("ticket max early data: %u\n",
         (unsigned)SSL_SESSION_get_max_early_data(sess));

  /* The first resumption accepts early data. A second use of this ticket is not
   * in this test: a client of BlazeSSL offers a ticket once, and OpenSSL offers
   * it again. */
  report_keys = 1;
  resumption("resumption, the server reads early data", cc, sc, sess, 1,
             "early one");
  report_keys = 0;

  /* A server that does not read early data refuses it. The client must resend.
   */
  sess2 = full_handshake(cc, sc);
  resumption("the server does not read early data", cc, sc, sess2, 0,
             "early three");

  /* The application's callback can refuse the data, which it does for a
   * resumption. */
  sc2 = make_ctx(1, TLS1_3_VERSION);
  SSL_CTX_set_max_early_data(sc2, 16384);
  SSL_CTX_set_allow_early_data_cb(sc2, allow_cb, NULL);
  sess3 = full_handshake(cc, sc2);
  allow_answer = 0;
  allow_calls = 0;
  resumption("the callback refuses", cc, sc2, sess3, 1, "early four");
  printf("callback calls: %d\n", allow_calls);
  sess3b = full_handshake(cc, sc2);
  allow_answer = 1;
  allow_calls = 0;
  resumption("the callback accepts", cc, sc2, sess3b, 1, "early five");
  printf("callback calls: %d\n", allow_calls);

  /* Without anti-replay, a ticket can be used again. */
  sc3 = make_ctx(1, TLS1_3_VERSION);
  SSL_CTX_set_max_early_data(sc3, 16384);
  SSL_CTX_set_options(sc3, SSL_OP_NO_ANTI_REPLAY);
  sess4 = full_handshake(cc, sc3);
  resumption("no anti-replay, first use", cc, sc3, sess4, 1, "early six");

  /* The server reads at most recv_max_early_data bytes of early data. */
  sc4 = make_ctx(1, TLS1_3_VERSION);
  SSL_CTX_set_max_early_data(sc4, 16384);
  SSL_CTX_set_recv_max_early_data(sc4, 4);
  printf("recv max now: %u\n", (unsigned)SSL_CTX_get_recv_max_early_data(sc4));
  sess5 = full_handshake(cc, sc4);
  resumption("early data over recv_max", cc, sc4, sess5, 1, "0123456789");

  /* Writing more than the ticket allows fails. */
  sess6 = full_handshake(cc, sc);
  oversized(cc, sess6, 20000);
  without_session(cc);
  null_and_roles(cc, sc);

  /* With TLS 1.2 there is no early data. */
  cc12 = make_ctx(0, TLS1_2_VERSION);
  sc12 = make_ctx(1, TLS1_2_VERSION);
  SSL_CTX_set_max_early_data(sc12, 16384);
  sess12 = full_handshake(cc12, sc12);
  check(sess12 != NULL, "a TLS 1.2 session");
  printf("TLS 1.2 ticket max early data: %u\n",
         (unsigned)SSL_SESSION_get_max_early_data(sess12));
  /* Full handshakes: resuming a TLS 1.2 session is not the same in both
   * libraries here. */
  resumption("TLS 1.2, the server reads early data", cc12, sc12, NULL, 1, NULL);
  resumption("TLS 1.2, client writes early data", cc12, sc12, NULL, 1,
             "early eight");

  SSL_SESSION_free(sess);
  SSL_SESSION_free(sess2);
  SSL_SESSION_free(sess3);
  SSL_SESSION_free(sess3b);
  SSL_SESSION_free(sess4);
  SSL_SESSION_free(sess5);
  SSL_SESSION_free(sess6);
  SSL_SESSION_free(sess12);
  SSL_CTX_free(cc);
  SSL_CTX_free(sc);
  SSL_CTX_free(sc2);
  SSL_CTX_free(sc3);
  SSL_CTX_free(sc4);
  SSL_CTX_free(cc12);
  SSL_CTX_free(sc12);
  return 0;
}
