/**
 * Replay of early data. The first flight of a resumed client (its ClientHello
 * and early data) is given to a server, and then the same bytes to a second
 * server. The early data is accepted at most as often as the server's settings
 * allow, and the output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

static SSL_SESSION *saved;
static unsigned char flight[4096];

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

static int new_session(SSL *ssl, SSL_SESSION *sess) {
  (void)ssl;
  if (saved == NULL) {
    saved = sess;
    return 1;
  }
  return 0;
}

static SSL_CTX *make_ctx(int server) {
  SSL_CTX *ctx =
      SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
  check(ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) == 1, "version");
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
  return ctx;
}

/* A server with early data of `max` bytes, and the options given. */
static SSL_CTX *server_ctx(long options, unsigned int max) {
  SSL_CTX *ctx = make_ctx(1);
  SSL_CTX_set_options(ctx, options);
  check(SSL_CTX_set_max_early_data(ctx, max) == 1, "max early data");
  return ctx;
}

/* OpenSSL 3 takes 80 bytes: the name, the HMAC key and the AES key. */
static unsigned char keys[80];

static void set_keys(SSL_CTX *ctx) {
  check(SSL_CTX_set_tlsext_ticket_keys(ctx, keys, sizeof(keys)) == 1,
        "ticket keys");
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

/* A copy of a session, with its ticket, as an application restores it from
 * storage. */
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

/* A full handshake. The session that the client gets is returned. */
static SSL_SESSION *full(SSL_CTX *cc, SSL_CTX *sc) {
  SSL *c, *s;
  int cd = 0, sd = 0, i;
  unsigned char buf[16];
  SSL_SESSION *out;
  saved = NULL;
  connect_pair(cc, sc, &c, &s);
  for (i = 0; i < 30 && (cd == 0 || sd == 0); i++) {
    if (cd == 0 && SSL_do_handshake(c) == 1) {
      cd = 1;
    }
    if (sd == 0 && SSL_do_handshake(s) == 1) {
      sd = 1;
    }
  }
  check(cd == 1 && sd == 1, "full handshake");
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

/* The first flight of a client that resumes `sess` and writes early data: its
 * ClientHello and the early data, which are copied to `out`. Returns their
 * length. */
static size_t first_flight(SSL_CTX *cc, SSL_SESSION *sess, unsigned char *out,
                           size_t cap) {
  SSL *c = SSL_new(cc);
  BIO *r = BIO_new(BIO_s_mem());
  BIO *w = BIO_new(BIO_s_mem());
  SSL_SESSION *use = copy_session(sess);
  size_t written = 0;
  char *p = NULL;
  long n;
  check(c != NULL && r != NULL && w != NULL, "first flight");
  SSL_set_bio(c, r, w);
  SSL_set_connect_state(c);
  check(SSL_set_session(c, use) == 1, "set session");
  SSL_SESSION_free(use);
  check(SSL_write_early_data(c, "secret-data", 11, &written) == 1,
        "early data");
  n = BIO_get_mem_data(w, &p);
  check(n > 0 && (size_t)n <= cap, "first flight length");
  memcpy(out, p, (size_t)n);
  SSL_free(c);
  return (size_t)n;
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

/* A server that is given the bytes of a first flight, and reads their early
 * data. */
static void replay(const char *title, SSL_CTX *sc, const unsigned char *bytes,
                   size_t len) {
  SSL *s = SSL_new(sc);
  BIO *r = BIO_new_mem_buf(bytes, (int)len);
  BIO *w = BIO_new(BIO_s_mem());
  int i;
  check(s != NULL && r != NULL && w != NULL, "replay");
  SSL_set_bio(s, r, w);
  SSL_set_accept_state(s);
  printf("%s\n", title);
  for (i = 0; i < 3; i++) {
    unsigned char buf[64];
    size_t got = 0;
    int rc;
    ERR_clear_error();
    rc = SSL_read_early_data(s, buf, sizeof(buf), &got);
    if (rc == SSL_READ_EARLY_DATA_SUCCESS) {
      printf("  early data: %.*s\n", (int)got, buf);
      continue;
    }
    if (rc == SSL_READ_EARLY_DATA_FINISH) {
      printf("  early data finished\n");
      break;
    }
    printf("  early data stopped, ssl error %d, reason %d\n",
           SSL_get_error(s, rc), ERR_GET_REASON(ERR_peek_error()));
    break;
  }
  printf("  status: %s\n", status_name(SSL_get_early_data_status(s)));
  SSL_free(s);
}

/* An external cache: the sessions that the server stores, as an application's
 * own cache does. */
#define EXTERNAL_SLOTS 8
static SSL_SESSION *external[EXTERNAL_SLOTS];

static int external_new(SSL *ssl, SSL_SESSION *sess) {
  int i;
  (void)ssl;
  for (i = 0; i < EXTERNAL_SLOTS; i++) {
    if (external[i] == NULL) {
      external[i] = sess;
      return 1;
    }
  }
  return 0;
}

static SSL_SESSION *external_get(SSL *ssl, const unsigned char *id, int len,
                                 int *copy) {
  int i;
  (void)ssl;
  for (i = 0; i < EXTERNAL_SLOTS; i++) {
    unsigned int sid_len = 0;
    const unsigned char *sid;
    if (external[i] == NULL) {
      continue;
    }
    sid = SSL_SESSION_get_id(external[i], &sid_len);
    if ((int)sid_len == len && memcmp(sid, id, len) == 0) {
      *copy = 1;
      return external[i];
    }
  }
  return NULL;
}

/* Whether the remove callback forgets the session. When not, the get callback
 * returns it again. */
static int remove_forgets = 1;

static void external_remove(SSL_CTX *ctx, SSL_SESSION *sess) {
  int i;
  (void)ctx;
  if (!remove_forgets) {
    return;
  }
  for (i = 0; i < EXTERNAL_SLOTS; i++) {
    if (external[i] == sess) {
      external[i] = NULL;
      SSL_SESSION_free(sess);
      return;
    }
  }
}

/* A resumption of a session that was made when the server allowed no early
 * data. */
static void resume_plain(const char *title, SSL_CTX *cc, SSL_CTX *sc,
                         SSL_SESSION *sess) {
  SSL *c, *s;
  int cd = 0, sd = 0, i, rc;
  size_t written = 0;
  SSL_SESSION *use = copy_session(sess);
  printf("%s\n", title);
  connect_pair(cc, sc, &c, &s);
  check(SSL_set_session(c, use) == 1, "set session");
  SSL_SESSION_free(use);
  ERR_clear_error();
  rc = SSL_write_early_data(c, "x", 1, &written);
  printf("  early write: %d, reason %d\n", rc,
         ERR_GET_REASON(ERR_peek_error()));
  for (i = 0; i < 30 && (cd == 0 || sd == 0); i++) {
    if (cd == 0 && SSL_do_handshake(c) == 1) {
      cd = 1;
    }
    if (sd == 0 && SSL_do_handshake(s) == 1) {
      sd = 1;
    }
  }
  printf("  handshakes %d %d, reused: client %d, server %d\n", cd, sd,
         SSL_session_reused(c), SSL_session_reused(s));
  SSL_free(c);
  SSL_free(s);
}

/* Forgets the sessions that the external cache holds. */
static void external_clear(void) {
  int i;
  for (i = 0; i < EXTERNAL_SLOTS; i++) {
    if (external[i] != NULL) {
      SSL_SESSION_free(external[i]);
      external[i] = NULL;
    }
  }
}

int main(void) {
  /* Unbuffered, so that the output is in the order of the calls, with the
   * library's too. */
  setvbuf(stdout, NULL, _IONBF, 0);
  SSL_CTX *cc = make_ctx(0);
  SSL_CTX *s1, *s2, *s3, *s4, *s5, *s6, *s7, *s8, *sx;
  SSL_SESSION *sess;
  size_t n;

  memset(keys, 7, sizeof(keys));

  /* Anti-replay, the default: the first use is accepted, the second is not. */
  s1 = server_ctx(0, 16384);
  sess = full(cc, s1);
  n = first_flight(cc, sess, flight, sizeof(flight));
  SSL_SESSION_free(sess);
  replay("anti-replay, first use", s1, flight, n);
  replay("anti-replay, second use", s1, flight, n);
  SSL_CTX_free(s1);

  /* Without anti-replay, the ticket is stateless and may be used again. */
  s2 = server_ctx(SSL_OP_NO_ANTI_REPLAY, 16384);
  sess = full(cc, s2);
  n = first_flight(cc, sess, flight, sizeof(flight));
  SSL_SESSION_free(sess);
  replay("no anti-replay, first use", s2, flight, n);
  replay("no anti-replay, second use", s2, flight, n);
  SSL_CTX_free(s2);

  /* SSL_OP_NO_TICKET: the session is stateful, and is used once. */
  s3 = server_ctx(SSL_OP_NO_TICKET, 16384);
  sess = full(cc, s3);
  n = first_flight(cc, sess, flight, sizeof(flight));
  SSL_SESSION_free(sess);
  replay("no tickets, first use", s3, flight, n);
  replay("no tickets, second use", s3, flight, n);
  SSL_CTX_free(s3);

  /* A second SSL_CTX with the same ticket keys does not know a stateful
   * session. */
  s4 = server_ctx(0, 16384);
  set_keys(s4);
  s5 = server_ctx(0, 16384);
  set_keys(s5);
  sess = full(cc, s4);
  n = first_flight(cc, sess, flight, sizeof(flight));
  SSL_SESSION_free(sess);
  replay("same keys, other context, anti-replay", s5, flight, n);
  replay("same keys, the first context, anti-replay", s4, flight, n);
  SSL_CTX_free(s4);
  SSL_CTX_free(s5);

  /* Stateless tickets with the same keys work in another context too. */
  s6 = server_ctx(SSL_OP_NO_ANTI_REPLAY, 16384);
  set_keys(s6);
  s7 = server_ctx(SSL_OP_NO_ANTI_REPLAY, 16384);
  set_keys(s7);
  sess = full(cc, s6);
  n = first_flight(cc, sess, flight, sizeof(flight));
  SSL_SESSION_free(sess);
  replay("same keys, other context, no anti-replay", s7, flight, n);
  SSL_CTX_free(s6);
  SSL_CTX_free(s7);

  /* An external cache. The internal cache claims the session, and the external
   * one is removed with the callback. Without an internal store, the removal
   * fails and the session is refused. */
  sx = make_ctx(1);
  SSL_CTX_set_max_early_data(sx, 16384);
  SSL_CTX_set_session_cache_mode(sx, SSL_SESS_CACHE_SERVER |
                                         SSL_SESS_CACHE_NO_INTERNAL_STORE);
  SSL_CTX_sess_set_new_cb(sx, external_new);
  SSL_CTX_sess_set_get_cb(sx, external_get);
  SSL_CTX_sess_set_remove_cb(sx, external_remove);
  sess = full(cc, sx);
  n = first_flight(cc, sess, flight, sizeof(flight));
  SSL_SESSION_free(sess);
  replay("external cache, no internal store, first use", sx, flight, n);
  replay("external cache, no internal store, second use", sx, flight, n);
  external_clear();
  SSL_CTX_free(sx);

  /* An external cache with an internal store: the session is claimed once. */
  sx = make_ctx(1);
  SSL_CTX_set_max_early_data(sx, 16384);
  SSL_CTX_set_session_cache_mode(sx, SSL_SESS_CACHE_SERVER);
  SSL_CTX_sess_set_new_cb(sx, external_new);
  SSL_CTX_sess_set_get_cb(sx, external_get);
  SSL_CTX_sess_set_remove_cb(sx, external_remove);
  sess = full(cc, sx);
  n = first_flight(cc, sess, flight, sizeof(flight));
  SSL_SESSION_free(sess);
  replay("external cache, internal store, first use", sx, flight, n);
  replay("external cache, internal store, second use", sx, flight, n);
  external_clear();
  SSL_CTX_free(sx);

  /* The same callbacks without an internal store: nothing can claim the
   * session. */
  sx = make_ctx(1);
  SSL_CTX_set_max_early_data(sx, 16384);
  SSL_CTX_set_session_cache_mode(sx, SSL_SESS_CACHE_SERVER |
                                         SSL_SESS_CACHE_NO_INTERNAL_STORE);
  SSL_CTX_sess_set_new_cb(sx, external_new);
  SSL_CTX_sess_set_get_cb(sx, external_get);
  SSL_CTX_sess_set_remove_cb(sx, external_remove);
  sess = full(cc, sx);
  n = first_flight(cc, sess, flight, sizeof(flight));
  SSL_SESSION_free(sess);
  replay("forgetting-less callbacks, no internal store, first use", sx, flight,
         n);
  replay("forgetting-less callbacks, no internal store, second use", sx, flight,
         n);
  external_clear();
  SSL_CTX_free(sx);
  remove_forgets = 1;

  /* Without an internal lookup, the callback finds the session and the store
   * claims it. */
  sx = make_ctx(1);
  SSL_CTX_set_max_early_data(sx, 16384);
  SSL_CTX_set_session_cache_mode(sx, SSL_SESS_CACHE_SERVER |
                                         SSL_SESS_CACHE_NO_INTERNAL_LOOKUP);
  SSL_CTX_sess_set_new_cb(sx, external_new);
  SSL_CTX_sess_set_get_cb(sx, external_get);
  SSL_CTX_sess_set_remove_cb(sx, external_remove);
  sess = full(cc, sx);
  n = first_flight(cc, sess, flight, sizeof(flight));
  SSL_SESSION_free(sess);
  replay("no internal lookup, first use", sx, flight, n);
  replay("no internal lookup, second use", sx, flight, n);
  external_clear();
  SSL_CTX_free(sx);

  /* A ticket from before early data was allowed: the server allows it now, and
   * the client resumes without early data. The ticket is not used. */
  s8 = server_ctx(0, 0);
  sess = full(cc, s8);
  check(SSL_CTX_set_max_early_data(s8, 16384) == 1, "max early data later");
  resume_plain("ticket from before early data was allowed", cc, s8, sess);
  SSL_SESSION_free(sess);
  SSL_CTX_free(s8);

  SSL_CTX_free(cc);
  return 0;
}
