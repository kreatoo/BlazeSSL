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
  SSL_CTX *cc = make_ctx(0);
  SSL_CTX *sx;
  SSL_SESSION *sess;
  unsigned char flight[4096];
  size_t n;
  /* Unbuffered, so that the output is in the order of the calls, with the
   * library's too. */
  setvbuf(stdout, NULL, _IONBF, 0);
  /* A comment on why this is a separate program: OpenSSL 3.0.13 accepts the
   * second use in the case below, while OpenSSL 3.5 and later refuse it, and
   * BlazeSSL refuses it. It is compared with OpenSSL 3.5 and later only;
   * with 3.0 the expected output is written down in tests/compare.rs. */
  remove_forgets = 0;
  sx = make_ctx(1);
  SSL_CTX_set_max_early_data(sx, 16384);
  SSL_CTX_set_session_cache_mode(sx, SSL_SESS_CACHE_SERVER);
  SSL_CTX_sess_set_new_cb(sx, external_new);
  SSL_CTX_sess_set_get_cb(sx, external_get);
  SSL_CTX_sess_set_remove_cb(sx, external_remove);
  sess = full(cc, sx);
  n = first_flight(cc, sess, flight, sizeof(flight));
  SSL_SESSION_free(sess);
  replay("forgetting-less callbacks, internal store, first use", sx, flight, n);
  replay("forgetting-less callbacks, internal store, second use", sx, flight,
         n);
  external_clear();
  SSL_CTX_free(sx);

  external_clear();
  SSL_CTX_free(cc);
  return 0;
}
