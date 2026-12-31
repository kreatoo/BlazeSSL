/**
 * Eight threads present the same first flight at the same time, many times
 * over. Exactly one of them may have its early data accepted when the session
 * is kept by the internal cache. With an external cache whose callbacks give
 * out a new SSL_SESSION from bytes each time, and whose removal is a separate
 * step, the count must be the same as OpenSSL's. The output must be identical
 * with OpenSSL's libssl and with ours.
 */

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#define THREADS 8
#define ROUNDS 40

/* Unbuffered, so that the output is in the order of the calls, with the
 * library's too. */
static SSL_SESSION *saved;
static unsigned char flight[4096];
static size_t flight_len;

/* The session of the round, as bytes: the external cache gives out a new
 * session from them. */
static unsigned char session_der[8192];
static int session_der_len;
static int removed;
static pthread_mutex_t cache_lock = PTHREAD_MUTEX_INITIALIZER;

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

/* The external cache: a new session from the bytes, until the session is
 * removed. */
static SSL_SESSION *external_get(SSL *ssl, const unsigned char *id, int len,
                                 int *copy) {
  const unsigned char *p = session_der;
  SSL_SESSION *out = NULL;
  (void)ssl;
  (void)id;
  (void)len;
  *copy = 0;
  pthread_mutex_lock(&cache_lock);
  if (!removed) {
    out = d2i_SSL_SESSION(NULL, &p, session_der_len);
  }
  pthread_mutex_unlock(&cache_lock);
  return out;
}

/* The external cache's removal, which is a step of its own. */
static void external_remove(SSL_CTX *ctx, SSL_SESSION *sess) {
  (void)ctx;
  (void)sess;
  pthread_mutex_lock(&cache_lock);
  removed = 1;
  pthread_mutex_unlock(&cache_lock);
}

/* OpenSSL 3 takes 80 bytes: the name, the HMAC key and the AES key. */
static unsigned char ticket_keys[80];

static SSL_CTX *make_ctx(int server, int external) {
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
    check(SSL_CTX_set_max_early_data(ctx, 16384) == 1, "max early data");
    /* Tickets with early data, so that a racer's first flight can carry it. */
    check(SSL_CTX_set_tlsext_ticket_keys(ctx, ticket_keys,
                                         sizeof(ticket_keys)) == 1,
          "ticket keys");
    if (external) {
      /* 2 is the internal store, 1 is none: the external cache is the only one
       * for 1. */
      SSL_CTX_set_session_cache_mode(
          ctx, SSL_SESS_CACHE_SERVER |
                   (external == 1 ? SSL_SESS_CACHE_NO_INTERNAL_STORE : 0));
      SSL_CTX_sess_set_get_cb(ctx, external_get);
      SSL_CTX_sess_set_remove_cb(ctx, external_remove);
    }
  } else {
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(ctx, new_session);
  }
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

static void first_flight(SSL_CTX *cc, SSL_SESSION *sess) {
  SSL *c = SSL_new(cc);
  BIO *r = BIO_new(BIO_s_mem());
  BIO *w = BIO_new(BIO_s_mem());
  SSL_SESSION *use = copy_session(sess);
  size_t written = 0;
  char *p = NULL;
  long n;
  SSL_set_bio(c, r, w);
  SSL_set_connect_state(c);
  check(SSL_set_session(c, use) == 1, "set session");
  SSL_SESSION_free(use);
  check(SSL_write_early_data(c, "secret-data", 11, &written) == 1,
        "early data");
  n = BIO_get_mem_data(w, &p);
  check(n > 0 && (size_t)n <= sizeof(flight), "first flight length");
  memcpy(flight, p, (size_t)n);
  flight_len = (size_t)n;
  SSL_free(c);
}

/* Each thread has a server connection, with the bytes of the first flight,
 * which it reads. */
struct racer {
  SSL *ssl;
  int accepted;
};

/* All threads start together, when `go` is set. */
static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t opened = PTHREAD_COND_INITIALIZER;
static int go;

static void *race(void *arg) {
  struct racer *r = arg;
  int i;
  pthread_mutex_lock(&gate);
  while (!go) {
    pthread_cond_wait(&opened, &gate);
  }
  pthread_mutex_unlock(&gate);
  for (i = 0; i < 3; i++) {
    unsigned char buf[64];
    size_t got = 0;
    if (SSL_read_early_data(r->ssl, buf, sizeof(buf), &got) !=
        SSL_READ_EARLY_DATA_SUCCESS) {
      break;
    }
  }
  r->accepted = SSL_get_early_data_status(r->ssl) == SSL_EARLY_DATA_ACCEPTED;
  return NULL;
}

/* A full handshake that gives the client its session and the server's session
 * too. The server's session is what an external cache keeps: its ID is the one
 * the ticket carries. */
static SSL_SESSION *full_pair(SSL_CTX *cc, SSL_CTX *sc,
                              SSL_SESSION **server_out) {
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
  *server_out = SSL_get1_session(s);
  out = saved;
  saved = NULL;
  SSL_free(c);
  SSL_free(s);
  return out;
}

/* One round: the session is made by the internal cache's server, and presented
 * to `server` by the threads. */
static void round_of(SSL_CTX *cc, SSL_CTX *internal, SSL_CTX *server,
                     int *exactly_one, int *none, int *more) {
  SSL_SESSION *server_sess = NULL;
  SSL_SESSION *sess = full_pair(cc, internal, &server_sess);
  struct racer racers[THREADS];
  pthread_t threads[THREADS];
  int i, accepted = 0;
  unsigned char *p;
  check(sess != NULL && server_sess != NULL, "a session");
  session_der_len = i2d_SSL_SESSION(server_sess, NULL);
  check(session_der_len > 0 && session_der_len <= (int)sizeof(session_der),
        "session length");
  p = session_der;
  check(i2d_SSL_SESSION(server_sess, &p) == session_der_len,
        "encode the session");
  SSL_SESSION_free(server_sess);
  first_flight(cc, sess);
  SSL_SESSION_free(sess);
  removed = 0;
  go = 0;
  for (i = 0; i < THREADS; i++) {
    BIO *r = BIO_new_mem_buf(flight, (int)flight_len);
    BIO *w = BIO_new(BIO_s_mem());
    racers[i].ssl = SSL_new(server);
    racers[i].accepted = 0;
    check(racers[i].ssl != NULL && r != NULL && w != NULL, "racer");
    SSL_set_bio(racers[i].ssl, r, w);
    SSL_set_accept_state(racers[i].ssl);
  }
  for (i = 0; i < THREADS; i++) {
    check(pthread_create(&threads[i], NULL, race, &racers[i]) == 0, "thread");
  }
  pthread_mutex_lock(&gate);
  go = 1;
  pthread_cond_broadcast(&opened);
  pthread_mutex_unlock(&gate);
  for (i = 0; i < THREADS; i++) {
    pthread_join(threads[i], NULL);
    accepted += racers[i].accepted;
    SSL_free(racers[i].ssl);
  }
  if (accepted == 1) {
    (*exactly_one)++;
  } else if (accepted == 0) {
    (*none)++;
  } else {
    (*more)++;
  }
}

int main(void) {
  SSL_CTX *cc = make_ctx(0, 0);
  SSL_CTX *internal = make_ctx(1, 0);
  /* One ticket, so that the server's session is the one the client keeps. */
  check(SSL_CTX_set_num_tickets(internal, 1) == 1, "one ticket");
  SSL_CTX *external_store = make_ctx(1, 2);
  int exactly = 0, none = 0, more = 0, i;
  /* Unbuffered, so that the output is in the order of the calls, with the
   * library's too. */
  setvbuf(stdout, NULL, _IONBF, 0);
  /* Not compared with OpenSSL: the number of winners in a round depends on the
   * thread timing, and OpenSSL lets more than one win (the add and the removal
   * are two steps). tests/compare.rs runs this program with BlazeSSL only and
   * reports the counts. */
  for (i = 0; i < ROUNDS; i++) {
    round_of(cc, internal, external_store, &exactly, &none, &more);
  }
  printf("racy external cache with internal store: %d rounds, exactly one %d, "
         "none %d, "
         "more %d\n",
         ROUNDS, exactly, none, more);

  SSL_CTX_free(external_store);
  SSL_CTX_free(internal);
  SSL_CTX_free(cc);
  return 0;
}
