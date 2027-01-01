/**
 * Early data that is larger than the buffers: a client's early write and a
 * server's write before the handshake is done, over a small BIO pair. Each byte
 * must arrive once. Also a server that stops calling SSL_read_early_data.
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#define LARGE 300000
#define LIMIT 1000000

static SSL_SESSION *saved;
static unsigned char data[LARGE];
static unsigned char received[2 * LARGE];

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
  check(SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) == 1, "version");
  if (server) {
    check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert") ==
              1,
          "certificate");
    check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                      SSL_FILETYPE_PEM) == 1,
          "key");
    check(SSL_CTX_set_max_early_data(ctx, LIMIT) == 1, "max early data");
    check(SSL_CTX_set_recv_max_early_data(ctx, LIMIT) == 1, "recv max");
  } else {
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(ctx, new_session);
  }
  return ctx;
}

static void connect_pair(SSL_CTX *cc, SSL_CTX *sc, SSL **c, SSL **s,
                         size_t size) {
  BIO *cb, *sb;
  check(BIO_new_bio_pair(&cb, size, &sb, size) == 1, "BIO pair");
  *c = SSL_new(cc);
  *s = SSL_new(sc);
  check(*c != NULL && *s != NULL, "SSL_new");
  SSL_set_bio(*c, cb, cb);
  SSL_set_bio(*s, sb, sb);
  SSL_set_connect_state(*c);
  SSL_set_accept_state(*s);
}

/* A full handshake that gives the client a session. */
static SSL_SESSION *session(SSL_CTX *cc, SSL_CTX *sc) {
  SSL *c, *s;
  SSL_SESSION *out;
  char byte;
  /* A ticket of the case before, which came with its data. */
  SSL_SESSION_free(saved);
  saved = NULL;
  connect_pair(cc, sc, &c, &s, 0);
  for (int i = 0; i < 20; i++) {
    SSL_do_handshake(c);
    SSL_do_handshake(s);
    SSL_read(c, &byte, 1);
  }
  check(SSL_is_init_finished(c) && SSL_is_init_finished(s), "handshake");
  SSL_shutdown(c);
  SSL_free(c);
  SSL_free(s);
  ERR_clear_error();
  out = saved;
  saved = NULL;
  check(out != NULL, "session");
  return out;
}

/* OpenSSL's SSL_get_error does not always see that the buffer in front of the
 * BIO waits, but SSL_want does. */
static int waits(SSL *ssl) {
  int want = SSL_want(ssl);
  int failed = ERR_peek_error() != 0;
  if (failed) {
    printf("  %s\n", ERR_reason_error_string(ERR_peek_error()));
  }
  ERR_clear_error();
  return !failed && (want == SSL_READING || want == SSL_WRITING);
}

/* The client writes twice, and the server answers before the handshake is
 * done. */
static void large(SSL_CTX *cc, SSL_CTX *sc, size_t size) {
  SSL *c, *s;
  SSL_SESSION *sess = session(cc, sc);
  size_t total = 0, answered = 0, n, written = 0;
  int writes = 0, finished = 0, wrote = 0, cd = 0, sd = 0, bad = 0;
  printf("large early data, %d bytes in the pair\n", (int)size);
  connect_pair(cc, sc, &c, &s, size);
  check(SSL_set_session(c, sess) == 1, "set session");
  SSL_SESSION_free(sess);
  for (int i = 0; i < 200000 && !finished && !bad; i++) {
    if (writes < 2) {
      size_t part = writes == 0 ? LARGE : 1000;
      if (SSL_write_early_data(c, data, part, &written) == 1) {
        printf("  client wrote %d\n", (int)written);
        writes++;
      } else if (!waits(c)) {
        bad = 1;
      }
    } else if (!cd) {
      int rc = SSL_do_handshake(c);
      cd = rc == 1;
      if (rc != 1 && !waits(c)) {
        bad = 1;
      }
    }
    switch (SSL_read_early_data(s, received + total, sizeof(received) - total,
                                &n)) {
    case SSL_READ_EARLY_DATA_SUCCESS:
      total += n;
      break;
    case SSL_READ_EARLY_DATA_FINISH:
      finished = 1;
      break;
    default:
      if (!waits(s)) {
        bad = 1;
      }
    }
  }
  printf("  server read %d, first %d, second %d, bad %d\n", (int)total,
         total >= LARGE && memcmp(received, data, LARGE) == 0,
         total == LARGE + 1000 && memcmp(received + LARGE, data, 1000) == 0,
         bad);
  for (int i = 0; i < 200000 && !bad && !(answered == LARGE && cd && sd); i++) {
    if (!wrote) {
      if (SSL_write_early_data(s, data, LARGE, &written) == 1) {
        printf("  server wrote %d\n", (int)written);
        wrote = 1;
      } else if (!waits(s)) {
        bad = 1;
      }
    } else if (!sd) {
      int rc = SSL_do_handshake(s);
      sd = rc == 1;
      if (rc != 1 && !waits(s)) {
        bad = 1;
      }
    }
    if (!cd) {
      int rc = SSL_do_handshake(c);
      cd = rc == 1;
      if (rc != 1 && !waits(c)) {
        bad = 1;
      }
    } else if (SSL_read_ex(c, received + answered, sizeof(received) - answered,
                           &n) == 1) {
      answered += n;
    } else if (!waits(c)) {
      bad = 1;
    }
  }
  printf("  client read %d, right %d, handshakes %d %d, bad %d\n",
         (int)answered, answered == LARGE && memcmp(received, data, LARGE) == 0,
         cd, sd, bad);
  printf("  status %d %d\n", SSL_get_early_data_status(c),
         SSL_get_early_data_status(s));
  SSL_free(c);
  SSL_free(s);
  ERR_clear_error();
}

/* A retry with another buffer. */
static void other_buffer(SSL_CTX *cc, SSL_CTX *sc) {
  SSL *c, *s;
  SSL_SESSION *sess = session(cc, sc);
  size_t written = 0;
  printf("retry with another buffer\n");
  connect_pair(cc, sc, &c, &s, 6000);
  check(SSL_set_session(c, sess) == 1, "set session");
  SSL_SESSION_free(sess);
  int rc = SSL_write_early_data(c, data, 100000, &written);
  printf("  first: %d, waits %d\n", rc, waits(c));
  rc = SSL_write_early_data(c, data + 1, 100000, &written);
  printf("  other buffer: %d, error %d, reason %d\n", rc, SSL_get_error(c, rc),
         ERR_GET_REASON(ERR_peek_error()));
  ERR_clear_error();
  SSL_free(c);
  SSL_free(s);
}

/* More than the ticket allows. */
static void too_much(SSL_CTX *cc, SSL_CTX *sc) {
  SSL *c, *s;
  SSL_SESSION *sess = session(cc, sc);
  size_t written = 0;
  int rc = 0;
  printf("more than the limit\n");
  connect_pair(cc, sc, &c, &s, 4 * LIMIT);
  check(SSL_set_session(c, sess) == 1, "set session");
  SSL_SESSION_free(sess);
  for (int i = 0; i < 4; i++) {
    rc = SSL_write_early_data(c, data, LARGE, &written);
    printf("  write %d: %d, error %d, reason %d\n", i, rc, SSL_get_error(c, rc),
           ERR_GET_REASON(ERR_peek_error()));
    ERR_clear_error();
  }
  SSL_free(c);
  SSL_free(s);
}

/* The server calls SSL_read_early_data, needs more bytes, and then calls
 * SSL_accept instead. */
static void stops_reading(SSL_CTX *cc, SSL_CTX *sc) {
  SSL *c, *s;
  SSL_SESSION *sess = session(cc, sc);
  size_t written = 0, n = 0;
  unsigned char buf[64];
  int cd = 0, sd = 0;
  printf("SSL_accept after a failed SSL_read_early_data\n");
  connect_pair(cc, sc, &c, &s, 0);
  check(SSL_set_session(c, sess) == 1, "set session");
  SSL_SESSION_free(sess);
  int rc = SSL_read_early_data(s, buf, sizeof(buf), &n);
  printf("  read: %d, waits %d\n", rc, waits(s));
  check(SSL_write_early_data(c, "early", 5, &written) == 1, "early write");
  for (int i = 0; i < 10 && !(cd && sd); i++) {
    sd = sd || SSL_do_handshake(s) == 1;
    cd = cd || SSL_do_handshake(c) == 1;
  }
  ERR_clear_error();
  printf("  handshakes %d %d, status %d %d\n", cd, sd,
         SSL_get_early_data_status(c), SSL_get_early_data_status(s));
  SSL_free(c);
  SSL_free(s);
}

/* Neither SSL_set_connect_state nor SSL_set_accept_state is called: the early
 * data functions choose the side, if the method has only one. */
static void no_state(SSL_CTX *cc, SSL_CTX *sc) {
  SSL_CTX *both = SSL_CTX_new(TLS_method());
  SSL_SESSION *sess = session(cc, sc);
  SSL *c = SSL_new(cc), *s = SSL_new(sc), *b = SSL_new(both);
  BIO *cb, *sb;
  unsigned char buf[64];
  size_t written = 0, n = 0;
  printf("without SSL_set_connect_state\n");
  check(BIO_new_bio_pair(&cb, 0, &sb, 0) == 1, "BIO pair");
  SSL_set_bio(c, cb, cb);
  SSL_set_bio(s, sb, sb);
  check(SSL_set_session(c, sess) == 1, "set session");
  SSL_SESSION_free(sess);
  int rc = SSL_read_early_data(c, buf, sizeof(buf), &n);
  printf("  read on a client: %d, reason %d\n", rc,
         ERR_GET_REASON(ERR_peek_last_error()));
  ERR_clear_error();
  rc = SSL_write_early_data(b, "early", 5, &written);
  printf("  write with TLS_method: %d, reason %d\n", rc,
         ERR_GET_REASON(ERR_peek_last_error()));
  ERR_clear_error();
  rc = SSL_write_early_data(c, "early", 5, &written);
  printf("  write: %d\n", rc);
  rc = SSL_read_early_data(s, buf, sizeof(buf), &n);
  printf("  read: %d, %d bytes\n", rc, (int)n);
  ERR_clear_error();
  SSL_free(b);
  SSL_free(c);
  SSL_free(s);
  SSL_CTX_free(both);
}

/* `small` runs the cases where OpenSSL fails: it counts a record against the
 * limit again for each retry. */
int main(int argc, char **argv) {
  SSL_CTX *cc = make_ctx(0), *sc = make_ctx(1);
  setvbuf(stdout, NULL, _IONBF, 0);
  for (size_t i = 0; i < LARGE; i++) {
    data[i] = (unsigned char)(i * 7 + i / 251);
  }
  if (argc == 2 && strcmp(argv[1], "small") == 0) {
    large(cc, sc, 0);
    large(cc, sc, 3000);
    other_buffer(cc, sc);
  } else {
    large(cc, sc, 4 * LARGE);
    too_much(cc, sc);
    stops_reading(cc, sc);
    no_state(cc, sc);
  }
  SSL_SESSION_free(saved);
  SSL_CTX_free(cc);
  SSL_CTX_free(sc);
  return 0;
}
