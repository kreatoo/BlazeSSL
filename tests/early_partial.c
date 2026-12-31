/**
 * Partial I/O over a small BIO pair. Each side of a BIO pair holds only a few
 * bytes, so every read and write moves part of a record, and the calls return
 * WANT_READ or WANT_WRITE over and over, as a real server's event loop sees
 * them (nginx, curl). The application drives both sides in turn, retrying each
 * call with the same arguments, as the API asks. Only the outcomes are printed:
 * the number of calls differs between libraries, and the outcomes must not.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

/* The size of the BIO pair in the direction from the client: small, so that a
 * record moves in pieces. The other direction holds the server's flight, which
 * the client reads later, as a socket buffer would. */
#define PAIR_BUFFER 7
#define SERVER_BUFFER 8192
/* The most rounds of the event loop: enough for any of these exchanges. */
#define ROUNDS 100000

static SSL_SESSION *saved;
static unsigned char early_seen[256];
static size_t early_seen_len;

#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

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

static int servername_ok(SSL *ssl, int *alert, void *arg) {
  (void)ssl;
  (void)alert;
  (void)arg;
  return SSL_TLSEXT_ERR_OK;
}

static SSL_CTX *make_ctx(int server) {
  SSL_CTX *ctx =
      SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
  check(ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) == 1, "version");
  if (server) {
    SSL_CTX_set_tlsext_servername_callback(ctx, servername_ok);
    check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert") ==
              1,
          "certificate");
    check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                      SSL_FILETYPE_PEM) == 1,
          "key");
    check(SSL_CTX_set_max_early_data(ctx, 16384) == 1, "max early data");
  } else {
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(ctx, new_session);
  }
  return ctx;
}

static void connect_small(SSL_CTX *cctx, SSL_CTX *sctx, SSL **c, SSL **s) {
  BIO *c2s_c, *c2s_s, *s2c_s, *s2c_c;
  check(BIO_new_bio_pair(&c2s_c, PAIR_BUFFER, &c2s_s, PAIR_BUFFER) == 1,
        "bio pair");
  check(BIO_new_bio_pair(&s2c_s, SERVER_BUFFER, &s2c_c, SERVER_BUFFER) == 1,
        "bio pair");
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
  check(i2d_SSL_SESSION(sess, &out) == len, "encode again");
  p = der;
  copy = d2i_SSL_SESSION(NULL, &p, len);
  free(der);
  check(copy != NULL, "decode a session");
  return copy;
}

/* A call that did not finish must ask to be called again, or an event loop
 * gives up. How often each side waits depends on the buffers, so only an answer
 * that is not a wait is printed. */
static void waits(const char *who, SSL *ssl, int rc) {
  int error = SSL_get_error(ssl, rc);
  if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
    printf("  %s: error %d, %s\n", who, error,
           ERR_reason_error_string(ERR_peek_error()));
    ERR_clear_error();
  }
}

/* Reads what the server gets as early data, one call at a time. Returns 1 when
 * it is finished. */
static int server_early(SSL *s, size_t *got_total) {
  unsigned char buf[32];
  size_t got = 0;
  int rc = SSL_read_early_data(s, buf, sizeof(buf), &got);
  if (rc == SSL_READ_EARLY_DATA_SUCCESS) {
    if (early_seen_len + got <= sizeof(early_seen)) {
      memcpy(early_seen + early_seen_len, buf, got);
    }
    early_seen_len += got;
    *got_total += got;
    return 0;
  }
  if (rc == SSL_READ_EARLY_DATA_ERROR) {
    waits("server early read", s, 0);
  }
  return rc == SSL_READ_EARLY_DATA_FINISH;
}

/* A full resumption or a full handshake over small pieces: the client's early
 * data, the handshake, and application data both ways. */
static void exchange(const char *title, SSL_CTX *cc, SSL_CTX *sc,
                     SSL_SESSION *sess) {
  SSL *c, *s;
  SSL_SESSION *use = sess ? copy_session(sess) : NULL;
  int i, early_done = 0, cd = 0, sd = 0, wrote_early = 0, write_ok = 0;
  size_t written = 0, got = 0;
  unsigned char buf[64];
  int client_early = 0;
  printf("%s\n", title);
  early_seen_len = 0;
  connect_small(cc, sc, &c, &s);
  if (use != NULL) {
    check(SSL_set_session(c, use) == 1, "set session");
    SSL_SESSION_free(use);
  }
  /* The early data, retried while the other side runs. */
  for (i = 0; i < ROUNDS && !wrote_early && sess != NULL; i++) {
    int rc = SSL_write_early_data(c, "early one two three", 19, &written);
    if (rc == 1) {
      wrote_early = 1;
      write_ok = 1;
      break;
    }
    rc = SSL_get_error(c, rc);
    if (rc != SSL_ERROR_WANT_READ && rc != SSL_ERROR_WANT_WRITE) {
      printf("  client early write stopped, error %d\n", rc);
      printf("  reason: %s\n", ERR_reason_error_string(ERR_peek_error()));
      ERR_clear_error();
      break;
    }
    if (!early_done) {
      early_done = server_early(s, &got);
    }
    /* The server has finished with the early data (it was refused, or read):
     * the rest is the handshake's business, and the client's pending early
     * bytes go out with its calls. */
    if (early_done) {
      break;
    }
  }
  client_early = wrote_early;
  printf("  client early write: %d, %d bytes\n", write_ok, (int)written);
  /* The handshake, and the rest of the early data on the way. */
  for (i = 0; i < ROUNDS && (cd == 0 || sd == 0); i++) {
    /* The client is called until the server is done as well: its last flight
     * may still be in the pair, and it is written by the calls. */
    if (cd == 0) {
      int rc = SSL_do_handshake(c);
      if (rc == 1) {
        cd = 1;
      } else {
        waits("client handshake", c, rc);
      }
    } else {
      /* An event loop reads and writes: a write flushes the client's last
       * flight, and the read takes the server's flight that the server is
       * waiting to write. */
      SSL_write(c, "", 0);
      SSL_read(c, buf, sizeof(buf));
    }
    if (!early_done && client_early) {
      early_done = server_early(s, &got);
    }
    if (sd == 0 && (early_done || !client_early)) {
      int rc = SSL_do_handshake(s);
      if (rc == 1) {
        sd = 1;
      } else {
        waits("server handshake", s, rc);
      }
    }
  }
  printf("  server early data: %.*s\n", (int)early_seen_len, early_seen);
  printf("  handshakes %d %d, reused: client %d, server %d\n", cd, sd,
         SSL_session_reused(c), SSL_session_reused(s));
  printf("  client status %d, server status %d\n", SSL_get_early_data_status(c),
         SSL_get_early_data_status(s));
  /* Application data both ways, each side retried until it is done. */
  {
    int sent = 0, got_ping = 0, got_pong = 0, sent_pong = 0;
    for (i = 0; i < ROUNDS && !(got_ping && got_pong); i++) {
      int rc;
      if (!sent) {
        rc = SSL_write(c, "ping", 4);
        if (rc == 4) {
          sent = 1;
        }
      }
      if (!got_ping) {
        rc = SSL_read(s, buf, sizeof(buf));
        if (rc == 4 && memcmp(buf, "ping", 4) == 0) {
          got_ping = 1;
          printf("  server got: %.4s\n", buf);
        }
      }
      if (got_ping && !sent_pong) {
        rc = SSL_write(s, "pong", 4);
        if (rc == 4) {
          sent_pong = 1;
        }
      }
      if (!got_pong && sent) {
        rc = SSL_read(c, buf, sizeof(buf));
        if (rc == 4 && memcmp(buf, "pong", 4) == 0) {
          got_pong = 1;
          printf("  client got: %.4s\n", buf);
        }
      }
    }
    printf("  application data: %s\n",
           (got_ping && got_pong) ? "both ways" : "not complete");
  }
  if (!sd) {
    int rs = SSL_do_handshake(s);
    printf("  server handshake now %d, error %d\n", rs, SSL_get_error(s, rs));
    ERR_print_errors_fp(stdout);
  }
  printf(
      "  in init: client %d, server %d; init finished: client %d, server %d\n",
      SSL_in_init(c), SSL_in_init(s), SSL_is_init_finished(c),
      SSL_is_init_finished(s));
  SSL_free(c);
  SSL_free(s);
}

int main(void) {
  SSL_CTX *cc = make_ctx(0);
  SSL_CTX *sc = make_ctx(1);
  SSL_SESSION *sess = NULL;
  /* Unbuffered, so that the output is in the order of the calls, with the
   * library's too. */
  setvbuf(stdout, NULL, _IONBF, 0);

  /* A full handshake over small pieces, to get a session. */
  exchange("full handshake over small pieces", cc, sc, NULL);
  sess = saved;
  saved = NULL;

  /* A resumption over small pieces, with early data that the server reads. */
  exchange("resumption with early data, over small pieces", cc, sc, sess);
  SSL_SESSION_free(sess);

  /* The server forgets its sessions: the early data is refused, and the client
   * sends it again as application data. A new session of a client that has not
   * used it yet. */
  {
    SSL_CTX *cc2 = make_ctx(0);
    /* The session of this client only: a session that an earlier connection
     * left in `saved` is not the one that this handshake makes. */
    saved = NULL;
    exchange("full handshake for the refused case", cc2, sc, NULL);
    sess = saved;
    saved = NULL;
    SSL_CTX_flush_sessions(sc, (long)time(NULL) + 100000);
    exchange("refused early data, over small pieces", cc2, sc, sess);
    SSL_SESSION_free(sess);
    SSL_CTX_free(cc2);
  }

  SSL_CTX_free(cc);
  SSL_CTX_free(sc);
  return 0;
}
