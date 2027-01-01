/**
 * Early data cases: the checks of the client before it sends (SNI and ALPN),
 * the age of a ticket, what can be read while early data is waiting, rejected
 * data against recv_max_early_data, and the reuse of a session that has no
 * early data. The output must be the same with OpenSSL's libssl and with ours.
 */

/* The time functions are deprecated from OpenSSL 3.4, where the _ex forms are
 * not in 3.0. */
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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

/* Acknowledges the server name, so that the client's session records it, as an
 * application that uses SNI does. */
static int servername_ok(SSL *ssl, int *alert, void *arg) {
  (void)ssl;
  (void)alert;
  (void)arg;
  return SSL_TLSEXT_ERR_OK;
}

/* The protocols that a server selects, in its order, when it has a callback.
 * Without one, OpenSSL selects none; the callback is what a server does with
 * ALPN. */
static const unsigned char server_protocols[] = {1, 'a', 1, 'b'};

static int select_alpn(SSL *ssl, const unsigned char **out,
                       unsigned char *outlen, const unsigned char *in,
                       unsigned int inlen, void *arg) {
  (void)ssl;
  (void)arg;
  if (SSL_select_next_proto((unsigned char **)out, outlen, server_protocols,
                            sizeof(server_protocols), in,
                            inlen) == OPENSSL_NPN_NEGOTIATED) {
    return SSL_TLSEXT_ERR_OK;
  }
  return SSL_TLSEXT_ERR_NOACK;
}

static SSL_CTX *make_ctx(int server, unsigned int max, long options) {
  SSL_CTX *ctx =
      SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
  check(ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) == 1, "version");
  SSL_CTX_set_options(ctx, options);
  if (server) {
    SSL_CTX_set_tlsext_servername_callback(ctx, servername_ok);
    check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert") ==
              1,
          "certificate");
    check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                      SSL_FILETYPE_PEM) == 1,
          "key");
    check(SSL_CTX_set_max_early_data(ctx, max) == 1, "max early data");
    SSL_CTX_set_alpn_select_cb(ctx, select_alpn, NULL);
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

/* A full handshake with the server name and the ALPN protocols that the client
 * gives. */
static SSL_SESSION *full(SSL_CTX *cc, SSL_CTX *sc, const char *sni) {
  SSL *c, *s;
  int cd = 0, sd = 0, i;
  unsigned char buf[16];
  SSL_SESSION *out;
  saved = NULL;
  connect_pair(cc, sc, &c, &s);
  if (sni != NULL) {
    check(SSL_set_tlsext_host_name(c, sni) == 1, "server name");
  }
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

/* A resumption with `sess`: the client gives the server name, the ALPN
 * protocols and the early data that are not NULL. The handshakes run to their
 * end, or to a failure. */
/* Whether the server reads early data before its handshake. Some cases do not.
 */
static int server_reads = 1;

static void resume(const char *title, SSL_CTX *cc, SSL_CTX *sc,
                   SSL_SESSION *sess, const char *sni,
                   const unsigned char *alpn, size_t alpn_len,
                   const char *early, long shift) {
  SSL *c, *s;
  int cd = 0, sd = 0, i, rc, early_done = 0;
  size_t written = 0;
  SSL_SESSION *use = copy_session(sess);
  printf("%s\n", title);
  if (shift != 0) {
    /* Returns the new time, not a status. */
    SSL_SESSION_set_time(use, SSL_SESSION_get_time(use) + shift);
  }
  connect_pair(cc, sc, &c, &s);
  check(SSL_set_session(c, use) == 1, "set session");
  SSL_SESSION_free(use);
  if (sni != NULL) {
    check(SSL_set_tlsext_host_name(c, sni) == 1, "server name");
  }
  if (alpn != NULL) {
    /* SSL_set_alpn_protos returns 0 on success. */
    SSL_set_alpn_protos(c, alpn, (unsigned int)alpn_len);
  }
  if (early != NULL) {
    ERR_clear_error();
    rc = SSL_write_early_data(c, early, strlen(early), &written);
    printf("  client early write: %d, %d bytes, reason %d\n", rc, (int)written,
           ERR_GET_REASON(ERR_peek_error()));
    if (rc != 1) {
      SSL_free(c);
      SSL_free(s);
      return;
    }
  }
  for (i = 0; i < 30 && (cd == 0 || sd == 0); i++) {
    if (cd == 0 && SSL_do_handshake(c) == 1) {
      cd = 1;
    }
    if (sd == 0 && server_reads && early != NULL && !early_done) {
      int k;
      for (k = 0; k < 4 && !early_done; k++) {
        unsigned char b[64];
        size_t g = 0;
        int r = SSL_read_early_data(s, b, sizeof(b), &g);
        if (r == SSL_READ_EARLY_DATA_SUCCESS) {
          printf("  server early data: %.*s\n", (int)g, b);
        } else {
          early_done = r == SSL_READ_EARLY_DATA_FINISH;
          break;
        }
      }
    }
    if (sd == 0 && (early_done || early == NULL || !server_reads) &&
        SSL_do_handshake(s) == 1) {
      sd = 1;
    }
  }
  printf("  handshakes %d %d, reused: client %d, server %d\n", cd, sd,
         SSL_session_reused(c), SSL_session_reused(s));
  printf("  client status %s, server status %s\n",
         status_name(SSL_get_early_data_status(c)),
         status_name(SSL_get_early_data_status(s)));
  SSL_free(c);
  SSL_free(s);
}

/* Early data that waits unread, while the calls that read application data are
 * made. None of it may come out of them; afterwards SSL_read_early_data gives
 * it. */
static void waiting_early_data(SSL_CTX *cc, SSL_CTX *sc, SSL_SESSION *sess) {
  SSL *c, *s;
  SSL_SESSION *use = copy_session(sess);
  unsigned char buf[64];
  size_t got = 0, written = 0;
  int rc;
  printf("early data waiting unread\n");
  connect_pair(cc, sc, &c, &s);
  check(SSL_set_session(c, use) == 1, "set session");
  SSL_SESSION_free(use);
  check(SSL_write_early_data(c, "waiting", 7, &written) == 1, "early write");
  ERR_clear_error();
  rc = SSL_peek(s, buf, sizeof(buf));
  printf("  peek: %d, error %d\n", rc, SSL_get_error(s, rc));
  ERR_clear_error();
  rc = SSL_read(s, buf, sizeof(buf));
  printf("  read: %d, error %d\n", rc, SSL_get_error(s, rc));
  printf("  pending %d, has pending %d\n", SSL_pending(s), SSL_has_pending(s));
  ERR_clear_error();
  rc = SSL_read_early_data(s, buf, sizeof(buf), &got);
  printf("  read early: %d, %d bytes: %.*s\n", rc, (int)got, (int)got, buf);
  SSL_free(c);
  SSL_free(s);
}

/* The remove callback's count, for the case of the removal on a resumption
 * without early data. */
static int removes;

static void count_removes(SSL_CTX *ctx, SSL_SESSION *sess) {
  (void)ctx;
  (void)sess;
  removes++;
}

/* A resumption without early data, which the server checks for replay when it
 * may take early data. The removal callback's count is printed. */
static void plain_resumption(const char *title, SSL_CTX *cc, SSL_CTX *sc,
                             SSL_SESSION *sess) {
  SSL *c, *s;
  int cd = 0, sd = 0, i;
  SSL_SESSION *use = copy_session(sess);
  int before = removes;
  printf("%s\n", title);
  connect_pair(cc, sc, &c, &s);
  check(SSL_set_session(c, use) == 1, "set session");
  SSL_SESSION_free(use);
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
  printf("  removals: %d\n", removes - before);
  SSL_free(c);
  SSL_free(s);
}

/* A ticket that was used once: the second use sends early data, which the
 * server refuses. The server gets the data once, when the client sends it again
 * as application data. */
static void used_ticket(SSL_CTX *cc, SSL_CTX *sc, SSL_SESSION *sess) {
  SSL *c, *s;
  int cd = 0, sd = 0, i;
  size_t written = 0;
  SSL_SESSION *use = copy_session(sess);
  unsigned char buf[64];
  size_t got = 0;
  int status, rc, finished = 0;
  printf("the server does not know the ticket, the early data is sent again\n");
  connect_pair(cc, sc, &c, &s);
  check(SSL_set_session(c, use) == 1, "set session");
  SSL_SESSION_free(use);
  rc = SSL_write_early_data(c, "early once", 10, &written);
  printf("  client early write: %d, %d bytes\n", rc, (int)written);
  for (i = 0; i < 60 && (cd == 0 || sd == 0); i++) {
    if (cd == 0 && SSL_do_handshake(c) == 1) {
      cd = 1;
    }
    if (sd == 0 && !finished) {
      rc = SSL_read_early_data(s, buf, sizeof(buf), &got);
      if (rc == SSL_READ_EARLY_DATA_SUCCESS) {
        printf("  server early data: %.*s\n", (int)got, buf);
      } else if (rc == SSL_READ_EARLY_DATA_FINISH) {
        printf("  server early data finished, %d bytes\n", (int)got);
        finished = 1;
      }
    }
    if (sd == 0 && finished && SSL_do_handshake(s) == 1) {
      sd = 1;
    }
  }
  printf("  handshakes %d %d, reused: client %d, server %d\n", cd, sd,
         SSL_session_reused(c), SSL_session_reused(s));
  status = SSL_get_early_data_status(c);
  printf("  client status %s\n", status_name(status));
  /* The data again, as application data: the server gets it once. */
  rc = SSL_write(c, "early once", 10);
  printf("  client application write: %d\n", rc);
  for (i = 0; i < 4; i++) {
    ERR_clear_error();
    rc = SSL_read(s, buf, sizeof(buf));
    if (rc > 0) {
      printf("  server application data: %.*s\n", rc, buf);
      break;
    }
  }
  ERR_clear_error();
  rc = SSL_read(s, buf, sizeof(buf));
  printf("  server reads again: %d\n", rc);
  SSL_free(c);
  SSL_free(s);
}

/* A resumption whose ClientHello gets a HelloRetryRequest: the early data is
 * refused. */
static void hello_retry(const char *title, SSL_CTX *cc, SSL_CTX *sc,
                        SSL_SESSION *sess) {
  SSL *c, *s;
  int cd = 0, sd = 0, i, rc;
  size_t written = 0;
  SSL_SESSION *use = copy_session(sess);
  unsigned char buf[64];
  size_t got = 0;
  int finished = 0;
  printf("%s\n", title);
  connect_pair(cc, sc, &c, &s);
  /* The client's first key share is X25519, which the server does not take: it
   * asks for P-256. */
  check(SSL_set1_groups_list(c, "X25519:P-256") == 1, "client groups");
  check(SSL_set_session(c, use) == 1, "set session");
  SSL_SESSION_free(use);
  rc = SSL_write_early_data(c, "hrr early", 9, &written);
  printf("  client early write: %d, %d bytes\n", rc, (int)written);
  for (i = 0; i < 60 && (cd == 0 || sd == 0); i++) {
    if (cd == 0 && SSL_do_handshake(c) == 1) {
      cd = 1;
    }
    if (sd == 0 && !finished) {
      rc = SSL_read_early_data(s, buf, sizeof(buf), &got);
      if (rc == SSL_READ_EARLY_DATA_SUCCESS) {
        printf("  server early data: %.*s\n", (int)got, buf);
      } else if (rc == SSL_READ_EARLY_DATA_FINISH) {
        finished = 1;
      }
    }
    if (sd == 0 && finished && SSL_do_handshake(s) == 1) {
      sd = 1;
    }
  }
  printf("  handshakes %d %d, reused: client %d, server %d\n", cd, sd,
         SSL_session_reused(c), SSL_session_reused(s));
  printf("  client status %s, server status %s\n",
         status_name(SSL_get_early_data_status(c)),
         status_name(SSL_get_early_data_status(s)));
  SSL_free(c);
  SSL_free(s);
}

/* The server's early write after it has read its early data: 0.5-RTT. The
 * client reads it. */
/* The message callback of a client that sends early data. */
static void print_message(int write_p, int version, int type, const void *buf,
                          size_t len, SSL *ssl, void *arg) {
  (void)ssl;
  (void)arg;
  printf("  %s %04x type %d, first byte %d%s\n", write_p ? "out" : "in",
         version, type, len > 0 ? ((const unsigned char *)buf)[0] : -1,
         type == SSL3_RT_HEADER ? "" : ", message");
}

static void messages(SSL_CTX *cc, SSL_CTX *sc, SSL_SESSION *sess) {
  SSL *c, *s;
  size_t written = 0;
  SSL_SESSION *use = copy_session(sess);
  printf("messages of a client with early data\n");
  connect_pair(cc, sc, &c, &s);
  check(SSL_set_session(c, use) == 1, "set session");
  SSL_SESSION_free(use);
  SSL_set_msg_callback(c, print_message);
  printf("  write: %d\n", SSL_write_early_data(c, "early", 5, &written));
  SSL_free(c);
  SSL_free(s);
}

/* The peer is not a TLS server. After the failure, no more early data goes out.
 */
static void after_failure(SSL_CTX *cc, SSL_CTX *sc, SSL_SESSION *sess) {
  SSL *c = SSL_new(cc);
  BIO *r = BIO_new(BIO_s_mem()), *w = BIO_new(BIO_s_mem());
  SSL_SESSION *use = copy_session(sess);
  size_t written = 0;
  (void)sc;
  printf("early data after a failure\n");
  SSL_set_bio(c, r, w);
  SSL_set_connect_state(c);
  check(SSL_set_session(c, use) == 1, "set session");
  SSL_SESSION_free(use);
  printf("  write: %d\n", SSL_write_early_data(c, "early", 5, &written));
  BIO_puts(r, "HTTP/1.1 400 Bad Request\r\n\r\n");
  {
    int hs = SSL_do_handshake(c);
    printf("  handshake: %d, error %d, reason %d\n", hs, SSL_get_error(c, hs),
           ERR_GET_REASON(ERR_peek_error()));
  }
  ERR_clear_error();
  (void)BIO_reset(w);
  int rc = SSL_write_early_data(c, "secret", 6, &written);
  printf("  write again: %d, %d bytes went out\n", rc, (int)BIO_pending(w));
  ERR_clear_error();
  SSL_free(c);
}

static void half_rtt(SSL_CTX *cc, SSL_CTX *sc, SSL_SESSION *sess) {
  SSL *c, *s;
  int cd = 0, sd = 0, i, rc, wrote = 0;
  size_t written = 0, got = 0;
  SSL_SESSION *use = copy_session(sess);
  unsigned char buf[64];
  int finished = 0;
  printf("server writes after reading its early data\n");
  connect_pair(cc, sc, &c, &s);
  check(SSL_set_session(c, use) == 1, "set session");
  SSL_SESSION_free(use);
  rc = SSL_write_early_data(c, "to server", 9, &written);
  printf("  client early write: %d\n", rc);
  for (i = 0; i < 60 && (cd == 0 || sd == 0); i++) {
    if (cd == 0 && SSL_do_handshake(c) == 1) {
      cd = 1;
    }
    if (sd == 0 && !finished) {
      rc = SSL_read_early_data(s, buf, sizeof(buf), &got);
      if (rc == SSL_READ_EARLY_DATA_FINISH) {
        finished = 1;
      }
    }
    if (sd == 0 && finished) {
      if (SSL_do_handshake(s) == 1) {
        sd = 1;
      }
      if (!wrote) {
        rc = SSL_write_early_data(s, "to client", 9, &got);
        printf("  server early write: %d, %d bytes\n", rc, (int)got);
        wrote = 1;
      }
    }
  }
  for (i = 0; i < 8; i++) {
    ERR_clear_error();
    rc = SSL_read(c, buf, sizeof(buf));
    if (rc > 0) {
      printf("  client reads: %.*s\n", rc, buf);
      break;
    }
  }
  printf("  handshakes %d %d, reused: client %d, server %d\n", cd, sd,
         SSL_session_reused(c), SSL_session_reused(s));
  (void)written;
  SSL_free(c);
  SSL_free(s);
}

int main(void) {
  /* Unbuffered, so that the output is in the order of the calls, with the
   * library's too. */
  setvbuf(stdout, NULL, _IONBF, 0);
  SSL_CTX *cc = make_ctx(0, 0, 0);
  SSL_CTX *sc = make_ctx(1, 16384, 0);
  SSL_CTX *sc_alpn = make_ctx(1, 16384, 0);
  SSL_CTX *sc_small = make_ctx(1, 16384, 0);
  SSL_CTX *sc_plain = make_ctx(1, 16384, SSL_OP_NO_TICKET);
  SSL_CTX *cc_alpn = make_ctx(0, 0, 0);
  SSL_SESSION *sess;
  static const unsigned char alpn_a[] = {1, 'a'};
  static const unsigned char alpn_b[] = {1, 'b'};

  check(SSL_CTX_set_alpn_protos(cc_alpn, alpn_a, sizeof(alpn_a)) == 0,
        "client alpn");

  /* ALPN on both sides, with the early data accepted. */
  sess = full(cc_alpn, sc_alpn, NULL);
  resume("ALPN the same, accepted", cc_alpn, sc_alpn, sess, NULL, alpn_a,
         sizeof(alpn_a), "early", 0);
  SSL_SESSION_free(sess);

  /* The server name of the session must be the one of the connection. */
  sess = full(cc, sc, "one.example");
  resume("server name changed", cc, sc, sess, "two.example", NULL, 0, "early",
         0);
  SSL_SESSION_free(sess);
  sess = full(cc, sc, "one.example");
  resume("server name the same", cc, sc, sess, "one.example", NULL, 0, "early",
         0);
  SSL_SESSION_free(sess);

  /* The ALPN protocol of the session must be offered by the connection. The
   * session has "a". */
  sess = full(cc_alpn, sc_alpn, NULL);
  resume("ALPN of the session not offered", cc_alpn, sc_alpn, sess, NULL,
         alpn_b, sizeof(alpn_b), "early", 0);
  SSL_SESSION_free(sess);

  /* The age of the ticket. The server accepts an age from a second before to
   * ten seconds before its own. */
  sess = full(cc, sc, NULL);
  resume("ticket age inside the window", cc, sc, sess, NULL, NULL, 0, "early",
         0);
  SSL_SESSION_free(sess);
  sess = full(cc, sc, NULL);
  resume("ticket age too old", cc, sc, sess, NULL, NULL, 0, "early", -5);
  SSL_SESSION_free(sess);

  /* Rejected early data against recv_max_early_data: the server skips it, up to
   * the limit. */
  check(SSL_CTX_set_recv_max_early_data(sc_small, 4) == 1, "recv max");
  server_reads = 0;
  sess = full(cc, sc_small, NULL);
  resume("rejected early data below recv_max", cc, sc_small, sess, NULL, NULL,
         0, "abc", 0);
  SSL_SESSION_free(sess);
  sess = full(cc, sc_small, NULL);
  resume("rejected early data above recv_max", cc, sc_small, sess, NULL, NULL,
         0, "0123456789", 0);
  SSL_SESSION_free(sess);
  server_reads = 1;

  /* A session of a server with NO_TICKET, which resumes each time it is used.
   */
  sess = full(cc, sc_plain, NULL);
  resume("no tickets, first resumption", cc, sc_plain, sess, NULL, NULL, 0,
         NULL, 0);
  resume("no tickets, second resumption", cc, sc_plain, sess, NULL, NULL, 0,
         NULL, 0);
  SSL_SESSION_free(sess);

  sess = full(cc, sc, NULL);
  waiting_early_data(cc, sc, sess);
  SSL_SESSION_free(sess);

  /* A session the client has not used, which the server no longer has: the
   * server refuses the early data, as it would for a ticket that was used
   * already. Both sides send again. The server's cache is flushed
   * (SSL_CTX_flush_sessions), so its lookup finds nothing. The client offers a
   * ticket only once, so its session must be new. */
  sess = full(cc, sc, NULL);
  /* Flushing the server's cache: every session expires before this time. */
  SSL_CTX_flush_sessions(sc, (long)time(NULL) + 100000);
  used_ticket(cc, sc, sess);
  SSL_SESSION_free(sess);

  sess = full(cc, sc, NULL);
  half_rtt(cc, sc, sess);
  SSL_SESSION_free(sess);

  sess = full(cc, sc, NULL);
  messages(cc, sc, sess);
  SSL_SESSION_free(sess);

  sess = full(cc, sc, NULL);
  after_failure(cc, sc, sess);
  SSL_SESSION_free(sess);

  /* A server that takes P-256 only, so that a client that offers X25519 gets a
   * retry. The replay check is on, so the second ClientHello finds no session
   * that the first one took. */
  {
    SSL_CTX *sp = make_ctx(1, 16384, 0);
    check(SSL_CTX_set1_groups_list(sp, "P-256") == 1, "server groups");
    sess = full(cc, sp, NULL);
    hello_retry("resumption with a HelloRetryRequest, replay check on", cc, sp,
                sess);
    SSL_SESSION_free(sess);
    SSL_CTX_free(sp);
  }
  /* Without the replay check, the session stays, and the second ClientHello
   * resumes. */
  {
    SSL_CTX *sp = make_ctx(1, 0, 0);
    check(SSL_CTX_set1_groups_list(sp, "P-256") == 1, "server groups");
    sess = full(cc, sp, NULL);
    hello_retry("resumption with a HelloRetryRequest, no early data allowed",
                cc, sp, sess);
    SSL_SESSION_free(sess);
    SSL_CTX_free(sp);
  }
  {
    SSL_CTX *sp = make_ctx(1, 16384, SSL_OP_NO_ANTI_REPLAY);
    check(SSL_CTX_set1_groups_list(sp, "P-256") == 1, "server groups");
    sess = full(cc, sp, NULL);
    hello_retry("resumption with a HelloRetryRequest, no anti-replay", cc, sp,
                sess);
    SSL_SESSION_free(sess);
    SSL_CTX_free(sp);
  }

  /* A server that checks for replay removes the session when it is used, even
   * with no early data. */
  {
    SSL_CTX *sr = make_ctx(1, 16384, 0);
    SSL_CTX_sess_set_remove_cb(sr, count_removes);
    sess = full(cc, sr, NULL);
    plain_resumption("replay check on, resumption without early data", cc, sr,
                     sess);
    plain_resumption("the same session again", cc, sr, sess);
    SSL_SESSION_free(sess);
    SSL_CTX_free(sr);
  }

  SSL_CTX_free(cc);
  SSL_CTX_free(sc);
  SSL_CTX_free(sc_alpn);
  SSL_CTX_free(sc_small);
  SSL_CTX_free(sc_plain);
  SSL_CTX_free(cc_alpn);
  return 0;
}
