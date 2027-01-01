/*
 * Where the inner name of Encrypted Client Hello can show on the wire. The
 * client writes its handshake messages in plain text until the ECH offer is
 * accepted, so every handshake write that the message callback sees is searched
 * for the inner name, and for the config ID of the outer ECH extension.
 *
 *   ech_leaks connect PORT CASE KEYFILE
 *
 * The server is `openssl s_server` with the ECH key (the runner starts it).
 * OpenSSL 3 has no ECH, and then the program prints one line and stops.
 */
#include <fcntl.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if OPENSSL_VERSION_NUMBER < 0x40000000L
int main(int argc, char **argv) {
  (void)argc;
  (void)argv;
  printf("skipped: ECH is in OpenSSL 4 only\n");
  return 0;
}
#else
#include <openssl/ech.h>

static const char INNER[] = "inner.example";
static const char *port;
static const char *keyfile;
static int inner_seen;
static int hellos;
static int outer_id;
static int early;
static int tickets;
static int alpn_seen;

static int contains(const unsigned char *h, size_t hl, const char *needle) {
  size_t n = strlen(needle);
  for (size_t i = 0; i + n <= hl; i++) {
    if (memcmp(h + i, needle, n) == 0)
      return 1;
  }
  return 0;
}

/* The config ID of the outer ECH extension of a ClientHello, -1 without one.
 * With `psk`, whether the hello has a pre_shared_key extension. */
static int config_id(const unsigned char *m, size_t len, int *psk) {
  size_t p = 4 + 2 + 32, end;
  int id = -1;
  if (p >= len)
    return -1;
  p += 1 + m[p];
  if (p + 2 > len)
    return -1;
  p += 2 + ((size_t)m[p] << 8 | m[p + 1]);
  if (p + 1 > len)
    return -1;
  p += 1 + m[p];
  if (p + 2 > len)
    return -1;
  end = p + 2 + ((size_t)m[p] << 8 | m[p + 1]);
  p += 2;
  if (end > len)
    return -1;
  while (p + 4 <= end) {
    unsigned type = (unsigned)m[p] << 8 | m[p + 1];
    size_t elen = (size_t)m[p + 2] << 8 | m[p + 3];
    p += 4;
    if (p + elen > end)
      return -1;
    if (type == 41)
      *psk = 1;
    if (type == 0xfe0d && elen >= 5 && m[p] == 0)
      id = m[p + 5];
    p += elen;
  }
  return id;
}

static void msg_cb(int write_p, int version, int content_type, const void *buf,
                   size_t len, SSL *ssl, void *arg) {
  const unsigned char *m = buf;
  (void)version;
  (void)ssl;
  (void)arg;
  if (!write_p || content_type != SSL3_RT_HANDSHAKE)
    return;
  if (contains(m, len, INNER))
    inner_seen = 1;
  if (contains(m, len, "secret-protocol"))
    alpn_seen = 1;
  if (len > 4 && m[0] == SSL3_MT_CLIENT_HELLO) {
    int psk = 0;
    hellos++;
    outer_id = config_id(m, len, &psk);
    if (hellos > 1 && psk)
      tickets = 1;
  }
}

/* What really goes to the peer. */
static long bio_cb(BIO *bio, int oper, const char *argp, size_t len, int argi,
                   long argl, int ret, size_t *processed) {
  (void)bio;
  (void)argi;
  (void)argl;
  (void)processed;
  if (oper == BIO_CB_WRITE && contains((const unsigned char *)argp, len, INNER))
    inner_seen = 1;
  return ret;
}

static void reset(void) {
  inner_seen = 0;
  tickets = 0;
  alpn_seen = 0;
  hellos = 0;
  outer_id = -1;
}

static SSL_CTX *make_ctx(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX_set_msg_callback(ctx, msg_cb);
  SSL_CTX_load_verify_locations(ctx, "test-ca/rsa/ca.cert", NULL);
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  return ctx;
}

static SSL *make_ssl(SSL_CTX *ctx, const char *sni, OSSL_ECHSTORE *es) {
  SSL *ssl = SSL_new(ctx);
  if (es != NULL)
    SSL_set1_echstore(ssl, es);
  if (sni != NULL)
    SSL_set_tlsext_host_name(ssl, sni);
  return ssl;
}

static int dial(SSL *ssl) {
  char target[64];
  BIO *conn;
  snprintf(target, sizeof(target), "127.0.0.1:%s", port);
  reset();
  conn = BIO_new_connect(target);
  BIO_do_connect(conn);
  BIO_set_callback_ex(conn, bio_cb);
  SSL_set_bio(ssl, conn, conn);
  if (early) {
    size_t written = 0;
    int rc = SSL_write_early_data(ssl, "early", 5, &written);
    printf("early write %d reason %s\n", rc,
           rc == 1 ? "none" : ERR_reason_error_string(ERR_peek_error()));
    ERR_clear_error();
  }
  return SSL_connect(ssl);
}

/* The new session tickets arrive after the handshake: read them without
 * blocking. */
static SSL_SESSION *ticket_of(SSL *ssl) {
  int fd = -1;
  char buf[16];
  BIO *rbio = SSL_get_rbio(ssl);
  usleep(300000);
  if (rbio != NULL && BIO_get_fd(rbio, &fd) > 0) {
    int flags = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
  SSL_read(ssl, buf, sizeof(buf));
  ERR_clear_error();
  return SSL_get1_session(ssl);
}

static int configured_id(OSSL_ECHSTORE *es) {
  time_t loaded;
  char *name = NULL, *text = NULL;
  int priv = 0, retry = 0, id = -1;
  if (OSSL_ECHSTORE_get1_info(es, 0, &loaded, &name, &text, &priv, &retry) ==
      1) {
    unsigned v;
    if (sscanf(text, "[%*x,%x", &v) == 1)
      id = (int)v;
  }
  OPENSSL_free(name);
  OPENSSL_free(text);
  return id;
}

static void report(const char *name, SSL *ssl, int rv, int configured) {
  char *in = NULL, *out = NULL;
  int status = SSL_ech_get1_status(ssl, &in, &out);
  const char *sn = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
  printf("%s: connect %s status %d reused %d servername %s inner in clear %s "
         "outer id configured %s\n",
         name, rv == 1 ? "ok" : "failed", status, SSL_session_reused(ssl),
         sn ? sn : "(null)", inner_seen ? "yes" : "no",
         outer_id < 0                  ? "none"
         : strcmp(name, "grease") == 0 ? "random"
         : outer_id == configured      ? "yes"
                                       : "no");
  OPENSSL_free(in);
  OPENSSL_free(out);
  ERR_clear_error();
}

static OSSL_ECHSTORE *from_file(void) {
  OSSL_ECHSTORE *es = OSSL_ECHSTORE_new(NULL, NULL);
  BIO *in = BIO_new_file(keyfile, "r");
  if (in == NULL || !OSSL_ECHSTORE_read_pem(es, in, 1))
    printf("read key file failed\n");
  BIO_free(in);
  ERR_clear_error();
  return es;
}

static OSSL_ECHSTORE *random_config(void) {
  OSSL_ECHSTORE *es = OSSL_ECHSTORE_new(NULL, NULL);
  OSSL_HPKE_SUITE suite = {0x0020, 0x0001, 0x0001};
  OSSL_ECHSTORE_new_config(es, OSSL_ECH_CURRENT_VERSION, 0, "localhost", suite);
  return es;
}

static int run(const char *name) {
  SSL_CTX *ctx = make_ctx();
  OSSL_ECHSTORE *es = from_file();
  int id = configured_id(es);
  SSL *ssl, *ssl2;
  int rv;

  if (strcmp(name, "accepted") == 0 || strcmp(name, "hrr") == 0) {
    ssl = make_ssl(ctx, INNER, es);
    if (strcmp(name, "hrr") == 0)
      SSL_set1_groups_list(ssl, "X25519:P-256");
    rv = dial(ssl);
    report(name, ssl, rv, id);
  } else if (strcmp(name, "hrr_rejected") == 0) {
    /* The second hello is for the public server: no ticket of the hidden one,
     * and the outer ALPN list. */
    OSSL_ECHSTORE *bad = random_config();
    SSL *first;
    SSL_SESSION *sess;
    SSL_CTX_set_alpn_protos(ctx, (const unsigned char *)"\x0fsecret-protocol",
                            16);
    first = make_ssl(ctx, INNER, es);
    SSL_ech_set1_outer_alpn_protos(first, (const unsigned char *)"\x04open", 5);
    dial(first);
    sess = ticket_of(first);
    printf("session %d\n", sess != NULL && SSL_SESSION_is_resumable(sess));
    ssl = make_ssl(ctx, INNER, bad);
    SSL_ech_set1_outer_alpn_protos(ssl, (const unsigned char *)"\x04open", 5);
    SSL_set1_groups_list(ssl, "X25519:P-256");
    SSL_set_session(ssl, sess);
    rv = dial(ssl);
    report(name, ssl, rv, configured_id(bad));
    printf("hellos %d, ticket in the second %d, hidden protocol %d\n", hellos,
           tickets, alpn_seen);
    SSL_SESSION_free(sess);
    SSL_free(first);
    SSL_free(ssl);
    OSSL_ECHSTORE_free(bad);
  } else if (strcmp(name, "rejected") == 0) {
    OSSL_ECHSTORE *bad = random_config();
    unsigned char *ec = NULL;
    size_t eclen = 0;
    ssl = make_ssl(ctx, INNER, bad);
    rv = dial(ssl);
    report("rejected", ssl, rv, configured_id(bad));
    {
      int got = SSL_ech_get1_retry_config(ssl, &ec, &eclen);
      printf("retry configs: %d %s\n", got, eclen > 0 ? "present" : "absent");
    }
    if (eclen > 0) {
      ssl2 = make_ssl(ctx, INNER, NULL);
      SSL_set1_ech_config_list(ssl2, ec, eclen);
      rv = dial(ssl2);
      report("rejected then retried", ssl2, rv, id);
      SSL_free(ssl2);
    }
    OPENSSL_free(ec);
    OSSL_ECHSTORE_free(bad);
    SSL_free(ssl);
  } else if (strcmp(name, "grease") == 0) {
    SSL_CTX_set_options(ctx, SSL_OP_ECH_GREASE);
    ssl = make_ssl(ctx, INNER, NULL);
    rv = dial(ssl);
    report(name, ssl, rv, id);
    SSL_free(ssl);
  } else if (strcmp(name, "ignore_cid") == 0) {
    ssl = make_ssl(ctx, INNER, es);
    SSL_set_options(ssl, SSL_OP_ECH_IGNORE_CID);
    rv = dial(ssl);
    report(name, ssl, rv, id);
    SSL_free(ssl);
  } else if (strcmp(name, "resume_ech") == 0 ||
             strcmp(name, "early_ech") == 0 ||
             strcmp(name, "early_rejected") == 0 ||
             strcmp(name, "resume_ech_to_plain") == 0 ||
             strcmp(name, "resume_plain_to_ech") == 0) {
    int first_ech = strcmp(name, "resume_plain_to_ech") != 0;
    SSL *first = make_ssl(ctx, INNER, first_ech ? es : NULL);
    SSL_SESSION *sess;
    rv = dial(first);
    report("first", first, rv, id);
    sess = ticket_of(first);
    early = strncmp(name, "early_", 6) == 0;
    if (strcmp(name, "early_rejected") == 0) {
      OSSL_ECHSTORE_free(es);
      es = random_config();
      id = configured_id(es);
    }
    ssl2 = make_ssl(ctx, INNER,
                    strcmp(name, "resume_ech_to_plain") == 0 ? NULL : es);
    if (sess != NULL)
      SSL_set_session(ssl2, sess);
    rv = dial(ssl2);
    report("resumed", ssl2, rv, id);
    if (early)
      printf("early status %d\n", SSL_get_early_data_status(ssl2));
    if (sess != NULL)
      SSL_SESSION_free(sess);
    SSL_free(ssl2);
    SSL_free(first);
  } else if (strcmp(name, "clear_reuse") == 0) {
    /* With OpenSSL 4.0.4, the second connection fails. */
    ssl = make_ssl(ctx, INNER, es);
    rv = dial(ssl);
    report("first", ssl, rv, id);
    SSL_clear(ssl);
    SSL_set_tlsext_host_name(ssl, INNER);
    rv = dial(ssl);
    report("after SSL_clear", ssl, rv, id);
    SSL_free(ssl);
  } else if (strcmp(name, "dup") == 0) {
    ssl = make_ssl(ctx, INNER, es);
    ssl2 = SSL_dup(ssl);
    rv = dial(ssl2 != NULL ? ssl2 : ssl);
    report("dup", ssl2 != NULL ? ssl2 : ssl, rv, id);
    if (ssl2 != NULL)
      SSL_free(ssl2);
    SSL_free(ssl);
  } else if (strcmp(name, "tls12_enabled") == 0) {
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    ssl = make_ssl(ctx, INNER, es);
    rv = dial(ssl);
    report(name, ssl, rv, id);
    SSL_free(ssl);
  } else if (strcmp(name, "tls12_server") == 0) {
    ssl = make_ssl(ctx, INNER, es);
    rv = dial(ssl);
    report(name, ssl, rv, id);
    SSL_free(ssl);
  } else if (strcmp(name, "plain") == 0) {
    ssl = make_ssl(ctx, INNER, NULL);
    rv = dial(ssl);
    report(name, ssl, rv, id);
    SSL_free(ssl);
  } else {
    fprintf(stderr, "unknown case %s\n", name);
    return 2;
  }
  OSSL_ECHSTORE_free(es);
  SSL_CTX_free(ctx);
  return 0;
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  if (argc != 5 || strcmp(argv[1], "connect") != 0) {
    fprintf(stderr, "usage: ech_leaks connect PORT CASE KEYFILE\n");
    return 2;
  }
  port = argv[2];
  keyfile = argv[4];
  return run(argv[3]);
}
#endif
