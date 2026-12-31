/**
 * The maximum fragment length extension (RFC 6066), with resumption. The output
 * must be the same with OpenSSL's libssl and with ours, for OpenSSL 3.0, 3.5
 * and 4.0.
 *
 * Each scenario keeps one server context and one client context over the two
 * connections, so a session can really be resumed. The first connection's code
 * and the second connection's code are the ones in the name. Only the records
 * that carry application data are described, and the alerts are printed as the
 * info callback sees them.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

static void alert_callback(const SSL *ssl, int where, int value) {
  (void)ssl;
  /* The warning that closes a connection is the same for both libraries, and
   * not shown. */
  if ((where & SSL_CB_ALERT) && value != 256) {
    printf("  alert %s %d\n", (where & SSL_CB_WRITE) ? "sent" : "received",
           value);
  }
}

static SSL_CTX *client_context(int version) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  check(ctx != NULL, "client context");
  check(SSL_CTX_set_min_proto_version(ctx, version), "client min");
  check(SSL_CTX_set_max_proto_version(ctx, version), "client max");
  SSL_CTX_set_info_callback(ctx, alert_callback);
  return ctx;
}

static SSL_CTX *server_context(int version, int no_ticket) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(ctx != NULL, "server context");
  check(SSL_CTX_set_min_proto_version(ctx, version), "server min");
  check(SSL_CTX_set_max_proto_version(ctx, version), "server max");
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert"),
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM),
        "key");
  check(SSL_CTX_set_session_id_context(ctx, (const unsigned char *)"max", 3),
        "session id context");
  if (no_ticket) {
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
  }
  SSL_CTX_set_info_callback(ctx, alert_callback);
  return ctx;
}

struct pair {
  SSL *client;
  SSL *server;
  BIO *client_in;
  BIO *client_out;
  BIO *server_in;
  BIO *server_out;
};

/** A connection whose client asks for `mode`, or nothing when it is -1. */
static void pair_new(struct pair *p, SSL_CTX *cctx, SSL_CTX *sctx, int mode,
                     SSL_SESSION *session) {
  p->client = SSL_new(cctx);
  p->server = SSL_new(sctx);
  check(p->client != NULL && p->server != NULL, "SSL_new");
  check(SSL_set_tlsext_max_fragment_length(p->client, mode < 0 ? 0 : mode),
        "set mode");
  p->client_in = BIO_new(BIO_s_mem());
  p->client_out = BIO_new(BIO_s_mem());
  p->server_in = BIO_new(BIO_s_mem());
  p->server_out = BIO_new(BIO_s_mem());
  check(p->client_in && p->client_out && p->server_in && p->server_out, "bio");
  SSL_set_bio(p->client, p->client_in, p->client_out);
  SSL_set_connect_state(p->client);
  SSL_set_bio(p->server, p->server_in, p->server_out);
  SSL_set_accept_state(p->server);
  if (session != NULL) {
    check(SSL_set_session(p->client, session), "SSL_set_session");
  }
}

/** Shut down both sides first, as `close_pair` does, so that the sessions stay.
 */
static void pair_free(struct pair *p) {
  SSL_shutdown(p->client);
  SSL_shutdown(p->server);
  SSL_shutdown(p->client);
  SSL_free(p->client);
  SSL_free(p->server);
  ERR_clear_error();
}

static void pump(BIO *from, BIO *to) {
  char buf[4096];
  int n;
  while ((n = BIO_read(from, buf, sizeof(buf))) > 0) {
    check(BIO_write(to, buf, n) == n, "pump");
  }
  ERR_clear_error();
}

static int handshake(struct pair *p) {
  for (int i = 0; i < 10; i++) {
    SSL_do_handshake(p->client);
    pump(p->client_out, p->server_in);
    SSL_do_handshake(p->server);
    pump(p->server_out, p->client_in);
    if (SSL_is_init_finished(p->client) && SSL_is_init_finished(p->server)) {
      return 1;
    }
  }
  return 0;
}

/** Application data both ways, which lets the server send its tickets. */
static void exchange(struct pair *p) {
  char b = 0;
  check(SSL_write(p->server, "x", 1) == 1, "server write");
  pump(p->server_out, p->client_in);
  check(SSL_read(p->client, &b, 1) == 1, "client read");
  check(SSL_write(p->client, "y", 1) == 1, "client write");
  pump(p->client_out, p->server_in);
  check(SSL_read(p->server, &b, 1) == 1, "server read");
}

/** Describe the application data records in `wire`. */
static void describe_records(const unsigned char *wire, int n, char *out,
                             size_t size) {
  int at = 0;
  int records = 0;
  int first = -1, last = -1, largest = -1;
  while (at + 5 <= n) {
    int length = (wire[at + 3] << 8) | wire[at + 4];
    if (wire[at] == SSL3_RT_APPLICATION_DATA) {
      if (first < 0) {
        first = length;
      }
      last = length;
      if (length > largest) {
        largest = length;
      }
      records++;
    }
    at += 5 + length;
  }
  snprintf(out, size, "%d records, first %d, last %d, largest %d", records,
           first, last, largest);
}

static void send_and_read(SSL *from, BIO *out, SSL *to, BIO *in, int len,
                          const char *label) {
  static unsigned char payload[20000];
  static unsigned char wire[60000];
  static unsigned char got[20000];
  for (int i = 0; i < len; i++) {
    payload[i] = (unsigned char)(i * 7);
  }
  int written = SSL_write(from, payload, len);
  int n = BIO_read(out, wire, sizeof(wire));
  if (n < 0) {
    n = 0;
  }
  char records[128];
  describe_records(wire, n, records, sizeof(records));
  check(BIO_write(in, wire, n) == n, "to peer");
  int total = 0;
  for (int i = 0; i < 100 && total < len; i++) {
    int read = SSL_read(to, got + total, len - total);
    if (read <= 0) {
      break;
    }
    total += read;
  }
  printf("  %s wrote %d (%s), read %d, same %d\n", label, written, records,
         total, total == len && memcmp(got, payload, (size_t)len) == 0);
  ERR_clear_error();
}

static const char *code_text(int code, char *buf) {
  if (code < 0) {
    return "none";
  }
  snprintf(buf, 16, "%d", code);
  return buf;
}

/**
 * Connect once with `first`, keep the session, and connect again with `second`
 * to the same server. `fresh` gives the second connection another server, which
 * cannot resume.
 */
static void scenario(const char *kind, int version, int no_ticket, int first,
                     int second, int fresh) {
  char a[16], b[16];
  printf("%s, first %s, second %s%s\n", kind, code_text(first, a),
         code_text(second, b), fresh ? ", fresh server" : "");
  SSL_CTX *cctx = client_context(version);
  SSL_CTX *sctx = server_context(version, no_ticket);
  struct pair p;
  pair_new(&p, cctx, sctx, first, NULL);
  check(handshake(&p), "first handshake");
  exchange(&p);
  SSL_SESSION *session = SSL_get1_session(p.client);
  printf("  first: codes %d, %d\n",
         SSL_SESSION_get_max_fragment_length(SSL_get_session(p.client)),
         SSL_SESSION_get_max_fragment_length(SSL_get_session(p.server)));
  pair_free(&p);
  if (fresh) {
    SSL_CTX_free(sctx);
    sctx = server_context(version, no_ticket);
  }
  pair_new(&p, cctx, sctx, second, session);
  int ok = handshake(&p);
  /* OpenSSL has already set the reuse flag and the session when it finds an
   * error in ServerHello, and we do not, so only what a successful handshake
   * leaves is printed. */
  if (ok) {
    printf("  second: handshake ok, reused %d, %d, codes %d, %d\n",
           SSL_session_reused(p.client), SSL_session_reused(p.server),
           SSL_SESSION_get_max_fragment_length(SSL_get_session(p.client)),
           SSL_SESSION_get_max_fragment_length(SSL_get_session(p.server)));
  } else {
    printf("  second: handshake failed\n");
  }
  if (ok) {
    send_and_read(p.client, p.client_out, p.server, p.server_in, 10000,
                  "client");
    send_and_read(p.server, p.server_out, p.client, p.client_in, 3000,
                  "server");
  } else {
    ERR_clear_error();
  }
  pair_free(&p);
  SSL_SESSION_free(session);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

/** The first alert in the records of `wire`, if there is one. */
static int first_alert(const unsigned char *wire, int n, int *level,
                       int *description) {
  int at = 0;
  while (at + 5 <= n) {
    int length = (wire[at + 3] << 8) | wire[at + 4];
    if (wire[at] == SSL3_RT_ALERT && at + 7 <= n) {
      *level = wire[at + 5];
      *description = wire[at + 6];
      return 1;
    }
    at += 5 + length;
  }
  return 0;
}

/** A client whose ServerHello echo is not the code that it offered. */
static void wrong_echo(int version) {
  printf("wrong code echoed by the server, TLS %x\n", version);
  SSL_CTX *cctx = client_context(version);
  SSL_CTX *sctx = server_context(version, 0);
  struct pair p;
  pair_new(&p, cctx, sctx, 1, NULL);
  SSL_do_handshake(p.client);
  unsigned char wire[4096];
  int n = BIO_read(p.client_out, wire, sizeof(wire));
  BIO_write(p.server_in, wire, n);
  SSL_do_handshake(p.server);
  n = BIO_read(p.server_out, wire, sizeof(wire));
  int patched = 0;
  for (int i = 0; i + 5 <= n && !patched; i++) {
    if (wire[i] == 0x00 && wire[i + 1] == 0x01 && wire[i + 2] == 0x00 &&
        wire[i + 3] == 0x01) {
      wire[i + 4] = 2;
      patched = 1;
    }
  }
  printf("echo found: %d\n", patched);
  BIO_write(p.client_in, wire, n);
  int rc = SSL_do_handshake(p.client);
  printf("client handshake: %d, error %d\n", rc, SSL_get_error(p.client, rc));
  n = BIO_read(p.client_out, wire, sizeof(wire));
  int level = 0, description = 0;
  if (first_alert(wire, n, &level, &description)) {
    printf("client alert: level %d, description %d\n", level, description);
  } else {
    printf("client alert: none\n");
  }
  ERR_clear_error();
  pair_free(&p);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

/** A server that gets a code that is not valid in the ClientHello. */
static void wrong_offer(int version) {
  printf("invalid code from the client, TLS %x\n", version);
  SSL_CTX *cctx = client_context(version);
  SSL_CTX *sctx = server_context(version, 0);
  struct pair p;
  pair_new(&p, cctx, sctx, 1, NULL);
  SSL_do_handshake(p.client);
  unsigned char wire[4096];
  int n = BIO_read(p.client_out, wire, sizeof(wire));
  int patched = 0;
  for (int i = 0; i + 5 <= n && !patched; i++) {
    if (wire[i] == 0x00 && wire[i + 1] == 0x01 && wire[i + 2] == 0x00 &&
        wire[i + 3] == 0x01) {
      wire[i + 4] = 9;
      patched = 1;
    }
  }
  printf("code found: %d\n", patched);
  BIO_write(p.server_in, wire, n);
  int rc = SSL_do_handshake(p.server);
  printf("server handshake: %d, error %d\n", rc, SSL_get_error(p.server, rc));
  n = BIO_read(p.server_out, wire, sizeof(wire));
  int level = 0, description = 0;
  if (first_alert(wire, n, &level, &description)) {
    printf("server alert: level %d, description %d\n", level, description);
  } else {
    printf("server alert: none\n");
  }
  ERR_clear_error();
  pair_free(&p);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

static void settings(void) {
  printf("settings\n");
  SSL_CTX *ctx = client_context(TLS1_2_VERSION);
  printf("context 0: %d\n", SSL_CTX_set_tlsext_max_fragment_length(ctx, 0));
  printf("context 5: %d\n", SSL_CTX_set_tlsext_max_fragment_length(ctx, 5));
  printf("context 255: %d\n", SSL_CTX_set_tlsext_max_fragment_length(ctx, 255));
  SSL_CTX_free(ctx);
  SSL_CTX *cctx = client_context(TLS1_3_VERSION);
  SSL *ssl = SSL_new(cctx);
  printf("ssl 4: %d\n", SSL_set_tlsext_max_fragment_length(ssl, 4));
  printf("ssl 9: %d\n", SSL_set_tlsext_max_fragment_length(ssl, 9));
  SSL_free(ssl);
  SSL_CTX_free(cctx);
}

/* Until 3.0.15, 3.1.7, 3.2.3 and 3.3.2, OpenSSL's server refused a resumption
 * with another code than the session's. Since then it keeps the session's code,
 * and BlazeSSL does the same with every libcrypto. */
static int refuses_another_code(void) {
  unsigned long v = OpenSSL_version_num();
  return v < 0x300000f0UL || (v >= 0x30100000UL && v < 0x30100070UL) ||
         (v >= 0x30200000UL && v < 0x30200030UL) ||
         (v >= 0x30300000UL && v < 0x30300020UL);
}

static void resumed_cases(const char *kind, int version, int no_ticket) {
  static const int cases[4][2] = {{3, 3}, {3, 1}, {3, -1}, {-1, 1}};
  /* Only the first case is the same under both rules. */
  int count = refuses_another_code() ? 1 : 4;
  for (int c = 0; c < count; c++) {
    scenario(kind, version, no_ticket, cases[c][0], cases[c][1], 0);
  }
}

int main(int argc, char **argv) {
  const char *section = argc > 1 ? argv[1] : "";
  if (strcmp(section, "settings") == 0) {
    settings();
  } else if (strcmp(section, "tickets") == 0) {
    resumed_cases("TLS 1.2 tickets", TLS1_2_VERSION, 0);
  } else if (strcmp(section, "cache") == 0) {
    resumed_cases("TLS 1.2 session cache", TLS1_2_VERSION, 1);
  } else if (strcmp(section, "tls13") == 0) {
    resumed_cases("TLS 1.3", TLS1_3_VERSION, 0);
  } else if (strcmp(section, "fresh") == 0) {
    /* The server does not resume: OpenSSL 3.0 fails here, see compatibility. */
    scenario("TLS 1.2 tickets", TLS1_2_VERSION, 0, 3, -1, 1);
    scenario("TLS 1.2 tickets", TLS1_2_VERSION, 0, 1, 1, 1);
    scenario("TLS 1.3", TLS1_3_VERSION, 0, 3, -1, 1);
  } else if (strcmp(section, "wrong") == 0) {
    wrong_echo(TLS1_2_VERSION);
    wrong_offer(TLS1_2_VERSION);
    wrong_offer(TLS1_3_VERSION);
  } else {
    printf("unknown section\n");
    return 1;
  }
  return 0;
}
