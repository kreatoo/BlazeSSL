/**
 * Server names, OCSP requests and records, as the Node.js TLS tests use them:
 * a name whose last label is all digits, a status request that is not asked
 * for, a record size that is set after the handshake, and a bad record that
 * comes after data. The output must be the same with OpenSSL's libssl and with
 * ours, for TLS 1.2 and TLS 1.3. The certificates are read from test-ca/,
 * relative to the directory that the program runs in, so run it from the
 * repository root.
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

static const char *show(const char *text) { return text ? text : "(none)"; }

/* One end of a connection, with memory BIOs: `in` holds what it reads and
 * `out` what it writes. */
struct side {
  SSL *ssl;
  BIO *in;
  BIO *out;
};

static SSL_CTX *client_context(int version) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  check(ctx != NULL, "client context");
  check(SSL_CTX_set_min_proto_version(ctx, version), "client min");
  check(SSL_CTX_set_max_proto_version(ctx, version), "client max");
  return ctx;
}

static SSL_CTX *server_context(int version) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(ctx != NULL, "server context");
  check(SSL_CTX_set_min_proto_version(ctx, version), "server min");
  check(SSL_CTX_set_max_proto_version(ctx, version), "server max");
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert"),
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM),
        "key");
  return ctx;
}

static void make_side(struct side *s, SSL_CTX *ctx, int client) {
  s->ssl = SSL_new(ctx);
  check(s->ssl != NULL, "SSL_new");
  s->in = BIO_new(BIO_s_mem());
  s->out = BIO_new(BIO_s_mem());
  check(s->in != NULL && s->out != NULL, "BIO");
  SSL_set_bio(s->ssl, s->in, s->out);
  if (client) {
    SSL_set_connect_state(s->ssl);
  } else {
    SSL_set_accept_state(s->ssl);
  }
}

/* Moves what `from` wrote to what `to` reads. */
static void move(struct side *from, struct side *to) {
  char buf[4096];
  int n;
  while ((n = BIO_read(from->out, buf, sizeof buf)) > 0) {
    check(BIO_write(to->in, buf, n) == n, "move");
  }
}

static int handshake(struct side *c, struct side *s) {
  for (int i = 0; i < 10; i++) {
    SSL_do_handshake(c->ssl);
    move(c, s);
    SSL_do_handshake(s->ssl);
    move(s, c);
    if (SSL_is_init_finished(c->ssl) && SSL_is_init_finished(s->ssl)) {
      ERR_clear_error();
      return 1;
    }
  }
  ERR_clear_error();
  return 0;
}

/* Reads the record headers of `wire`. Returns how many there are, and stores
 * the offset and the payload length of the first `max` of them. */
static int records(const unsigned char *wire, size_t len, size_t *offsets,
                   size_t *lengths, int max) {
  int count = 0;
  size_t at = 0;
  while (at + 5 <= len) {
    size_t n = ((size_t)wire[at + 3] << 8) | wire[at + 4];
    if (count < max) {
      offsets[count] = at;
      lengths[count] = n;
    }
    count++;
    at += 5 + n;
  }
  return count;
}

static int server_status_calls;

static int server_status(SSL *ssl, void *arg) {
  (void)ssl;
  (void)arg;
  server_status_calls++;
  return SSL_TLSEXT_ERR_NOACK;
}

/* The name that the client sends, as the server and the client see it. */
static void server_names(int version) {
  static const char *const names[] = {"sni.0", "c.another.com", "*.example.com",
                                      "a.b.10", ""};
  for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
    SSL_CTX *cctx = client_context(version);
    SSL_CTX *sctx = server_context(version);
    struct side c, s;
    make_side(&c, cctx, 1);
    make_side(&s, sctx, 0);
    int set = SSL_set_tlsext_host_name(c.ssl, names[i]);
    int done = handshake(&c, &s);
    printf("name \"%s\": set %d, handshake %d, server sees %s, client has %s\n",
           names[i], set, done,
           show(SSL_get_servername(s.ssl, TLSEXT_NAMETYPE_host_name)),
           show(SSL_get_servername(c.ssl, TLSEXT_NAMETYPE_host_name)));
    SSL_free(c.ssl);
    SSL_free(s.ssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
  }
}

/* A status request is sent only when the client asks for it. */
static void status_request(int version) {
  for (int asked = 0; asked < 2; asked++) {
    SSL_CTX *cctx = client_context(version);
    SSL_CTX *sctx = server_context(version);
    SSL_CTX_set_tlsext_status_cb(sctx, server_status);
    server_status_calls = 0;
    struct side c, s;
    make_side(&c, cctx, 1);
    make_side(&s, sctx, 0);
    if (asked) {
      check(SSL_set_tlsext_status_type(c.ssl, TLSEXT_STATUSTYPE_ocsp) == 1,
            "status type");
    }
    int done = handshake(&c, &s);
    printf(
        "asked %d, version %x: handshake %d, server type %ld, client type %ld, "
        "status callback %d\n",
        asked, version, done, (long)SSL_get_tlsext_status_type(s.ssl),
        (long)SSL_get_tlsext_status_type(c.ssl), server_status_calls);
    SSL_free(c.ssl);
    SSL_free(s.ssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
  }
}

/* A record size set after the handshake applies to the records that follow. */
static void record_size_after_handshake(void) {
  SSL_CTX *cctx = client_context(TLS1_2_VERSION);
  SSL_CTX *sctx = server_context(TLS1_2_VERSION);
  struct side c, s;
  make_side(&c, cctx, 1);
  make_side(&s, sctx, 0);
  check(handshake(&c, &s), "handshake");
  check(SSL_set_max_send_fragment(s.ssl, 768) == 1, "max send fragment");
  static char payload[10000];
  memset(payload, 'x', sizeof payload);
  int written = SSL_write(s.ssl, payload, sizeof payload);
  static unsigned char wire[65536];
  int got = BIO_read(s.out, wire, sizeof wire);
  check(got > 0, "wire");
  size_t offsets[64], lengths[64];
  int count = records(wire, (size_t)got, offsets, lengths, 64);
  check(count > 0 && count <= 64, "records");
  size_t largest = 0;
  for (int i = 0; i < count && i < 64; i++) {
    if (lengths[i] > largest) {
      largest = lengths[i];
    }
  }
  printf("write %d, records %d, largest payload %zu\n", written, count,
         largest);
  check(BIO_write(c.in, wire, got) == got, "deliver");
  int total = 0;
  char buf[16384];
  int n;
  while ((n = SSL_read(c.ssl, buf, sizeof buf)) > 0) {
    total += n;
  }
  printf("client read %d\n", total);
  SSL_free(c.ssl);
  SSL_free(s.ssl);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

/* Data before a bad record is read, and then the error comes. */
static void bad_record_after_data(void) {
  SSL_CTX *cctx = client_context(TLS1_2_VERSION);
  SSL_CTX *sctx = server_context(TLS1_2_VERSION);
  struct side c, s;
  make_side(&c, cctx, 1);
  make_side(&s, sctx, 0);
  check(handshake(&c, &s), "handshake");
  check(SSL_set_max_send_fragment(s.ssl, 512) == 1, "max send fragment");
  static char payload[8 * 512];
  memset(payload, 'y', sizeof payload);
  check(SSL_write(s.ssl, payload, sizeof payload) == (int)sizeof payload,
        "write");
  static unsigned char wire[65536];
  int got = BIO_read(s.out, wire, sizeof wire);
  check(got > 0, "wire");
  size_t offsets[64], lengths[64];
  int count = records(wire, (size_t)got, offsets, lengths, 64);
  check(count > 0 && count <= 64, "records");
  /* Corrupt a byte of the last record, which carries data. */
  size_t last = offsets[count - 1];
  wire[last + 5 + 8 + 3] ^= 1;
  check(BIO_write(c.in, wire, got) == got, "deliver");
  int total = 0;
  char buf[512];
  int n;
  while ((n = SSL_read(c.ssl, buf, sizeof buf)) > 0) {
    total += n;
  }
  int error = SSL_get_error(c.ssl, n);
  /* The queue may hold more than one error, in any order, so look for the one
   * that Node.js checks. */
  int bad_mac = 0;
  unsigned long e;
  while ((e = ERR_get_error()) != 0) {
    if (ERR_GET_LIB(e) == ERR_LIB_SSL &&
        ERR_GET_REASON(e) == SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC) {
      bad_mac = 1;
    }
  }
  printf("records %d, read %d, error %d, bad record mac %d\n", count, total,
         error, bad_mac);
  SSL_free(c.ssl);
  SSL_free(s.ssl);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

/* A full record is the first that a new BIO gives, after the handshake. */
static void new_bio_after_handshake(int version) {
  SSL_CTX *cctx = client_context(version);
  SSL_CTX *sctx = server_context(version);
  struct side c, s;
  make_side(&c, cctx, 1);
  make_side(&s, sctx, 0);
  check(handshake(&c, &s), "handshake");
  static char data[40000], got[16384];
  memset(data, 'x', sizeof data);
  char none[1];
  SSL_read(c.ssl, none, 1); /* the tickets */
  for (int round = 0; round < 2; round++) {
    BIO *fresh = BIO_new(BIO_s_mem());
    BIO_set_mem_eof_return(fresh, -1);
    SSL_set0_rbio(c.ssl, fresh);
    c.in = fresh;
    check(SSL_write(s.ssl, data, sizeof data) == (int)sizeof data, "write");
    move(&s, &c);
    int total = 0, n;
    while ((n = SSL_read(c.ssl, got, sizeof got)) > 0) {
      total += n;
    }
    printf("new BIO, version %x, round %d: %d bytes, then error %d\n", version,
           round, total, SSL_get_error(c.ssl, n));
  }
  ERR_clear_error();
  SSL_free(c.ssl);
  SSL_free(s.ssl);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

/* The BIO changes in the middle of a record. The record goes on in the new one.
 */
static void new_bio_inside_record(int version) {
  static const int cuts[] = {1, 3, 5, 9};
  for (int i = 0; i < 4; i++) {
    SSL_CTX *cctx = client_context(version);
    SSL_CTX *sctx = server_context(version);
    struct side c, s;
    make_side(&c, cctx, 1);
    make_side(&s, sctx, 0);
    check(handshake(&c, &s), "handshake");
    char got[64];
    SSL_read(c.ssl, got, 1); /* the tickets */
    check(SSL_write(s.ssl, "hello", 5) == 5, "write");
    char wire[512];
    int len = BIO_read(s.out, wire, sizeof wire);
    check(len > cuts[i], "record");
    BIO_write(c.in, wire, cuts[i]);
    int first = SSL_read(c.ssl, got, sizeof got);
    int error = SSL_get_error(c.ssl, first);
    BIO *fresh = BIO_new(BIO_s_mem());
    BIO_set_mem_eof_return(fresh, -1);
    BIO_write(fresh, wire + cuts[i], len - cuts[i]);
    SSL_set0_rbio(c.ssl, fresh);
    int second = SSL_read(c.ssl, got, sizeof got);
    printf("cut at %d, version %x: %d, error %d, then %d\n", cuts[i], version,
           first, error, second);
    ERR_clear_error();
    SSL_free(c.ssl);
    SSL_free(s.ssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
  }
}

/* After SSL_clear, the next record is the first one again from OpenSSL 3.2. */
static void first_record_after_clear(int version) {
  SSL_CTX *cctx = client_context(version);
  SSL_CTX *sctx = server_context(version);
  struct side c, s;
  make_side(&c, cctx, 1);
  make_side(&s, sctx, 0);
  check(handshake(&c, &s), "handshake");
  SSL_set_shutdown(s.ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
  check(SSL_clear(s.ssl), "SSL_clear");
  ERR_clear_error();
  BIO_reset(s.in);
  static const char get[] = "GET / HTTP/1.1\r\n\r\n";
  BIO_write(s.in, get, sizeof get - 1);
  int ret = SSL_accept(s.ssl);
  printf("HTTP after SSL_clear, version %x: %d, error %d, reason %d\n", version,
         ret, SSL_get_error(s.ssl, ret), ERR_GET_REASON(ERR_peek_error()));
  ERR_clear_error();
  SSL_free(c.ssl);
  SSL_free(s.ssl);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

int main(void) {
  static const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};
  for (int i = 0; i < 2; i++) {
    server_names(versions[i]);
    status_request(versions[i]);
    new_bio_after_handshake(versions[i]);
    new_bio_inside_record(versions[i]);
    first_record_after_clear(versions[i]);
  }
  record_size_after_handshake();
  bad_record_after_data();
  return 0;
}
