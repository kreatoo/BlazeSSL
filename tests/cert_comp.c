/**
 * Certificate compression, RFC 8879: the functions that a program calls, and
 * what a connection does with them. The output must be the same with OpenSSL's
 * libssl and with BlazeSSL.
 *
 * The algorithms come from the command line. compare.rs gives only the ones
 * that both libraries compress with, so the test does not depend on how
 * OpenSSL was built. `probe` prints which algorithms this library compresses
 * with. `zstd` shows what happens when zstd is asked for, which BlazeSSL cannot
 * compress with.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <stdint.h>

/* Certificate compression is in OpenSSL 3.2 and later. Before that there is
 * nothing to compare, so the program only says so. */
#if OPENSSL_VERSION_NUMBER < 0x30200000L
int main(void) {
  printf("skipped: no certificate compression before OpenSSL 3.2\n");
  return 0;
}
#else

/* 128 KiB of zeros, compressed with zlib. It expands far beyond the length that
 * a message claims. */
static const unsigned char bomb[] = {
    0x78, 0xda, 0xed, 0xc1, 0x31, 0x01, 0x00, 0x00, 0x00, 0xc2, 0xa0, 0xf5,
    0x4f, 0xed, 0x61, 0x0d, 0xa0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x6e, 0x00, 0x1e, 0x00, 0x01,
};

static int algs[3];
static int nalgs;

/* Set by the blazessl mode, which prints only its own summary lines. */
static int verbose = 1;
#define SAY(...)                                                               \
  do {                                                                         \
    if (verbose) {                                                             \
      printf(__VA_ARGS__);                                                     \
    }                                                                          \
  } while (0)

/* What the message callback saw: whether a compressed certificate went by, and
 * its algorithm. */
static int compressed_seen;
static int seen_alg;
/* The length of the OCSP response that the client received, or -1. */
static int client_ocsp_len = -1;
/* Set when the security callback refuses the server's leaf certificate. */
static int refuse_leaf;

static void fail(const char *what) {
  printf("failed: %s\n", what);
  exit(1);
}

static void check(int ok, const char *what) {
  if (!ok) {
    fail(what);
  }
}

/** The first error on the queue, which is the cause. The rest are cleared. */
static void print_first_error(const char *who) {
  unsigned long e = ERR_get_error();
  if (e == 0) {
    SAY("%s error: none\n", who);
  } else {
    SAY("%s error: %d %s\n", who, ERR_GET_REASON(e),
        ERR_reason_error_string(e));
  }
  ERR_clear_error();
}

/** Messages as the library passes them to the message callback. A compressed
 * certificate prints its algorithm and its uncompressed length, but not the
 * compressed length, which depends on the compressor. */
static void on_message(int write_p, int version, int content_type,
                       const void *buf, size_t len, SSL *ssl, void *arg) {
  const unsigned char *p = buf;
  const char *dir = write_p ? "send" : "recv";
  (void)version;
  (void)ssl;
  (void)arg;
  if (content_type == 22 && len >= 9 && p[0] == 25) {
    compressed_seen = 1;
    seen_alg = (p[4] << 8) | p[5];
  }
  if (content_type == 22 && len >= 4) {
    if (p[0] == 25 && len >= 9) {
      SAY("%s compressed alg=%d uncompressed=%u\n", dir, (p[4] << 8) | p[5],
          ((unsigned)p[6] << 16) | ((unsigned)p[7] << 8) | (unsigned)p[8]);
    } else {
      SAY("%s handshake %d\n", dir, p[0]);
    }
  } else if (content_type == 20) {
    SAY("%s ccs\n", dir);
  } else if (content_type == 21 && len >= 2) {
    SAY("%s alert %d %d\n", dir, p[0], p[1]);
  }
}

/** The client hello's compress_certificate extension, which is the algorithms
 * the client offers, in its order. */
static int offer_cb(SSL *ssl, int *al, void *arg) {
  const unsigned char *p = NULL;
  size_t len = 0;
  (void)al;
  (void)arg;
  if (SSL_client_hello_get0_ext(ssl, 27, &p, &len) != 1) {
    printf("offer: none\n");
    return SSL_CLIENT_HELLO_SUCCESS;
  }
  printf("offer:");
  for (size_t i = 1; i + 1 < len; i += 2) {
    printf(" %d", (p[i] << 8) | p[i + 1]);
  }
  printf("\n");
  return SSL_CLIENT_HELLO_SUCCESS;
}

static SSL_CTX *new_ctx(const SSL_METHOD *method, int version) {
  SSL_CTX *ctx = SSL_CTX_new(method);
  check(ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_set_min_proto_version(ctx, version) == 1, "min version");
  check(SSL_CTX_set_max_proto_version(ctx, version) == 1, "max version");
  return ctx;
}

static SSL_CTX *server_ctx(int version) {
  SSL_CTX *ctx = new_ctx(TLS_server_method(), version);
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert") == 1,
        "server certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM) == 1,
        "server key");
  SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
  check(SSL_CTX_set_num_tickets(ctx, 0) == 1, "no tickets");
  return ctx;
}

static SSL_CTX *client_ctx(int version, const char *ca) {
  SSL_CTX *ctx = new_ctx(TLS_client_method(), version);
  check(SSL_CTX_load_verify_locations(ctx, ca, NULL) == 1, "CA");
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  return ctx;
}

/** A client and a server joined by two memory BIOs. */
struct link {
  SSL *client;
  SSL *server;
};

static void link_new(struct link *l, SSL *client, SSL *server) {
  BIO *to_server = BIO_new(BIO_s_mem());
  BIO *to_client = BIO_new(BIO_s_mem());
  check(to_server != NULL && to_client != NULL, "BIO_new");
  l->client = client;
  l->server = server;
  /* The client reads from to_client and writes to to_server. The server takes
   * one more reference to each BIO for itself. */
  check(BIO_up_ref(to_server) == 1 && BIO_up_ref(to_client) == 1, "BIO_up_ref");
  SSL_set_bio(client, to_client, to_server);
  SSL_set_bio(server, to_server, to_client);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  SSL_set_msg_callback(client, on_message);
  SSL_set_msg_callback(server, on_message);
}

static void link_free(struct link *l) {
  SSL_free(l->client);
  SSL_free(l->server);
}

static int wants_more(SSL *ssl, int ret) {
  int e = SSL_get_error(ssl, ret);
  return e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE;
}

/** Run the handshake of both ends until they finish or one fails. Prints the
 * outcome, and the first error of the side that failed. Returns 1 if both
 * finished. */
static int drive(struct link *l, const char *label) {
  int client_done = 0;
  int server_done = 0;
  for (int i = 0; i < 100 && !(client_done && server_done); i++) {
    if (!client_done) {
      int r = SSL_do_handshake(l->client);
      if (r == 1) {
        client_done = 1;
      } else if (!wants_more(l->client, r)) {
        SAY("%s: client failed with %d\n", label, SSL_get_error(l->client, r));
        print_first_error("client");
        return 0;
      }
    }
    if (!server_done) {
      int r = SSL_do_handshake(l->server);
      if (r == 1) {
        server_done = 1;
      } else if (!wants_more(l->server, r)) {
        SAY("%s: server failed with %d\n", label, SSL_get_error(l->server, r));
        print_first_error("server");
        return 0;
      }
    }
  }
  SAY("%s: %s\n", label,
      client_done && server_done ? "connected" : "not connected");
  if (client_done && server_done) {
    X509 *peer = SSL_get1_peer_certificate(l->client);
    if (peer != NULL) {
      char *name = X509_NAME_oneline(X509_get_subject_name(peer), NULL, 0);
      SAY("client sees %s\n", name);
      OPENSSL_free(name);
      X509_free(peer);
    }
    SAY("version %s\n", SSL_get_version(l->client));
  }
  return client_done && server_done;
}

static void set_prefs(SSL_CTX *ctx) {
  check(SSL_CTX_set1_cert_comp_preference(ctx, algs, (size_t)nalgs) == 1,
        "preferences");
}

/* ------------------------------------------------------------------------ */

/** Whether the client offers at all. The list differs with the algorithms that
 * the library was built with, so only the offer is printed. */
static int presence_cb(SSL *ssl, int *al, void *arg) {
  const unsigned char *p = NULL;
  size_t len = 0;
  (void)al;
  (void)arg;
  printf("offered: %d\n", SSL_client_hello_get0_ext(ssl, 27, &p, &len) == 1);
  return SSL_CLIENT_HELLO_SUCCESS;
}

static void default_offer(void) {
  printf("== default\n");
  SSL_CTX *c = client_ctx(TLS1_3_VERSION, "test-ca/rsa/ca.cert");
  SSL_CTX *s = server_ctx(TLS1_3_VERSION);
  SSL_CTX_set_client_hello_cb(s, presence_cb, NULL);
  struct link l;
  link_new(&l, SSL_new(c), SSL_new(s));
  drive(&l, "default");
  link_free(&l);
  SSL_CTX_free(c);
  SSL_CTX_free(s);
}

static void prefs_api(void) {
  printf("== preferences\n");
  SSL_CTX *c = client_ctx(TLS1_3_VERSION, "test-ca/rsa/ca.cert");
  int unknown[] = {99};
  int repeated[] = {algs[0], algs[0]};
  int mixed[] = {99, algs[0]};
  printf("clear: %d\n", SSL_CTX_set1_cert_comp_preference(c, NULL, 0));
  printf("unknown: %d\n", SSL_CTX_set1_cert_comp_preference(c, unknown, 1));
  printf("repeated: %d\n", SSL_CTX_set1_cert_comp_preference(c, repeated, 2));
  printf("mixed: %d\n", SSL_CTX_set1_cert_comp_preference(c, mixed, 2));
  SSL *ssl = SSL_new(c);
  printf("ssl clear: %d\n", SSL_set1_cert_comp_preference(ssl, NULL, 0));
  printf("ssl repeated: %d\n", SSL_set1_cert_comp_preference(ssl, repeated, 2));
  SSL_free(ssl);
  set_prefs(c);
  SSL_CTX *s = server_ctx(TLS1_3_VERSION);
  SSL_CTX_set_client_hello_cb(s, offer_cb, NULL);
  struct link l;
  link_new(&l, SSL_new(c), SSL_new(s));
  drive(&l, "prefs");
  link_free(&l);
  SSL_CTX_free(c);
  SSL_CTX_free(s);
}

static void compressed_server(int compress, int version, const char *label,
                              void (*tweak_client)(SSL_CTX *),
                              void (*tweak_server)(SSL_CTX *)) {
  printf("== %s\n", label);
  SSL_CTX *c = client_ctx(version, "test-ca/rsa/ca.cert");
  SSL_CTX *s = server_ctx(version);
  set_prefs(c);
  set_prefs(s);
  if (compress) {
    printf("compress: %d\n", SSL_CTX_compress_certs(s, 0));
  }
  if (tweak_client != NULL) {
    tweak_client(c);
  }
  if (tweak_server != NULL) {
    tweak_server(s);
  }
  SSL_CTX_set_client_hello_cb(s, offer_cb, NULL);
  struct link l;
  link_new(&l, SSL_new(c), SSL_new(s));
  drive(&l, label);
  link_free(&l);
  SSL_CTX_free(c);
  SSL_CTX_free(s);
}

static void no_client_prefs(SSL_CTX *c) {
  check(SSL_CTX_set1_cert_comp_preference(c, NULL, 0) == 1, "clear");
}

static void server_no_tx(SSL_CTX *s) {
  SSL_CTX_set_options(s, SSL_OP_NO_TX_CERTIFICATE_COMPRESSION);
}

static void client_no_rx(SSL_CTX *c) {
  SSL_CTX_set_options(c, SSL_OP_NO_RX_CERTIFICATE_COMPRESSION);
}

static void client_auth(int compress, int server_no_rx, const char *label) {
  printf("== %s\n", label);
  SSL_CTX *c = client_ctx(TLS1_3_VERSION, "test-ca/rsa/ca.cert");
  SSL_CTX *s = server_ctx(TLS1_3_VERSION);
  check(SSL_CTX_use_certificate_chain_file(c, "test-ca/rsa/client.cert") == 1,
        "client certificate");
  check(SSL_CTX_use_PrivateKey_file(c, "test-ca/rsa/client.key",
                                    SSL_FILETYPE_PEM) == 1,
        "client key");
  check(SSL_CTX_load_verify_locations(s, "test-ca/rsa/ca.cert", NULL) == 1,
        "server CA");
  SSL_CTX_set_verify(s, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                     NULL);
  set_prefs(c);
  set_prefs(s);
  if (compress) {
    printf("compress: %d\n", SSL_CTX_compress_certs(s, 0));
  }
  if (server_no_rx) {
    SSL_CTX_set_options(s, SSL_OP_NO_RX_CERTIFICATE_COMPRESSION);
  }
  struct link l;
  link_new(&l, SSL_new(c), SSL_new(s));
  drive(&l, label);
  link_free(&l);
  SSL_CTX_free(c);
  SSL_CTX_free(s);
}

/** A certificate made by the application, or `data` as it is given. */
static void given_data(const char *label, const unsigned char *data,
                       size_t comp_len, size_t orig_len, int check_ret) {
  printf("== %s\n", label);
  SSL_CTX *c = client_ctx(TLS1_3_VERSION, "test-ca/rsa/ca.cert");
  SSL_CTX *s = server_ctx(TLS1_3_VERSION);
  set_prefs(c);
  set_prefs(s);
  int ret = SSL_CTX_set1_compressed_cert(s, algs[0], (unsigned char *)data,
                                         comp_len, orig_len);
  printf("set: %d\n", ret);
  if (check_ret) {
    check(ret == 1, "set1_compressed_cert");
  }
  struct link l;
  link_new(&l, SSL_new(c), SSL_new(s));
  drive(&l, label);
  link_free(&l);
  SSL_CTX_free(c);
  SSL_CTX_free(s);
}

static void ready_made(void) {
  printf("== ready made\n");
  SSL_CTX *s = server_ctx(TLS1_3_VERSION);
  set_prefs(s);
  unsigned char *data = NULL;
  size_t orig = 0;
  size_t len = SSL_CTX_get1_compressed_cert(s, algs[0], &data, &orig);
  printf("got data: %d, uncompressed %zu\n", len > 0 && data != NULL, orig);
  check(len > 0 && data != NULL, "get1_compressed_cert");
  check(SSL_CTX_set1_compressed_cert(s, algs[0], data, len, orig) == 1,
        "set1_compressed_cert");
  OPENSSL_free(data);
  SSL_CTX *c = client_ctx(TLS1_3_VERSION, "test-ca/rsa/ca.cert");
  set_prefs(c);
  struct link l;
  link_new(&l, SSL_new(c), SSL_new(s));
  drive(&l, "ready made");
  link_free(&l);
  SSL_CTX_free(c);
  SSL_CTX_free(s);
}

static void ready_made_data(size_t *orig_out, unsigned char **data_out,
                            size_t *len_out) {
  SSL_CTX *s = server_ctx(TLS1_3_VERSION);
  set_prefs(s);
  unsigned char *data = NULL;
  size_t orig = 0;
  size_t len = SSL_CTX_get1_compressed_cert(s, algs[0], &data, &orig);
  check(len > 0 && data != NULL, "get1_compressed_cert");
  *orig_out = orig;
  *data_out = data;
  *len_out = len;
  SSL_CTX_free(s);
}

/** The client does not trust the server's CA. The certificate checks are the
 * same whether or not the chain was compressed. */
static void wrong_ca(int compress, const char *label) {
  printf("== %s\n", label);
  SSL_CTX *c = client_ctx(TLS1_3_VERSION, "test-ca/ecdsa-p256/ca.cert");
  SSL_CTX *s = server_ctx(TLS1_3_VERSION);
  set_prefs(c);
  set_prefs(s);
  if (compress) {
    SSL_CTX_compress_certs(s, 0);
  }
  struct link l;
  link_new(&l, SSL_new(c), SSL_new(s));
  /* The message order is not compared here. OpenSSL stops at the Certificate
   * message, and BlazeSSL has read the CertificateVerify by then. See
   * docs/manual/compatibility.md. */
  SSL_set_msg_callback(l.client, NULL);
  SSL_set_msg_callback(l.server, NULL);
  drive(&l, label);
  printf("verify: %ld\n", SSL_get_verify_result(l.client));
  link_free(&l);
  SSL_CTX_free(c);
  SSL_CTX_free(s);
}

static void failures(void) {
  unsigned char *data = NULL;
  size_t orig = 0, len = 0;
  ready_made_data(&orig, &data, &len);
  unsigned char junk[16];
  memset(junk, 0xaa, sizeof junk);
  given_data("wrong data", junk, sizeof junk, orig, 1);
  given_data("wrong length", data, len, orig + 1, 1);
  given_data("empty data", data, 0, orig, 0);
  given_data("bomb", bomb, sizeof bomb, 65536, 1);
  OPENSSL_free(data);

  /* The same failure with and without compression, so that a difference can be
   * told apart. */
  wrong_ca(0, "plain, wrong CA");
  wrong_ca(1, "compressed, wrong CA");
}

/** SSL_dup builds the copy from the context, so the list that was set on the
 * SSL is not kept. */
static void duplicated(void) {
  printf("== dup\n");
  SSL_CTX *c = client_ctx(TLS1_3_VERSION, "test-ca/rsa/ca.cert");
  SSL_CTX *s = server_ctx(TLS1_3_VERSION);
  set_prefs(c);
  set_prefs(s);
  SSL_CTX_compress_certs(s, 0);
  SSL_CTX_set_client_hello_cb(s, offer_cb, NULL);
  SSL *first = SSL_new(c);
  check(SSL_set1_cert_comp_preference(first, NULL, 0) == 1, "ssl clear");
  SSL *copy = SSL_dup(first);
  check(copy != NULL, "SSL_dup");
  SSL_free(first);
  struct link l;
  link_new(&l, copy, SSL_new(s));
  drive(&l, "duplicated");
  link_free(&l);
  SSL_CTX_free(c);
  SSL_CTX_free(s);
}

static void retry_group(void) {
  printf("== hello retry\n");
  SSL_CTX *c = client_ctx(TLS1_3_VERSION, "test-ca/rsa/ca.cert");
  SSL_CTX *s = server_ctx(TLS1_3_VERSION);
  check(SSL_CTX_set1_groups_list(c, "X25519:P-256") == 1, "client groups");
  check(SSL_CTX_set1_groups_list(s, "P-256") == 1, "server groups");
  set_prefs(c);
  set_prefs(s);
  SSL_CTX_compress_certs(s, 0);
  /* The client hello callback is not used here: OpenSSL calls it for the
   * second hello too, and BlazeSSL calls it once. */
  struct link l;
  link_new(&l, SSL_new(c), SSL_new(s));
  drive(&l, "hello retry");
  link_free(&l);
  SSL_CTX_free(c);
  SSL_CTX_free(s);
}

static void trace_lines(void) {
  printf("== trace\n");
  SSL_CTX *c = client_ctx(TLS1_3_VERSION, "test-ca/rsa/ca.cert");
  SSL_CTX *s = server_ctx(TLS1_3_VERSION);
  set_prefs(c);
  set_prefs(s);
  SSL_CTX_compress_certs(s, 0);
  BIO *mem = BIO_new(BIO_s_mem());
  check(mem != NULL, "BIO_new");
  struct link l;
  link_new(&l, SSL_new(c), SSL_new(s));
  SSL_set_msg_callback(l.client, SSL_trace);
  SSL_set_msg_callback_arg(l.client, mem);
  drive(&l, "trace");
  char *text = NULL;
  long n = BIO_get_mem_data(mem, &text);
  char *copy = malloc((size_t)n + 1);
  check(copy != NULL, "malloc");
  memcpy(copy, text, (size_t)n);
  copy[n] = '\0';
  /* The random values and the compressed bytes differ between runs and
   * compressors, so only the lines about the compression and the certificates
   * are printed. */
  for (char *line = strtok(copy, "\n"); line != NULL;
       line = strtok(NULL, "\n")) {
    if (strstr(line, "Compression type") != NULL ||
        strstr(line, "Uncompressed length") != NULL ||
        strstr(line, "ASN.1Cert") != NULL ||
        strstr(line, "parse error") != NULL) {
      printf("%s\n", line);
    }
  }
  free(copy);
  link_free(&l);
  BIO_free(mem);
  SSL_CTX_free(c);
  SSL_CTX_free(s);
}

/** A context of TLS_method counts as a server, as Node.js uses it. */
static void general_method(void) {
  printf("== general method\n");
  SSL_CTX *ctx = new_ctx(TLS_method(), TLS1_3_VERSION);
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert") == 1,
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM) == 1,
        "key");
  set_prefs(ctx);
  unsigned char *data = NULL;
  size_t orig = 0;
  printf("context: compress %d", SSL_CTX_compress_certs(ctx, 0));
  printf(", get1 %d\n",
         SSL_CTX_get1_compressed_cert(ctx, algs[0], &data, &orig) > 0);
  OPENSSL_free(data);
  data = NULL;
  SSL *ssl = SSL_new(ctx);
  printf("before a role: compress %d", SSL_compress_certs(ssl, 0));
  printf(", get1 %d\n",
         SSL_get1_compressed_cert(ssl, algs[0], &data, &orig) > 0);
  OPENSSL_free(data);
  data = NULL;
  SSL_set_connect_state(ssl);
  printf("as a client: compress %d", SSL_compress_certs(ssl, 0));
  printf(", get1 %d\n",
         SSL_get1_compressed_cert(ssl, algs[0], &data, &orig) > 0);
  ERR_clear_error();
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

static void misuse(void) {
  printf("== misuse\n");
  SSL_CTX *c = client_ctx(TLS1_3_VERSION, "test-ca/rsa/ca.cert");
  SSL_CTX *s = server_ctx(TLS1_3_VERSION);
  SSL_CTX *bare = SSL_CTX_new(TLS_server_method());
  check(bare != NULL, "bare context");
  set_prefs(s);
  SSL *client = SSL_new(c);
  SSL *server = SSL_new(s);
  unsigned char *data = NULL;
  size_t orig = 99;
  unsigned char junk[4] = {1, 2, 3, 4};
  printf("compress NULL ssl: %d\n", SSL_compress_certs(NULL, 0));
  printf("prefs NULL ssl: %d\n", SSL_set1_cert_comp_preference(NULL, NULL, 0));
  printf("get1 NULL ssl: %zu\n",
         SSL_get1_compressed_cert(NULL, 1, &data, &orig));
  printf("set1 NULL ssl: %d\n", SSL_set1_compressed_cert(NULL, 1, junk, 4, 4));
  printf("compress client ssl: %d\n", SSL_compress_certs(client, 0));
  printf("set1 client ssl: %d\n",
         SSL_set1_compressed_cert(client, 1, junk, 4, 4));
  printf("get1 client ssl: %zu\n",
         SSL_get1_compressed_cert(client, 1, &data, &orig));
  printf("compress client ctx: %d\n", SSL_CTX_compress_certs(c, 0));
  printf("get1 client ctx: %zu\n",
         SSL_CTX_get1_compressed_cert(c, 1, &data, &orig));
  printf("data untouched: %d %zu\n", data == NULL, orig);
  printf("set1 no key: %d\n",
         SSL_CTX_set1_compressed_cert(bare, 1, junk, 4, 4));
  printf("compress no key: %d\n", SSL_CTX_compress_certs(bare, 0));
  printf("compress server ssl: %d\n", SSL_compress_certs(server, 0));
  size_t got = SSL_get1_compressed_cert(server, 1, &data, &orig);
  printf("get1 server ssl: %d\n", got > 0);
  OPENSSL_free(data);
  data = NULL;
  printf("queued: %d\n", ERR_peek_error() != 0);
  ERR_clear_error();
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(bare);
  SSL_CTX_free(c);
  SSL_CTX_free(s);
}

/** zstd can be decompressed, but BlazeSSL cannot compress with it. */
static void zstd(void) {
  printf("== zstd\n");
  SSL_CTX *s = server_ctx(TLS1_3_VERSION);
  int alg = 3;
  printf("prefs: %d\n", SSL_CTX_set1_cert_comp_preference(s, &alg, 1));
  printf("compress: %d\n", SSL_CTX_compress_certs(s, 3));
  printf("queued: %d\n", ERR_peek_error() != 0);
  ERR_clear_error();
  SSL_CTX_free(s);
}

static void probe(void) {
  for (int alg = 1; alg <= 3; alg++) {
    SSL_CTX *s = server_ctx(TLS1_3_VERSION);
    printf("pref %d %d\n", alg, SSL_CTX_set1_cert_comp_preference(s, &alg, 1));
    printf("compress %d %d\n", alg, SSL_CTX_compress_certs(s, alg));
    ERR_clear_error();
    SSL_CTX_free(s);
  }
}

/* ------------------------------------------------------------------------ */

/** The DER of the server's leaf certificate. The caller frees it with
 * OPENSSL_free. */
static unsigned char *leaf_der(int *len) {
  BIO *b = BIO_new_file("test-ca/rsa/server.cert", "r");
  check(b != NULL, "server.cert");
  X509 *x = PEM_read_bio_X509(b, NULL, NULL, NULL);
  BIO_free(b);
  check(x != NULL, "leaf certificate");
  unsigned char *der = NULL;
  *len = i2d_X509(x, &der);
  X509_free(x);
  check(*len > 0 && der != NULL, "DER");
  return der;
}

/** The body of the Certificate message for the whole chain of the server, as
 * the server sends it: an empty context, then each certificate with no
 * extensions. The caller frees it with free. */
static unsigned char *chain_body(size_t *len) {
  BIO *b = BIO_new_file("test-ca/rsa/server.cert", "r");
  check(b != NULL, "server.cert");
  unsigned char *ders[8];
  int lens[8];
  int n = 0;
  X509 *x;
  while (n < 8 && (x = PEM_read_bio_X509(b, NULL, NULL, NULL)) != NULL) {
    unsigned char *der = NULL;
    lens[n] = i2d_X509(x, &der);
    check(lens[n] > 0 && der != NULL, "DER");
    ders[n] = der;
    n++;
    X509_free(x);
  }
  ERR_clear_error();
  BIO_free(b);
  size_t total = 0;
  for (int i = 0; i < n; i++) {
    total += 3 + (size_t)lens[i] + 2;
  }
  unsigned char *out = malloc(4 + total);
  check(out != NULL, "malloc");
  out[0] = 0;
  out[1] = (unsigned char)(total >> 16);
  out[2] = (unsigned char)(total >> 8);
  out[3] = (unsigned char)total;
  size_t k = 4;
  for (int i = 0; i < n; i++) {
    out[k++] = (unsigned char)(lens[i] >> 16);
    out[k++] = (unsigned char)(lens[i] >> 8);
    out[k++] = (unsigned char)lens[i];
    memcpy(out + k, ders[i], (size_t)lens[i]);
    k += (size_t)lens[i];
    out[k++] = 0;
    out[k++] = 0;
    OPENSSL_free(ders[i]);
  }
  *len = k;
  return out;
}

/** `data` as a brotli stream of one stored meta-block (RFC 7932, section 9.2),
 * with a window of 2^16. The caller frees it. */
static unsigned char *brotli_stored(const unsigned char *data, size_t n,
                                    size_t *out_len) {
  check(n >= 1 && n <= 65536, "brotli size");
  unsigned char *out = malloc(n + 4);
  check(out != NULL, "malloc");
  /* WBITS 16 (one 0 bit), ISLAST 0, MNIBBLES 4 (two 0 bits), MLEN - 1 in 16
   * bits, then ISUNCOMPRESSED 1. */
  uint32_t head = ((uint32_t)(n - 1) << 4) | (1u << 20);
  out[0] = (unsigned char)head;
  out[1] = (unsigned char)(head >> 8);
  out[2] = (unsigned char)(head >> 16);
  memcpy(out + 3, data, n);
  out[3 + n] = 0x03; /* the last meta-block is empty: ISLAST, ISLASTEMPTY */
  *out_len = n + 4;
  return out;
}

/** `data` as a zstd frame with one raw block, with a 2-byte content size, so
 * `n` is from 256 to 65791. The caller frees it. */
static unsigned char *zstd_raw(const unsigned char *data, size_t n,
                               size_t *out_len) {
  check(n >= 256 && n <= 65791, "zstd size");
  unsigned char *out = malloc(n + 11);
  check(out != NULL, "malloc");
  size_t k = 0;
  out[k++] = 0x28; /* magic 0xFD2FB528 */
  out[k++] = 0xb5;
  out[k++] = 0x2f;
  out[k++] = 0xfd;
  out[k++] = 0x60; /* single segment, content size in 2 bytes */
  uint32_t size = (uint32_t)(n - 256);
  out[k++] = (unsigned char)size;
  out[k++] = (unsigned char)(size >> 8);
  uint32_t block = ((uint32_t)n << 3) | 1u; /* last block, raw */
  out[k++] = (unsigned char)block;
  out[k++] = (unsigned char)(block >> 8);
  out[k++] = (unsigned char)(block >> 16);
  memcpy(out + k, data, n);
  k += n;
  *out_len = k;
  return out;
}

/** The server's status callback: a 8-byte OCSP response, which OpenSSL frees.
 */
static int ocsp_server(SSL *s, void *arg) {
  (void)arg;
  unsigned char *resp = OPENSSL_malloc(8);
  check(resp != NULL, "malloc");
  memcpy(resp, "OCSPRESP", 8);
  SSL_set_tlsext_status_ocsp_resp(s, resp, 8);
  return SSL_TLSEXT_ERR_OK;
}

static int ocsp_client(SSL *s, void *arg) {
  (void)arg;
  const unsigned char *p = NULL;
  client_ocsp_len = (int)SSL_get_tlsext_status_ocsp_resp(s, &p);
  return 1;
}

/** A compressed chain with a stapled OCSP response. */
static void ocsp_case(void) {
  compressed_seen = 0;
  client_ocsp_len = -1;
  SSL_CTX *c = client_ctx(TLS1_3_VERSION, "test-ca/rsa/ca.cert");
  SSL_CTX *s = server_ctx(TLS1_3_VERSION);
  set_prefs(c);
  set_prefs(s);
  SSL_CTX_compress_certs(s, 0);
  SSL_CTX_set_tlsext_status_cb(s, ocsp_server);
  SSL_CTX_set_tlsext_status_cb(c, ocsp_client);
  SSL *client = SSL_new(c);
  check(SSL_set_tlsext_status_type(client, TLSEXT_STATUSTYPE_ocsp) == 1,
        "status type");
  struct link l;
  link_new(&l, client, SSL_new(s));
  printf("ocsp connected: %d\n", drive(&l, "ocsp"));
  printf("ocsp compressed sent: %d\n", compressed_seen);
  printf("ocsp client length: %d\n", client_ocsp_len);
  link_free(&l);
  SSL_CTX_free(c);
  SSL_CTX_free(s);
}

/** Refuses the server's leaf certificate once `refuse_leaf` is set. */
static int security_cb(const SSL *s, const SSL_CTX *ctx, int op, int bits,
                       int nid, void *other, void *ex) {
  (void)s;
  (void)ctx;
  (void)bits;
  (void)nid;
  (void)other;
  (void)ex;
  return !(refuse_leaf && op == SSL_SECOP_EE_KEY);
}

/** The chain is compressed while it is allowed, and then refused. The
 * compressed copy must not be sent. */
static void security_case(void) {
  compressed_seen = 0;
  refuse_leaf = 0;
  SSL_CTX *c = client_ctx(TLS1_3_VERSION, "test-ca/rsa/ca.cert");
  SSL_CTX *s = server_ctx(TLS1_3_VERSION);
  set_prefs(c);
  set_prefs(s);
  SSL_CTX_set_security_callback(s, security_cb);
  printf("security compress: %d\n", SSL_CTX_compress_certs(s, 0));
  refuse_leaf = 1;
  struct link l;
  link_new(&l, SSL_new(c), SSL_new(s));
  printf("security connected: %d\n", drive(&l, "security"));
  printf("security compressed sent: %d\n", compressed_seen);
  link_free(&l);
  SSL_CTX_free(c);
  SSL_CTX_free(s);
}

/** The server sends `stream` ready-made as the message of `alg`, and the client
 * takes it as its certificate. The summary lines are printed. */
static void ready_made_case(int alg, const char *label, unsigned char *stream,
                            size_t stream_len, size_t orig) {
  compressed_seen = 0;
  seen_alg = 0;
  SSL_CTX *c = client_ctx(TLS1_3_VERSION, "test-ca/rsa/ca.cert");
  SSL_CTX *s = server_ctx(TLS1_3_VERSION);
  SSL_CTX_set1_cert_comp_preference(c, &alg, 1);
  SSL_CTX_set1_cert_comp_preference(s, &alg, 1);
  printf("%s set: %d\n", label,
         SSL_CTX_set1_compressed_cert(s, alg, stream, stream_len, orig));
  struct link l;
  link_new(&l, SSL_new(c), SSL_new(s));
  printf("%s connected: %d\n", label, drive(&l, label));
  printf("%s compressed sent: %d\n", label, compressed_seen);
  printf("%s algorithm: %d\n", label, seen_alg);
  link_free(&l);
  SSL_CTX_free(c);
  SSL_CTX_free(s);
}

/** A second context, with the compressed chain, is put on the SSL by
 * SSL_set_SSL_CTX. The compression of the new context is used. */
static void switched_context(void) {
  printf("== set ssl ctx\n");
  SSL_CTX *c = client_ctx(TLS1_3_VERSION, "test-ca/rsa/ca.cert");
  SSL_CTX *first = server_ctx(TLS1_3_VERSION);
  SSL_CTX *second = server_ctx(TLS1_3_VERSION);
  set_prefs(c);
  set_prefs(second);
  SSL_CTX_compress_certs(second, 0);
  SSL *server = SSL_new(first);
  check(SSL_set_SSL_CTX(server, second) == second, "SSL_set_SSL_CTX");
  struct link l;
  link_new(&l, SSL_new(c), server);
  drive(&l, "switched context");
  link_free(&l);
  SSL_CTX_free(c);
  SSL_CTX_free(first);
  SSL_CTX_free(second);
}

/** DANE-EE with the server's certificate, which is compressed. With `wrong`,
 * the record is for a changed certificate, and the check fails. */
static void dane_case(int wrong, const char *label) {
  printf("== %s\n", label);
  SSL_CTX *c = client_ctx(TLS1_3_VERSION, "test-ca/rsa/ca.cert");
  SSL_CTX *s = server_ctx(TLS1_3_VERSION);
  check(SSL_CTX_dane_enable(c) == 1, "context DANE");
  set_prefs(c);
  set_prefs(s);
  SSL_CTX_compress_certs(s, 0);
  SSL *client = SSL_new(c);
  check(SSL_dane_enable(client, "testserver.com") == 1, "dane enable");
  int len = 0;
  unsigned char *der = leaf_der(&len);
  /* The last byte is in the signature, so the certificate still parses. */
  if (wrong) {
    der[len - 1] ^= 1;
  }
  check(SSL_dane_tlsa_add(client, 3, 0, 0, der, (size_t)len) > 0, "TLSA");
  OPENSSL_free(der);
  struct link l;
  link_new(&l, client, SSL_new(s));
  if (wrong) {
    /* As in the wrong CA case: BlazeSSL has read the CertificateVerify when it
     * fails the check, and OpenSSL has not. The outcome is compared. */
    SSL_set_msg_callback(l.client, NULL);
    SSL_set_msg_callback(l.server, NULL);
  }
  drive(&l, label);
  link_free(&l);
  SSL_CTX_free(c);
  SSL_CTX_free(s);
}

/** The server's ready-made zlib message claims 2^24 bytes, which does not fit
 * the Certificate message. OpenSSL fails the handshake with an internal error.
 */
static void oversized(void) {
  printf("== oversized\n");
  SSL_CTX *c = client_ctx(TLS1_3_VERSION, "test-ca/rsa/ca.cert");
  SSL_CTX *s = server_ctx(TLS1_3_VERSION);
  set_prefs(c);
  set_prefs(s);
  SSL_CTX_compress_certs(s, 0);
  unsigned char *data = NULL;
  size_t orig = 0;
  size_t len = SSL_CTX_get1_compressed_cert(s, algs[0], &data, &orig);
  check(len > 0 && data != NULL, "get1_compressed_cert");
  check(SSL_CTX_set1_compressed_cert(s, algs[0], data, len, (size_t)1 << 24) ==
            1,
        "set1_compressed_cert");
  OPENSSL_free(data);
  struct link l;
  link_new(&l, SSL_new(c), SSL_new(s));
  /* The messages are not compared here: OpenSSL writes EncryptedExtensions and
   * the change_cipher_spec before the alert, and BlazeSSL writes neither. See
   * docs/manual/compatibility.md. The outcome is compared. */
  SSL_set_msg_callback(l.client, NULL);
  SSL_set_msg_callback(l.server, NULL);
  drive(&l, "oversized");
  link_free(&l);
  SSL_CTX_free(c);
  SSL_CTX_free(s);
}

/** The modes that BlazeSSL alone is checked with: only the summary lines are
 * printed. OpenSSL differs from these on purpose. */
static void blazessl_modes(void) {
  verbose = 0;
  algs[0] = 1;
  nalgs = 1;
  ocsp_case();
  security_case();
  size_t body_len = 0;
  unsigned char *body = chain_body(&body_len);
  size_t brotli_len = 0;
  unsigned char *brotli = brotli_stored(body, body_len, &brotli_len);
  ready_made_case(2, "brotli", brotli, brotli_len, body_len);
  size_t zstd_len = 0;
  unsigned char *zstd = zstd_raw(body, body_len, &zstd_len);
  ready_made_case(3, "zstd", zstd, zstd_len, body_len);
  free(body);
  free(brotli);
  free(zstd);
}

int main(int argc, char **argv) {
  if (argc >= 2 && strcmp(argv[1], "probe") == 0) {
    probe();
    return 0;
  }
  if (argc >= 2 && strcmp(argv[1], "zstd") == 0) {
    zstd();
    return 0;
  }
  if (argc >= 2 && strcmp(argv[1], "blazessl") == 0) {
    blazessl_modes();
    return 0;
  }
  for (int i = 1; i < argc && nalgs < 3; i++) {
    algs[nalgs++] = atoi(argv[i]);
  }
  check(nalgs > 0, "algorithms on the command line");

  default_offer();
  prefs_api();
  compressed_server(1, TLS1_3_VERSION, "compressed by the server", NULL, NULL);
  compressed_server(0, TLS1_3_VERSION, "not compressed", NULL, NULL);
  compressed_server(1, TLS1_3_VERSION, "client without preferences",
                    no_client_prefs, NULL);
  compressed_server(1, TLS1_3_VERSION, "server without transmit", NULL,
                    server_no_tx);
  compressed_server(1, TLS1_3_VERSION, "client without receive", client_no_rx,
                    NULL);
  compressed_server(1, TLS1_2_VERSION, "tls 1.2", NULL, NULL);
  client_auth(1, 0, "client certificate compressed");
  client_auth(1, 1, "server without receive");
  ready_made();
  failures();
  duplicated();
  retry_group();
  trace_lines();
  misuse();
  general_method();
  switched_context();
  dane_case(0, "dane compressed");
  dane_case(1, "dane wrong record");
  oversized();
  return 0;
}

#endif /* OPENSSL_VERSION_NUMBER */
