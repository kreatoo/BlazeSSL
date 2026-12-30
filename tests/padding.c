/**
 * TLS 1.3 record padding, read from the record headers on the wire. The output
 * must be the same with OpenSSL's libssl and with ours.
 *
 * Only the records that the client writes after the handshake are printed.
 * Their sizes are the ones that padding changes, and the test can say what they
 * are.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/opensslv.h>
#include <openssl/ssl.h>

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

/** A client and a server, joined by memory BIOs that the test moves bytes
 * between. */
struct pair {
  SSL_CTX *client_ctx;
  SSL_CTX *server_ctx;
  SSL *client;
  SSL *server;
  BIO *client_in;
  BIO *client_out;
  BIO *server_in;
  BIO *server_out;
};

static SSL_CTX *tls13_context(const SSL_METHOD *method) {
  SSL_CTX *ctx = SSL_CTX_new(method);
  check(ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION), "min version");
  check(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION), "max version");
  return ctx;
}

/** The contexts and the server. The client is made later, after its context is
 * set up. */
static struct pair pair_new(void) {
  struct pair p;
  memset(&p, 0, sizeof(p));
  p.client_ctx = tls13_context(TLS_client_method());
  p.server_ctx = tls13_context(TLS_server_method());
  check(SSL_CTX_use_certificate_chain_file(p.server_ctx,
                                           "test-ca/rsa/server.cert"),
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(p.server_ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM),
        "key");
  p.server = SSL_new(p.server_ctx);
  check(p.server != NULL, "server");
  p.client_in = BIO_new(BIO_s_mem());
  p.client_out = BIO_new(BIO_s_mem());
  p.server_in = BIO_new(BIO_s_mem());
  p.server_out = BIO_new(BIO_s_mem());
  check(p.client_in && p.client_out && p.server_in && p.server_out, "bio");
  SSL_set_bio(p.server, p.server_in, p.server_out);
  SSL_set_accept_state(p.server);
  return p;
}

/** Make the client, so that the test can set it up before the handshake. */
static void pair_client(struct pair *p) {
  p->client = SSL_new(p->client_ctx);
  check(p->client != NULL, "client");
  SSL_set_bio(p->client, p->client_in, p->client_out);
  SSL_set_connect_state(p->client);
}

static void pair_free(struct pair *p) {
  SSL_free(p->client);
  SSL_free(p->server);
  SSL_CTX_free(p->client_ctx);
  SSL_CTX_free(p->server_ctx);
}

/** Move everything from one memory BIO to another. */
static void pump(BIO *from, BIO *to) {
  char buf[4096];
  int n;
  while ((n = BIO_read(from, buf, sizeof(buf))) > 0) {
    check(BIO_write(to, buf, n) == n, "pump");
  }
  ERR_clear_error();
}

static void handshake(struct pair *p) {
  for (int i = 0; i < 4; i++) {
    SSL_do_handshake(p->client);
    pump(p->client_out, p->server_in);
    SSL_do_handshake(p->server);
    pump(p->server_out, p->client_in);
  }
  check(SSL_is_init_finished(p->client), "client handshake");
  check(SSL_is_init_finished(p->server), "server handshake");
}

/**
 * Write `len` bytes from the client, print the records that carry them, and
 * check that the server reads the same bytes.
 */
static void write_and_check(struct pair *p, int len) {
  static unsigned char payload[16384];
  static unsigned char wire[40000];
  static unsigned char got[16384];
  memset(payload, 'a', sizeof(payload));

  int written = SSL_write(p->client, payload, len);
  int n = BIO_read(p->client_out, wire, sizeof(wire));
  if (n < 0) {
    n = 0;
  }
  printf("write %d: %d\n", len, written);

  int at = 0;
  int records = 0;
  while (at + 5 <= n) {
    int length = (wire[at + 3] << 8) | wire[at + 4];
    printf("  record %d: type %d, length %d\n", records++, wire[at], length);
    at += 5 + length;
  }
  printf("  %d records, %s\n", records, at == n ? "whole" : "cut");

  if (n > 0) {
    check(BIO_write(p->server_in, wire, n) == n, "to server");
  }
  int read = SSL_read(p->server, got, sizeof(got));
  int same = read == len && memcmp(got, payload, (size_t)len) == 0;
  printf("  server read %d, same %d\n", read, same);
  ERR_clear_error();
}

static void no_padding(void) {
  printf("no padding\n");
  struct pair p = pair_new();
  pair_client(&p);
  handshake(&p);
  write_and_check(&p, 10);
  write_and_check(&p, 300);
  write_and_check(&p, 16384);
  pair_free(&p);
}

static void context_block(void) {
  printf("context block 16\n");
  struct pair p = pair_new();
  printf("set: %d\n", SSL_CTX_set_block_padding(p.client_ctx, 16));
  pair_client(&p);
  handshake(&p);
  write_and_check(&p, 10);
  write_and_check(&p, 15);
  write_and_check(&p, 16);
  write_and_check(&p, 17);
  pair_free(&p);
}

static void ssl_block(void) {
  printf("ssl block 64\n");
  struct pair p = pair_new();
  pair_client(&p);
  printf("set: %d\n", SSL_set_block_padding(p.client, 64));
  handshake(&p);
  write_and_check(&p, 10);
  write_and_check(&p, 63);
  write_and_check(&p, 64);
  pair_free(&p);
}

static void ssl_overrides_context(void) {
  printf("ssl block 1 over context block 64\n");
  struct pair p = pair_new();
  printf("context: %d\n", SSL_CTX_set_block_padding(p.client_ctx, 64));
  pair_client(&p);
  printf("set: %d\n", SSL_set_block_padding(p.client, 1));
  handshake(&p);
  write_and_check(&p, 10);
  pair_free(&p);
}

static void refused_sizes(void) {
  printf("sizes above 16384 are refused\n");
  struct pair p = pair_new();
  printf("context 16385: %d\n", SSL_CTX_set_block_padding(p.client_ctx, 16385));
  printf("context 16: %d\n", SSL_CTX_set_block_padding(p.client_ctx, 16));
  pair_client(&p);
  printf("ssl 16385: %d\n", SSL_set_block_padding(p.client, 16385));
  handshake(&p);
  write_and_check(&p, 10);
  pair_free(&p);
}

static void max_send_fragment(void) {
  printf("padding stops at the largest record\n");
  struct pair p = pair_new();
  printf("context: %d\n", SSL_CTX_set_block_padding(p.client_ctx, 100));
  pair_client(&p);
  printf("max send fragment: %d\n",
         SSL_set_max_send_fragment(p.client, 512) == 1);
  handshake(&p);
  write_and_check(&p, 400);
  write_and_check(&p, 505);
  write_and_check(&p, 511);
  pair_free(&p);
}

static void large_records(void) {
  printf("large records\n");
  struct pair p = pair_new();
  printf("context: %d\n", SSL_CTX_set_block_padding(p.client_ctx, 1000));
  pair_client(&p);
  handshake(&p);
  write_and_check(&p, 16000);
  write_and_check(&p, 16384);
  pair_free(&p);
}

#if OPENSSL_VERSION_NUMBER >= 0x30400000L
static void block_padding_ex(void) {
  printf("block padding with separate handshake sizes\n");
  struct pair p = pair_new();
  printf("context 32, 0: %d\n",
         SSL_CTX_set_block_padding_ex(p.client_ctx, 32, 0));
  printf("context 16385, 0: %d\n",
         SSL_CTX_set_block_padding_ex(p.client_ctx, 16385, 0));
  /* The application size is kept even though the handshake size is refused. */
  printf("context 16, 16385: %d\n",
         SSL_CTX_set_block_padding_ex(p.client_ctx, 16, 16385));
  pair_client(&p);
  printf("ssl 1, 32: %d\n", SSL_set_block_padding_ex(p.client, 1, 32));
  handshake(&p);
  write_and_check(&p, 10);
  pair_free(&p);
}
#endif

static void callbacks(void) {
  printf("record padding callbacks\n");
  struct pair p = pair_new();
  int marker = 0;
  SSL_CTX_set_record_padding_callback(p.client_ctx, NULL);
  printf("context callback cleared\n");
  SSL_CTX_set_record_padding_callback_arg(p.client_ctx, &marker);
  printf("context arg kept: %d\n",
         SSL_CTX_get_record_padding_callback_arg(p.client_ctx) == &marker);
  pair_client(&p);
  printf("new ssl has context arg: %d\n",
         SSL_get_record_padding_callback_arg(p.client) == &marker);
  SSL_set_record_padding_callback_arg(p.client, NULL);
  printf("ssl arg cleared: %d\n",
         SSL_get_record_padding_callback_arg(p.client) == NULL);
  printf("context arg unchanged: %d\n",
         SSL_CTX_get_record_padding_callback_arg(p.client_ctx) == &marker);
  handshake(&p);
  write_and_check(&p, 10);
  pair_free(&p);
}

int main(void) {
  no_padding();
  context_block();
  ssl_block();
  ssl_overrides_context();
  refused_sizes();
  max_send_fragment();
  large_records();
#if OPENSSL_VERSION_NUMBER >= 0x30400000L
  block_padding_ex();
#endif
  callbacks();
  return 0;
}
