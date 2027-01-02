/**
 * The ECDHE CBC cipher suites, which are off by default: handshakes and
 * application data in both directions, resumption, a tampered record, cipher
 * lists, cipher properties, and connections between two processes, so that
 * OpenSSL's libssl and ours talk to each other.
 *
 * The output must be the same with OpenSSL's libssl and with ours. A cipher
 * list with an alias that adds suites differs on purpose, so the `aliases`
 * mode is checked against our output alone. See tests/compare.rs.
 *
 * Modes: pairs, tamper, resume, ciphers, aliases, properties, and
 * `connect PORT SUITE` and `serve PORT SUITE`, which talk to each other.
 */

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include "engine_gaps.h"

/* The largest message, and the bytes that `serve` reads from its peer. */
#define MAX_BYTES 70000

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

struct suite {
  const char *name;
  uint16_t id;
  int ecdsa;
};

static const struct suite suites[] = {
    {"ECDHE-ECDSA-AES128-SHA", 0xc009, 1},
    {"ECDHE-ECDSA-AES256-SHA", 0xc00a, 1},
    {"ECDHE-RSA-AES128-SHA", 0xc013, 0},
    {"ECDHE-RSA-AES256-SHA", 0xc014, 0},
    {"ECDHE-ECDSA-AES128-SHA256", 0xc023, 1},
    {"ECDHE-RSA-AES128-SHA256", 0xc027, 0},
    {"ECDHE-ECDSA-AES256-SHA384", 0xc024, 1},
    {"ECDHE-RSA-AES256-SHA384", 0xc028, 0},
};

/* Every CBC suite, for the server. The ALL alias does not add them. */
static const char all_cbc[] =
    "ALL:ECDHE-ECDSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:"
    "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:"
    "ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256:"
    "ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA384";

/* Lists that name suites exactly, or with a removal that names them. */
static const char *const exact_lists[] = {
    "ECDHE-RSA-AES128-SHA",
    "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA384",
    "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA",
    "ECDHE-RSA-AES128-SHA:!SHA1",
    "ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES128-SHA256",
    "ECDHE-ECDSA-AES128-SHA",
    "ECDHE-RSA-AES256-SHA:ECDHE-RSA-AES256-GCM-SHA384",
};

/* Lists with aliases. Ours adds no CBC suite for these, except by name. */
static const char *const alias_lists[] = {
    "DEFAULT",
    "HIGH",
    "AES128",
    "!SHA1",
    "!ECDHE-RSA-AES128-SHA",
    "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA384:-AES",
    "ALL:ECDHE-RSA-AES128-SHA",
    "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA384:@STRENGTH",
};

static const size_t sizes[] = {0, 1, 15, 16, 17, 16384, 40000};

static unsigned char payload[MAX_BYTES];
static unsigned char received[MAX_BYTES];
static unsigned char scratch[MAX_BYTES];

static void fill_payload(void) {
  for (size_t i = 0; i < MAX_BYTES; i++) {
    payload[i] = (unsigned char)(i * 7 + 3);
  }
}

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

static const struct suite *find_suite(const char *name) {
  for (size_t i = 0; i < COUNT(suites); i++) {
    if (strcmp(suites[i].name, name) == 0) {
      return &suites[i];
    }
  }
  return NULL;
}

static const char *cipher_name(const SSL *ssl) {
  return SSL_CIPHER_get_name(SSL_get_current_cipher(ssl));
}

/* TLS 1.2 only, on the client. The suites are those of the list. */
static SSL_CTX *client_context(const char *list) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  check(ctx != NULL, "client SSL_CTX_new");
  check(SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) == 1, "min");
  check(SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION) == 1, "max");
  if (list != NULL) {
    check(SSL_CTX_set_cipher_list(ctx, list) == 1, "client cipher list");
  }
  return ctx;
}

/* The server has the RSA certificate, or the ECDSA one, and every CBC suite. */
static SSL_CTX *server_context(int ecdsa) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(ctx != NULL, "server SSL_CTX_new");
  check(SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) == 1, "min");
  check(SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION) == 1, "max");
  check(SSL_CTX_set_cipher_list(ctx, all_cbc) == 1, "server cipher list");
  const char *cert =
      ecdsa ? "test-ca/ecdsa-p256/server.cert" : "test-ca/rsa/server.cert";
  const char *key =
      ecdsa ? "test-ca/ecdsa-p256/server.key" : "test-ca/rsa/server.key";
  check(SSL_CTX_use_certificate_chain_file(ctx, cert) == 1, "certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) == 1, "key");
  return ctx;
}

/* Two SSL objects. The client writes to `to_server`, which the server reads,
 * and the server writes to `to_client`. Memory BIOs, so nothing is lost and
 * nothing waits. The SSL objects own the BIOs. */
struct pair {
  SSL *client, *server;
  BIO *to_server, *to_client;
};

static void make_pair(struct pair *p, SSL_CTX *client_ctx,
                      SSL_CTX *server_ctx) {
  p->to_server = BIO_new(BIO_s_mem());
  p->to_client = BIO_new(BIO_s_mem());
  check(p->to_server != NULL && p->to_client != NULL, "BIO_new");
  /* An empty BIO means that there is nothing yet, and not the end. */
  BIO_set_mem_eof_return(p->to_server, -1);
  BIO_set_mem_eof_return(p->to_client, -1);
  p->client = SSL_new(client_ctx);
  p->server = SSL_new(server_ctx);
  check(p->client != NULL && p->server != NULL, "SSL_new");
  /* Each BIO is given to two SSL objects, so it needs a second reference. */
  check(BIO_up_ref(p->to_server) == 1, "BIO_up_ref");
  check(BIO_up_ref(p->to_client) == 1, "BIO_up_ref");
  SSL_set_bio(p->client, p->to_client, p->to_server);
  SSL_set_bio(p->server, p->to_server, p->to_client);
  SSL_set_connect_state(p->client);
  SSL_set_accept_state(p->server);
}

static void free_pair(struct pair *p) {
  SSL_free(p->client);
  SSL_free(p->server);
}

/* Goes on with the handshake. Returns 1 when it is done, 0 when it waits, and
 * -1 when it failed. The error is asked for at once, because the other side
 * uses the same BIOs. */
static int step(SSL *ssl) {
  int ret = SSL_do_handshake(ssl);
  if (ret == 1) {
    return 1;
  }
  int error = SSL_get_error(ssl, ret);
  return error == SSL_ERROR_WANT_READ ? 0 : -1;
}

/* Returns 1 when both sides are done. */
static int handshake(struct pair *p) {
  for (int i = 0; i < 10; i++) {
    int client = step(p->client);
    int server = step(p->server);
    if (client == 1 && server == 1) {
      return 1;
    }
    if (client < 0 || server < 0) {
      break;
    }
  }
  return 0;
}

/* Reads up to `want` bytes, and returns how many it read. */
static size_t read_bytes(SSL *ssl, unsigned char *buf, size_t want) {
  size_t got = 0;
  while (got < want) {
    int n = SSL_read(ssl, buf + got, (int)(want - got));
    if (n <= 0) {
      break;
    }
    got += (size_t)n;
  }
  ERR_clear_error();
  return got;
}

/* Takes what a BIO holds, up to `max` bytes. Returns how many. */
static size_t take(BIO *bio, unsigned char *buf, size_t max) {
  int n = BIO_read(bio, buf, (int)max);
  return n > 0 ? (size_t)n : 0;
}

static void drain(BIO *bio) {
  while (take(bio, scratch, sizeof(scratch)) > 0) {
  }
}

static unsigned long checksum(const unsigned char *buf, size_t n) {
  unsigned long sum = 0;
  for (size_t i = 0; i < n; i++) {
    sum += buf[i];
  }
  return sum;
}

static void exchange_size(struct pair *p, size_t n) {
  int wrote = SSL_write(p->client, payload, (int)n);
  size_t got = read_bytes(p->server, received, n);
  printf("  %zu bytes: client wrote %d, server read %zu, sum %lu\n", n, wrote,
         got, checksum(received, got));
  wrote = SSL_write(p->server, payload, (int)n);
  got = read_bytes(p->client, received, n);
  printf("  %zu bytes: server wrote %d, client read %zu, sum %lu\n", n, wrote,
         got, checksum(received, got));
}

/* One handshake, then writes in both directions for each size. */
static void exchange(const struct suite *s) {
  SSL_CTX *cctx = client_context(s->name);
  SSL_CTX *sctx = server_context(s->ecdsa);
  struct pair p;
  make_pair(&p, cctx, sctx);
  printf("%s\n", s->name);
  check(handshake(&p), "handshake");
  {
    printf("  connected, client cipher %s, server cipher %s, version %s\n",
           cipher_name(p.client), cipher_name(p.server),
           SSL_get_version(p.client));
    for (size_t i = 0; i < COUNT(sizes); i++) {
      exchange_size(&p, sizes[i]);
    }
  }
  free_pair(&p);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

/* A session from one connection, used by a second. Tickets, or session IDs
 * that the server keeps. */
static void resume(const struct suite *s, int tickets) {
  SSL_CTX *cctx = client_context(s->name);
  SSL_CTX *sctx = server_context(s->ecdsa);
  if (!tickets) {
    SSL_CTX_set_options(sctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(sctx, SSL_SESS_CACHE_SERVER);
  }
  printf("%s, %s\n", s->name, tickets ? "tickets" : "session IDs");
  struct pair first;
  make_pair(&first, cctx, sctx);
  check(handshake(&first), "first handshake");
  {
    printf("  first: connected, cipher %s\n", cipher_name(first.client));
    SSL_SESSION *session = SSL_get1_session(first.client);
    free_pair(&first);
    struct pair second;
    make_pair(&second, cctx, sctx);
    check(session != NULL && SSL_set_session(second.client, session) == 1,
          "SSL_set_session");
    SSL_SESSION_free(session);
    if (handshake(&second)) {
      printf("  second: connected, reused client %d, server %d, cipher %s\n",
             SSL_session_reused(second.client),
             SSL_session_reused(second.server), cipher_name(second.client));
    } else {
      printf("  second handshake failed\n");
    }
    free_pair(&second);
  }
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

/* The first reason of libssl. OpenSSL has one of libcrypto before it, and ours
 * does not decrypt with libcrypto. */
static int ssl_reason(void) {
  unsigned long error;
  while ((error = ERR_get_error()) != 0) {
    if (ERR_GET_LIB(error) == ERR_LIB_SSL) {
      break;
    }
  }
  ERR_clear_error();
  return ERR_GET_REASON(error);
}

/* One record of a connection is changed in flight: the IV, the first byte of
 * the ciphertext, or its last byte. The server's reason and the alert that it
 * sends are printed, and what the client then reads. */
static void tamper_one(struct pair *p, const char *where, size_t at_index) {
  static unsigned char record[512], alert[512];
  static const unsigned char message[] = "tamper me";
  unsigned char data[64];
  int wrote = SSL_write(p->client, message, sizeof(message) - 1);
  size_t len = take(p->to_server, record, sizeof(record));
  printf("  tamper the %s: client wrote %d, record %zu bytes, type %d, "
         "length %d\n",
         where, wrote, len, len >= 5 ? record[0] : -1,
         len >= 5 ? ((record[3] << 8) | record[4]) : -1);
  if (len < 22) {
    printf("  record too short\n");
    return;
  }
  size_t at = at_index == 0 ? 5 : at_index == 1 ? 21 : len - 1;
  record[at] ^= 0x01;
  check(BIO_write(p->to_server, record, (int)len) == (int)len, "BIO_write");

  int n = SSL_read(p->server, data, sizeof(data));
  int error = SSL_get_error(p->server, n);
  printf("  server read %d, error %d, reason %d\n", n, error, ssl_reason());

  size_t alert_len = take(p->to_client, alert, sizeof(alert));
  printf("  server sent %zu bytes: type %d, length %d\n", alert_len,
         alert_len >= 5 ? alert[0] : -1,
         alert_len >= 5 ? ((alert[3] << 8) | alert[4]) : -1);
  check(BIO_write(p->to_client, alert, (int)alert_len) == (int)alert_len,
        "BIO_write");

  n = SSL_read(p->client, data, sizeof(data));
  error = SSL_get_error(p->client, n);
  printf("  client read %d, error %d, reason %d\n", n, error, ssl_reason());
}

static void tamper(const struct suite *s) {
  SSL_CTX *cctx = client_context(s->name);
  /* Ours does not have it, and it changes the length of a record. */
  SSL_CTX_set_options(cctx, SSL_OP_NO_ENCRYPT_THEN_MAC);
  SSL_CTX *sctx = server_context(s->ecdsa);
  static const char *const where[] = {"IV", "ciphertext", "last byte"};
  printf("%s\n", s->name);
  for (size_t i = 0; i < COUNT(where); i++) {
    struct pair p;
    make_pair(&p, cctx, sctx);
    check(handshake(&p), "handshake");
    drain(p.to_server);
    drain(p.to_client);
    tamper_one(&p, where[i], i);
    free_pair(&p);
  }
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

static int is_tls12(const SSL_CIPHER *cipher) {
  /* The SHA-1 suites say TLSv1.0, the release that they came with. */
  return strcmp(SSL_CIPHER_get_version(cipher), "TLSv1.3") != 0;
}

static void try_server(SSL_CTX *cctx, SSL_CTX *sctx, const char *kind) {
  struct pair p;
  make_pair(&p, cctx, sctx);
  if (handshake(&p)) {
    printf("  %s server: connected, cipher %s\n", kind, cipher_name(p.client));
  } else {
    printf("  %s server: failed, reason %d\n", kind,
           ERR_GET_REASON(ERR_peek_error()));
    ERR_clear_error();
  }
  free_pair(&p);
}

/* A cipher list, the TLS 1.2 suites that it gives, and the handshakes with an
 * RSA server and with an ECDSA server. */
static void cipher_list_case(const char *list, SSL_CTX *rsa, SSL_CTX *ecdsa) {
  SSL_CTX *cctx = client_context(NULL);
  int set = SSL_CTX_set_cipher_list(cctx, list) == 1;
  ERR_clear_error();
  SSL *client = SSL_new(cctx);
  check(client != NULL, "SSL_new");
  STACK_OF(SSL_CIPHER) *ciphers = set ? SSL_get_ciphers(client) : NULL;
  int tls12 = 0, cbc = 0;
  for (int i = 0; ciphers != NULL && i < sk_SSL_CIPHER_num(ciphers); i++) {
    const SSL_CIPHER *cipher = sk_SSL_CIPHER_value(ciphers, i);
    if (is_tls12(cipher)) {
      tls12++;
      cbc += find_suite(SSL_CIPHER_get_name(cipher)) != NULL;
    }
  }
  printf("list \"%s\": set %d, tls12 %d, cbc %d\n", list, set, tls12, cbc);
  for (int i = 0; ciphers != NULL && i < sk_SSL_CIPHER_num(ciphers); i++) {
    const SSL_CIPHER *cipher = sk_SSL_CIPHER_value(ciphers, i);
    if (is_tls12(cipher)) {
      printf("  name %s\n", SSL_CIPHER_get_name(cipher));
    }
  }
  SSL_free(client);
  if (set) {
    try_server(cctx, rsa, "RSA");
    try_server(cctx, ecdsa, "ECDSA");
  }
  SSL_CTX_free(cctx);
}

static void ciphers_of(const char *const *lists, size_t count) {
  SSL_CTX *rsa = server_context(0);
  SSL_CTX *ecdsa = server_context(1);
  for (size_t i = 0; i < count; i++) {
    cipher_list_case(lists[i], rsa, ecdsa);
  }
  SSL_CTX_free(rsa);
  SSL_CTX_free(ecdsa);
}

/* The level's answer for the suite: whether the list sets, and whether the
 * suite is still one that the connection may use. */
static void level_case(const char *name, int level) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  check(ctx != NULL, "SSL_CTX_new");
  SSL_CTX_set_security_level(ctx, level);
  int set = SSL_CTX_set_cipher_list(ctx, name) == 1;
  ERR_clear_error();
  SSL *ssl = SSL_new(ctx);
  check(ssl != NULL, "SSL_new");
  STACK_OF(SSL_CIPHER) *usable = set ? SSL_get1_supported_ciphers(ssl) : NULL;
  int supported = 0;
  for (int i = 0; usable != NULL && i < sk_SSL_CIPHER_num(usable); i++) {
    if (strcmp(SSL_CIPHER_get_name(sk_SSL_CIPHER_value(usable, i)), name) ==
        0) {
      supported = 1;
    }
  }
  if (usable != NULL) {
    sk_SSL_CIPHER_free(usable);
  }
  printf("  level %d: set %d, security level %d, supported %d\n", level, set,
         SSL_CTX_get_security_level(ctx), supported);
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

static void properties(const struct suite *s) {
  uint8_t bytes[2] = {(uint8_t)(s->id >> 8), (uint8_t)(s->id & 0xff)};
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  check(ctx != NULL, "SSL_CTX_new");
  SSL *ssl = SSL_new(ctx);
  check(ssl != NULL, "SSL_new");
  const SSL_CIPHER *cipher = SSL_CIPHER_find(ssl, bytes);
  check(cipher != NULL, "SSL_CIPHER_find");
  int alg_bits = -1;
  int bits = SSL_CIPHER_get_bits(cipher, &alg_bits);
  printf("%s\n", SSL_CIPHER_get_name(cipher));
  printf("  standard %s\n", SSL_CIPHER_standard_name(cipher));
  printf("  protocol id 0x%04x\n", SSL_CIPHER_get_protocol_id(cipher));
  printf("  bits %d, alg bits %d\n", bits, alg_bits);
  printf("  version %s\n", SSL_CIPHER_get_version(cipher));
  printf("  auth nid %d, kx nid %d\n", SSL_CIPHER_get_auth_nid(cipher),
         SSL_CIPHER_get_kx_nid(cipher));
  printf("  cipher nid %d, digest nid %d\n", SSL_CIPHER_get_cipher_nid(cipher),
         SSL_CIPHER_get_digest_nid(cipher));
  const EVP_MD *md = SSL_CIPHER_get_handshake_digest(cipher);
  printf("  handshake digest %d, AEAD %d\n", md ? EVP_MD_get_type(md) : -1,
         SSL_CIPHER_is_aead(cipher));
  char *desc = SSL_CIPHER_description(cipher, NULL, 0);
  check(desc != NULL, "SSL_CIPHER_description");
  printf("  description %s", desc);
  OPENSSL_free(desc);
  SSL_free(ssl);
  SSL_CTX_free(ctx);
  for (int level = 0; level <= 5; level++) {
    level_case(s->name, level);
  }
}

/* A TCP connection to 127.0.0.1, or -1. */
static int connect_socket(const char *port) {
  struct addrinfo hints, *result = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo("127.0.0.1", port, &hints, &result) != 0) {
    return -1;
  }
  int fd = socket(result->ai_family, result->ai_socktype, result->ai_protocol);
  if (fd >= 0 && connect(fd, result->ai_addr, result->ai_addrlen) != 0) {
    close(fd);
    fd = -1;
  }
  freeaddrinfo(result);
  return fd;
}

/* The client of `serve`, which may use another libssl: every size is written,
 * and read back with the same sum. */
static void connect_mode(const char *port, const struct suite *s) {
  int fd = -1;
  for (int i = 0; i < 100 && fd < 0; i++) {
    fd = connect_socket(port);
    if (fd < 0) {
      usleep(50000); /* the server starts at the same time */
    }
  }
  check(fd >= 0, "connect");
  SSL_CTX *ctx = client_context(s->name);
  SSL *ssl = SSL_new(ctx);
  check(ssl != NULL && SSL_set_fd(ssl, fd) == 1, "SSL_set_fd");
  check(SSL_connect(ssl) == 1, "handshake");
  printf("connected, cipher %s, version %s\n", cipher_name(ssl),
         SSL_get_version(ssl));
  for (size_t i = 0; i < COUNT(sizes); i++) {
    int wrote = SSL_write(ssl, payload, (int)sizes[i]);
    size_t got = read_bytes(ssl, received, sizes[i]);
    printf("  %zu bytes: wrote %d, read back %zu, same %d\n", sizes[i], wrote,
           got, memcmp(payload, received, got) == 0);
  }
  printf("  shutdown %d\n", SSL_shutdown(ssl));
  printf("  shutdown %d\n", SSL_shutdown(ssl));
  SSL_free(ssl);
  SSL_CTX_free(ctx);
  close(fd);
}

/* One connection, which gets back what it sends. */
static void serve_mode(const char *port, const struct suite *s) {
  int listener = socket(AF_INET, SOCK_STREAM, 0);
  check(listener >= 0, "socket");
  int one = 1;
  setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons((uint16_t)atoi(port));
  check(bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == 0, "bind");
  check(listen(listener, 1) == 0, "listen");
  int fd = accept(listener, NULL, NULL);
  check(fd >= 0, "accept");
  close(listener);

  SSL_CTX *ctx = server_context(s->ecdsa);
  SSL *ssl = SSL_new(ctx);
  check(ssl != NULL && SSL_set_fd(ssl, fd) == 1, "SSL_set_fd");
  check(SSL_accept(ssl) == 1, "handshake");
  printf("connected, cipher %s, version %s\n", cipher_name(ssl),
         SSL_get_version(ssl));
  for (size_t i = 0; i < COUNT(sizes); i++) {
    size_t got = read_bytes(ssl, received, sizes[i]);
    printf("  read %zu, sum %lu, wrote %d\n", got, checksum(received, got),
           SSL_write(ssl, received, (int)got));
  }
  int end = SSL_read(ssl, received, 1);
  printf("  end: %d, error %d\n", end, SSL_get_error(ssl, end));
  printf("  shutdown %d\n", SSL_shutdown(ssl));
  SSL_free(ssl);
  SSL_CTX_free(ctx);
  close(fd);
}

int main(int argc, char **argv) {
  if (engine_lacks("cbc")) {
    return 0;
  }
  fill_payload();
  if (argc == 2 && strcmp(argv[1], "pairs") == 0) {
    for (size_t i = 0; i < COUNT(suites); i++) {
      exchange(&suites[i]);
    }
    return 0;
  }
  if (argc == 2 && strcmp(argv[1], "tamper") == 0) {
    for (size_t i = 0; i < COUNT(suites); i++) {
      tamper(&suites[i]);
    }
    return 0;
  }
  if (argc == 2 && strcmp(argv[1], "resume") == 0) {
    for (size_t i = 0; i < COUNT(suites); i++) {
      resume(&suites[i], 1);
      resume(&suites[i], 0);
    }
    return 0;
  }
  if (argc == 2 && strcmp(argv[1], "ciphers") == 0) {
    ciphers_of(exact_lists, COUNT(exact_lists));
    return 0;
  }
  if (argc == 2 && strcmp(argv[1], "aliases") == 0) {
    ciphers_of(alias_lists, COUNT(alias_lists));
    return 0;
  }
  if (argc == 2 && strcmp(argv[1], "properties") == 0) {
    for (size_t i = 0; i < COUNT(suites); i++) {
      properties(&suites[i]);
    }
    return 0;
  }
  if (argc == 4 && strcmp(argv[1], "connect") == 0) {
    const struct suite *s = find_suite(argv[3]);
    if (s != NULL) {
      connect_mode(argv[2], s);
      return 0;
    }
  }
  if (argc == 4 && strcmp(argv[1], "serve") == 0) {
    const struct suite *s = find_suite(argv[3]);
    if (s != NULL) {
      serve_mode(argv[2], s);
      return 0;
    }
  }
  fprintf(stderr,
          "usage: %s pairs|tamper|resume|ciphers|aliases|properties|"
          "connect PORT SUITE|serve PORT SUITE\n",
          argv[0]);
  return 2;
}
