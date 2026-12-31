/**
 * The record padding callback, for TLS 1.3, and the record lengths on the wire.
 * The callback's arguments and results are printed, and so are the record
 * lengths that the client writes. The output must be the same with OpenSSL's
 * libssl and with ours.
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

/** The padding that the callback gives, as the test sets it. */
static size_t pad_by = 0;
/** The block size that the client has before its handshake, or 0 for none. */
static size_t block_size = 0;
/** The client, which the callback must get. */
static const SSL *client_ssl = NULL;
/** The argument that the callback must get. */
static int callback_arg = 42;
static int callback_calls = 0;

static size_t padding_cb(SSL *ssl, int type, size_t len, void *arg) {
  callback_calls++;
  /* The length of a handshake record depends on the cipher suite, which is not
   * compared. */
  if (type == SSL3_RT_HANDSHAKE) {
    printf("padding callback: handshake, %s, %s\n",
           ssl == client_ssl ? "client" : "other ssl",
           arg == &callback_arg ? "argument" : "other argument");
  } else {
    printf("padding callback: type %d length %zu, %s, %s\n", type, len,
           ssl == client_ssl ? "client" : "other ssl",
           arg == &callback_arg ? "argument" : "other argument");
  }
  if (pad_by == 0) {
    return 0;
  }
  if (pad_by == 1) {
    return 7;
  }
  return pad_by;
}

struct pair {
  SSL_CTX *client_ctx;
  SSL_CTX *server_ctx;
  SSL *client;
  SSL *server;
  BIO *server_end;
};

static void versions(SSL_CTX *ctx, int version) {
  check(SSL_CTX_set_min_proto_version(ctx, version) == 1, "min version");
  check(SSL_CTX_set_max_proto_version(ctx, version) == 1, "max version");
}

/** Make the pair, and connect it. The callback is set on the client before the
 * handshake only when `before` is set. */
static void connect_pair(struct pair *p, int version, int before) {
  p->client_ctx = SSL_CTX_new(TLS_client_method());
  p->server_ctx = SSL_CTX_new(TLS_server_method());
  check(p->client_ctx != NULL && p->server_ctx != NULL, "SSL_CTX_new");
  versions(p->client_ctx, version);
  versions(p->server_ctx, version);
  check(SSL_CTX_use_certificate_chain_file(p->server_ctx,
                                           "test-ca/rsa/server.cert") == 1,
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(p->server_ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM) == 1,
        "key");
  BIO *client_end = NULL;
  check(BIO_new_bio_pair(&client_end, 65536, &p->server_end, 65536) == 1,
        "bio pair");
  p->client = SSL_new(p->client_ctx);
  p->server = SSL_new(p->server_ctx);
  check(p->client != NULL && p->server != NULL, "SSL_new");
  client_ssl = p->client;
  if (block_size > 0) {
    check(SSL_set_block_padding(p->client, block_size) == 1, "block padding");
  }
  SSL_set_bio(p->client, client_end, client_end);
  SSL_set_bio(p->server, p->server_end, p->server_end);
  SSL_set_connect_state(p->client);
  SSL_set_accept_state(p->server);
  if (before) {
    SSL_set_record_padding_callback(p->client, padding_cb);
    SSL_set_record_padding_callback_arg(p->client, &callback_arg);
  }
  for (int i = 0; i < 40; i++) {
    int a = SSL_do_handshake(p->client);
    int b = SSL_do_handshake(p->server);
    if (a == 1 && b == 1) {
      break;
    }
  }
  printf("connected %d %d\n", SSL_is_init_finished(p->client) != 0,
         SSL_is_init_finished(p->server) != 0);
  /* Discard what the handshake left in the pipe, and print nothing of it. */
  unsigned char drain[65536];
  while (BIO_pending(p->server_end) > 0) {
    if (BIO_read(p->server_end, drain, sizeof(drain)) <= 0) {
      break;
    }
  }
}

/** Print the record headers that the client has written. */
static void print_records(struct pair *p) {
  unsigned char buf[70000];
  int n = BIO_read(p->server_end, buf, sizeof(buf));
  if (n <= 0) {
    printf("no records\n");
    return;
  }
  size_t offset = 0;
  while (offset + 5 <= (size_t)n) {
    size_t len = ((size_t)buf[offset + 3] << 8) | buf[offset + 4];
    printf("record type %d version 0x%02x%02x length %zu\n", buf[offset],
           buf[offset + 1], buf[offset + 2], len);
    offset += 5 + len;
  }
}

static void free_pair(struct pair *p) {
  SSL_free(p->client);
  SSL_free(p->server);
  SSL_CTX_free(p->client_ctx);
  SSL_CTX_free(p->server_ctx);
}

/** The records for the data that the client writes with the callback set before
 * the handshake. */
static void run_tls13(void) {
  printf("== TLS 1.3 with the callback\n");
  struct pair p;
  memset(&p, 0, sizeof(p));
  pad_by = 1;
  connect_pair(&p, TLS1_3_VERSION, 1);
  printf("argument kept %d\n",
         SSL_get_record_padding_callback_arg(p.client) == &callback_arg);

  pad_by = 1;
  check(SSL_write(p.client, "hello", 5) == 5, "write");
  print_records(&p);

  pad_by = 1 << 20;
  unsigned char big[100];
  memset(big, 'x', sizeof(big));
  check(SSL_write(p.client, big, sizeof(big)) == 100, "write big");
  print_records(&p);

  pad_by = 0;
  check(SSL_write(p.client, "hello", 5) == 5, "write zero");
  print_records(&p);

  printf("calls %d\n", callback_calls);
  free_pair(&p);
}

/** The callback is set before the handshake and gives no padding, so the block
 * size is not used. */
static void run_block_size_replaced(void) {
  printf("== block padding is replaced by the callback\n");
  struct pair p;
  memset(&p, 0, sizeof(p));
  pad_by = 0;
  block_size = 64;
  connect_pair(&p, TLS1_3_VERSION, 1);
  check(SSL_write(p.client, "hello", 5) == 5, "write");
  print_records(&p);
  free_pair(&p);
  block_size = 0;
}

/** Without a callback, the block size applies. */
static void run_block_size_alone(void) {
  printf("== block padding alone\n");
  struct pair p;
  memset(&p, 0, sizeof(p));
  block_size = 64;
  connect_pair(&p, TLS1_3_VERSION, 0);
  check(SSL_write(p.client, "hello", 5) == 5, "write");
  print_records(&p);
  free_pair(&p);
  block_size = 0;
}

/** The callback that is set after the handshake applies to no record. */
static void run_set_after_handshake(void) {
  printf("== set after the handshake\n");
  struct pair p;
  memset(&p, 0, sizeof(p));
  pad_by = 1;
  callback_calls = 0;
  connect_pair(&p, TLS1_3_VERSION, 0);
  SSL_set_record_padding_callback(p.client, padding_cb);
  check(SSL_write(p.client, "hello", 5) == 5, "write");
  print_records(&p);
  printf("calls %d\n", callback_calls);
  free_pair(&p);
}

/** The callback sees the alert of the close, and the handshake when it is set
 * before it. */
static void run_shutdown_and_handshake(void) {
  printf("== set before the handshake, and the close\n");
  struct pair p;
  memset(&p, 0, sizeof(p));
  pad_by = 1;
  callback_calls = 0;
  connect_pair(&p, TLS1_3_VERSION, 1);
  check(SSL_write(p.client, "hello", 5) == 5, "write");
  print_records(&p);
  printf("shutdown %d\n", SSL_shutdown(p.client));
  print_records(&p);
  free_pair(&p);
}

/** TLS 1.2 has no padding of records, so the callback is never called. */
static void run_tls12(void) {
  printf("== TLS 1.2\n");
  struct pair p;
  memset(&p, 0, sizeof(p));
  pad_by = 1;
  connect_pair(&p, TLS1_2_VERSION, 1);
  callback_calls = 0;
  check(SSL_write(p.client, "hello", 5) == 5, "write");
  print_records(&p);
  printf("calls %d\n", callback_calls);
  free_pair(&p);
}

/** The return value of the setter. A NULL object is not passed here:
 * OpenSSL 3.0 crashes on it. */
static void run_null_and_return(void) {
  printf("== return values\n");
  struct pair p;
  memset(&p, 0, sizeof(p));
  connect_pair(&p, TLS1_3_VERSION, 0);
  printf("set %d\n", SSL_set_record_padding_callback(p.client, NULL));
  free_pair(&p);
}

/** KeyUpdate. The keys that follow it are installed while the callback is set,
 * so they keep it. */
static void run_key_update(void) {
  printf("== key update\n");
  struct pair p;
  memset(&p, 0, sizeof(p));
  pad_by = 1;
  connect_pair(&p, TLS1_3_VERSION, 1);
  check(SSL_write(p.client, "hello", 5) == 5, "write");
  print_records(&p);
  check(SSL_key_update(p.client, SSL_KEY_UPDATE_REQUESTED) == 1, "key update");
  check(SSL_write(p.client, "hello", 5) == 5, "write after update");
  print_records(&p);
  free_pair(&p);
}

/** SSL_dup copies the message callback and not the padding callback, as OpenSSL
 * does. The dup of a client with a padding callback has none. */
static void run_dup(void) {
  printf("== dup\n");
  struct pair p;
  memset(&p, 0, sizeof(p));
  pad_by = 1;
  p.client_ctx = SSL_CTX_new(TLS_client_method());
  p.server_ctx = SSL_CTX_new(TLS_server_method());
  check(p.client_ctx != NULL && p.server_ctx != NULL, "SSL_CTX_new");
  versions(p.client_ctx, TLS1_3_VERSION);
  versions(p.server_ctx, TLS1_3_VERSION);
  check(SSL_CTX_use_certificate_chain_file(p.server_ctx,
                                           "test-ca/rsa/server.cert") == 1,
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(p.server_ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM) == 1,
        "key");
  SSL *original = SSL_new(p.client_ctx);
  check(original != NULL, "SSL_new");
  SSL_set_record_padding_callback(original, padding_cb);
  SSL_set_record_padding_callback_arg(original, &callback_arg);
  p.client = SSL_dup(original);
  SSL_free(original);
  check(p.client != NULL, "SSL_dup");
  client_ssl = p.client;
  BIO *client_end = NULL;
  check(BIO_new_bio_pair(&client_end, 65536, &p.server_end, 65536) == 1,
        "bio pair");
  p.server = SSL_new(p.server_ctx);
  check(p.server != NULL, "server");
  SSL_set_bio(p.client, client_end, client_end);
  SSL_set_bio(p.server, p.server_end, p.server_end);
  SSL_set_connect_state(p.client);
  SSL_set_accept_state(p.server);
  for (int i = 0; i < 40; i++) {
    int a = SSL_do_handshake(p.client);
    int b = SSL_do_handshake(p.server);
    if (a == 1 && b == 1) {
      break;
    }
  }
  printf("connected %d %d\n", SSL_is_init_finished(p.client) != 0,
         SSL_is_init_finished(p.server) != 0);
  unsigned char drain[65536];
  while (BIO_pending(p.server_end) > 0) {
    if (BIO_read(p.server_end, drain, sizeof(drain)) <= 0) {
      break;
    }
  }
  check(SSL_write(p.client, "hello", 5) == 5, "write");
  print_records(&p);
  printf("calls %d\n", callback_calls);
  free_pair(&p);
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  run_tls13();
  run_block_size_replaced();
  run_block_size_alone();
  run_set_after_handshake();
  run_shutdown_and_handshake();
  run_tls12();
  run_null_and_return();
  run_key_update();
  run_dup();
  return 0;
}
