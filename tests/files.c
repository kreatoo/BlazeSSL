/**
 * Certificates and keys from files, with and without passwords, and the small
 * functions that go with them.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

/* What happened, and the last reason on the queue. */
static void show(const char *what, int ret) {
  unsigned long error = ERR_peek_last_error();
  printf("  %s: %d", what, ret);
  if (error != 0) {
    printf(", library %d, reason %d", ERR_GET_LIB(error),
           ERR_GET_REASON(error));
  }
  printf("\n");
  ERR_clear_error();
}

static char directory[] = "/tmp/blaze-files-XXXXXX";

static const char *path(const char *name) {
  static char out[4][128];
  static int next;
  next = (next + 1) % 4;
  snprintf(out[next], sizeof(out[next]), "%s/%s", directory, name);
  return out[next];
}

static int password(char *buffer, int size, int writing, void *data) {
  printf("  asked for a password, size %d, writing %d, data %s\n", size,
         writing, data ? (const char *)data : "(none)");
  if (data == NULL) {
    return 0;
  }
  snprintf(buffer, size, "%s", (const char *)data);
  return strlen(buffer);
}

static void write_files(void) {
  check(mkdtemp(directory) != NULL, "directory");
  BIO *in = BIO_new_file("test-ca/rsa/server.key", "r");
  EVP_PKEY *key = PEM_read_bio_PrivateKey(in, NULL, NULL, NULL);
  BIO_free(in);
  in = BIO_new_file("test-ca/rsa/server.cert", "r");
  X509 *cert = PEM_read_bio_X509(in, NULL, NULL, NULL);
  X509 *issuer = PEM_read_bio_X509(in, NULL, NULL, NULL);
  BIO_free(in);
  check(key != NULL && cert != NULL && issuer != NULL, "input");

  BIO *out = BIO_new_file(path("encrypted.key"), "w");
  check(PEM_write_bio_PKCS8PrivateKey(out, key, EVP_aes_256_cbc(), "secret", 6,
                                      NULL, NULL),
        "encrypted.key");
  BIO_free(out);
  out = BIO_new_file(path("traditional.key"), "w");
  check(PEM_write_bio_PrivateKey_traditional(out, key, EVP_aes_128_cbc(),
                                             (unsigned char *)"secret", 6, NULL,
                                             NULL),
        "traditional.key");
  BIO_free(out);
  out = BIO_new_file(path("der.key"), "wb");
  check(i2d_PrivateKey_bio(out, key), "der.key");
  BIO_free(out);
  out = BIO_new_file(path("der.cert"), "wb");
  check(i2d_X509_bio(out, cert), "der.cert");
  BIO_free(out);
  out = BIO_new_file(path("trusted.cert"), "w");
  check(PEM_write_bio_X509_AUX(out, cert), "trusted.cert");
  BIO_free(out);
  out = BIO_new_file(path("text.cert"), "w");
  BIO_puts(out, "Some text first\n");
  PEM_write_bio_X509(out, cert);
  BIO_puts(out, "and in between\n");
  PEM_write_bio_X509(out, issuer);
  BIO_puts(out, "and at the end\n");
  BIO_free(out);
  out = BIO_new_file(path("broken.cert"), "w");
  PEM_write_bio_X509(out, cert);
  BIO_puts(out,
           "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
  BIO_free(out);
  out = BIO_new_file(path("empty"), "w");
  BIO_free(out);
  EVP_PKEY_free(key);
  X509_free(cert);
  X509_free(issuer);
}

static void keys(void) {
  printf("keys\n");
  static const char *const names[] = {"encrypted.key", "traditional.key"};
  for (int i = 0; i < 2; i++) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    printf(" %s\n", names[i]);
    SSL_CTX_set_default_passwd_cb(ctx, password);
    show("no password",
         SSL_CTX_use_PrivateKey_file(ctx, path(names[i]), SSL_FILETYPE_PEM));
    SSL_CTX_set_default_passwd_cb_userdata(ctx, "wrong!");
    show("wrong password",
         SSL_CTX_use_PrivateKey_file(ctx, path(names[i]), SSL_FILETYPE_PEM));
    SSL_CTX_set_default_passwd_cb_userdata(ctx, "secret");
    show("right password",
         SSL_CTX_use_PrivateKey_file(ctx, path(names[i]), SSL_FILETYPE_PEM));
    /* without a callback, the data is the password */
    SSL_CTX_set_default_passwd_cb(ctx, NULL);
    show("only data",
         SSL_CTX_use_PrivateKey_file(ctx, path(names[i]), SSL_FILETYPE_PEM));
    SSL *ssl = SSL_new(ctx);
    printf("  inherited %d %d\n", SSL_get_default_passwd_cb(ssl) == NULL,
           strcmp(SSL_get_default_passwd_cb_userdata(ssl), "secret") == 0);
    SSL_set_default_passwd_cb(ssl, password);
    show("connection",
         SSL_use_PrivateKey_file(ssl, path(names[i]), SSL_FILETYPE_PEM));
    printf("  the context's is unchanged %d\n",
           SSL_CTX_get_default_passwd_cb(ctx) == NULL);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
  }

  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  show("DER",
       SSL_CTX_use_PrivateKey_file(ctx, path("der.key"), SSL_FILETYPE_ASN1));
  show("DER as PEM",
       SSL_CTX_use_PrivateKey_file(ctx, path("der.key"), SSL_FILETYPE_PEM));
  show("missing",
       SSL_CTX_use_PrivateKey_file(ctx, path("missing"), SSL_FILETYPE_PEM));
  show("empty",
       SSL_CTX_use_PrivateKey_file(ctx, path("empty"), SSL_FILETYPE_PEM));
  show("no such type", SSL_CTX_use_PrivateKey_file(ctx, path("der.key"), 77));
  SSL_CTX_free(ctx);
}

static int chain_length(SSL_CTX *ctx) {
  STACK_OF(X509) *chain = NULL;
  SSL_CTX_get0_chain_certs(ctx, &chain);
  return chain == NULL ? -1 : sk_X509_num(chain);
}

static void certificates(void) {
  printf("certificates\n");
  static const struct {
    const char *name;
    int type;
  } files[] = {
      {"der.cert", SSL_FILETYPE_ASN1},    {"der.cert", SSL_FILETYPE_PEM},
      {"trusted.cert", SSL_FILETYPE_PEM}, {"text.cert", SSL_FILETYPE_PEM},
      {"broken.cert", SSL_FILETYPE_PEM},  {"empty", SSL_FILETYPE_PEM},
      {"missing", SSL_FILETYPE_PEM},      {"der.cert", 77}};
  for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
    printf(" %s, type %d\n", files[i].name, files[i].type);
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    SSL *ssl = SSL_new(ctx);
    show("one",
         SSL_CTX_use_certificate_file(ctx, path(files[i].name), files[i].type));
    show("one, connection",
         SSL_use_certificate_file(ssl, path(files[i].name), files[i].type));
    if (files[i].type == SSL_FILETYPE_PEM) {
      show("chain",
           SSL_CTX_use_certificate_chain_file(ctx, path(files[i].name)) == 1);
      printf("  others in the chain %d\n", chain_length(ctx));
      show("chain, connection",
           SSL_use_certificate_chain_file(ssl, path(files[i].name)) == 1);
    }
    printf("  there is a certificate %d %d\n",
           SSL_CTX_get0_certificate(ctx) != NULL,
           SSL_get_certificate(ssl) != NULL);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
  }
}

static void descriptors(void) {
  printf("descriptors\n");
  int pair[2];
  check(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "socketpair");
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(ctx);
#define SHOW(what)                                                             \
  printf("  %s: %d %d %d, same BIO %d\n", what,                                \
         SSL_get_fd(ssl) == pair[0]   ? 0                                      \
         : SSL_get_fd(ssl) == pair[1] ? 1                                      \
                                      : SSL_get_fd(ssl),                       \
         SSL_get_rfd(ssl) == pair[0]   ? 0                                     \
         : SSL_get_rfd(ssl) == pair[1] ? 1                                     \
                                       : SSL_get_rfd(ssl),                     \
         SSL_get_wfd(ssl) == pair[0]   ? 0                                     \
         : SSL_get_wfd(ssl) == pair[1] ? 1                                     \
                                       : SSL_get_wfd(ssl),                     \
         SSL_get_rbio(ssl) == SSL_get_wbio(ssl))
  SHOW("none");
  SSL_set_fd(ssl, pair[0]);
  SHOW("both");
  SSL_set_wfd(ssl, pair[1]);
  SHOW("another to write");
  SSL_set_rfd(ssl, pair[1]);
  SHOW("another to read");
  BIO *memory = BIO_new(BIO_s_mem());
  SSL_set_bio(ssl, memory, memory);
  SHOW("memory");
  SSL_free(ssl);
  SSL_CTX_free(ctx);
  /* they were not ours to close */
  printf("  still open %d %d\n", close(pair[0]) == 0, close(pair[1]) == 0);
}

static void small(void) {
  printf("small\n");
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL_CTX_set_quiet_shutdown(ctx, 7);
  SSL *ssl = SSL_new(ctx);
  printf("  quiet %d %d\n", SSL_CTX_get_quiet_shutdown(ctx),
         SSL_get_quiet_shutdown(ssl));
  SSL_set_quiet_shutdown(ssl, 0);
  printf("  quiet %d %d\n", SSL_CTX_get_quiet_shutdown(ctx),
         SSL_get_quiet_shutdown(ssl));
  printf("  timeout %ld\n", SSL_get_default_timeout(ssl));
  printf("  state \"%s\", \"%s\"\n", SSL_state_string_long(ssl),
         SSL_state_string(ssl));
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

static const char *const lines[] = {
    "CLIENT_RANDOM ",
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET ",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET ",
    "CLIENT_TRAFFIC_SECRET_0 ",
    "SERVER_TRAFFIC_SECRET_0 ",
    "EXPORTER_SECRET ",
};
#define LINES (sizeof(lines) / sizeof(lines[0]))
static char logged[2][LINES][256];
static int extra;

static void key_log(const SSL *ssl, const char *line) {
  for (size_t i = 0; i < LINES; i++) {
    if (strncmp(line, lines[i], strlen(lines[i])) == 0) {
      snprintf(logged[SSL_is_server(ssl)][i], sizeof(logged[0][0]), "%s", line);
      return;
    }
  }
  extra++;
}

static int run(SSL *client, SSL *server) {
  for (int i = 0; i < 10; i++) {
    int a = SSL_do_handshake(client), b = SSL_do_handshake(server);
    if (a == 1 && b == 1) {
      ERR_clear_error();
      return 1;
    }
  }
  return 0;
}

static void export_both(SSL *client, SSL *server, const char *label,
                        const char *context, int use) {
  unsigned char out[2][40] = {{0}, {0}};
  int a = SSL_export_keying_material(client, out[0], 40, label, strlen(label),
                                     (const unsigned char *)context,
                                     strlen(context), use);
  int b = SSL_export_keying_material(server, out[1], 40, label, strlen(label),
                                     (const unsigned char *)context,
                                     strlen(context), use);
  static const unsigned char zero[40];
  printf("  export \"%s\" \"%s\" %d: %d %d, same %d, zero %d\n", label, context,
         use, a, b, memcmp(out[0], out[1], 40) == 0,
         memcmp(out[0], zero, 40) == 0);
  ERR_clear_error();
}

static void connections(int version) {
  printf("connections, %x\n", version);
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  check(SSL_CTX_load_verify_locations(client_ctx, "test-ca/rsa/ca.cert", NULL),
        "CA");
  SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
  check(
      SSL_CTX_use_certificate_chain_file(server_ctx, "test-ca/rsa/server.cert"),
      "certificate");
  SSL_CTX_set_default_passwd_cb_userdata(server_ctx, "secret");
  check(SSL_CTX_use_PrivateKey_file(server_ctx, path("encrypted.key"),
                                    SSL_FILETYPE_PEM),
        "key");
  SSL_CTX_set_max_proto_version(client_ctx, version);
  SSL_CTX_set_min_proto_version(client_ctx, version);
  SSL_CTX_set_keylog_callback(client_ctx, key_log);
  SSL_CTX_set_keylog_callback(server_ctx, key_log);
  printf("  callback %d\n", SSL_CTX_get_keylog_callback(client_ctx) == key_log);

  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  export_both(client, server, "EXPERIMENTAL early", "", 0);

  /* the same objects again, after closing and without */
  for (int round = 0; round < 4; round++) {
    printf(" round %d\n", round);
    memset(logged, 0, sizeof(logged));
    extra = 0;
    BIO *a, *b;
    check(BIO_new_bio_pair(&a, 0, &b, 0), "BIO pair");
    SSL_set_bio(client, a, a);
    SSL_set_bio(server, b, b);
    check(run(client, server), "handshake");
    printf("  resumed %d %d, state \"%s\"\n", SSL_session_reused(client),
           SSL_session_reused(server), SSL_state_string_long(client));
    for (size_t i = 0; i < LINES; i++) {
      printf("  %s%zu %zu, same %d\n", lines[i], strlen(logged[0][i]),
             strlen(logged[1][i]), strcmp(logged[0][i], logged[1][i]) == 0);
    }
    printf("  other lines %d\n", extra);

    export_both(client, server, "EXPERIMENTAL test", "", 0);
    export_both(client, server, "EXPERIMENTAL test", "", 1);
    export_both(client, server, "EXPERIMENTAL test", "some", 1);
    export_both(client, server, "EXPERIMENTAL test", "some", 0);
    export_both(client, server, "client finished", "", 0);

    char buffer[8];
    check(SSL_write(server, "hello", 5) == 5, "write");
    printf("  read %d\n", SSL_read(client, buffer, sizeof(buffer)));
    if (round % 2 == 0) {
      SSL_shutdown(client);
      SSL_shutdown(server);
    }
    printf("  clear %d %d", SSL_clear(client), SSL_clear(server));
    printf(", state \"%s\", shutdown %d, session %d, certificate %d, version "
           "%s\n",
           SSL_state_string_long(client), SSL_get_shutdown(client),
           SSL_get_session(client) != NULL,
           SSL_get0_peer_certificate(server) != NULL,
           SSL_is_init_finished(client) ? "finished" : "not finished");
    ERR_clear_error();
  }
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  write_files();
  keys();
  certificates();
  descriptors();
  small();
  connections(TLS1_2_VERSION);
  connections(TLS1_3_VERSION);

  static const char *const names[] = {
      "encrypted.key", "traditional.key", "der.key",     "der.cert",
      "trusted.cert",  "text.cert",       "broken.cert", "empty"};
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    unlink(path(names[i]));
  }
  rmdir(directory);
  return 0;
}
