/**
 * `SSL_SESSION` as text and PEM: printing, the keylog line, and the functions
 * that read and write it. Values that differ between runs (session ids, master
 * keys, ticket bytes, start times) are masked the same way on both sides, but
 * their presence is not.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>

#if OPENSSL_VERSION_NUMBER < 0x30300000L
#define SSL_SESSION_set_time_ex SSL_SESSION_set_time
#endif
#if OPENSSL_VERSION_NUMBER < 0x30200000L
#define d2i_SSL_SESSION_ex(a, pp, len, libctx, propq)                          \
  d2i_SSL_SESSION(a, pp, len)
#endif

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

/* The text that SSL_SESSION_print writes, as a string that the caller frees. */
static char *render(const SSL_SESSION *sess, int *ok) {
  BIO *mem = BIO_new(BIO_s_mem());
  check(mem != NULL, "BIO");
  *ok = SSL_SESSION_print(mem, sess);
  char *data = NULL;
  long len = BIO_get_mem_data(mem, &data);
  char *copy = malloc(len + 1);
  check(copy != NULL, "malloc");
  memcpy(copy, data, len);
  copy[len] = '\0';
  BIO_free(mem);
  return copy;
}

static int is_hex(char c) {
  return isdigit((unsigned char)c) || (c >= 'A' && c <= 'F');
}

/* Print one line, replacing the values that follow a label. */
static void print_masked_line(const char *line) {
  static const struct {
    const char *label;
    int digits;
    const char *shown;
  } masks[] = {{"Session-ID:", 0, "<hex>"},
               {"Master-Key:", 0, "<hex>"},
               {"Resumption PSK:", 0, "<hex>"},
               {"Start Time:", 1, "<time>"}};
  size_t n = strlen(line);
  /* a line of a ticket dump: "    0000 - ..." */
  if (n >= 11 && strncmp(line, "    ", 4) == 0 && is_hex(line[4]) &&
      is_hex(line[5]) && is_hex(line[6]) && is_hex(line[7]) &&
      strncmp(line + 8, " - ", 3) == 0) {
    printf("    <dump>\n");
    return;
  }
  size_t i = 0;
  while (i < n) {
    int matched = 0;
    for (size_t m = 0; m < sizeof(masks) / sizeof(masks[0]) && !matched; m++) {
      size_t len = strlen(masks[m].label);
      if (strncmp(line + i, masks[m].label, len) != 0) {
        continue;
      }
      fputs(masks[m].label, stdout);
      i += len;
      while (i < n && line[i] == ' ') {
        putchar(' ');
        i++;
      }
      size_t start = i;
      while (i < n && (masks[m].digits ? isdigit((unsigned char)line[i])
                                       : is_hex(line[i]))) {
        i++;
      }
      if (i > start) {
        fputs(masks[m].shown, stdout);
      }
      matched = 1;
    }
    if (!matched) {
      putchar(line[i]);
      i++;
    }
  }
  putchar('\n');
}

static void print_masked(const char *text) {
  const char *line = text;
  while (*line) {
    const char *end = strchr(line, '\n');
    size_t len = end ? (size_t)(end - line) : strlen(line);
    char *copy = malloc(len + 1);
    check(copy != NULL, "malloc");
    memcpy(copy, line, len);
    copy[len] = '\0';
    print_masked_line(copy);
    free(copy);
    if (!end) {
      break;
    }
    line = end + 1;
  }
}

static void show_raw(const char *label, const SSL_SESSION *sess) {
  int ok;
  char *text = render(sess, &ok);
  printf("%s: print %d\n%s", label, ok, text);
  free(text);
}

static void show_masked(const char *label, const SSL_SESSION *sess) {
  int ok;
  char *text = render(sess, &ok);
  printf("%s: print %d\n", label, ok);
  print_masked(text);
  free(text);
}

/* The lines of a PEM block that frame it, which are the same for both. */
static void pem_frame(BIO *mem) {
  char *data = NULL;
  long len = BIO_get_mem_data(mem, &data);
  char *copy = malloc(len + 1);
  check(copy != NULL, "malloc");
  memcpy(copy, data, len);
  copy[len] = '\0';
  for (char *line = strtok(copy, "\n"); line != NULL;
       line = strtok(NULL, "\n")) {
    if (strncmp(line, "-----", 5) == 0) {
      printf("pem line: %s\n", line);
    }
  }
  free(copy);
}

static void same(const char *what, const char *a, const char *b) {
  printf("%s: %s\n", what, strcmp(a, b) == 0 ? "same" : "different");
}

/* A session made by hand, so that everything in it is known. */
static void constructed(void) {
  SSL_SESSION *sess = SSL_SESSION_new();
  check(sess != NULL, "SSL_SESSION_new");
  const unsigned char id[] = {1, 2, 3, 4};
  check(SSL_SESSION_set1_id(sess, id, sizeof(id)), "set1_id");
  check(SSL_SESSION_set1_id_context(sess, (const unsigned char *)"ctx", 3),
        "set1_id_context");
  check(SSL_SESSION_set_protocol_version(sess, TLS1_3_VERSION), "version");
  check(SSL_SESSION_set_time_ex(sess, 1700000000) == 1700000000, "time");
  check(SSL_SESSION_set_timeout(sess, 3600), "timeout");
  check(SSL_SESSION_set_max_early_data(sess, 16384), "early data");
  show_raw("constructed", sess);

  BIO *mem = BIO_new(BIO_s_mem());
  printf("keylog without master key: %d\n",
         SSL_SESSION_print_keylog(mem, sess));
  char *data = NULL;
  printf("keylog bytes: %ld\n", BIO_get_mem_data(mem, &data));
  BIO_free(mem);

  /* PEM, through memory and through a file */
  mem = BIO_new(BIO_s_mem());
  printf("write pem without a cipher: %d\n",
         PEM_write_bio_SSL_SESSION(mem, sess));
  unsigned long code = ERR_peek_error();
  printf("lib %d reason %d\n", ERR_GET_LIB(code), ERR_GET_REASON(code));
  ERR_clear_error();
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(ctx);
  const SSL_CIPHER *cipher =
      SSL_CIPHER_find(ssl, (const unsigned char *)"\x13\x01");
  check(cipher != NULL && SSL_SESSION_set_cipher(sess, cipher), "cipher");
  SSL_free(ssl);
  SSL_CTX_free(ctx);
  show_raw("with a cipher", sess);
  printf("write pem: %d\n", PEM_write_bio_SSL_SESSION(mem, sess));
  pem_frame(mem);
  SSL_SESSION *back = PEM_read_bio_SSL_SESSION(mem, NULL, NULL, NULL);
  check(back != NULL, "read pem");
  int ok;
  char *original = render(sess, &ok), *read_back = render(back, &ok);
  same("pem round trip", original, read_back);
  free(read_back);
  SSL_SESSION_free(back);
  BIO_free(mem);

  FILE *file = tmpfile();
  check(file != NULL, "tmpfile");
  printf("write pem file: %d\n", PEM_write_SSL_SESSION(file, sess));
  rewind(file);
  back = PEM_read_SSL_SESSION(file, NULL, NULL, NULL);
  fclose(file);
  check(back != NULL, "read pem file");
  read_back = render(back, &ok);
  same("pem file round trip", original, read_back);
  free(read_back);
  SSL_SESSION_free(back);

  /* A block that is not a session. */
  mem = BIO_new(BIO_s_mem());
  BIO_puts(mem,
           "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
  back = PEM_read_bio_SSL_SESSION(mem, NULL, NULL, NULL);
  printf("wrong label: %d reason %d\n", back == NULL,
         ERR_GET_REASON(ERR_peek_error()));
  ERR_clear_error();
  BIO_free(mem);
  mem = BIO_new(BIO_s_mem());
  back = PEM_read_bio_SSL_SESSION(mem, NULL, NULL, NULL);
  printf("no block: %d reason %d\n", back == NULL,
         ERR_GET_REASON(ERR_peek_error()));
  ERR_clear_error();
  BIO_free(mem);

  /* DER, which OpenSSL and ours encode differently but read back the same. */
  unsigned char *der = NULL;
  int len = i2d_SSL_SESSION(sess, &der);
  check(len > 0, "i2d");
  const unsigned char *p = der;
  back = d2i_SSL_SESSION_ex(NULL, &p, len, NULL, NULL);
  printf("d2i_ex: %d, all read %d\n", back != NULL, p == der + len);
  check(back != NULL, "d2i_ex");
  read_back = render(back, &ok);
  same("d2i_ex round trip", original, read_back);
  free(read_back);
  SSL_SESSION_free(back);
  OPENSSL_free(der);
  free(original);

  /* Ticket application data: there is none yet. */
  void *appdata = (void *)1;
  size_t appdata_len = 9;
  ok = SSL_SESSION_get0_ticket_appdata(sess, &appdata, &appdata_len);
  printf("get0 ticket appdata: %d, data %d, len %zu\n", ok, appdata == NULL,
         appdata_len);

  /* No master key */
  printf("master key length: %zu\n", SSL_SESSION_get_master_key(sess, NULL, 0));

  /* NULL sessions and contexts: nothing is written and the queue stays empty.
   */
  mem = BIO_new(BIO_s_mem());
  int printed = SSL_SESSION_print(mem, NULL);
  int logged = SSL_SESSION_print_keylog(mem, NULL);
  printf("print NULL: %d, keylog NULL: %d, queue empty %d\n", printed, logged,
         ERR_peek_error() == 0);
  FILE *none = tmpfile();
  printf("print_fp NULL: %d\n", SSL_SESSION_print_fp(none, NULL));
  fclose(none);
  BIO_free(mem);
#if OPENSSL_VERSION_NUMBER >= 0x30200000L /* older ones crash */
  int matching = SSL_has_matching_session_id(NULL, id, sizeof(id));
  printf("matching NULL ssl: %d, queue empty %d\n", matching,
         ERR_peek_error() == 0);
#endif
  SSL_SESSION_free(sess);
}

static SSL_SESSION *kept;

static int remember(SSL *ssl, SSL_SESSION *sess) {
  (void)ssl;
  if (kept == NULL) {
    SSL_SESSION_up_ref(sess);
    kept = sess;
  }
  return 0;
}

static SSL_CTX *server_context(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(ctx != NULL, "server SSL_CTX_new");
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert"),
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM),
        "key");
  SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
  /* so that the session goes into the cache */
  SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
  SSL_CTX_sess_set_new_cb(ctx, remember);
  return ctx;
}

/* A TLS 1.2 handshake, so that the server's session has a master key. */
static void server_session(void) {
  SSL_CTX *server_ctx_ = server_context();
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  check(client_ctx != NULL, "client SSL_CTX_new");
  SSL_CTX_set_min_proto_version(client_ctx, TLS1_2_VERSION);
  SSL_CTX_set_max_proto_version(client_ctx, TLS1_2_VERSION);

  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx_);
  BIO *client_bio, *server_bio;
  check(client && server, "SSL_new");
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);

  int done = 0;
  for (int i = 0; i < 20 && !done; i++) {
    int client_done = SSL_do_handshake(client) == 1;
    int server_done = SSL_do_handshake(server) == 1;
    done = client_done && server_done;
  }
  ERR_clear_error();
  printf("handshake: %d\n", done);
  check(done && kept != NULL, "server session");
  show_masked("server session", kept);

  BIO *mem = BIO_new(BIO_s_mem());
  printf("keylog: %d\n", SSL_SESSION_print_keylog(mem, kept));
  char *data = NULL;
  long len = BIO_get_mem_data(mem, &data);
  char *line = malloc(len + 1);
  memcpy(line, data, len);
  line[len] = '\0';
  print_masked(line);
  free(line);
  BIO_free(mem);

  printf("master key length: %zu\n", SSL_SESSION_get_master_key(kept, NULL, 0));
  unsigned char key[64] = {0};
  printf("copied master key: %zu\n", SSL_SESSION_get_master_key(kept, key, 10));

  unsigned int id_len = 0;
  const unsigned char *id = SSL_SESSION_get_id(kept, &id_len);
  printf("matching server: %d\n",
         SSL_has_matching_session_id(server, id, id_len));
  printf("matching too long: %d\n",
         SSL_has_matching_session_id(server, id, 33));
  SSL *fresh = SSL_new(server_ctx_);
  printf("matching before handshake: %d\n",
         SSL_has_matching_session_id(fresh, id, id_len));
  SSL_free(fresh);

  unsigned char *der = NULL;
  int der_len = i2d_SSL_SESSION(kept, &der);
  const unsigned char *p = der;
  SSL_SESSION *back = d2i_SSL_SESSION_ex(NULL, &p, der_len, NULL, NULL);
  check(back != NULL, "d2i_ex of the server session");
  int ok;
  char *original = render(kept, &ok), *read_back = render(back, &ok);
  same("server session round trip", original, read_back);
  free(original);
  free(read_back);
  SSL_SESSION_free(back);
  OPENSSL_free(der);

  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx_);
  SSL_SESSION_free(kept);
  kept = NULL;
  ERR_clear_error();
}

int main(void) {
  constructed();
  server_session();
  printf("done\n");
  return 0;
}
