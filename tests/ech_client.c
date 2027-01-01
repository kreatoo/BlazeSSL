/*
 * Encrypted Client Hello, from a client to `openssl s_server`, with ECH keys.
 * The runner starts the server, runs this program with OpenSSL and with
 * BlazeSSL, and compares what each prints.
 *
 *   ech_client keygen FILE          writes a key and an ECHConfig for
 * localhost, as PEM ech_client connect PORT CASE KEYFILE
 *
 * The cases are: accepted, rejected (a key that the server does not have),
 * grease (no configuration), hrr (the server only has P-256, so a
 * HelloRetryRequest comes), wrong_inner (the inner name is not on the
 * certificate), and no_ech_server (the server has no ECH key). Only the outputs
 * are compared, so the values that are random are not printed.
 */
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if OPENSSL_VERSION_NUMBER < 0x40000000L
int main(int argc, char **argv) {
  (void)argc;
  (void)argv;
  printf("skipped: ECH is in OpenSSL 4 only\n");
  return 0;
}
#else
#include <openssl/ech.h>

static int keygen(const char *file) {
  OSSL_ECHSTORE *es = OSSL_ECHSTORE_new(NULL, NULL);
  OSSL_HPKE_SUITE suite = {0x0020, 0x0001, 0x0001};
  BIO *out = BIO_new_file(file, "w");
  int rv = OSSL_ECHSTORE_new_config(es, OSSL_ECH_CURRENT_VERSION, 0,
                                    "localhost", suite);
  if (rv == 1 && out != NULL)
    rv = OSSL_ECHSTORE_write_pem(es, 0, out);
  BIO_free(out);
  OSSL_ECHSTORE_free(es);
  printf("keygen %d\n", rv);
  return rv == 1 ? 0 : 1;
}

static void hex(const unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++)
    printf("%02x", p[i]);
  printf("\n");
}

static void queue(void) {
  unsigned long e;
  while ((e = ERR_get_error()) != 0) {
    printf("queue lib %d reason %d\n", ERR_GET_LIB(e), ERR_GET_REASON(e));
  }
}

static OSSL_ECHSTORE *from_file(const char *file) {
  OSSL_ECHSTORE *es = OSSL_ECHSTORE_new(NULL, NULL);
  BIO *in = BIO_new_file(file, "r");
  int rv = in != NULL && OSSL_ECHSTORE_read_pem(es, in, 1);
  BIO_free(in);
  if (!rv) {
    printf("read key file failed\n");
    queue();
  }
  return es;
}

static int called;

/* The text is for logs, and not compared. */
static unsigned int accepts(SSL *ssl, const char *text) {
  char *inner = NULL, *outer = NULL;
  called++;
  printf("callback, text %d, status %d\n", text != NULL && text[0] != 0,
         SSL_ech_get1_status(ssl, &inner, &outer));
  OPENSSL_free(inner);
  OPENSSL_free(outer);
  return 1;
}

static unsigned int refuses(SSL *ssl, const char *text) {
  accepts(ssl, text);
  return 0;
}

static OSSL_ECHSTORE *random_config(const char *public_name) {
  OSSL_ECHSTORE *es = OSSL_ECHSTORE_new(NULL, NULL);
  OSSL_HPKE_SUITE suite = {0x0020, 0x0001, 0x0001};
  OSSL_ECHSTORE_new_config(es, OSSL_ECH_CURRENT_VERSION, 0, public_name, suite);
  return es;
}

static int connect_case(const char *port, const char *name,
                        const char *keyfile) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  SSL *ssl;
  BIO *conn;
  OSSL_ECHSTORE *es = NULL;
  char target[64];
  char *inner = NULL, *outer = NULL;
  unsigned char *retry = NULL;
  size_t retry_len = 0;
  const char *sni = "localhost";
  int rv, error;

  snprintf(target, sizeof(target), "127.0.0.1:%s", port);
  printf("case %s\n", name);
  SSL_CTX_load_verify_locations(ctx, "test-ca/rsa/ca.cert", NULL);
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  if (strcmp(name, "rejected") == 0 || strcmp(name, "callback_rejected") == 0 ||
      strcmp(name, "own_outer_alpn_rejected") == 0 ||
      strcmp(name, "own_clear_after_rejection") == 0) {
    es = random_config("localhost");
  } else if (strcmp(name, "rejected_outer_name") == 0 ||
             strcmp(name, "rejected_no_host") == 0) {
    /* The public name is not on the certificate of the server. */
    es = random_config("public.example");
  } else if (strcmp(name, "grease") != 0) {
    es = from_file(keyfile);
  }
  if (strcmp(name, "wrong_inner") == 0 ||
      strcmp(name, "own_clear_after_rejection") == 0)
    sni = "other.example";
  if (es != NULL)
    SSL_CTX_set1_echstore(ctx, es);
  ssl = SSL_new(ctx);
  SSL_set_tlsext_host_name(ssl, sni);
  /* The name that the certificate must have, as an application sets it. */
  if (strcmp(name, "rejected_no_host") != 0)
    X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), sni, 0);
  if (strstr(name, "callback") != NULL)
    SSL_ech_set_callback(
        ssl, strcmp(name, "own_callback_refuses") == 0 ? refuses : accepts);
  if (strncmp(name, "own_outer_alpn", 14) == 0) {
    SSL_set_alpn_protos(ssl, (const unsigned char *)"\x06hidden", 7);
    printf("outer alpn %d\n", SSL_ech_set1_outer_alpn_protos(
                                  ssl, (const unsigned char *)"\x04open", 5));
  }
  if (strcmp(name, "grease") == 0)
    SSL_set_options(ssl, SSL_OP_ECH_GREASE);
  if (strcmp(name, "hrr") == 0)
    SSL_set1_groups_list(ssl, "X25519:P-256");
  conn = BIO_new_connect(target);
  BIO_do_connect(conn);
  SSL_set_bio(ssl, conn, conn);
  rv = SSL_connect(ssl);
  if (strcmp(name, "own_clear_after_rejection") == 0) {
    printf("first status %d\n", SSL_ech_get1_status(ssl, &inner, &outer));
    OPENSSL_free(inner);
    OPENSSL_free(outer);
    ERR_clear_error();
    SSL_clear(ssl);
    OSSL_ECHSTORE_free(es);
    es = from_file(keyfile);
    SSL_set1_echstore(ssl, es);
    conn = BIO_new_connect(target);
    BIO_do_connect(conn);
    SSL_set_bio(ssl, conn, conn);
    rv = SSL_connect(ssl);
  }
  error = SSL_get_error(ssl, rv);
  printf("connect %d error %d, called %d\n", rv, error, called);
  queue();
  printf("status %d\n", SSL_ech_get1_status(ssl, &inner, &outer));
  printf("inner %s\n", inner ? inner : "(null)");
  printf("outer %s\n", outer ? outer : "(null)");
  OPENSSL_free(inner);
  OPENSSL_free(outer);
  printf("servername %s\n",
         SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name) ? "set" : "(null)");
  printf("verify %ld\n", SSL_get_verify_result(ssl));
  rv = SSL_ech_get1_retry_config(ssl, &retry, &retry_len);
  printf("retry %d %zu\n", rv, retry_len);
  if (retry != NULL) {
    hex(retry, retry_len);
    OPENSSL_free(retry);
  }
  queue();
  SSL_free(ssl);
  SSL_CTX_free(ctx);
  OSSL_ECHSTORE_free(es);
  return 0;
}

int main(int argc, char **argv) {
  /* A server that closes the connection must not end this program with SIGPIPE.
   */
  signal(SIGPIPE, SIG_IGN);
  if (argc == 3 && strcmp(argv[1], "keygen") == 0)
    return keygen(argv[2]);
  if (argc == 5 && strcmp(argv[1], "connect") == 0)
    return connect_case(argv[2], argv[3], argv[4]);
  fprintf(stderr,
          "usage: ech_client keygen FILE | connect PORT CASE KEYFILE\n");
  return 2;
}
#endif
