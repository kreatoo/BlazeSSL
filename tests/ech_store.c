/*
 * Encrypted Client Hello, the data functions and the client settings that
 * OpenSSL and BlazeSSL share: the OSSL_ECHSTORE functions, and
 * SSL_set1_echstore and the other settings that match. Every input is fixed, so
 * the output is the same with both libraries. The keys are the ones of RFC 7748
 * section 6.1 (Alice), and the public name is example.com.
 *
 * OpenSSL 4 has ECH. With OpenSSL 3 this program prints one line and stops.
 */
#include <openssl/ssl.h>
#include <stdio.h>
#include <string.h>

#if OPENSSL_VERSION_NUMBER < 0x40000000L
int main(void) {
  printf("skipped: ECH is in OpenSSL 4 only\n");
  return 0;
}
#else
#include "engine_gaps.h"
#include <openssl/bio.h>
#include <openssl/ech.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

static const unsigned char priv[32] = {
    0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1,
    0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0,
    0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};
static const unsigned char pub[32] = {
    0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d,
    0xdc, 0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38,
    0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a};

static void put16(unsigned char **p, unsigned v) {
  *(*p)++ = (unsigned char)(v >> 8);
  *(*p)++ = (unsigned char)v;
}

/* An ECHConfig with the given version: version, length, and the contents. */
static size_t make_config(unsigned char *out, const char *name,
                          unsigned char id, unsigned version) {
  unsigned char contents[256], *c = contents, *p = out;
  size_t nl = strlen(name), clen;
  *c++ = id;
  put16(&c, 0x0020);
  put16(&c, 32);
  memcpy(c, pub, 32);
  c += 32;
  put16(&c, 4);
  put16(&c, 0x0001);
  put16(&c, 0x0001);
  *c++ = 0;
  *c++ = (unsigned char)nl;
  memcpy(c, name, nl);
  c += nl;
  put16(&c, 0);
  clen = (size_t)(c - contents);
  put16(&p, version);
  put16(&p, (unsigned)clen);
  memcpy(p, contents, clen);
  return (size_t)(p - out) + clen;
}

/* An ECHConfigList with one config, with its two-octet length. */
static size_t make_list(unsigned char *out, const char *name,
                        unsigned char id) {
  unsigned char body[300], *p = out;
  size_t n = make_config(body, name, id, 0xfe0d);
  put16(&p, (unsigned)n);
  memcpy(p, body, n);
  return n + 2;
}

/* A PEM block with `label`, from the DER bytes, as PEM_write_bio writes it. */
static void pem_text(char *out, const char *label, const unsigned char *der,
                     size_t len) {
  unsigned char enc[1024];
  int n = EVP_EncodeBlock(enc, der, (int)len);
  char *p = out;
  p += sprintf(p, "-----BEGIN %s-----\n", label);
  for (int i = 0; i < n; i += 64) {
    int w = n - i < 64 ? n - i : 64;
    memcpy(p, enc + i, (size_t)w);
    p += w;
    *p++ = '\n';
  }
  p += sprintf(p, "-----END %s-----\n", label);
  *p = 0;
}

static unsigned char key_der[48];

static void make_key_der(void) {
  static const unsigned char head[16] = {0x30, 0x2e, 0x02, 0x01, 0x00, 0x30,
                                         0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e,
                                         0x04, 0x22, 0x04, 0x20};
  memcpy(key_der, head, 16);
  memcpy(key_der + 16, priv, 32);
}

/* The first error on the queue, as its library and reason, then cleared. */
static void show_error(const char *what) {
  unsigned long e = ERR_peek_error();
  printf("%s error lib %d reason %d\n", what, ERR_GET_LIB(e),
         ERR_GET_REASON(e));
  ERR_clear_error();
}

static void show_bio(const char *label, BIO *bio) {
  char *data = NULL;
  long n = BIO_get_mem_data(bio, &data);
  printf("%s\n%.*s", label, (int)n, data);
}

static void show_info(OSSL_ECHSTORE *es, int index) {
  time_t loaded = -1;
  char *name = NULL, *text = NULL;
  int has_private = -1, for_retry = -1;
  int rv = OSSL_ECHSTORE_get1_info(es, index, &loaded, &name, &text,
                                   &has_private, &for_retry);
  printf("info %d name %s text %s private %d retry %d recent %d\n", rv,
         name ? name : "(null)", text ? text : "(null)", has_private, for_retry,
         loaded >= 0 && loaded < 3600);
  OPENSSL_free(name);
  OPENSSL_free(text);
  ERR_clear_error();
}

static void counts(const char *label, OSSL_ECHSTORE *es) {
  int entries = -1, keys = -1;
  OSSL_ECHSTORE_num_entries(es, &entries);
  OSSL_ECHSTORE_num_keys(es, &keys);
  printf("%s entries %d keys %d\n", label, entries, keys);
}

/* The inputs that the program reads, as PEM text: the key, then the config. */
static char file_pem[2048];
static char config_pem[1024];
static char key_pem[1024];

static void read_pem_file(void) {
  unsigned char list[300];
  size_t n = make_list(list, "example.com", 0x4d);
  make_key_der();
  pem_text(key_pem, "PRIVATE KEY", key_der, sizeof(key_der));
  pem_text(config_pem, "ECHCONFIG", list, n);
  sprintf(file_pem, "%s%s", key_pem, config_pem);
}

static void data(void) {
  OSSL_ECHSTORE *es = OSSL_ECHSTORE_new(NULL, NULL);
  BIO *in = BIO_new_mem_buf(file_pem, (int)strlen(file_pem));
  BIO *out;
  int rv;

  rv = OSSL_ECHSTORE_read_pem(es, in, 0);
  printf("read_pem %d\n", rv);
  if (!rv)
    show_error("read_pem");
  BIO_free(in);
  counts("after read_pem", es);
  show_info(es, 0);
  show_info(es, 1);

  out = BIO_new(BIO_s_mem());
  rv = OSSL_ECHSTORE_write_pem(es, 0, out);
  printf("write_pem one %d\n", rv);
  show_bio("written one", out);
  BIO_free(out);

  out = BIO_new(BIO_s_mem());
  rv = OSSL_ECHSTORE_write_pem(es, OSSL_ECHSTORE_ALL, out);
  printf("write_pem all %d\n", rv);
  show_bio("written all", out);
  BIO_free(out);

  out = BIO_new(BIO_s_mem());
  rv = OSSL_ECHSTORE_write_pem(es, 5, out);
  printf("write_pem out of range %d\n", rv);
  show_error("write_pem out of range");
  rv = OSSL_ECHSTORE_write_pem(es, -3, out);
  printf("write_pem negative %d\n", rv);
  show_error("write_pem negative");
  BIO_free(out);

  /* The same entry, from its base64 text and from its binary form. */
  {
    unsigned char list[300];
    size_t n = make_list(list, "example.com", 0x4d);
    char text[1024];
    OSSL_ECHSTORE *list_store = OSSL_ECHSTORE_new(NULL, NULL);
    BIO *bin = BIO_new_mem_buf(list, (int)n);
    BIO *b64;
    rv = OSSL_ECHSTORE_read_echconfiglist(list_store, bin);
    printf("read_echconfiglist binary %d\n", rv);
    if (!rv)
      show_error("read_echconfiglist binary");
    counts("binary", list_store);
    BIO_free(bin);
    {
      int enc = EVP_EncodeBlock((unsigned char *)text, list, (int)n);
      text[enc] = 0;
    }
    b64 = BIO_new_mem_buf(text, (int)strlen(text));
    rv = OSSL_ECHSTORE_read_echconfiglist(list_store, b64);
    printf("read_echconfiglist base64 %d\n", rv);
    if (!rv)
      show_error("read_echconfiglist base64");
    counts("base64 added", list_store);
    BIO_free(b64);
    OSSL_ECHSTORE_free(list_store);
  }
  {
    OSSL_ECHSTORE *bad = OSSL_ECHSTORE_new(NULL, NULL);
    BIO *junk = BIO_new_mem_buf("hello, not ech", 14);
    rv = OSSL_ECHSTORE_read_echconfiglist(bad, junk);
    printf("read_echconfiglist junk %d\n", rv);
    show_error("read_echconfiglist junk");
    BIO_free(junk);
    OSSL_ECHSTORE_free(bad);
  }
  {
    /* A config of a version that is not known: it is skipped, and the list is
     * still good. */
    unsigned char list[300], *p = list;
    size_t n = make_config(list + 2, "example.com", 0x11, 0xfe0e);
    OSSL_ECHSTORE *skip = OSSL_ECHSTORE_new(NULL, NULL);
    BIO *in2;
    put16(&p, (unsigned)n);
    in2 = BIO_new_mem_buf(list, (int)(n + 2));
    rv = OSSL_ECHSTORE_read_echconfiglist(skip, in2);
    printf("read_echconfiglist unknown version %d\n", rv);
    if (!rv)
      show_error("read_echconfiglist unknown version");
    counts("unknown version", skip);
    BIO_free(in2);
    OSSL_ECHSTORE_free(skip);
  }

  /* A list whose second entry is refused: the entries that were read before the
   * failure stay. */
  {
    unsigned char a[300], b[300], both[700], *p = both;
    size_t na = make_config(a + 2, "example.com", 0x03, 0xfe0d);
    size_t nb = make_config(b + 2, "a-.example", 0x04, 0xfe0d);
    OSSL_ECHSTORE *partial = OSSL_ECHSTORE_new(NULL, NULL);
    BIO *bin;
    put16(&p, (unsigned)(na + nb));
    memcpy(p, a + 2, na);
    p += na;
    memcpy(p, b + 2, nb);
    bin = BIO_new_mem_buf(both, (int)(na + nb + 2));
    rv = OSSL_ECHSTORE_read_echconfiglist(partial, bin);
    printf("partial list %d\n", rv);
    if (!rv)
      show_error("partial list");
    counts("partial", partial);
    BIO_free(bin);
    OSSL_ECHSTORE_free(partial);
  }

  /* Downselect: two configs, then one. */
  {
    unsigned char a[300], b[300], both[700], *p = both;
    size_t na = make_config(a + 2, "example.com", 0x01, 0xfe0d);
    size_t nb = make_config(b + 2, "localhost", 0x02, 0xfe0d);
    OSSL_ECHSTORE *two = OSSL_ECHSTORE_new(NULL, NULL);
    BIO *bin;
    put16(&p, (unsigned)(na + nb));
    memcpy(p, a + 2, na);
    p += na;
    memcpy(p, b + 2, nb);
    bin = BIO_new_mem_buf(both, (int)(na + nb + 2));
    rv = OSSL_ECHSTORE_read_echconfiglist(two, bin);
    printf("two configs %d\n", rv);
    counts("two", two);
    show_info(two, 1);
    BIO_free(bin);
    rv = OSSL_ECHSTORE_downselect(two, OSSL_ECHSTORE_ALL);
    printf("downselect all %d\n", rv);
    show_error("downselect all");
    rv = OSSL_ECHSTORE_downselect(two, 7);
    printf("downselect out of range %d\n", rv);
    show_error("downselect out of range");
    rv = OSSL_ECHSTORE_downselect(two, OSSL_ECHSTORE_LAST);
    printf("downselect last %d\n", rv);
    counts("last", two);
    show_info(two, 0);
    OSSL_ECHSTORE_free(two);
  }

  /* A key with the config: the key must be the public part of an entry. */
  {
    OSSL_ECHSTORE *with = OSSL_ECHSTORE_new(NULL, NULL);
    BIO *kin = BIO_new_mem_buf(key_pem, (int)strlen(key_pem));
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(kin, NULL, NULL, NULL);
    BIO *cin = BIO_new_mem_buf(config_pem, (int)strlen(config_pem));
    printf("key loaded %d\n", pkey != NULL);
    rv = OSSL_ECHSTORE_set1_key_and_read_pem(with, pkey, cin, 1);
    printf("set1_key_and_read_pem %d\n", rv);
    if (!rv)
      show_error("set1_key_and_read_pem");
    counts("with key", with);
    show_info(with, 0);
    BIO_free(cin);
    BIO_free(kin);
    EVP_PKEY_free(pkey);
    rv = OSSL_ECHSTORE_flush_keys(with, 1000000000);
    printf("flush keep %d\n", rv);
    counts("after flush keep", with);
    rv = OSSL_ECHSTORE_flush_keys(with, 0);
    printf("flush all %d\n", rv);
    counts("after flush all", with);
    OSSL_ECHSTORE_free(with);
    rv = OSSL_ECHSTORE_flush_keys(OSSL_ECHSTORE_new(NULL, NULL), 0);
    printf("flush empty %d\n", rv);
    show_error("flush empty");
  }

  /* A new config: its key is random, so only the parts that are not random are
   * printed. */
  {
    OSSL_ECHSTORE *made = OSSL_ECHSTORE_new(NULL, NULL);
    OSSL_HPKE_SUITE suite = {0x0020, 0x0001, 0x0001};
    OSSL_HPKE_SUITE bad_kem = {0x0021, 0x0001, 0x0001};
    time_t loaded;
    char *name = NULL, *text = NULL;
    int has_private = -1, for_retry = -1;
    rv = OSSL_ECHSTORE_new_config(made, OSSL_ECH_CURRENT_VERSION, 0,
                                  "example.com", suite);
    printf("new_config %d\n", rv);
    counts("made", made);
    rv = OSSL_ECHSTORE_get1_info(made, 0, &loaded, &name, &text, &has_private,
                                 &for_retry);
    printf("made info %d name %s private %d retry %d\n", rv, name, has_private,
           for_retry);
    printf("made suite %d tail %d\n",
           text && strstr(text, "[0020,0001,0001],") != NULL,
           text && strlen(text) > 8 &&
               strcmp(text + strlen(text) - 8, ",00,00]") == 0);
    OPENSSL_free(name);
    OPENSSL_free(text);
    rv = OSSL_ECHSTORE_new_config(made, 0xfe0e, 0, "example.com", suite);
    printf("new_config version %d\n", rv);
    show_error("new_config version");
    rv = OSSL_ECHSTORE_new_config(made, OSSL_ECH_CURRENT_VERSION, 0, "", suite);
    printf("new_config empty name %d\n", rv);
    show_error("new_config empty name");
    rv = OSSL_ECHSTORE_new_config(made, OSSL_ECH_CURRENT_VERSION, 0, "1.2.3.4",
                                  suite);
    printf("new_config address name %d\n", rv);
    printf("queued after address name %d\n", ERR_peek_error() != 0);
    ERR_clear_error();
    rv = OSSL_ECHSTORE_new_config(made, OSSL_ECH_CURRENT_VERSION, 0,
                                  "a-.example", suite);
    printf("new_config bad label %d\n", rv);
    ERR_clear_error();
    rv = OSSL_ECHSTORE_new_config(made, OSSL_ECH_CURRENT_VERSION, 0,
                                  "example.com", bad_kem);
    printf("new_config bad kem %d\n", rv);
    show_error("new_config bad kem");
    rv = OSSL_ECHSTORE_new_config(NULL, OSSL_ECH_CURRENT_VERSION, 0,
                                  "example.com", suite);
    printf("new_config null store %d\n", rv);
    show_error("new_config null store");
    counts("made after errors", made);
    OSSL_ECHSTORE_free(made);
  }

  OSSL_ECHSTORE_free(es);
}

/* The client settings that both libraries give the same results for. */
static void client(void) {
  unsigned char list[300];
  size_t n = make_list(list, "example.com", 0x4d);
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  SSL *ssl, *ssl2, *ssl3;
  OSSL_ECHSTORE *es = OSSL_ECHSTORE_new(NULL, NULL);
  BIO *in = BIO_new_mem_buf(list, (int)n);
  OSSL_ECHSTORE *copy;
  unsigned char *retry = NULL;
  size_t retry_len = 99;
  char *inner = NULL, *outer = NULL;
  int rv;

  OSSL_ECHSTORE_read_echconfiglist(es, in);
  BIO_free(in);

  printf("status without store %d\n",
         SSL_ech_get1_status(SSL_new(ctx), &inner, &outer));
  printf("names %s %s\n", inner ? inner : "(null)", outer ? outer : "(null)");

  printf("status null %d\n", SSL_ech_get1_status(NULL, &inner, &outer));
  show_error("status null");

  rv = SSL_CTX_set1_echstore(ctx, es);
  printf("ctx set1_echstore %d\n", rv);
  ssl = SSL_new(ctx);
  printf("status with store %d\n", SSL_ech_get1_status(ssl, &inner, &outer));
  printf("names with store %s %s\n", inner ? inner : "(null)",
         outer ? outer : "(null)");
  copy = SSL_get1_echstore(ssl);
  printf("copy of store entries %d\n",
         copy != NULL && OSSL_ECHSTORE_num_entries(copy, &rv) == 1 && rv == 1);
  OSSL_ECHSTORE_free(copy);
  copy = SSL_CTX_get1_echstore(ctx);
  printf("ctx copy %d\n", copy != NULL);
  OSSL_ECHSTORE_free(copy);

  ssl2 = SSL_new(SSL_CTX_new(TLS_client_method()));
  printf("set1_echstore %d\n", SSL_set1_echstore(ssl2, es));
  printf("set1_echstore null ssl %d\n", SSL_set1_echstore(NULL, es));
  printf("errors after null ssl %d\n", ERR_peek_error() != 0);
  ERR_clear_error();
  printf("get1_echstore null ssl %d\n", SSL_get1_echstore(NULL) == NULL);
  show_error("get1_echstore null ssl");
  printf("set1_echstore clears %d\n", SSL_set1_echstore(ssl2, NULL));
  printf("status after clear %d\n", SSL_ech_get1_status(ssl2, &inner, &outer));

  printf("grease option %d\n",
         SSL_CTX_set_options(ctx, SSL_OP_ECH_GREASE) != 0);
  ssl3 = SSL_new(SSL_CTX_new(TLS_client_method()));
  SSL_set_options(ssl3, SSL_OP_ECH_GREASE);
  /* Without an HPKE suite in the engine, GREASE is not sent, which OpenSSL does
   * not do. */
  if (!engine_lacks("ech")) {
    printf("status grease option %d\n",
           SSL_ech_get1_status(ssl3, &inner, &outer));
    printf("grease suite %d\n",
           SSL_ech_set1_grease_suite(ssl3, "x25519,hkdf-sha256,aes-128-gcm"));
    printf("status grease suite %d\n",
           SSL_ech_get1_status(ssl3, &inner, &outer));
  }
  printf("grease suite bad %d\n", SSL_ech_set1_grease_suite(ssl3, "nonsense"));
  show_error("grease suite bad");
  printf("grease suite null %d\n", SSL_ech_set1_grease_suite(ssl3, NULL));
  ERR_clear_error();

  printf("ech config list %d\n", SSL_set1_ech_config_list(ssl3, list, n));
  printf("ech config list status %d\n",
         SSL_ech_get1_status(ssl3, &inner, &outer));
  printf("ech config list junk %d\n",
         SSL_set1_ech_config_list(ssl3, (const unsigned char *)"junk!", 5));
  show_error("ech config list junk");
  printf("ech config list zero %d\n", SSL_set1_ech_config_list(ssl3, list, 0));
  show_error("ech config list zero");
  printf("ech config list cleared %d\n",
         SSL_set1_ech_config_list(ssl3, NULL, 0));
  printf("retry without retry configs %d\n",
         SSL_ech_get1_retry_config(ssl3, &retry, &retry_len));
  printf("retry configs %p %zu\n", (void *)retry, retry_len);
  printf("retry null out %d\n",
         SSL_ech_get1_retry_config(ssl3, NULL, &retry_len));
  show_error("retry null out");

  printf("server names %d\n",
         SSL_ech_set1_server_names(ssl3, "inner.example", NULL, 0));
  printf("servername %s\n",
         SSL_get_servername(ssl3, TLSEXT_NAMETYPE_host_name));
  printf("clear outer name %d\n",
         SSL_ech_set1_outer_server_name(ssl3, NULL, 0));
  printf("empty outer protos %d\n",
         SSL_ech_set1_outer_alpn_protos(ssl3, NULL, 0));
  OSSL_ECHSTORE_free(es);
  SSL_free(ssl);
  SSL_free(ssl2);
  SSL_free(ssl3);
  SSL_CTX_free(ctx);
}

int main(int argc, char **argv) {
  (void)argc;
  (void)argv;
  read_pem_file();
  data();
  client();
  return 0;
}
#endif
