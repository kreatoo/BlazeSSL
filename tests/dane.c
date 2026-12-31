/**
 * DANE: the settings and the TLSA records of an `SSL`, the checks of
 * `SSL_dane_tlsa_add`, the handshakes that DANE authenticates, and the state
 * around them.
 *
 * Every value printed here must be the same with OpenSSL's libssl and with
 * BlazeSSL, unless a line says otherwise. Certificates and keys are made at
 * each run, so nothing printed is a key or a digest.
 */

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include <stddef.h>
#include <stdint.h>

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

/* The last error on the queue, as "lib reason", or "none". */
static void print_last_error(const char *label) {
  unsigned long e = ERR_peek_last_error();
  if (e == 0) {
    printf("%s: no error\n", label);
  } else {
    printf("%s: lib %d reason %d\n", label, ERR_GET_LIB(e), ERR_GET_REASON(e));
  }
  ERR_clear_error();
}

/* ---- certificates and TLSA records ---- */

static EVP_PKEY *new_key(void) {
  EVP_PKEY *key = EVP_EC_gen("P-256");
  check(key != NULL, "EVP_EC_gen");
  return key;
}

/*
 * A certificate for `cn`, signed by `issuer` with `issuer_key`, or by itself.
 * `v1` makes an X.509 version 1 certificate, `expired` one whose validity has
 * ended, and `ca` a CA certificate.
 */
static X509 *make_cert(const char *cn, EVP_PKEY *key, X509 *issuer,
                       EVP_PKEY *issuer_key, int v1, int expired, int ca) {
  X509 *cert = X509_new();
  X509_NAME *name = X509_NAME_new();
  check(cert && name, "alloc");
  X509_set_version(cert, v1 ? 0 : 2);
  ASN1_INTEGER_set(X509_get_serialNumber(cert), issuer ? 2 : 1);
  X509_gmtime_adj(X509_getm_notBefore(cert), expired ? -200 * 86400L : -3600);
  X509_gmtime_adj(X509_getm_notAfter(cert), expired ? -100 * 86400L : 86400);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                             (const unsigned char *)cn, -1, -1, 0);
  X509_set_subject_name(cert, name);
  X509_set_issuer_name(cert, issuer ? X509_get_subject_name(issuer) : name);
  X509_NAME_free(name);
  check(X509_set_pubkey(cert, key) == 1, "set pubkey");
  if (ca && !v1) {
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints,
                                              "critical,CA:TRUE");
    check(ext != NULL, "basic constraints");
    X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);
  }
  if (!ca && !v1) {
    /* From 4.1, OpenSSL does not take the host name from the CN. */
    char san[300];
    snprintf(san, sizeof(san), "DNS:%s", cn);
    X509_EXTENSION *ext =
        X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, san);
    check(ext != NULL, "subject alternative name");
    X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);
  }
  check(X509_sign(cert, issuer ? issuer_key : key, EVP_sha256()) > 0, "sign");
  return cert;
}

/*
 * The TLSA data of `cert` for a selector and matching type. Returns its length,
 * and sets
 * `*data` to memory that the caller frees.
 */
static size_t tlsa_data(X509 *cert, int selector, int mtype,
                        unsigned char **data) {
  unsigned char *der = NULL;
  int len;
  if (selector == 0) {
    len = i2d_X509(cert, &der);
  } else {
    len = i2d_PUBKEY(X509_get0_pubkey(cert), &der);
  }
  check(len > 0, "encode");
  if (mtype == 0) {
    *data = der;
    return (size_t)len;
  }
  unsigned char *digest = malloc(EVP_MAX_MD_SIZE);
  unsigned int dlen = 0;
  const EVP_MD *md = mtype == 1 ? EVP_sha256() : EVP_sha512();
  check(EVP_Digest(der, (size_t)len, digest, &dlen, md, NULL) == 1, "digest");
  OPENSSL_free(der);
  *data = digest;
  return dlen;
}

/* ---- part 1: the settings and the records ---- */

static void print_name(const char *label, const char *name) {
  printf("%s: %s\n", label, name ? name : "(none)");
}

static void api_settings(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  check(ctx != NULL, "ctx");
  printf("ctx enable: %d\n", SSL_CTX_dane_enable(ctx));
  printf("ctx enable again: %d\n", SSL_CTX_dane_enable(ctx));
  printf("full with digest: %d\n",
         SSL_CTX_dane_mtype_set(ctx, EVP_sha256(), 0, 0));
  print_last_error("full with digest error");
  printf("set sha256 for 1: %d\n",
         SSL_CTX_dane_mtype_set(ctx, EVP_sha256(), 1, 1));
  printf("turn off 1: %d\n", SSL_CTX_dane_mtype_set(ctx, NULL, 1, 0));
  printf("turn on 1 again: %d\n",
         SSL_CTX_dane_mtype_set(ctx, EVP_sha256(), 1, 1));
  printf("type 9 with sha512: %d\n",
         SSL_CTX_dane_mtype_set(ctx, EVP_sha512(), 9, 3));
  printf("turn off 0: %d\n", SSL_CTX_dane_mtype_set(ctx, NULL, 0, 0));
  printf("flags set: %lu\n", SSL_CTX_dane_set_flags(ctx, 0x5));
  printf("flags set again: %lu\n", SSL_CTX_dane_set_flags(ctx, 0x1));
  printf("flags clear: %lu\n", SSL_CTX_dane_clear_flags(ctx, 0x1));
  printf("flags after: %lu\n", SSL_CTX_dane_clear_flags(ctx, 0));

  SSL *ssl = SSL_new(ctx);
  check(ssl != NULL, "ssl");
  printf("new ssl flags: %lu\n", SSL_dane_set_flags(ssl, 0));
  printf("ssl set flag: %lu\n", SSL_dane_set_flags(ssl, 0x2));
  printf("ssl clear flag: %lu\n", SSL_dane_clear_flags(ssl, 0x2));
  printf("get0 before enable: %s\n", SSL_get0_dane(ssl) ? "pointer" : "null");
  printf("authority before enable: %d\n",
         SSL_get0_dane_authority(ssl, NULL, NULL));
  printf("tlsa before enable: %d\n",
         SSL_dane_tlsa_add(ssl, 3, 0, 0, (const unsigned char *)"\x30", 1));
  print_last_error("tlsa before enable error");
  SSL_free(ssl);

  /* A context without DANE turned on. */
  SSL_CTX *plain = SSL_CTX_new(TLS_client_method());
  SSL *other = SSL_new(plain);
  printf("enable on a plain context: %d\n",
         SSL_dane_enable(other, "example.com"));
  print_last_error("plain context error");
  SSL_free(other);
  SSL_CTX_free(plain);

  /* Names. Each SSL is new, with the context that has DANE turned on. */
  const char *names[] = {NULL, "", "example.com", "192.0.2.1"};
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    SSL *named = SSL_new(ctx);
    int rc = SSL_dane_enable(named, names[i]);
    char label[64];
    snprintf(label, sizeof(label), "name %zu enable", i);
    printf("%s: %d\n", label, rc);
    print_last_error("name error");
    print_name("  sni", SSL_get_servername(named, TLSEXT_NAMETYPE_host_name));
    const char *host = X509_VERIFY_PARAM_get0_host(SSL_get0_param(named), 0);
    print_name("  host", host);
    printf("  again: %d\n", SSL_dane_enable(named, "other.example"));
    print_last_error("  again error");
    print_name("  sni after again",
               SSL_get_servername(named, TLSEXT_NAMETYPE_host_name));
    SSL_free(named);
  }
  /* A name that is too long for SNI. */
  char longname[300];
  memset(longname, 'a', sizeof(longname) - 1);
  longname[sizeof(longname) - 1] = 0;
  SSL *long_ssl = SSL_new(ctx);
  printf("long name enable: %d\n", SSL_dane_enable(long_ssl, longname));
  print_last_error("long name error");
  SSL_free(long_ssl);

  /* An SNI name that is set already is kept. */
  SSL *keep = SSL_new(ctx);
  check(SSL_set_tlsext_host_name(keep, "kept.example") == 1, "set sni");
  printf("keep enable: %d\n", SSL_dane_enable(keep, "example.com"));
  print_name("  sni kept", SSL_get_servername(keep, TLSEXT_NAMETYPE_host_name));
  SSL_free(keep);

  /* Records: each refusal, with its reason. */
  SSL *ssl2 = SSL_new(ctx);
  check(SSL_dane_enable(ssl2, "example.com") == 1, "enable");
  unsigned char garbage[3] = {1, 2, 3};
  unsigned char spki_garbage[4] = {0x30, 0x02, 0x01, 0x00};
  unsigned char shadow[EVP_MAX_MD_SIZE];
  memset(shadow, 0x5a, sizeof(shadow));
  printf("bad usage: %d\n",
         SSL_dane_tlsa_add(ssl2, 4, 0, 0, garbage, sizeof(garbage)));
  print_last_error("bad usage error");
  printf("bad selector: %d\n",
         SSL_dane_tlsa_add(ssl2, 1, 2, 0, garbage, sizeof(garbage)));
  print_last_error("bad selector error");
  printf("no digest for 3: %d\n",
         SSL_dane_tlsa_add(ssl2, 1, 1, 3, shadow, sizeof(shadow)));
  print_last_error("no digest error");
  printf("digest of 31 bytes: %d\n",
         SSL_dane_tlsa_add(ssl2, 1, 1, 1, shadow, 31));
  print_last_error("digest length error");
  printf("null data: %d\n", SSL_dane_tlsa_add(ssl2, 1, 1, 1, NULL, 32));
  print_last_error("null data error");
  printf("null data, full: %d\n", SSL_dane_tlsa_add(ssl2, 1, 0, 0, NULL, 0));
  print_last_error("null data full error");
  printf("bad certificate: %d\n",
         SSL_dane_tlsa_add(ssl2, 1, 0, 0, garbage, sizeof(garbage)));
  print_last_error("bad certificate error");
  printf("bad key: %d\n",
         SSL_dane_tlsa_add(ssl2, 1, 1, 0, spki_garbage, sizeof(spki_garbage)));
  print_last_error("bad key error");
  printf("too long: %d\n",
         SSL_dane_tlsa_add(ssl2, 1, 1, 1, shadow, (size_t)INT_MAX + 1));
  print_last_error("too long error");
  SSL_free(ssl2);

  /* Full certificates and keys that are kept, in each usage. */
  EVP_PKEY *key = new_key();
  X509 *cert = make_cert("example.com", key, NULL, NULL, 0, 0, 1);
  unsigned char *der = NULL;
  int len = i2d_X509(cert, &der);
  unsigned char *spki = NULL;
  int spki_len = i2d_PUBKEY(key, &spki);
  check(len > 0 && spki_len > 0, "encode cert");
  SSL *ssl3 = SSL_new(ctx);
  check(SSL_dane_enable(ssl3, "example.com") == 1, "enable 3");
  for (int usage = 0; usage <= 3; usage++) {
    printf("cert usage %d: %d\n", usage,
           SSL_dane_tlsa_add(ssl3, usage, 0, 0, der, (size_t)len));
    printf("spki usage %d: %d\n", usage,
           SSL_dane_tlsa_add(ssl3, usage, 1, 0, spki, (size_t)spki_len));
  }
  unsigned char *longer = calloc(1, (size_t)len + 1);
  check(longer != NULL, "alloc");
  memcpy(longer, der, (size_t)len);
  printf("cert with trailing byte: %d\n",
         SSL_dane_tlsa_add(ssl3, 1, 0, 0, longer, (size_t)len + 1));
  free(longer);
  print_last_error("trailing byte error");
  printf("digest sha256: %d\n", SSL_dane_tlsa_add(ssl3, 1, 1, 1, shadow, 32));
  printf("digest sha512: %d\n", SSL_dane_tlsa_add(ssl3, 2, 1, 2, shadow, 64));
  printf("digest sha512, 32 bytes: %d\n",
         SSL_dane_tlsa_add(ssl3, 2, 1, 2, shadow, 32));
  print_last_error("sha512 length error");
  printf("the flags of the ssl: %lu\n", SSL_dane_clear_flags(ssl3, 0));
  /* Duplicate: copied with its records. */
  SSL *dup = SSL_dup(ssl3);
  printf("dup: %s\n", dup ? "made" : "failed");
  if (dup != NULL) {
    printf("dup tlsa add: %d\n",
           SSL_dane_tlsa_add(dup, 3, 0, 0, der, (size_t)len));
    printf("dup get0: %s\n", SSL_get0_dane(dup) ? "pointer" : "null");
    printf("dup authority: %d\n", SSL_get0_dane_authority(dup, NULL, NULL));
    SSL_free(dup);
  }
  /* SSL_clear keeps the records and the flags. */
  printf("clear: %d\n", SSL_clear(ssl3));
  printf("tlsa after clear: %d\n",
         SSL_dane_tlsa_add(ssl3, 3, 0, 0, der, (size_t)len));
  printf("authority after clear: %d\n",
         SSL_get0_dane_authority(ssl3, NULL, NULL));
  unsigned char usage_out = 9, selector_out = 9, mtype_out = 9;
  const unsigned char *data_out = NULL;
  size_t dlen_out = 0;
  printf("tlsa after clear get0: %d\n",
         SSL_get0_dane_tlsa(ssl3, &usage_out, &selector_out, &mtype_out,
                            &data_out, &dlen_out));
  SSL_free(ssl3);

  /* A dup of an SSL without DANE has no DANE. */
  SSL *none = SSL_new(ctx);
  SSL *none_dup = SSL_dup(none);
  printf("dup without dane tlsa: %d\n",
         none_dup ? SSL_dane_tlsa_add(none_dup, 3, 0, 0, der, (size_t)len)
                  : -9);
  print_last_error("dup without dane error");
  SSL_free(none_dup);
  SSL_free(none);

  OPENSSL_free(der);
  OPENSSL_free(spki);
  X509_free(cert);
  EVP_PKEY_free(key);
  SSL_CTX_free(ctx);
}

/* NULL arguments. OpenSSL 3.0.22 dereferences a NULL SSL in SSL_dane_tlsa_add
 * (ssl/ssl_lib.c:1139), so this mode is checked against BlazeSSL alone. */
static void null_arguments(void) {
  printf("null dane enable: %d\n", SSL_dane_enable(NULL, "example.com"));
  printf("null get0: %s\n", SSL_get0_dane(NULL) ? "pointer" : "null");
  printf("null authority: %d\n", SSL_get0_dane_authority(NULL, NULL, NULL));
  printf("null tlsa get0: %d\n",
         SSL_get0_dane_tlsa(NULL, NULL, NULL, NULL, NULL, NULL));
  printf("null flags: %lu\n", SSL_dane_set_flags(NULL, 1));
  printf("null clear flags: %lu\n", SSL_dane_clear_flags(NULL, 1));
  printf("null tlsa add: %d\n",
         SSL_dane_tlsa_add(NULL, 1, 1, 1, (const unsigned char *)"x", 1));
  ERR_clear_error();
}

/* The names that rustls cannot hold. Only the SNI text is printed: OpenSSL
 * keeps the text, and BlazeSSL keeps a server name, which rustls normalises (a
 * trailing dot goes) or refuses (a wildcard). */
static void names_rustls(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  check(ctx != NULL && SSL_CTX_dane_enable(ctx) == 1, "ctx");
  const char *names[] = {"example.com.", "*.example.com"};
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    SSL *named = SSL_new(ctx);
    SSL_dane_enable(named, names[i]);
    print_name("sni", SSL_get_servername(named, TLSEXT_NAMETYPE_host_name));
    SSL_free(named);
  }
  ERR_clear_error();
  SSL_CTX_free(ctx);
}

/* ---- part 2: handshakes ---- */

struct pair {
  SSL *client, *server;
};

static struct pair new_pair(SSL_CTX *client_ctx, SSL_CTX *server_ctx) {
  struct pair p = {SSL_new(client_ctx), SSL_new(server_ctx)};
  BIO *client_bio, *server_bio;
  check(p.client && p.server, "SSL_new");
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) == 1, "BIO pair");
  SSL_set_bio(p.client, client_bio, client_bio);
  SSL_set_bio(p.server, server_bio, server_bio);
  SSL_set_connect_state(p.client);
  SSL_set_accept_state(p.server);
  return p;
}

/* Runs both sides until both finish or fail. Returns whether the client
 * finished. */
static int run(struct pair p, int *client_rc) {
  int client_done = 0, server_done = 0;
  for (int i = 0; i < 20 && !(client_done && server_done); i++) {
    if (!client_done) {
      *client_rc = SSL_do_handshake(p.client);
      client_done = *client_rc == 1;
      if (!client_done &&
          SSL_get_error(p.client, *client_rc) != SSL_ERROR_WANT_READ &&
          SSL_get_error(p.client, *client_rc) != SSL_ERROR_WANT_WRITE) {
        return 0;
      }
    }
    if (!server_done) {
      server_done = SSL_do_handshake(p.server) == 1;
    }
  }
  return client_done && server_done;
}

/* A shutdown first, as in resumption.c: OpenSSL drops a client session whose
 * connection was not shut down (ssl/ssl_sess.c, ssl_clear_bad_session), so
 * without it nothing is resumed. */
static void close_pair(struct pair p) {
  SSL_shutdown(p.client);
  SSL_shutdown(p.server);
  SSL_free(p.client);
  SSL_free(p.server);
  ERR_clear_error();
}

/* The chain that the server sends, and the names and records of the client. */
struct scenario {
  const char *name;
  X509 *leaf;
  EVP_PKEY *leaf_key;
  X509 *extra;     /* sent after the leaf, or NULL */
  X509 *trust;     /* in the client's trust store, or NULL */
  int verify_mode; /* SSL_VERIFY_PEER or SSL_VERIFY_NONE */
  int dane;        /* whether DANE is on */
  int flags;       /* DANE_FLAG_* */
  const char *host;
  int records; /* number of TLSA records that follow */
  int usage[4], selector[4], mtype[4];
  X509 *record_cert[4]; /* the certificate or key that each record is made of */
};

static int verify_cb_calls;
static char verify_cb_text[128];

/* Reads the DANE state while the chain is checked, as an application's callback
 * may. */
static int verify_cb(int ok, X509_STORE_CTX *store) {
  SSL *ssl =
      X509_STORE_CTX_get_ex_data(store, SSL_get_ex_data_X509_STORE_CTX_idx());
  int depth = X509_STORE_CTX_get_error_depth(store);
  if (depth == 0 && ssl != NULL) {
    verify_cb_calls++;
    int authority = SSL_get0_dane_authority(ssl, NULL, NULL);
    snprintf(verify_cb_text, sizeof(verify_cb_text),
             "callback depth 0: ok %d, authority %d, result %ld", ok, authority,
             SSL_get_verify_result(ssl));
  }
  return ok;
}

static void run_scenario(const struct scenario *s, int version) {
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  check(server_ctx && client_ctx, "contexts");
  SSL_CTX_set_min_proto_version(server_ctx, version);
  SSL_CTX_set_max_proto_version(server_ctx, version);
  SSL_CTX_set_min_proto_version(client_ctx, version);
  SSL_CTX_set_max_proto_version(client_ctx, version);
  check(SSL_CTX_use_certificate(server_ctx, s->leaf) == 1, "use cert");
  check(SSL_CTX_use_PrivateKey(server_ctx, s->leaf_key) == 1, "use key");
  if (s->extra) {
    check(SSL_CTX_add_extra_chain_cert(server_ctx, X509_dup(s->extra)) == 1,
          "extra chain");
  }
  if (s->trust) {
    X509_STORE *store = SSL_CTX_get_cert_store(client_ctx);
    check(X509_STORE_add_cert(store, s->trust) == 1, "trust");
  }
  SSL_CTX_set_verify(client_ctx, s->verify_mode, verify_cb);
  if (s->dane) {
    check(SSL_CTX_dane_enable(client_ctx) == 1, "ctx dane");
  }

  SSL *client_only = SSL_new(client_ctx);
  check(client_only != NULL, "client");
  if (s->dane) {
    check(SSL_dane_enable(client_only, s->host) == 1, "dane enable");
    SSL_dane_set_flags(client_only, s->flags);
    for (int i = 0; i < s->records; i++) {
      unsigned char *data = NULL;
      size_t len =
          tlsa_data(s->record_cert[i], s->selector[i], s->mtype[i], &data);
      int rc = SSL_dane_tlsa_add(client_only, s->usage[i], s->selector[i],
                                 s->mtype[i], data, len);
      check(rc == 1, "tlsa add");
      free(data);
    }
  }
  SSL_free(client_only);

  struct pair p = new_pair(client_ctx, server_ctx);
  if (s->dane) {
    check(SSL_dane_enable(p.client, s->host) == 1, "dane enable on pair");
    SSL_dane_set_flags(p.client, s->flags);
    for (int i = 0; i < s->records; i++) {
      unsigned char *data = NULL;
      size_t len =
          tlsa_data(s->record_cert[i], s->selector[i], s->mtype[i], &data);
      check(SSL_dane_tlsa_add(p.client, s->usage[i], s->selector[i],
                              s->mtype[i], data, len) == 1,
            "tlsa add on pair");
      free(data);
    }
  }
  verify_cb_calls = 0;
  verify_cb_text[0] = 0;
  int client_rc = 0;
  int done = run(p, &client_rc);
  printf("%s, TLS 1.%d: connected %d, verify %ld", s->name,
         version == TLS1_2_VERSION ? 2 : 3, done,
         SSL_get_verify_result(p.client));
  if (!done) {
    printf(", client error %d", SSL_get_error(p.client, client_rc));
  }
  printf("\n");
  if (verify_cb_calls > 0) {
    printf("  %s\n", verify_cb_text);
  }
  if (s->dane) {
    unsigned char usage = 9, selector = 9, mtype = 9;
    const unsigned char *data = NULL;
    size_t dlen = 0;
    int depth_t =
        SSL_get0_dane_tlsa(p.client, &usage, &selector, &mtype, &data, &dlen);
    X509 *mcert = NULL;
    EVP_PKEY *mspki = NULL;
    int depth_a = SSL_get0_dane_authority(p.client, &mcert, &mspki);
    /* A full certificate's length depends on the signature, so only digests
     * show a length. */
    printf("  dane tlsa depth %d: usage %d selector %d mtype %d dlen %zu\n",
           depth_t, usage, selector, mtype, mtype ? dlen : 0);
    printf("  dane authority depth %d: cert %d, key %d\n", depth_a,
           mcert != NULL, mspki != NULL);
    ERR_clear_error();
  }
  close_pair(p);
}

/* The matching data for the leaf and the CA, as the tests need them. */
struct world {
  X509 *ca, *leaf, *leaf_expired, *self, *v1, *other, *ca_other;
  EVP_PKEY *ca_key, *leaf_key, *self_key, *v1_key, *other_key, *expired_key;
  EVP_PKEY *ca_other_key;
};

static struct world make_world(void) {
  struct world w;
  w.ca_key = new_key();
  w.ca = make_cert("Test CA", w.ca_key, NULL, NULL, 0, 0, 1);
  w.leaf_key = new_key();
  w.leaf = make_cert("example.com", w.leaf_key, w.ca, w.ca_key, 0, 0, 0);
  w.expired_key = new_key();
  w.leaf_expired =
      make_cert("example.com", w.expired_key, w.ca, w.ca_key, 0, 1, 0);
  w.self_key = new_key();
  w.self = make_cert("example.com", w.self_key, NULL, NULL, 0, 0, 0);
  w.v1_key = new_key();
  w.v1 = make_cert("example.com", w.v1_key, w.ca, w.ca_key, 1, 0, 0);
  w.other_key = new_key();
  w.other = make_cert("other.example", w.other_key, w.ca, w.ca_key, 0, 0, 0);
  w.ca_other_key = new_key();
  w.ca_other = make_cert("Other CA", w.ca_other_key, NULL, NULL, 0, 0, 1);
  return w;
}

static void handshake_scenarios(int version) {
  struct world w = make_world();
  struct scenario s;
  memset(&s, 0, sizeof(s));

  /* DANE-EE(3), by SPKI and by full certificate, with a name that does not
   * match. */
  s = (struct scenario){.name = "DANE-EE spki sha256, other name",
                        .leaf = w.other,
                        .leaf_key = w.other_key,
                        .verify_mode = SSL_VERIFY_PEER,
                        .dane = 1,
                        .host = "example.com",
                        .records = 1,
                        .usage = {3},
                        .selector = {1},
                        .mtype = {1},
                        .record_cert = {w.other}};
  run_scenario(&s, version);

  s.name = "DANE-EE full cert, expired, unknown CA";
  s.leaf = w.leaf_expired;
  s.leaf_key = w.expired_key;
  s.selector[0] = 0;
  s.mtype[0] = 0;
  s.record_cert[0] = w.leaf_expired;
  run_scenario(&s, version);

  s.name = "DANE-EE full cert, self-signed, sha512";
  s.leaf = w.self;
  s.leaf_key = w.self_key;
  s.selector[0] = 0;
  s.mtype[0] = 2;
  s.record_cert[0] = w.self;
  run_scenario(&s, version);

  s.name = "DANE-EE, X.509 version 1, sha256 of cert";
  s.leaf = w.v1;
  s.leaf_key = w.v1_key;
  s.selector[0] = 0;
  s.mtype[0] = 1;
  s.record_cert[0] = w.v1;
  run_scenario(&s, version);

  s.name = "DANE-EE, no match, peer";
  s.leaf = w.leaf;
  s.leaf_key = w.leaf_key;
  s.record_cert[0] = w.self;
  s.selector[0] = 1;
  s.mtype[0] = 1;
  run_scenario(&s, version);

  s.name = "DANE-EE, no match, none";
  s.verify_mode = SSL_VERIFY_NONE;
  run_scenario(&s, version);

  s.name = "DANE-EE, no name checks flag, wrong name";
  s.verify_mode = SSL_VERIFY_PEER;
  s.leaf = w.other;
  s.leaf_key = w.other_key;
  s.record_cert[0] = w.other;
  s.selector[0] = 0;
  s.mtype[0] = 0;
  s.flags = DANE_FLAG_NO_DANE_EE_NAMECHECKS;
  run_scenario(&s, version);
  s.flags = 0;

  /* DANE-TA(2) with the CA full, the chain without it, and by key. */
  memset(&s, 0, sizeof(s));
  s = (struct scenario){.name = "DANE-TA full CA, chain without CA",
                        .leaf = w.leaf,
                        .leaf_key = w.leaf_key,
                        .verify_mode = SSL_VERIFY_PEER,
                        .dane = 1,
                        .host = "example.com",
                        .records = 1,
                        .usage = {2},
                        .selector = {0},
                        .mtype = {0},
                        .record_cert = {w.ca}};
  run_scenario(&s, version);

  s.name = "DANE-TA key, chain without CA";
  s.selector[0] = 1;
  run_scenario(&s, version);

  s.name = "DANE-TA full CA, chain with CA";
  s.selector[0] = 0;
  s.extra = w.ca;
  run_scenario(&s, version);
  s.extra = NULL;

  s.name = "DANE-TA, wrong CA";
  s.record_cert[0] = w.ca_other;
  run_scenario(&s, version);

  /* PKIX-TA(0) and PKIX-EE(1) still need the trust store. */
  s = (struct scenario){.name = "PKIX-TA, trusted",
                        .leaf = w.leaf,
                        .leaf_key = w.leaf_key,
                        .trust = w.ca,
                        .verify_mode = SSL_VERIFY_PEER,
                        .dane = 1,
                        .host = "example.com",
                        .records = 1,
                        .usage = {0},
                        .selector = {0},
                        .mtype = {1},
                        .record_cert = {w.ca}};
  run_scenario(&s, version);

  s.name = "PKIX-TA, not trusted";
  s.trust = NULL;
  run_scenario(&s, version);

  s.name = "PKIX-TA, trusted, record does not match";
  s.trust = w.ca;
  s.record_cert[0] = w.ca_other;
  run_scenario(&s, version);

  s = (struct scenario){.name = "PKIX-EE, trusted",
                        .leaf = w.leaf,
                        .leaf_key = w.leaf_key,
                        .trust = w.ca,
                        .verify_mode = SSL_VERIFY_PEER,
                        .dane = 1,
                        .host = "example.com",
                        .records = 1,
                        .usage = {1},
                        .selector = {0},
                        .mtype = {0},
                        .record_cert = {w.leaf}};
  run_scenario(&s, version);

  s.name = "PKIX-EE, not trusted";
  s.trust = NULL;
  run_scenario(&s, version);

  s.name = "PKIX-EE, expired, trusted";
  s.leaf = w.leaf_expired;
  s.leaf_key = w.expired_key;
  s.trust = w.ca;
  s.record_cert[0] = w.leaf_expired;
  run_scenario(&s, version);

  /* No records: DANE is on, and the usual checks apply. */
  s = (struct scenario){.name = "no records, trusted",
                        .leaf = w.leaf,
                        .leaf_key = w.leaf_key,
                        .trust = w.ca,
                        .verify_mode = SSL_VERIFY_PEER,
                        .dane = 0,
                        .host = "example.com"};
  run_scenario(&s, version);

  s.name = "no DANE, untrusted";
  s.trust = NULL;
  run_scenario(&s, version);

  X509_free(w.ca);
  X509_free(w.leaf);
  X509_free(w.leaf_expired);
  X509_free(w.self);
  X509_free(w.v1);
  X509_free(w.other);
  X509_free(w.ca_other);
  EVP_PKEY_free(w.ca_key);
  EVP_PKEY_free(w.leaf_key);
  EVP_PKEY_free(w.self_key);
  EVP_PKEY_free(w.v1_key);
  EVP_PKEY_free(w.other_key);
  EVP_PKEY_free(w.expired_key);
  EVP_PKEY_free(w.ca_other_key);
}

/* ---- part 3: resumption, dup and clear ---- */

static struct pair dane_pair(SSL_CTX *client_ctx, SSL_CTX *server_ctx,
                             const char *host, X509 *record_cert,
                             SSL_SESSION *session, int mtype) {
  struct pair p = new_pair(client_ctx, server_ctx);
  if (record_cert != NULL) {
    unsigned char *data = NULL;
    check(SSL_dane_enable(p.client, host) == 1, "dane enable for resume");
    size_t len = tlsa_data(record_cert, 1, mtype, &data);
    check(SSL_dane_tlsa_add(p.client, 3, 1, mtype, data, len) == 1,
          "tlsa for resume");
    free(data);
  }
  if (session != NULL) {
    check(SSL_set_session(p.client, session) == 1, "set session");
  }
  return p;
}

/* A request and a reply, so that a TLS 1.3 ticket arrives. */
static void ping(struct pair p) {
  char buffer[8] = {0};
  if (SSL_write(p.client, "ping", 4) == 4 &&
      SSL_read(p.server, buffer, 8) == 4 &&
      SSL_write(p.server, "pong", 4) == 4) {
    SSL_read(p.client, buffer, 8);
  }
  ERR_clear_error();
}

static SSL_CTX *client_ctx_plain;

static void resume_scenarios(int version) {
  struct world w = make_world();
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  int done, rc = 0;
  SSL_SESSION *session = NULL;
  check(server_ctx && client_ctx, "contexts");
  SSL_CTX_set_min_proto_version(server_ctx, version);
  SSL_CTX_set_max_proto_version(server_ctx, version);
  SSL_CTX_set_min_proto_version(client_ctx, version);
  SSL_CTX_set_max_proto_version(client_ctx, version);
  check(SSL_CTX_use_certificate(server_ctx, w.leaf) == 1, "cert");
  check(SSL_CTX_use_PrivateKey(server_ctx, w.leaf_key) == 1, "key");
  check(SSL_CTX_dane_enable(client_ctx) == 1, "ctx dane");
  client_ctx_plain = SSL_CTX_new(TLS_client_method());
  SSL_CTX_set_min_proto_version(client_ctx_plain, version);
  SSL_CTX_set_max_proto_version(client_ctx_plain, version);
  SSL_CTX_set_session_cache_mode(server_ctx, SSL_SESS_CACHE_SERVER);
  check(SSL_CTX_set_session_id_context(server_ctx,
                                       (const unsigned char *)"dane", 4) == 1,
        "session id context");
  int tls = version == TLS1_2_VERSION ? 2 : 3;

  struct pair p =
      dane_pair(client_ctx, server_ctx, "example.com", w.leaf, NULL, 1);
  done = run(p, &rc);
  printf("resume first, TLS 1.%d: connected %d, verify %ld\n", tls, done,
         SSL_get_verify_result(p.client));
  if (done) {
    ping(p);
    session = SSL_get1_session(p.client);
  }
  close_pair(p);

  /* A session made without DANE is resumed without DANE, as a control: OpenSSL
   * and BlazeSSL must agree here. The DANE session is tested below. */
  SSL_SESSION *plain = NULL;
  p = dane_pair(client_ctx_plain, server_ctx, "example.com", NULL, NULL, 1);
  done = run(p, &rc);
  if (done) {
    ping(p);
    plain = SSL_get1_session(p.client);
  }
  close_pair(p);
  if (plain != NULL) {
    printf("  session: ticket %d, resumable %d\n",
           SSL_SESSION_has_ticket(plain), SSL_SESSION_is_resumable(plain));
    p = dane_pair(client_ctx_plain, server_ctx, "example.com", NULL, plain, 1);
    done = run(p, &rc);
    printf("  control without DANE: connected %d, reused %d\n", done,
           SSL_session_reused(p.client));
    close_pair(p);
    SSL_SESSION_free(plain);
  }

  /* The same records: the session is resumed, and no certificate is checked
   * again. */
  if (session != NULL) {
    p = dane_pair(client_ctx, server_ctx, "example.com", w.leaf, session, 1);
    done = run(p, &rc);
    printf(
        "resume same records, TLS 1.%d: connected %d, reused %d, verify %ld\n",
        tls, done, SSL_session_reused(p.client),
        SSL_get_verify_result(p.client));
    if (done) {
      X509 *mcert = NULL;
      printf("  authority after resume: %d, cert %d\n",
             SSL_get0_dane_authority(p.client, &mcert, NULL), mcert != NULL);
    }
    close_pair(p);
    SSL_SESSION_free(session);
  }

  /* SSL_clear keeps the records, and the handshake that follows checks the peer
   * again. */
  p = dane_pair(client_ctx, server_ctx, "example.com", w.leaf, NULL, 1);
  done = run(p, &rc);
  printf("clear first, TLS 1.%d: connected %d\n", tls, done);
  if (done) {
    BIO *client_bio, *server_bio;
    SSL *server2;
    printf("  clear: %d\n", SSL_clear(p.client));
    SSL_free(p.server);
    server2 = SSL_new(server_ctx);
    check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) == 1, "pair 2");
    SSL_set_bio(p.client, client_bio, client_bio);
    SSL_set_bio(server2, server_bio, server_bio);
    SSL_set_connect_state(p.client);
    SSL_set_accept_state(server2);
    p.server = server2;
    printf("  authority after clear: %d\n",
           SSL_get0_dane_authority(p.client, NULL, NULL));
    done = run(p, &rc);
    printf("  connected again %d, verify %ld, authority %d\n", done,
           SSL_get_verify_result(p.client),
           SSL_get0_dane_authority(p.client, NULL, NULL));
  }
  close_pair(p);

  /* SSL_dup before the handshake: the copy has the records. */
  SSL *original = SSL_new(client_ctx);
  check(SSL_dane_enable(original, "example.com") == 1, "dup enable");
  unsigned char *data = NULL;
  size_t len = tlsa_data(w.leaf, 1, 1, &data);
  check(SSL_dane_tlsa_add(original, 3, 1, 1, data, len) == 1, "dup tlsa");
  free(data);
  SSL *copy = SSL_dup(original);
  SSL_free(original);
  check(copy != NULL, "SSL_dup");
  BIO *client_bio, *server_bio;
  SSL *server3 = SSL_new(server_ctx);
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) == 1, "pair 3");
  SSL_set_bio(copy, client_bio, client_bio);
  SSL_set_bio(server3, server_bio, server_bio);
  SSL_set_connect_state(copy);
  SSL_set_accept_state(server3);
  p.client = copy;
  p.server = server3;
  done = run(p, &rc);
  printf("dup, TLS 1.%d: connected %d, verify %ld, authority %d\n", tls, done,
         SSL_get_verify_result(p.client),
         SSL_get0_dane_authority(p.client, NULL, NULL));
  close_pair(p);

  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
  X509_free(w.ca);
  X509_free(w.leaf);
  X509_free(w.leaf_expired);
  X509_free(w.self);
  X509_free(w.v1);
  X509_free(w.other);
  X509_free(w.ca_other);
  EVP_PKEY_free(w.ca_key);
  EVP_PKEY_free(w.leaf_key);
  EVP_PKEY_free(w.self_key);
  EVP_PKEY_free(w.v1_key);
  EVP_PKEY_free(w.other_key);
  EVP_PKEY_free(w.expired_key);
  EVP_PKEY_free(w.ca_other_key);
}

/* ---- part 4: sessions across DANE settings. BlazeSSL offers a session only
 * for the same TLSA records, so these lines differ from OpenSSL's, which
 * resumes them. The test checks ours alone. */

static void differences(int version) {
  struct world w = make_world();
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  int rc = 0, done;
  check(server_ctx && client_ctx, "contexts");
  SSL_CTX_set_min_proto_version(server_ctx, version);
  SSL_CTX_set_max_proto_version(server_ctx, version);
  SSL_CTX_set_min_proto_version(client_ctx, version);
  SSL_CTX_set_max_proto_version(client_ctx, version);
  check(SSL_CTX_use_certificate(server_ctx, w.leaf) == 1, "cert");
  check(SSL_CTX_use_PrivateKey(server_ctx, w.leaf_key) == 1, "key");
  check(SSL_CTX_dane_enable(client_ctx) == 1, "ctx dane");
  int tls = version == TLS1_2_VERSION ? 2 : 3;

  SSL_SESSION *plain_session = NULL, *dane_session = NULL;
  struct pair p =
      dane_pair(client_ctx, server_ctx, "example.com", NULL, NULL, 1);
  done = run(p, &rc);
  if (done) {
    ping(p);
    plain_session = SSL_get1_session(p.client);
  }
  close_pair(p);

  p = dane_pair(client_ctx, server_ctx, "example.com", w.leaf, plain_session,
                1);
  done = run(p, &rc);
  printf("plain session, DANE connection, TLS 1.%d: connected %d, reused %d\n",
         tls, done, SSL_session_reused(p.client));
  if (done) {
    ping(p);
    dane_session = SSL_get1_session(p.client);
  }
  close_pair(p);

  p = dane_pair(client_ctx, server_ctx, "example.com", NULL, dane_session, 1);
  done = run(p, &rc);
  printf("DANE session, plain connection, TLS 1.%d: connected %d, reused %d\n",
         tls, done, SSL_session_reused(p.client));
  close_pair(p);

  p = dane_pair(client_ctx, server_ctx, "example.com", w.leaf, dane_session, 2);
  done = run(p, &rc);
  printf("DANE session, other records, TLS 1.%d: connected %d, reused %d\n",
         tls, done, SSL_session_reused(p.client));
  close_pair(p);

  SSL_SESSION_free(plain_session);
  SSL_SESSION_free(dane_session);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

/* ---- part 5: the layout that libcrypto reads. These are copies of the structs
 * of include/internal/dane.h in OpenSSL 3.0 to 4.1, which are the same in each
 * of those releases. */

typedef struct danetls_record_st_copy {
  uint8_t usage;
  uint8_t selector;
  uint8_t mtype;
  unsigned char *data;
  size_t dlen;
  EVP_PKEY *spki;
} danetls_record_copy;

struct dane_ctx_st_copy {
  const EVP_MD **mdevp;
  uint8_t *mdord;
  uint8_t mdmax;
  unsigned long flags;
};

struct ssl_dane_st_copy {
  struct dane_ctx_st_copy *dctx;
  void *trecs;
  void *certs;
  danetls_record_copy *mtlsa;
  X509 *mcert;
  uint32_t umask;
  int mdpth;
  int pdpth;
  unsigned long flags;
};

static void layout(void) {
  printf(
      "record size %zu usage %zu selector %zu mtype %zu data %zu dlen %zu spki "
      "%zu\n",
      sizeof(danetls_record_copy), offsetof(danetls_record_copy, usage),
      offsetof(danetls_record_copy, selector),
      offsetof(danetls_record_copy, mtype), offsetof(danetls_record_copy, data),
      offsetof(danetls_record_copy, dlen), offsetof(danetls_record_copy, spki));
  printf("ctx size %zu mdevp %zu mdord %zu mdmax %zu flags %zu\n",
         sizeof(struct dane_ctx_st_copy),
         offsetof(struct dane_ctx_st_copy, mdevp),
         offsetof(struct dane_ctx_st_copy, mdord),
         offsetof(struct dane_ctx_st_copy, mdmax),
         offsetof(struct dane_ctx_st_copy, flags));
  printf("ssl size %zu dctx %zu trecs %zu certs %zu mtlsa %zu mcert %zu umask "
         "%zu mdpth %zu pdpth %zu flags %zu\n",
         sizeof(struct ssl_dane_st_copy),
         offsetof(struct ssl_dane_st_copy, dctx),
         offsetof(struct ssl_dane_st_copy, trecs),
         offsetof(struct ssl_dane_st_copy, certs),
         offsetof(struct ssl_dane_st_copy, mtlsa),
         offsetof(struct ssl_dane_st_copy, mcert),
         offsetof(struct ssl_dane_st_copy, umask),
         offsetof(struct ssl_dane_st_copy, mdpth),
         offsetof(struct ssl_dane_st_copy, pdpth),
         offsetof(struct ssl_dane_st_copy, flags));
}

/*
 * Host name checks of a DANE-EE record for an X.509 certificate, after the
 * cases of a reviewer's program. The certificate is for right.example, and
 * each case gives a name that does not match, or none. OpenSSL refuses a
 * wrong name with X509_V_ERR_HOSTNAME_MISMATCH (62). The cases with a list of
 * raw keys use SSL_add_expected_rpk, which is OpenSSL 3.2 and later.
 */
/* SSL_set1_host and SSL_add1_host are deprecated in OpenSSL 4.0, and these
 * cases test them. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

static X509 *named_cert(EVP_PKEY *key) {
  X509 *cert = X509_new();
  check(cert != NULL, "X509_new");
  check(X509_set_version(cert, 2), "version");
  check(ASN1_INTEGER_set(X509_get_serialNumber(cert), 7), "serial");
  check(X509_gmtime_adj(X509_getm_notBefore(cert), -99) != NULL, "notBefore");
  check(X509_gmtime_adj(X509_getm_notAfter(cert), 99999) != NULL, "notAfter");
  check(X509_set_pubkey(cert, key), "pubkey");
  X509_NAME *name = X509_NAME_new();
  check(name != NULL, "name");
  check(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   (const unsigned char *)"right.example", -1,
                                   -1, 0),
        "CN");
  check(X509_set_subject_name(cert, name), "subject");
  check(X509_set_issuer_name(cert, name), "issuer");
  X509_NAME_free(name);
  X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name,
                                            "DNS:right.example");
  check(ext != NULL, "subjectAltName");
  check(X509_add_ext(cert, ext, -1), "add subjectAltName");
  X509_EXTENSION_free(ext);
  check(X509_sign(cert, key, EVP_sha256()) > 0, "sign");
  return cert;
}

enum name_case {
  NAME_DANE,        /* SSL_dane_enable with the wrong name */
  NAME_ENABLE_SET1, /* SSL_dane_enable(NULL), then SSL_set1_host */
  NAME_ENABLE_ADD1, /* SSL_dane_enable(NULL), then SSL_add1_host */
  NAME_SET1_ENABLE, /* SSL_set1_host, then SSL_dane_enable(NULL) */
  NAME_PARAM,       /* the parameters of the SSL */
  NAME_CTX_PARAM,   /* the parameters of the SSL_CTX */
  NAME_OTHER_DANE, /* a different name in SSL_dane_enable, the wrong one by set1
                    */
  NAME_NONE,       /* no name at all */
  NAME_IP,         /* an IP address */
  NAME_CASES
};

static const char *const name_labels[NAME_CASES] = {
    "dane_enable(name)",
    "enable(NULL)+set1_host",
    "enable(NULL)+add1_host",
    "set1_host+enable(NULL)",
    "param set1_host",
    "ctx param host",
    "enable(right)+set1_host(wrong)",
    "no name (control)",
    "param ip",
};

/* types: 0 for no list, 1 for X.509 only, 2 for raw keys only with an expected
 * key. */
static void name_run(enum name_case how, int version, int types, X509 *cert,
                     EVP_PKEY *key) {
  static const char wrong[] = "wrong.example";
  SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
  SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
  check(SSL_CTX_use_certificate(sc, cert) == 1, "server certificate");
  check(SSL_CTX_use_PrivateKey(sc, key) == 1, "server key");
  SSL_CTX_set_min_proto_version(cc, version);
  SSL_CTX_set_max_proto_version(cc, version);
  SSL_CTX_set_min_proto_version(sc, version);
  SSL_CTX_set_max_proto_version(sc, version);
  SSL_CTX_set_verify(cc, SSL_VERIFY_PEER, NULL);
  check(SSL_CTX_dane_enable(cc) > 0, "context DANE");
  if (how == NAME_CTX_PARAM) {
    check(X509_VERIFY_PARAM_set1_host(SSL_CTX_get0_param(cc), wrong, 0) == 1,
          "context host");
  }
  SSL *c = SSL_new(cc), *s = SSL_new(sc);
  int r = 1;
  switch (how) {
  case NAME_DANE:
    r = SSL_dane_enable(c, wrong);
    break;
  case NAME_ENABLE_SET1:
    r = SSL_dane_enable(c, NULL);
    r &= SSL_set1_host(c, wrong);
    break;
  case NAME_ENABLE_ADD1:
    r = SSL_dane_enable(c, NULL);
    r &= SSL_add1_host(c, wrong);
    break;
  case NAME_SET1_ENABLE:
    r = SSL_set1_host(c, wrong);
    r &= SSL_dane_enable(c, NULL);
    break;
  case NAME_PARAM:
    r = SSL_dane_enable(c, NULL);
    r &= X509_VERIFY_PARAM_set1_host(SSL_get0_param(c), wrong, 0);
    break;
  case NAME_CTX_PARAM:
    r = SSL_dane_enable(c, NULL);
    break;
  case NAME_OTHER_DANE:
    r = SSL_dane_enable(c, "right.example");
    r &= SSL_set1_host(c, wrong);
    break;
  case NAME_NONE:
    r = SSL_dane_enable(c, NULL);
    break;
  case NAME_IP:
    r = SSL_dane_enable(c, NULL);
    r &= X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(c), "192.0.2.9");
    break;
  default:
    break;
  }
  if (types == 2) {
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
    static const unsigned char rpk[] = {2};
    r &= SSL_set1_server_cert_type(c, rpk, sizeof(rpk));
    r &= SSL_add_expected_rpk(c, key);
#endif
  } else {
    unsigned char *der = NULL;
    int n = i2d_PUBKEY(key, &der);
    r &= SSL_dane_tlsa_add(c, 3, 1, 0, der, n) == 1;
    OPENSSL_free(der);
    if (types == 1) {
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
      static const unsigned char x509[] = {0};
      r &= SSL_set1_server_cert_type(c, x509, sizeof(x509));
#endif
    }
  }

  BIO *a, *b;
  check(BIO_new_bio_pair(&a, 0, &b, 0), "BIO pair");
  SSL_set_bio(c, a, a);
  SSL_set_bio(s, b, b);
  SSL_set_connect_state(c);
  SSL_set_accept_state(s);
  int x = 0, y = 0;
  for (int i = 0; i < 12; i++) {
    if (x != 1) {
      x = SSL_do_handshake(c);
    }
    if (y != 1) {
      y = SSL_do_handshake(s);
    }
  }
  printf("%s TLS 1.%d types %d: setup %d connected %d verify %ld\n",
         name_labels[how], version - TLS1_VERSION, types, r, x == 1,
         SSL_get_verify_result(c));
  ERR_clear_error();
  SSL_free(c);
  SSL_free(s);
  SSL_CTX_free(cc);
  SSL_CTX_free(sc);
}

static void names_cases(void) {
  EVP_PKEY *key = new_key();
  X509 *cert = named_cert(key);
  for (int types = 0; types < 3; types++) {
#if OPENSSL_VERSION_NUMBER < 0x30200000L
    if (types == 2) {
      break;
    }
#endif
    for (int how = 0; how < NAME_CASES; how++) {
      name_run((enum name_case)how, TLS1_2_VERSION, types, cert, key);
      name_run((enum name_case)how, TLS1_3_VERSION, types, cert, key);
    }
  }
  X509_free(cert);
  EVP_PKEY_free(key);
}

#pragma GCC diagnostic pop

int main(int argc, char **argv) {
  const char *which = argc > 1 ? argv[1] : "all";
  /* Unbuffered, so that the lines before a crash are kept. */
  setvbuf(stdout, NULL, _IONBF, 0);
  if (strcmp(which, "settings") == 0 || strcmp(which, "all") == 0) {
    api_settings();
  }
  if (strcmp(which, "handshake12") == 0 || strcmp(which, "all") == 0) {
    handshake_scenarios(TLS1_2_VERSION);
    resume_scenarios(TLS1_2_VERSION);
  }
  if (strcmp(which, "handshake13") == 0 || strcmp(which, "all") == 0) {
    handshake_scenarios(TLS1_3_VERSION);
    resume_scenarios(TLS1_3_VERSION);
  }
  if (strcmp(which, "nulls") == 0) {
    null_arguments();
  }
  if (strcmp(which, "names_rustls") == 0) {
    names_rustls();
  }
  if (strcmp(which, "names_cases") == 0) {
    names_cases();
  }
  if (strcmp(which, "layout") == 0) {
    layout();
  }
  if (strcmp(which, "differences") == 0) {
    differences(TLS1_2_VERSION);
    differences(TLS1_3_VERSION);
  }
  return 0;
}
