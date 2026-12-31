/**
 * Certificate Transparency (RFC 6962) on the client, and the SCTs that a
 * server sends: the validation callbacks, the three places of the SCTs (the
 * certificate, the stapled OCSP response and the TLS extension), resumption,
 * DANE, the log list, and the server's custom extension 18.
 *
 * The output must be the same with OpenSSL's libssl and with BlazeSSL. The log
 * key, the certificates and the SCTs are made at each run, so nothing printed
 * is a key or a signature.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/ct.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ocsp.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

/* ---- keys and certificates ---- */

static EVP_PKEY *new_key(void) {
  EVP_PKEY *key = EVP_EC_gen("P-256");
  check(key != NULL, "EVP_EC_gen");
  return key;
}

static X509 *make_cert(const char *cn, EVP_PKEY *key, X509 *issuer,
                       EVP_PKEY *issuer_key, int ca) {
  X509 *cert = X509_new();
  X509_NAME *name = X509_NAME_new();
  check(cert && name, "alloc");
  X509_set_version(cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(cert), issuer ? 2 : 1);
  X509_gmtime_adj(X509_getm_notBefore(cert), -3600);
  X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                             (const unsigned char *)cn, -1, -1, 0);
  X509_set_subject_name(cert, name);
  X509_set_issuer_name(cert, issuer ? X509_get_subject_name(issuer) : name);
  X509_NAME_free(name);
  check(X509_set_pubkey(cert, key) == 1, "set pubkey");
  if (ca) {
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints,
                                              "critical,CA:TRUE");
    check(ext != NULL, "basic constraints");
    X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);
  } else {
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

/* SHA-256 of the DER of a public key, as a log ID or an issuer key hash. */
static void key_hash(EVP_PKEY *key, unsigned char out[32]) {
  unsigned char *der = NULL;
  int len = i2d_PUBKEY(key, &der);
  check(len > 0, "i2d_PUBKEY");
  unsigned int outlen = 0;
  check(EVP_Digest(der, (size_t)len, out, &outlen, EVP_sha256(), NULL) == 1,
        "digest");
  OPENSSL_free(der);
}

/* ---- SCTs, as RFC 6962 section 3.2 encodes them ---- */

static void put_u8(unsigned char **p, unsigned v) {
  *(*p)++ = (unsigned char)v;
}
static void put_u16(unsigned char **p, unsigned v) {
  put_u8(p, v >> 8);
  put_u8(p, v);
}
static void put_u24(unsigned char **p, unsigned v) {
  put_u8(p, v >> 16);
  put_u16(p, v & 0xffff);
}
static void put_u64(unsigned char **p, uint64_t v) {
  for (int shift = 56; shift >= 0; shift -= 8) {
    put_u8(p, (unsigned)((v >> shift) & 0xff));
  }
}

enum { SCT_GOOD, SCT_BAD_SIGNATURE, SCT_UNKNOWN_LOG, SCT_FUTURE };

static EVP_PKEY *log_good, *log_unknown;

/*
 * One SCT for `log`, signed over the entry. A precertificate entry (precert=1)
 * signs `issuer_hash` and the TBS certificate; an X.509 entry signs the
 * certificate. `kind` picks a bad signature, or a time in the future.
 * Returns the length, with the SCT in `out`.
 */
static size_t make_sct(EVP_PKEY *log, int precert,
                       const unsigned char *issuer_hash,
                       const unsigned char *body, size_t body_len, int kind,
                       unsigned char *out) {
  int future = kind == SCT_FUTURE;
  uint64_t ts = (uint64_t)(time(NULL) + (future ? 86400 : -3600)) * 1000;
  size_t input_cap = body_len + 256;
  unsigned char *input = malloc(input_cap);
  unsigned char *p = input;
  check(input != NULL, "malloc");
  put_u8(&p, 0); /* sct_version v1 */
  put_u8(&p, 0); /* signature_type certificate_timestamp */
  put_u64(&p, ts);
  if (precert) {
    put_u16(&p, 1);
    memcpy(p, issuer_hash, 32);
    p += 32;
  } else {
    put_u16(&p, 0);
  }
  put_u24(&p, (unsigned)body_len);
  memcpy(p, body, body_len);
  p += body_len;
  put_u16(&p, 0); /* no extensions */

  EVP_MD_CTX *mctx = EVP_MD_CTX_new();
  check(mctx != NULL, "md ctx");
  check(EVP_DigestSignInit(mctx, NULL, EVP_sha256(), NULL, log) == 1,
        "sign init");
  size_t siglen = 0;
  check(EVP_DigestSign(mctx, NULL, &siglen, input, (size_t)(p - input)) == 1,
        "sign length");
  unsigned char *sig = malloc(siglen);
  check(sig != NULL, "malloc");
  check(EVP_DigestSign(mctx, sig, &siglen, input, (size_t)(p - input)) == 1,
        "sign");
  EVP_MD_CTX_free(mctx);
  free(input);
  if (kind == SCT_BAD_SIGNATURE) {
    sig[siglen - 1] ^= 0x01;
  }

  unsigned char log_id[32];
  key_hash(kind == SCT_UNKNOWN_LOG ? log_unknown : log_good, log_id);
  if (kind == SCT_UNKNOWN_LOG) {
    key_hash(log, log_id);
  }
  unsigned char *q = out;
  put_u8(&q, 0);
  memcpy(q, log_id, 32);
  q += 32;
  put_u64(&q, ts);
  put_u16(&q, 0); /* no extensions */
  put_u8(&q, 4);  /* sha256 */
  put_u8(&q, 3);  /* ecdsa */
  put_u16(&q, (unsigned)siglen);
  memcpy(q, sig, siglen);
  q += siglen;
  free(sig);
  return (size_t)(q - out);
}

/* The TLS list of SCTs, with its 2-byte length. Returns the length. */
static size_t tls_list(unsigned char *scts[], size_t lens[], int n,
                       unsigned char **out) {
  size_t total = 0;
  for (int i = 0; i < n; i++) {
    total += 2 + lens[i];
  }
  unsigned char *buf = malloc(total + 2);
  check(buf != NULL, "malloc");
  unsigned char *p = buf;
  put_u16(&p, (unsigned)total);
  for (int i = 0; i < n; i++) {
    put_u16(&p, (unsigned)lens[i]);
    memcpy(p, scts[i], lens[i]);
    p += lens[i];
  }
  *out = buf;
  return total + 2;
}

/* An X.509 extension whose value is DER(OCTET STRING(list)). */
static X509_EXTENSION *sct_extension(int nid, const unsigned char *list,
                                     size_t len) {
  ASN1_OCTET_STRING *inner = ASN1_OCTET_STRING_new();
  check(inner != NULL && ASN1_OCTET_STRING_set(inner, list, (int)len) == 1,
        "octet");
  unsigned char *der = NULL;
  int derlen = i2d_ASN1_OCTET_STRING(inner, &der);
  check(derlen > 0, "encode octet");
  ASN1_OCTET_STRING_free(inner);
  ASN1_OCTET_STRING *value = ASN1_OCTET_STRING_new();
  check(value != NULL && ASN1_OCTET_STRING_set(value, der, derlen) == 1,
        "value");
  X509_EXTENSION *ext = X509_EXTENSION_create_by_NID(NULL, nid, 0, value);
  check(ext != NULL, "extension");
  ASN1_OCTET_STRING_free(value);
  OPENSSL_free(der);
  return ext;
}

/* ---- the log list, which names the good log only ---- */

static char log_list_path[256];

static void write_log_list(void) {
  unsigned char spki[32];
  key_hash(log_good, spki);
  unsigned char *der = NULL;
  int len = i2d_PUBKEY(log_good, &der);
  check(len > 0, "log key");
  char *b64 = malloc((size_t)len * 2 + 16);
  check(b64 != NULL, "malloc");
  int b64len = EVP_EncodeBlock((unsigned char *)b64, der, len);
  b64[b64len] = '\0';
  OPENSSL_free(der);
  snprintf(log_list_path, sizeof(log_list_path), "/tmp/blazessl-ct-%d.cnf",
           (int)getpid());
  FILE *f = fopen(log_list_path, "w");
  check(f != NULL, "log list file");
  fprintf(f, "enabled_logs = good\n[good]\ndescription = test log\nkey = %s\n",
          b64);
  fclose(f);
  free(b64);
}

/* ---- the server's certificate and its SCTs, made for each scenario ---- */

struct place {
  int where; /* PLACE_CERT, PLACE_OCSP or PLACE_TLS */
  int kind;  /* an SCT_* kind */
};
enum { PLACE_CERT, PLACE_OCSP, PLACE_TLS };

static X509 *ca;
static EVP_PKEY *ca_key;

static X509 *leaf;
static EVP_PKEY *leaf_key;
static unsigned char *tls_scts; /* the TLS extension's list */
static size_t tls_scts_len;
static unsigned char *ocsp_der; /* the stapled response */
static int ocsp_der_len;

static void build_server(const struct place *places, int n) {
  unsigned char *scts[4];
  size_t lens[4];
  int cert_count = 0, ocsp_count = 0, tls_count = 0;
  for (int i = 0; i < n; i++) {
    if (places[i].where == PLACE_CERT)
      cert_count++;
    if (places[i].where == PLACE_OCSP)
      ocsp_count++;
    if (places[i].where == PLACE_TLS)
      tls_count++;
  }

  leaf_key = new_key();
  leaf = make_cert("example.com", leaf_key, ca, ca_key, 0);

  /* The certificate's own SCTs sign the precertificate: the TBS without them.
   */
  if (cert_count > 0) {
    unsigned char *tbs = NULL;
    int tbslen = i2d_re_X509_tbs(leaf, &tbs);
    check(tbslen > 0, "tbs");
    unsigned char issuer_hash[32];
    key_hash(X509_get0_pubkey(ca), issuer_hash);
    int k = 0;
    for (int i = 0; i < n; i++) {
      if (places[i].where != PLACE_CERT)
        continue;
      unsigned char *one = malloc(2048);
      check(one != NULL, "malloc");
      lens[k] =
          make_sct(places[i].kind == SCT_UNKNOWN_LOG ? log_unknown : log_good,
                   1, issuer_hash, tbs, (size_t)tbslen, places[i].kind, one);
      scts[k] = one;
      k++;
    }
    size_t total = tls_list(scts, lens, k, &tls_scts);
    X509_EXTENSION *ext = sct_extension(NID_ct_precert_scts, tls_scts, total);
    X509_add_ext(leaf, ext, -1);
    X509_EXTENSION_free(ext);
    check(X509_sign(leaf, ca_key, EVP_sha256()) > 0, "resign");
    for (int i = 0; i < k; i++)
      free(scts[i]);
    free(tls_scts);
    tls_scts = NULL;
    OPENSSL_free(tbs);
  }

  /* The TLS extension and the stapled response sign the final certificate. */
  unsigned char *der = NULL;
  int derlen = i2d_X509(leaf, &der);
  check(derlen > 0, "der");
  if (tls_count > 0) {
    int k = 0;
    for (int i = 0; i < n; i++) {
      if (places[i].where != PLACE_TLS)
        continue;
      scts[k] = malloc(2048);
      check(scts[k] != NULL, "malloc");
      lens[k] =
          make_sct(places[i].kind == SCT_UNKNOWN_LOG ? log_unknown : log_good,
                   0, NULL, der, (size_t)derlen, places[i].kind, scts[k]);
      k++;
    }
    tls_scts_len = tls_list(scts, lens, k, &tls_scts);
    for (int i = 0; i < k; i++)
      free(scts[i]);
  }
  if (ocsp_count > 0) {
    unsigned char *list = NULL;
    int k = 0;
    for (int i = 0; i < n; i++) {
      if (places[i].where != PLACE_OCSP)
        continue;
      scts[k] = malloc(2048);
      check(scts[k] != NULL, "malloc");
      lens[k] =
          make_sct(places[i].kind == SCT_UNKNOWN_LOG ? log_unknown : log_good,
                   0, NULL, der, (size_t)derlen, places[i].kind, scts[k]);
      k++;
    }
    size_t total = tls_list(scts, lens, k, &list);
    X509_EXTENSION *ext = sct_extension(NID_ct_cert_scts, list, total);
    OCSP_BASICRESP *basic = OCSP_BASICRESP_new();
    check(basic != NULL, "basic");
    OCSP_CERTID *id = OCSP_cert_to_id(NULL, leaf, ca);
    check(id != NULL, "cert id");
    OCSP_SINGLERESP *single = OCSP_basic_add1_status(
        basic, id, V_OCSP_CERTSTATUS_GOOD, 0, NULL, NULL, NULL);
    check(single != NULL, "single");
    check(OCSP_SINGLERESP_add_ext(single, ext, -1) == 1, "single ext");
    X509_EXTENSION_free(ext);
    check(OCSP_basic_sign(basic, ca, ca_key, EVP_sha256(), NULL, 0) == 1,
          "sign ocsp");
    OCSP_RESPONSE *rsp =
        OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic);
    check(rsp != NULL, "response");
    ocsp_der_len = i2d_OCSP_RESPONSE(rsp, &ocsp_der);
    check(ocsp_der_len > 0, "encode response");
    OCSP_RESPONSE_free(rsp);
    OCSP_BASICRESP_free(basic);
    OCSP_CERTID_free(id);
    for (int i = 0; i < k; i++)
      free(scts[i]);
    free(list);
  }
  OPENSSL_free(der);
}

static void free_server(void) {
  X509_free(leaf);
  EVP_PKEY_free(leaf_key);
  leaf = NULL;
  leaf_key = NULL;
  free(tls_scts);
  tls_scts = NULL;
  tls_scts_len = 0;
  OPENSSL_free(ocsp_der);
  ocsp_der = NULL;
  ocsp_der_len = 0;
}

/* ---- callbacks ---- */

static int app_calls;
static int app_returns;

static int app_cb(const CT_POLICY_EVAL_CTX *ctx, const STACK_OF(SCT) * scts,
                  void *arg) {
  (void)ctx;
  (void)arg;
  app_calls++;
  int valid = 0;
  for (int i = 0; scts != NULL && i < sk_SCT_num(scts); i++) {
    if (SCT_get_validation_status(sk_SCT_value(scts, i)) ==
        SCT_VALIDATION_STATUS_VALID) {
      valid++;
    }
  }
  app_returns = valid > 0;
  return valid > 0;
}

static int server_mode; /* SEXT_* */
static int server_add_calls, server_free_calls;

enum {
  SEXT_NONE,
  SEXT_DATA,
  SEXT_ZERO,
  SEXT_FAIL,
  SEXT_HUGE,
  SEXT_EDGE,
  SEXT_NULL
};

/* The extension of SEXT_HUGE and SEXT_EDGE. Zeros are no SCTs, which is what
 * the checks need. */
static unsigned char huge_ext[65536];

static int sext_result(const unsigned char **out, size_t *outlen, int *al) {
  server_add_calls++;
  if (server_mode == SEXT_DATA) {
    *out = tls_scts;
    *outlen = tls_scts_len;
    return 1;
  }
  if (server_mode == SEXT_FAIL) {
    *al = SSL_AD_HANDSHAKE_FAILURE;
    return -1;
  }
  if (server_mode == SEXT_HUGE || server_mode == SEXT_EDGE) {
    *out = huge_ext;
    *outlen = server_mode == SEXT_HUGE ? 65536 : 65530;
    return 1;
  }
  if (server_mode == SEXT_NULL) {
    /* A length with no bytes: OpenSSL's WPACKET copies from NULL here. */
    *out = NULL;
    *outlen = 4;
    return 1;
  }
  return 0;
}

/* The old API, for TLS 1.2: `add` runs only for the ServerHello. */
static int sext_add_old(SSL *s, unsigned int type, const unsigned char **out,
                        size_t *outlen, int *al, void *arg) {
  (void)s;
  (void)type;
  (void)arg;
  return sext_result(out, outlen, al);
}

static void sext_free_old(SSL *s, unsigned int type, const unsigned char *out,
                          void *arg) {
  (void)s;
  (void)type;
  (void)out;
  (void)arg;
  server_free_calls++;
}

/* The new API, for TLS 1.3: `add` runs for the leaf of the Certificate. */
static int sext_add_ex(SSL *s, unsigned int type, unsigned int context,
                       const unsigned char **out, size_t *outlen, X509 *x,
                       size_t chainidx, int *al, void *arg) {
  (void)s;
  (void)type;
  (void)context;
  (void)x;
  (void)arg;
  if (chainidx != 0)
    return 0;
  return sext_result(out, outlen, al);
}

static void sext_free_ex(SSL *s, unsigned int type, unsigned int context,
                         const unsigned char *out, void *arg) {
  (void)s;
  (void)type;
  (void)context;
  (void)out;
  (void)arg;
  server_free_calls++;
}

static int status_cb(SSL *s, void *arg) {
  (void)arg;
  if (ocsp_der_len == 0) {
    return SSL_TLSEXT_ERR_NOACK;
  }
  unsigned char *copy = OPENSSL_memdup(ocsp_der, (size_t)ocsp_der_len);
  check(copy != NULL, "memdup");
  check(SSL_set_tlsext_status_ocsp_resp(s, copy, ocsp_der_len) == 1, "staple");
  return SSL_TLSEXT_ERR_OK;
}

/* The alert that the server reads, from either side. */
static char alert_text[80];
static void info_cb(const SSL *s, int where, int ret) {
  (void)s;
  (void)ret;
  if ((where & SSL_CB_ALERT) != 0 && (where & SSL_CB_READ) != 0) {
    snprintf(alert_text, sizeof(alert_text), "%s",
             SSL_alert_desc_string_long(ret));
  }
}

/* ---- the connections ---- */

static void print_errors(const char *label) {
  unsigned long e;
  int any = 0;
  while ((e = ERR_get_error()) != 0) {
    printf("%s error: lib %d reason %d\n", label, ERR_GET_LIB(e),
           ERR_GET_REASON(e));
    any = 1;
  }
  if (!any)
    printf("%s error: none\n", label);
}

static void print_scts(const char *label, SSL *client) {
  const STACK_OF(SCT) *scts = SSL_get0_peer_scts(client);
  if (scts == NULL) {
    printf("%s scts: null\n", label);
    return;
  }
  printf("%s scts: %d", label, sk_SCT_num(scts));
  for (int i = 0; i < sk_SCT_num(scts); i++) {
    printf(" %d", SCT_get_validation_status(sk_SCT_value(scts, i)));
  }
  printf("\n");
}

struct conn {
  SSL *client, *server;
};

static struct conn new_conn(SSL_CTX *cctx, SSL_CTX *sctx, SSL_SESSION *offer) {
  struct conn c;
  BIO *cbio, *sbio;
  c.client = SSL_new(cctx);
  c.server = SSL_new(sctx);
  check(c.client && c.server, "SSL_new");
  check(BIO_new_bio_pair(&cbio, 0, &sbio, 0) == 1, "bio pair");
  SSL_set_bio(c.client, cbio, cbio);
  SSL_set_bio(c.server, sbio, sbio);
  SSL_set_connect_state(c.client);
  SSL_set_accept_state(c.server);
  check(SSL_set_tlsext_host_name(c.client, "example.com") == 1, "sni");
  check(X509_VERIFY_PARAM_set1_host(SSL_get0_param(c.client), "example.com",
                                    0) == 1,
        "host");
  if (offer) {
    check(SSL_set_session(c.client, offer) == 1, "set session");
  }
  return c;
}

/* Both sides until both finish or the client fails. Returns 1 when the client
 * finished. */
static int server_rc;
static int run_conn(struct conn c, int *client_rc) {
  int client_done = 0, server_done = 0;
  for (int i = 0; i < 30 && !(client_done && server_done); i++) {
    /* The queue holds the errors of this call only, as an application sees
     * them. */
    if (!client_done) {
      ERR_clear_error();
      *client_rc = SSL_do_handshake(c.client);
      client_done = *client_rc == 1;
      /* A wait is not a failure, even when the queue holds a reason that CT
       * left. */
      if (!client_done && !SSL_want_read(c.client) &&
          !SSL_want_write(c.client)) {
        return 0;
      }
    }
    if (!server_done) {
      ERR_clear_error();
      server_rc = SSL_do_handshake(c.server);
      server_done = server_rc == 1;
    }
  }
  return client_done && server_done;
}

/* One byte from the server, so that a TLS 1.3 ticket reaches the client. */
static void ping(struct conn c) {
  unsigned char byte = 'x', got = 0;
  SSL_write(c.server, &byte, 1);
  SSL_read(c.client, &got, 1);
}

struct scenario {
  const char *name;
  int version;     /* TLS1_2_VERSION or TLS1_3_VERSION */
  int cb;          /* CB_* */
  int verify_peer; /* SSL_VERIFY_PEER or SSL_VERIFY_NONE */
  int dane;        /* DANE-EE(3) with the leaf's full certificate */
  int sext;        /* SEXT_* for the server's custom extension 18 */
  int n;
  struct place places[4];
};

enum { CB_NONE, CB_PERMISSIVE, CB_STRICT, CB_APP };

static SSL_CTX *new_client_ctx(int version) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  check(ctx != NULL, "client ctx");
  check(SSL_CTX_set_min_proto_version(ctx, version) == 1, "min version");
  check(SSL_CTX_set_max_proto_version(ctx, version) == 1, "max version");
  check(SSL_CTX_set_ctlog_list_file(ctx, log_list_path) == 1, "log list");
  X509_STORE *store = SSL_CTX_get_cert_store(ctx);
  check(X509_STORE_add_cert(store, ca) == 1, "trust");
  return ctx;
}

static SSL_CTX *new_server_ctx(int version) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(ctx != NULL, "server ctx");
  check(SSL_CTX_set_min_proto_version(ctx, version) == 1, "min version");
  check(SSL_CTX_set_max_proto_version(ctx, version) == 1, "max version");
  check(SSL_CTX_use_certificate(ctx, leaf) == 1, "use cert");
  check(SSL_CTX_use_PrivateKey(ctx, leaf_key) == 1, "use key");
  SSL_CTX_set_info_callback(ctx, info_cb);
  SSL_CTX_set_tlsext_status_cb(ctx, status_cb);
  return ctx;
}

static void register_server_ext(SSL_CTX *ctx, int version) {
  if (version == TLS1_2_VERSION) {
    check(SSL_CTX_add_server_custom_ext(ctx, 18, sext_add_old, sext_free_old,
                                        NULL, NULL, NULL) == 1,
          "server ext 1.2");
  } else {
    check(SSL_CTX_add_custom_ext(
              ctx, 18, SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_3_CERTIFICATE,
              sext_add_ex, sext_free_ex, NULL, NULL, NULL) == 1,
          "server ext 1.3");
  }
}

static void run_scenario(const struct scenario *s) {
  printf("== %s\n", s->name);
  build_server(s->places, s->n);
  server_mode = s->sext;
  server_add_calls = server_free_calls = 0;
  app_calls = app_returns = 0;
  alert_text[0] = '\0';

  SSL_CTX *cctx = new_client_ctx(s->version);
  if (s->dane) {
    check(SSL_CTX_dane_enable(cctx) == 1, "ctx dane");
  }
  SSL_CTX *sctx = new_server_ctx(s->version);
  if (s->sext != SEXT_NONE) {
    register_server_ext(sctx, s->version);
  }
  struct conn c = new_conn(cctx, sctx, NULL);
  if (s->cb == CB_PERMISSIVE) {
    check(SSL_enable_ct(c.client, SSL_CT_VALIDATION_PERMISSIVE) == 1,
          "enable permissive");
  } else if (s->cb == CB_STRICT) {
    check(SSL_enable_ct(c.client, SSL_CT_VALIDATION_STRICT) == 1,
          "enable strict");
  } else if (s->cb == CB_APP) {
    check(SSL_set_ct_validation_callback(c.client, app_cb, NULL) == 1,
          "app cb");
  }
  if (s->dane) {
    unsigned char *der = NULL;
    int derlen = i2d_X509(leaf, &der);
    check(SSL_dane_enable(c.client, "example.com") == 1, "dane enable");
    check(SSL_dane_tlsa_add(c.client, 3, 0, 0, der, (size_t)derlen) == 1,
          "tlsa");
    OPENSSL_free(der);
  }
  SSL_set_verify(c.client, s->verify_peer ? SSL_VERIFY_PEER : SSL_VERIFY_NONE,
                 NULL);

  int rc = 0;
  int ok = run_conn(c, &rc);
  printf("client: %s\n", ok ? "connected" : "failed");
  /* Only with peer verification is the failure's reason the same in both
   * libraries. */
  if (!ok && s->verify_peer) {
    /* The queue is shared by the connections of a thread, so the server's code
     * is read first. */
    int server_err = SSL_get_error(c.server, server_rc);
    printf("client rc %d, error %d\n", rc, SSL_get_error(c.client, rc));
    print_errors("client");
    printf("server rc %d, error %d\n", server_rc, server_err);
  }
  printf("verify: %ld\n", SSL_get_verify_result(c.client));
  print_scts("after", c.client);
  printf("callback calls: %d\n", app_calls);
  printf("server ext calls: %d, frees: %d\n", server_add_calls,
         server_free_calls);
  printf("alert at server: %s\n", alert_text[0] ? alert_text : "none");
  SSL_shutdown(c.client);
  SSL_shutdown(c.server);
  SSL_free(c.client);
  SSL_free(c.server);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
  free_server();
}

/* A resumed connection after a full one, which CT must not check again. */
static void resume_scenario(const char *name, int version, int first_cb,
                            int second_cb) {
  printf("== %s\n", name);
  build_server((struct place[]){{PLACE_CERT, SCT_GOOD}}, 1);
  server_mode = SEXT_NONE;
  SSL_CTX *cctx = new_client_ctx(version);
  SSL_CTX *sctx = new_server_ctx(version);
  SSL_CTX_set_session_cache_mode(sctx, SSL_SESS_CACHE_SERVER);

  struct conn first = new_conn(cctx, sctx, NULL);
  if (first_cb == CB_STRICT) {
    check(SSL_enable_ct(first.client, SSL_CT_VALIDATION_STRICT) == 1, "strict");
  } else if (first_cb == CB_PERMISSIVE) {
    check(SSL_enable_ct(first.client, SSL_CT_VALIDATION_PERMISSIVE) == 1,
          "perm");
  }
  SSL_set_verify(first.client, SSL_VERIFY_PEER, NULL);
  int rc = 0;
  int ok = run_conn(first, &rc);
  printf("first: %s, verify %ld\n", ok ? "connected" : "failed",
         SSL_get_verify_result(first.client));
  ping(first);
  SSL_SESSION *session = SSL_get1_session(first.client);
  check(session != NULL, "session");
  SSL_shutdown(first.client);
  SSL_shutdown(first.server);
  SSL_free(first.client);
  SSL_free(first.server);

  app_calls = app_returns = 0;
  struct conn second = new_conn(cctx, sctx, session);
  if (second_cb == CB_STRICT) {
    check(SSL_enable_ct(second.client, SSL_CT_VALIDATION_STRICT) == 1,
          "strict");
  } else if (second_cb == CB_APP) {
    check(SSL_set_ct_validation_callback(second.client, app_cb, NULL) == 1,
          "app");
  }
  SSL_set_verify(second.client, SSL_VERIFY_PEER, NULL);
  ok = run_conn(second, &rc);
  printf("second: %s, reused %d, verify %ld\n", ok ? "connected" : "failed",
         SSL_session_reused(second.client),
         SSL_get_verify_result(second.client));
  if (!ok) {
    print_errors("second");
  }
  print_scts("second", second.client);
  printf("callback calls: %d\n", app_calls);
  SSL_SESSION_free(session);
  SSL_shutdown(second.client);
  SSL_shutdown(second.server);
  SSL_free(second.client);
  SSL_free(second.server);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
  free_server();
}

/* The scenarios of one TLS version. */
static void scenarios(int version) {
  static const struct scenario table[] = {
      {"no scts, strict, peer", 0, CB_STRICT, 1, 0, SEXT_NONE, 0, {{0}}},
      {"no scts, permissive, peer",
       0,
       CB_PERMISSIVE,
       1,
       0,
       SEXT_NONE,
       0,
       {{0}}},
      {"no scts, none, peer", 0, CB_NONE, 1, 0, SEXT_NONE, 0, {{0}}},
      {"cert good, strict, peer",
       0,
       CB_STRICT,
       1,
       0,
       SEXT_NONE,
       1,
       {{PLACE_CERT, SCT_GOOD}}},
      {"cert bad signature, strict, peer",
       0,
       CB_STRICT,
       1,
       0,
       SEXT_NONE,
       1,
       {{PLACE_CERT, SCT_BAD_SIGNATURE}}},
      {"cert bad signature, strict, none",
       0,
       CB_STRICT,
       0,
       0,
       SEXT_NONE,
       1,
       {{PLACE_CERT, SCT_BAD_SIGNATURE}}},
      {"cert unknown log, strict, peer",
       0,
       CB_STRICT,
       1,
       0,
       SEXT_NONE,
       1,
       {{PLACE_CERT, SCT_UNKNOWN_LOG}}},
      {"cert future, strict, peer",
       0,
       CB_STRICT,
       1,
       0,
       SEXT_NONE,
       1,
       {{PLACE_CERT, SCT_FUTURE}}},
      {"cert future, permissive, peer",
       0,
       CB_PERMISSIVE,
       1,
       0,
       SEXT_NONE,
       1,
       {{PLACE_CERT, SCT_FUTURE}}},
      {"ocsp good, strict, peer",
       0,
       CB_STRICT,
       1,
       0,
       SEXT_NONE,
       1,
       {{PLACE_OCSP, SCT_GOOD}}},
      {"ocsp bad signature, strict, none",
       0,
       CB_STRICT,
       0,
       0,
       SEXT_NONE,
       1,
       {{PLACE_OCSP, SCT_BAD_SIGNATURE}}},
      {"tls good, strict, peer",
       0,
       CB_STRICT,
       1,
       0,
       SEXT_DATA,
       1,
       {{PLACE_TLS, SCT_GOOD}}},
      {"tls good, strict, none",
       0,
       CB_STRICT,
       0,
       0,
       SEXT_DATA,
       1,
       {{PLACE_TLS, SCT_GOOD}}},
      {"tls unknown log, strict, peer",
       0,
       CB_STRICT,
       1,
       0,
       SEXT_DATA,
       1,
       {{PLACE_TLS, SCT_UNKNOWN_LOG}}},
      {"tls future, permissive, peer",
       0,
       CB_PERMISSIVE,
       1,
       0,
       SEXT_DATA,
       1,
       {{PLACE_TLS, SCT_FUTURE}}},
      {"tls good, no callback, peer",
       0,
       CB_NONE,
       1,
       0,
       SEXT_NONE,
       1,
       {{PLACE_TLS, SCT_GOOD}}},
      {"all three, strict, peer",
       0,
       CB_STRICT,
       1,
       0,
       SEXT_DATA,
       3,
       {{PLACE_CERT, SCT_UNKNOWN_LOG},
        {PLACE_OCSP, SCT_BAD_SIGNATURE},
        {PLACE_TLS, SCT_GOOD}}},
      {"bad cert, good tls, strict, peer",
       0,
       CB_STRICT,
       1,
       0,
       SEXT_DATA,
       2,
       {{PLACE_CERT, SCT_BAD_SIGNATURE}, {PLACE_TLS, SCT_GOOD}}},
      {"cert good, app callback, peer",
       0,
       CB_APP,
       1,
       0,
       SEXT_NONE,
       1,
       {{PLACE_CERT, SCT_GOOD}}},
      {"cert bad, app callback, peer",
       0,
       CB_APP,
       1,
       0,
       SEXT_NONE,
       1,
       {{PLACE_CERT, SCT_BAD_SIGNATURE}}},
      {"cert bad, app callback, none",
       0,
       CB_APP,
       0,
       0,
       SEXT_NONE,
       1,
       {{PLACE_CERT, SCT_BAD_SIGNATURE}}},
      {"no scts, strict, none", 0, CB_STRICT, 0, 0, SEXT_NONE, 0, {{0}}},
      {"dane-ee, no scts, strict, peer",
       0,
       CB_STRICT,
       1,
       1,
       SEXT_NONE,
       0,
       {{0}}},
      {"dane-ee, bad cert, strict, peer",
       0,
       CB_STRICT,
       1,
       1,
       SEXT_NONE,
       1,
       {{PLACE_CERT, SCT_BAD_SIGNATURE}}},
      {"server ext data, strict, peer",
       0,
       CB_STRICT,
       1,
       0,
       SEXT_DATA,
       1,
       {{PLACE_TLS, SCT_GOOD}}},
      {"server ext zero, strict, peer",
       0,
       CB_STRICT,
       1,
       0,
       SEXT_ZERO,
       0,
       {{0}}},
      {"server ext fails, permissive, peer",
       0,
       CB_PERMISSIVE,
       1,
       0,
       SEXT_FAIL,
       0,
       {{0}}},
      {"server ext data, no callback, peer",
       0,
       CB_NONE,
       1,
       0,
       SEXT_DATA,
       0,
       {{0}}},
  };
  for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
    struct scenario s = table[i];
    s.version = version;
    char name[200];
    snprintf(name, sizeof(name), "tls%s: %s",
             version == TLS1_2_VERSION ? "1.2" : "1.3", s.name);
    s.name = name;
    run_scenario(&s);
  }
}

static void resumption(int version) {
  resume_scenario(version == TLS1_2_VERSION
                      ? "tls1.2 resume: strict first, app second"
                      : "tls1.3 resume: strict first, app second",
                  version, CB_STRICT, CB_APP);
  resume_scenario(version == TLS1_2_VERSION
                      ? "tls1.2 resume: no ct first, strict second"
                      : "tls1.3 resume: no ct first, strict second",
                  version, CB_NONE, CB_STRICT);
}

/* ---- the API ---- */

static void api(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  check(ctx != NULL, "ctx");
  SSL *ssl = SSL_new(ctx);
  check(ssl != NULL, "ssl");
  printf("ct enabled: ssl %d ctx %d\n", SSL_ct_is_enabled(ssl),
         SSL_CTX_ct_is_enabled(ctx));
  printf("enable bad mode: %d\n", SSL_enable_ct(ssl, 5));
  print_errors("bad mode");
  printf("ctx enable bad mode: %d\n", SSL_CTX_enable_ct(ctx, 5));
  print_errors("ctx bad mode");
  printf("enable strict: %d, enabled %d\n",
         SSL_enable_ct(ssl, SSL_CT_VALIDATION_STRICT), SSL_ct_is_enabled(ssl));
  printf("ctx enable permissive: %d, enabled %d\n",
         SSL_CTX_enable_ct(ctx, SSL_CT_VALIDATION_PERMISSIVE),
         SSL_CTX_ct_is_enabled(ctx));
  printf("ctx set null: %d, enabled %d\n",
         SSL_CTX_set_ct_validation_callback(ctx, NULL, NULL),
         SSL_CTX_ct_is_enabled(ctx));
  printf("set null on ssl: %d, enabled %d\n",
         SSL_set_ct_validation_callback(ssl, NULL, NULL),
         SSL_ct_is_enabled(ssl));
  printf("set app on ssl: %d, enabled %d\n",
         SSL_set_ct_validation_callback(ssl, app_cb, NULL),
         SSL_ct_is_enabled(ssl));

  /* The list file: a missing one fails, and the store can be replaced. */
  printf("missing list file: %d\n",
         SSL_CTX_set_ctlog_list_file(ctx, "/nonexistent/blazessl-ct.cnf"));
  print_errors("missing list");
  printf("log list file: %d\n",
         SSL_CTX_set_ctlog_list_file(ctx, log_list_path));
  const CTLOG_STORE *store = SSL_CTX_get0_ctlog_store(ctx);
  printf("store present: %d\n", store != NULL);
  CTLOG_STORE *mine = CTLOG_STORE_new();
  check(mine != NULL, "store");
  check(CTLOG_STORE_load_file(mine, log_list_path) == 1, "load store");
  SSL_CTX_set0_ctlog_store(ctx, mine);
  printf("store replaced: %d\n", SSL_CTX_get0_ctlog_store(ctx) == mine);
  printf("default list file: %d\n", SSL_CTX_set_default_ctlog_list_file(ctx));

  /* A client registration of extension 18 and a CT callback do not go together.
   */
  SSL_CTX *both = SSL_CTX_new(TLS_method());
  check(both != NULL, "ctx");
  printf("add client ext: %d\n",
         SSL_CTX_add_custom_ext(
             both, 18, SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_3_CERTIFICATE,
             sext_add_ex, sext_free_ex, NULL, NULL, NULL));
  printf("ct after ext: %d\n",
         SSL_CTX_set_ct_validation_callback(both, app_cb, NULL));
  print_errors("ct after ext");
  SSL_CTX_free(both);

  SSL_CTX *other = SSL_CTX_new(TLS_method());
  check(other != NULL, "ctx");
  check(SSL_CTX_enable_ct(other, SSL_CT_VALIDATION_STRICT) == 1, "enable");
  printf("ext after ct: %d\n",
         SSL_CTX_add_custom_ext(
             other, 18, SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_3_CERTIFICATE,
             sext_add_ex, sext_free_ex, NULL, NULL, NULL));
  printf("server ext after ct: %d\n",
         SSL_CTX_add_server_custom_ext(other, 18, sext_add_old, sext_free_old,
                                       NULL, NULL, NULL));
  SSL_CTX_free(other);

  SSL_CTX *empty = SSL_CTX_new(TLS_method());
  check(empty != NULL, "ctx");
  printf("free without add: %d\n",
         SSL_CTX_add_server_custom_ext(empty, 18, NULL, sext_free_old, NULL,
                                       NULL, NULL));
  SSL_CTX_free(empty);

  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

/* The registrations that BlazeSSL refuses on purpose, and OpenSSL accepts. */
static void refused(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  check(ctx != NULL, "ctx");
  printf("other extension type: %d\n",
         SSL_CTX_add_server_custom_ext(ctx, 0x1234, sext_add_old, sext_free_old,
                                       NULL, NULL, NULL));
  SSL_CTX_free(ctx);
}

/* ---- the server's parse callback for extension 18, as HAProxy has it ---- */

static int parse_returns;

static int sext_parse_old(SSL *s, unsigned int type, const unsigned char *in,
                          size_t inlen, int *al, void *arg) {
  (void)in;
  printf("  parse: ssl %d, type %u, length %zu, arg %s\n", s != NULL, type,
         inlen, (const char *)arg);
  *al = SSL_AD_ACCESS_DENIED;
  return parse_returns;
}

static int sext_parse_ex(SSL *s, unsigned int type, unsigned int context,
                         const unsigned char *in, size_t inlen, X509 *x,
                         size_t chainidx, int *al, void *arg) {
  printf("  context 0x%x, certificate %d, index %zu\n", context, x != NULL,
         chainidx);
  return sext_parse_old(s, type, in, inlen, al, arg);
}

static void parse_case(int version, int old_api, int asked, int returns) {
  printf("== parse callback, TLS 1.%d, %s API, client %s, returns %d\n",
         version == TLS1_2_VERSION ? 2 : 3, old_api ? "old" : "new",
         asked ? "asks" : "does not ask", returns);
  static char arg[] = "parse arg";
  build_server((struct place[]){{PLACE_CERT, SCT_GOOD}}, 1);
  server_mode = SEXT_DATA;
  server_add_calls = server_free_calls = 0;
  parse_returns = returns;
  alert_text[0] = '\0';
  SSL_CTX *cctx = new_client_ctx(version);
  SSL_CTX *sctx = new_server_ctx(version);
  if (old_api) {
    printf("register: %d\n",
           SSL_CTX_add_server_custom_ext(sctx, 18, sext_add_old, sext_free_old,
                                         NULL, sext_parse_old, arg));
  } else {
    printf("register: %d\n",
           SSL_CTX_add_custom_ext(
               sctx, 18,
               SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_2_SERVER_HELLO |
                   SSL_EXT_TLS1_3_CERTIFICATE,
               sext_add_ex, sext_free_ex, NULL, sext_parse_ex, arg));
  }
  struct conn c = new_conn(cctx, sctx, NULL);
  if (asked) {
    check(SSL_enable_ct(c.client, SSL_CT_VALIDATION_PERMISSIVE) == 1,
          "permissive");
  }
  int rc = 0;
  int ok = run_conn(c, &rc);
  printf("client: %s\n", ok ? "connected" : "failed");
  if (!ok) {
    print_errors("client");
  }
  printf("server ext calls: %d, frees: %d\n", server_add_calls,
         server_free_calls);
  SSL_free(c.client);
  SSL_free(c.server);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
  free_server();
}

static void parse_cases(void) {
  static const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};
  for (int v = 0; v < 2; v++) {
    for (int old_api = 0; old_api < 2; old_api++) {
      parse_case(versions[v], old_api, 1, 1);
      parse_case(versions[v], old_api, 0, 1);
      parse_case(versions[v], old_api, 1, 0);
      parse_case(versions[v], old_api, 1, -1);
    }
  }
}

/* ---- what changes while a handshake runs ---- */

static SSL_CTX *g_cctx;

/* The first calls: the client sends its ClientHello, and the server's flight
 * comes back. Both then wait. */
static void first_flights(struct conn c) {
  ERR_clear_error();
  int rc = SSL_do_handshake(c.client);
  check(rc <= 0 && SSL_want_read(c.client), "client waits for the server");
  ERR_clear_error();
  rc = SSL_do_handshake(c.server);
  check(rc <= 0 && SSL_want_read(c.server), "server waits for the client");
}

static CTLOG_STORE *empty_store(void) {
  CTLOG_STORE *store = CTLOG_STORE_new();
  check(store != NULL, "empty store");
  return store;
}

/* Replaces the logs of the context while the check runs. The check finishes
 * with the logs it began with. */
static int swap_cb(const CT_POLICY_EVAL_CTX *ctx, const STACK_OF(SCT) * scts,
                   void *arg) {
  SSL_CTX_set0_ctlog_store(g_cctx, empty_store());
  return app_cb(ctx, scts, arg);
}

/* The logs are replaced between two calls, or in the callback. The check reads
 * the logs when it runs. */
static void store_swapped(int version, int in_callback) {
  printf("== store swapped %s, tls %d\n",
         in_callback ? "in the callback" : "between calls",
         version == TLS1_2_VERSION ? 12 : 13);
  build_server((struct place[]){{PLACE_CERT, SCT_GOOD}}, 1);
  server_mode = SEXT_NONE;
  app_calls = app_returns = 0;
  SSL_CTX *cctx = new_client_ctx(version);
  SSL_CTX *sctx = new_server_ctx(version);
  g_cctx = cctx;
  struct conn c = new_conn(cctx, sctx, NULL);
  if (in_callback) {
    check(SSL_set_ct_validation_callback(c.client, swap_cb, NULL) == 1,
          "swap cb");
  } else {
    check(SSL_enable_ct(c.client, SSL_CT_VALIDATION_STRICT) == 1, "strict");
  }
  SSL_set_verify(c.client, SSL_VERIFY_PEER, NULL);
  first_flights(c);
  if (!in_callback) {
    SSL_CTX_set0_ctlog_store(cctx, empty_store());
  }
  int rc = 0;
  int ok = run_conn(c, &rc);
  printf("client: %s\n", ok ? "connected" : "failed");
  print_errors("client");
  printf("verify: %ld\n", SSL_get_verify_result(c.client));
  print_scts("after", c.client);
  printf("callback calls: %d\n", app_calls);
  printf("store after: %d\n", SSL_CTX_get0_ctlog_store(cctx) != NULL);
  SSL_free(c.client);
  SSL_free(c.server);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
  free_server();
}

/* The callback is set, or removed, after the first flights. The check asks the
 * callback at its time. */
static void late_callback(int version, int remove) {
  printf("== callback %s after the first flights, tls %d\n",
         remove ? "removed" : "set", version == TLS1_2_VERSION ? 12 : 13);
  build_server((struct place[]){{PLACE_CERT, SCT_GOOD}}, 1);
  server_mode = SEXT_NONE;
  app_calls = app_returns = 0;
  SSL_CTX *cctx = new_client_ctx(version);
  SSL_CTX *sctx = new_server_ctx(version);
  struct conn c = new_conn(cctx, sctx, NULL);
  if (remove) {
    check(SSL_set_ct_validation_callback(c.client, app_cb, NULL) == 1,
          "app cb");
  }
  SSL_set_verify(c.client, SSL_VERIFY_PEER, NULL);
  first_flights(c);
  check(SSL_set_ct_validation_callback(c.client, remove ? NULL : app_cb,
                                       NULL) == 1,
        "late cb");
  int rc = 0;
  int ok = run_conn(c, &rc);
  printf("client: %s\n", ok ? "connected" : "failed");
  print_errors("client");
  printf("verify: %ld\n", SSL_get_verify_result(c.client));
  print_scts("after", c.client);
  printf("callback calls: %d\n", app_calls);
  SSL_free(c.client);
  SSL_free(c.server);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
  free_server();
}

/* SSL_dup copies the callback of the connection. OpenSSL forgot it before
 * 3.5.8, 3.6.5 and 4.0.2, so there is nothing to compare with there. */
static int dup_forgets_ct(void) {
  unsigned long v = OpenSSL_version_num();
  return v < 0x30500080UL || (v >= 0x30600000UL && v < 0x30600050UL) ||
         (v >= 0x40000000UL && v < 0x40000020UL);
}

static void dup_copies(void) {
  printf("== SSL_dup copies the callback\n");
  build_server((struct place[]){{PLACE_CERT, SCT_GOOD}}, 0);
  server_mode = SEXT_NONE;
  app_calls = app_returns = 0;
  SSL_CTX *cctx = new_client_ctx(TLS1_3_VERSION);
  SSL_CTX *sctx = new_server_ctx(TLS1_3_VERSION);
  SSL *orig = SSL_new(cctx);
  check(orig != NULL, "orig");
  check(SSL_set_ct_validation_callback(orig, app_cb, NULL) == 1, "app cb");
  SSL *copy = SSL_dup(orig);
  check(copy != NULL, "dup");
  SSL_free(orig);
  printf("copy enabled: %d\n", SSL_ct_is_enabled(copy));
  BIO *cbio, *sbio;
  check(BIO_new_bio_pair(&cbio, 0, &sbio, 0) == 1, "bio pair");
  SSL_set_bio(copy, cbio, cbio);
  SSL_set_connect_state(copy);
  check(SSL_set_tlsext_host_name(copy, "example.com") == 1, "sni");
  check(X509_VERIFY_PARAM_set1_host(SSL_get0_param(copy), "example.com", 0) ==
            1,
        "host");
  SSL *server = SSL_new(sctx);
  check(server != NULL, "server");
  SSL_set_bio(server, sbio, sbio);
  SSL_set_accept_state(server);
  SSL_set_verify(copy, SSL_VERIFY_PEER, NULL);
  struct conn c = {copy, server};
  int rc = 0;
  int ok = run_conn(c, &rc);
  printf("client: %s\n", ok ? "connected" : "failed");
  print_errors("client");
  printf("verify: %ld\n", SSL_get_verify_result(copy));
  printf("callback calls: %d\n", app_calls);
  SSL_free(copy);
  SSL_free(server);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
  free_server();
}

/* Extension 18 of 65536 bytes, or of 65530: the ServerHello's extensions cannot
 * hold the second, and the Certificate entry can. */
static void extension_limits(int version) {
  static const struct {
    const char *name;
    int mode;
  } modes[] = {{"huge", SEXT_HUGE}, {"edge", SEXT_EDGE}};
  for (size_t i = 0; i < sizeof modes / sizeof modes[0]; i++) {
    if (modes[i].mode == SEXT_EDGE) {
      continue;
    }
    char name[64];
    snprintf(name, sizeof name, "extension %s, tls %d", modes[i].name,
             version == TLS1_2_VERSION ? 12 : 13);
    struct scenario s = {.name = name,
                         .version = version,
                         .cb = CB_PERMISSIVE,
                         .verify_peer = 1,
                         .sext = modes[i].mode,
                         .n = 1,
                         .places = {{PLACE_CERT, SCT_GOOD}}};
    run_scenario(&s);
  }
}

/* Extension 18 of 65530 bytes in a TLS 1.3 Certificate. Its flight is larger
 * than the default buffer of a BIO pair, so this makes the pair larger. Both
 * libraries must accept the entry. */
static void tls13_edge(void) {
  printf("== extension edge, tls 13\n");
  build_server((struct place[]){{PLACE_CERT, SCT_GOOD}}, 1);
  server_mode = SEXT_EDGE;
  server_add_calls = server_free_calls = 0;
  app_calls = app_returns = 0;
  SSL_CTX *cctx = new_client_ctx(TLS1_3_VERSION);
  SSL_CTX *sctx = new_server_ctx(TLS1_3_VERSION);
  register_server_ext(sctx, TLS1_3_VERSION);
  SSL *client = SSL_new(cctx);
  SSL *server = SSL_new(sctx);
  check(client != NULL && server != NULL, "ssl");
  BIO *cbio, *sbio;
  check(BIO_new_bio_pair(&cbio, 1 << 17, &sbio, 1 << 17) == 1, "bio pair");
  SSL_set_bio(client, cbio, cbio);
  SSL_set_bio(server, sbio, sbio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  check(SSL_set_tlsext_host_name(client, "example.com") == 1, "sni");
  check(X509_VERIFY_PARAM_set1_host(SSL_get0_param(client), "example.com", 0) ==
            1,
        "host");
  check(SSL_enable_ct(client, SSL_CT_VALIDATION_PERMISSIVE) == 1, "permissive");
  SSL_set_verify(client, SSL_VERIFY_PEER, NULL);
  struct conn c = {client, server};
  int rc = 0;
  int ok = run_conn(c, &rc);
  printf("client: %s\n", ok ? "connected" : "failed");
  if (!ok) {
    print_errors("client");
  }
  printf("verify: %ld\n", SSL_get_verify_result(client));
  print_scts("after", client);
  printf("server ext calls: %d, frees: %d\n", server_add_calls,
         server_free_calls);
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
  free_server();
}

/* Extension 18 of 65530 bytes in a TLS 1.2 ServerHello, which its extensions
 * cannot hold. BlazeSSL sends an alert, and OpenSSL sends none (see
 * docs/manual/compatibility.md). So BlazeSSL is run alone. */
static void tls12_edge(void) {
  printf("== extension edge, tls 12, alert\n");
  build_server((struct place[]){{PLACE_CERT, SCT_GOOD}}, 1);
  server_mode = SEXT_EDGE;
  server_add_calls = server_free_calls = 0;
  SSL_CTX *cctx = new_client_ctx(TLS1_2_VERSION);
  SSL_CTX *sctx = new_server_ctx(TLS1_2_VERSION);
  register_server_ext(sctx, TLS1_2_VERSION);
  struct conn c = new_conn(cctx, sctx, NULL);
  check(SSL_set_ct_validation_callback(c.client, app_cb, NULL) == 1, "app cb");
  SSL_set_verify(c.client, SSL_VERIFY_PEER, NULL);
  int rc = 0;
  int ok = run_conn(c, &rc);
  printf("client: %s\n", ok ? "connected" : "failed");
  print_errors("client");
  SSL_free(c.client);
  SSL_free(c.server);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
  free_server();
}

/* A NULL buffer with a length: BlazeSSL refuses it. OpenSSL has no defined
 * output here, so only BlazeSSL is run. */
static void null_extension(void) {
  build_server((struct place[]){{PLACE_CERT, SCT_GOOD}}, 1);
  server_mode = SEXT_NULL;
  server_add_calls = server_free_calls = 0;
  SSL_CTX *cctx = new_client_ctx(TLS1_2_VERSION);
  SSL_CTX *sctx = new_server_ctx(TLS1_2_VERSION);
  register_server_ext(sctx, TLS1_2_VERSION);
  struct conn c = new_conn(cctx, sctx, NULL);
  check(SSL_set_ct_validation_callback(c.client, app_cb, NULL) == 1, "app cb");
  SSL_set_verify(c.client, SSL_VERIFY_PEER, NULL);
  int rc = 0;
  int ok = run_conn(c, &rc);
  printf("null extension: %s\n", ok ? "connected" : "failed");
  printf("server ext calls: %d\n", server_add_calls);
  SSL_free(c.client);
  SSL_free(c.server);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
  free_server();
}

/* Adds extension 18 to the first record of the server's flight, which is its
 * plaintext TLS 1.2 ServerHello, and gives it back to the BIO. The record and
 * the handshake message lengths are changed. */
static void add_sct_to_server_hello(BIO *bio) {
  size_t len = (size_t)BIO_pending(bio);
  unsigned char *in = malloc(len);
  check(in != NULL, "malloc");
  check(BIO_read(bio, in, (int)len) == (int)len, "read flight");
  check(len >= 9 && in[0] == 0x16 && in[5] == 0x02, "a ServerHello first");
  size_t rec = ((size_t)in[3] << 8) | in[4];
  size_t hlen = ((size_t)in[6] << 16) | ((size_t)in[7] << 8) | in[8];
  unsigned char *body = in + 9;
  size_t pos = 2 + 32; /* version and random */
  pos += 1 + body[pos];
  pos += 2 + 1; /* the cipher suite and the compression method */
  size_t ext_len = ((size_t)body[pos] << 8) | body[pos + 1];
  size_t head = 9 + pos + 2 + ext_len; /* up to the end of the extensions */
  size_t add = 4 + tls_scts_len;
  unsigned char *out = malloc(len + add);
  check(out != NULL, "malloc");
  memcpy(out, in, head);
  out[3] = (unsigned char)((rec + add) >> 8);
  out[4] = (unsigned char)((rec + add) & 0xff);
  size_t nh = hlen + add;
  out[6] = (unsigned char)(nh >> 16);
  out[7] = (unsigned char)((nh >> 8) & 0xff);
  out[8] = (unsigned char)(nh & 0xff);
  size_t el = ext_len + add;
  out[9 + pos] = (unsigned char)(el >> 8);
  out[9 + pos + 1] = (unsigned char)(el & 0xff);
  unsigned char *e = out + head;
  e[0] = 0x00;
  e[1] = 0x12;
  e[2] = (unsigned char)(tls_scts_len >> 8);
  e[3] = (unsigned char)(tls_scts_len & 0xff);
  memcpy(e + 4, tls_scts, tls_scts_len);
  memcpy(out + head + add, in + head, len - head);
  check(BIO_write(bio, out, (int)(len + add)) == (int)(len + add),
        "write flight");
  free(in);
  free(out);
}

/* Extension 18 in a TLS 1.2 ServerHello that the ClientHello did not ask for.
 * The client refuses it before its Finished. */
static void unsolicited_sct(void) {
  printf("== unsolicited extension 18 in a TLS 1.2 ServerHello\n");
  build_server((struct place[]){{PLACE_CERT, SCT_GOOD}}, 1);
  server_mode = SEXT_NONE;
  SSL_CTX *cctx = new_client_ctx(TLS1_2_VERSION);
  SSL_CTX *sctx = new_server_ctx(TLS1_2_VERSION);
  BIO *to_client = BIO_new(BIO_s_mem());
  BIO *to_server = BIO_new(BIO_s_mem());
  check(to_client != NULL && to_server != NULL, "bios");
  SSL *client = SSL_new(cctx);
  SSL *server = SSL_new(sctx);
  check(client != NULL && server != NULL, "ssl");
  /* Each BIO is held by both objects, so the server takes its own references.
   */
  check(BIO_up_ref(to_server) == 1 && BIO_up_ref(to_client) == 1, "refs");
  SSL_set_bio(client, to_client, to_server);
  SSL_set_bio(server, to_server, to_client);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  check(SSL_set_tlsext_host_name(client, "example.com") == 1, "sni");
  check(X509_VERIFY_PARAM_set1_host(SSL_get0_param(client), "example.com", 0) ==
            1,
        "host");
  SSL_set_verify(client, SSL_VERIFY_PEER, NULL);
  ERR_clear_error();
  int rc = SSL_do_handshake(client);
  check(rc <= 0 && SSL_want_read(client), "client hello");
  ERR_clear_error();
  rc = SSL_do_handshake(server);
  check(rc <= 0 && SSL_want_read(server), "server flight");
  add_sct_to_server_hello(to_client);
  ERR_clear_error();
  rc = SSL_do_handshake(client);
  printf("client: %s\n", rc == 1 ? "connected" : "failed");
  print_errors("client");
  ERR_clear_error();
  int srv = SSL_do_handshake(server);
  printf("server rc %d\n", srv);
  printf("alert at server: %s\n", alert_text[0] ? alert_text : "none");
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
  free_server();
}

/* The error queue after a CT alert under VERIFY_NONE, where the handshake goes
 * on. Only the queue is read, not SSL_get_error. */
static void queue_after_alert(int version) {
  printf("== error queue after a CT alert, VERIFY_NONE, tls %d\n",
         version == TLS1_2_VERSION ? 12 : 13);
  build_server((struct place[]){{PLACE_CERT, SCT_BAD_SIGNATURE}}, 1);
  server_mode = SEXT_NONE;
  SSL_CTX *cctx = new_client_ctx(version);
  SSL_CTX *sctx = new_server_ctx(version);
  struct conn c = new_conn(cctx, sctx, NULL);
  check(SSL_enable_ct(c.client, SSL_CT_VALIDATION_STRICT) == 1, "strict");
  SSL_set_verify(c.client, SSL_VERIFY_NONE, NULL);
  first_flights(c);
  ERR_clear_error();
  int rc = SSL_do_handshake(c.client);
  printf("client call: %d, want read %d\n", rc, SSL_want_read(c.client));
  print_errors("queue");
  printf("verify: %ld\n", SSL_get_verify_result(c.client));
  SSL_free(c.client);
  SSL_free(c.server);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
  free_server();
}

int main(int argc, char **argv) {
  const char *which = argc > 1 ? argv[1] : "all";
  setvbuf(stdout, NULL, _IONBF, 0);
  ca_key = new_key();
  ca = make_cert("Test CA", ca_key, NULL, NULL, 1);
  log_good = new_key();
  log_unknown = new_key();
  write_log_list();
  if (strcmp(which, "api") == 0 || strcmp(which, "all") == 0) {
    api();
  }
  if (strcmp(which, "parse") == 0 || strcmp(which, "all") == 0) {
    parse_cases();
  }
  if (strcmp(which, "refused") == 0) {
    refused();
  }
  if (strcmp(which, "live") == 0 || strcmp(which, "all") == 0) {
    store_swapped(TLS1_2_VERSION, 0);
    store_swapped(TLS1_3_VERSION, 0);
    store_swapped(TLS1_2_VERSION, 1);
    store_swapped(TLS1_3_VERSION, 1);
    for (int set = 0; set < 2; set++) {
      late_callback(TLS1_2_VERSION, set);
      late_callback(TLS1_3_VERSION, set);
    }
  }
  if ((strcmp(which, "dup") == 0 || strcmp(which, "all") == 0) &&
      !dup_forgets_ct()) {
    dup_copies();
  }
  if (strcmp(which, "limits") == 0 || strcmp(which, "all") == 0) {
    extension_limits(TLS1_2_VERSION);
    extension_limits(TLS1_3_VERSION);
  }
  if (strcmp(which, "null_extension") == 0) {
    null_extension();
  }
  if (strcmp(which, "edge12") == 0) {
    tls12_edge();
  }
  if (strcmp(which, "edge13") == 0) {
    tls13_edge();
  }
  if (strcmp(which, "unsolicited") == 0 || strcmp(which, "all") == 0) {
    unsolicited_sct();
  }
  if (strcmp(which, "queue") == 0 || strcmp(which, "all") == 0) {
    queue_after_alert(TLS1_2_VERSION);
    queue_after_alert(TLS1_3_VERSION);
  }
  if (strcmp(which, "tls12") == 0 || strcmp(which, "all") == 0) {
    scenarios(TLS1_2_VERSION);
    resumption(TLS1_2_VERSION);
  }
  if (strcmp(which, "tls13") == 0 || strcmp(which, "all") == 0) {
    scenarios(TLS1_3_VERSION);
    resumption(TLS1_3_VERSION);
  }
  unlink(log_list_path);
  X509_free(ca);
  EVP_PKEY_free(ca_key);
  EVP_PKEY_free(log_good);
  EVP_PKEY_free(log_unknown);
  return 0;
}
