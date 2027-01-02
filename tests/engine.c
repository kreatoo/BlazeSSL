/* The crypto engine: which optional parts the library has, and handshakes with
 * the groups that every engine has.
 *
 * `capabilities` prints what the library linked into this program can do, which
 * not every engine can: the hybrid post-quantum group, an ECDSA P-521
 * certificate, ECDSA with SHA-512 on a P-256 key, Encrypted Client Hello, and
 * the ECDHE CBC suites. The harness runs it with
 * OpenSSL and with BlazeSSL, and skips the cases that need a part which only
 * OpenSSL has. The answers differ between the libraries by design, so they are
 * not compared. See tests/common/mod.rs.
 *
 * `handshakes` runs the same handshakes with both libraries, and the outputs
 * must be the same. The client and the server are the same library in each run.
 */

#include <stdio.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>

#include "engine_gaps.h"

struct side {
  int done;
  int reason;
};

/* One turn of a handshake. Returns 0 when it failed, and keeps the reason. */
static int step(SSL *ssl, struct side *side) {
  if (side->done) {
    return 1;
  }
  int ret = SSL_do_handshake(ssl);
  if (ret == 1) {
    side->done = 1;
    return 1;
  }
  int error = SSL_get_error(ssl, ret);
  if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
    return 1;
  }
  side->reason = ERR_GET_REASON(ERR_peek_error());
  ERR_clear_error();
  return 0;
}

/* Returns 1 when both sides finish. */
static int handshake(SSL *client, SSL *server, struct side *c, struct side *s) {
  BIO *client_bio, *server_bio;
  if (BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) != 1) {
    return 0;
  }
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);

  int failed = 0;
  for (int i = 0; i < 10 && !(c->done && s->done); i++) {
    int client_ok = step(client, c);
    int server_ok = step(server, s);
    if (!client_ok || !server_ok) {
      /* one more turn, for the other side to read the alert */
      if (failed) {
        break;
      }
      failed = 1;
    }
  }
  ERR_clear_error();
  return c->done && s->done;
}

/* Whether a handshake completes, with the certificate of test-ca/`kind` on the
 * server, a client that offers `sigalgs` (or any, when NULL), and `max_version`
 * (or the newest, when 0). */
static int connects(const char *kind, int max_version, const char *sigalgs) {
  char cert[64], key[64];
  snprintf(cert, sizeof(cert), "test-ca/%s/server.cert", kind);
  snprintf(key, sizeof(key), "test-ca/%s/server.key", kind);
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  int ok = client_ctx != NULL && server_ctx != NULL &&
           SSL_CTX_use_certificate_chain_file(server_ctx, cert) == 1 &&
           SSL_CTX_use_PrivateKey_file(server_ctx, key, SSL_FILETYPE_PEM) == 1;
  if (ok && max_version != 0) {
    ok = SSL_CTX_set_max_proto_version(client_ctx, max_version) == 1;
  }
  if (ok && sigalgs != NULL) {
    ok = SSL_CTX_set1_sigalgs_list(client_ctx, sigalgs) == 1;
  }
  if (ok) {
    SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
    struct side c = {0, 0}, s = {0, 0};
    ok = client != NULL && server != NULL && handshake(client, server, &c, &s);
    SSL_free(client);
    SSL_free(server);
  }
  ERR_clear_error();
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
  return ok;
}

#if OPENSSL_VERSION_NUMBER >= 0x40000000L
#include <openssl/ech.h>
/* Whether a client with an ECH configuration writes a ClientHello. OpenSSL
 * does; BlazeSSL does when its crypto engine has the HPKE suites, and refuses
 * the offer otherwise. */
static int ech_offered(void) {
  OSSL_ECHSTORE *es = OSSL_ECHSTORE_new(NULL, NULL);
  OSSL_HPKE_SUITE suite = {0x0020, 0x0001, 0x0001};
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  SSL *ssl = NULL;
  BIO *rbio = BIO_new(BIO_s_mem());
  BIO *wbio = BIO_new(BIO_s_mem());
  int offered = 0;
  if (es != NULL && ctx != NULL && rbio != NULL && wbio != NULL &&
      OSSL_ECHSTORE_new_config(es, OSSL_ECH_CURRENT_VERSION, 0, "example.com",
                               suite) == 1 &&
      SSL_CTX_set1_echstore(ctx, es) == 1) {
    ssl = SSL_new(ctx);
    if (ssl != NULL) {
      SSL_set_tlsext_host_name(ssl, "inner.example");
      SSL_set_bio(ssl, rbio, wbio);
      SSL_set_connect_state(ssl);
      SSL_do_handshake(ssl);
      offered = BIO_ctrl_pending(wbio) > 0;
      rbio = NULL;
      wbio = NULL;
    }
  }
  if (ssl != NULL)
    SSL_free(ssl);
  if (rbio != NULL)
    BIO_free(rbio);
  if (wbio != NULL)
    BIO_free(wbio);
  OSSL_ECHSTORE_free(es);
  SSL_CTX_free(ctx);
  ERR_clear_error();
  return offered;
}
#else
static int ech_offered(void) { return 0; }
#endif

/* Whether a group list that names only `name` is accepted. */
static int has_group(const char *name) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  int ok = ctx != NULL && SSL_CTX_set1_groups_list(ctx, name) == 1;
  ERR_clear_error();
  SSL_CTX_free(ctx);
  return ok;
}

/* Whether a cipher list that names `list` is accepted. */
static int has_ciphers(const char *list) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  int ok = ctx != NULL && SSL_CTX_set_cipher_list(ctx, list) == 1;
  ERR_clear_error();
  SSL_CTX_free(ctx);
  return ok;
}

/* Whether every ECDHE CBC suite of `cbc.c` is accepted by name. */
static int has_cbc_suites(void) {
  static const char *const names[] = {
      "ECDHE-ECDSA-AES128-SHA",    "ECDHE-ECDSA-AES256-SHA",
      "ECDHE-RSA-AES128-SHA",      "ECDHE-RSA-AES256-SHA",
      "ECDHE-ECDSA-AES128-SHA256", "ECDHE-RSA-AES128-SHA256",
      "ECDHE-ECDSA-AES256-SHA384", "ECDHE-RSA-AES256-SHA384",
  };
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    if (!has_ciphers(names[i])) {
      return 0;
    }
  }
  return 1;
}

static void capabilities(void) {
  /* OpenSSL 3.5 and later know the hybrid group, and BlazeSSL knows it when its
   * engine has it. */
  printf("capability post-quantum %s\n",
         has_group("X25519MLKEM768") ? "yes" : "no");
  printf("capability p-521 %s\n", has_group("P-521") ? "yes" : "no");
  printf("capability secp384r1mlkem1024 %s\n",
         has_group("SecP384r1MLKEM1024") ? "yes" : "no");

  printf("capability ecdsa-p521 %s\n",
         connects("ecdsa-p521", 0, NULL) ? "yes" : "no");
  printf("capability ecdsa-sha512 %s\n",
         connects("ecdsa-p256", TLS1_2_VERSION, "ECDSA+SHA512") ? "yes" : "no");
  printf("capability ech %s\n", ech_offered() ? "yes" : "no");
  printf("capability cbc %s\n", has_cbc_suites() ? "yes" : "no");
}

static void connection(const char *name, int version, const char *groups_client,
                       const char *groups_server) {
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  /* An ECDSA certificate. With an RSA one, OpenSSL falls back to RSA key
   * exchange in TLS 1.2 when no group is shared, and BlazeSSL has no RSA key
   * exchange. See docs/manual/compatibility.md. */
  int set =
      client_ctx != NULL && server_ctx != NULL &&
      SSL_CTX_use_certificate_chain_file(
          server_ctx, "test-ca/ecdsa-p256/server.cert") == 1 &&
      SSL_CTX_use_PrivateKey_file(server_ctx, "test-ca/ecdsa-p256/server.key",
                                  SSL_FILETYPE_PEM) == 1 &&
      SSL_CTX_set_min_proto_version(client_ctx, version) == 1 &&
      SSL_CTX_set_max_proto_version(client_ctx, version) == 1 &&
      SSL_CTX_set_min_proto_version(server_ctx, version) == 1 &&
      SSL_CTX_set_max_proto_version(server_ctx, version) == 1 &&
      SSL_CTX_set1_groups_list(client_ctx, groups_client) == 1 &&
      SSL_CTX_set1_groups_list(server_ctx, groups_server) == 1;
  ERR_clear_error();
  if (!set) {
    printf("%s: not set up\n", name);
  } else {
    SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
    struct side c = {0, 0}, s = {0, 0};
    if (client != NULL && server != NULL && handshake(client, server, &c, &s)) {
      printf("%s: connected, version %s, group %ld\n", name,
             SSL_get_version(client), SSL_get_negotiated_group(client));
    } else {
      /* The reasons of a failed handshake differ: see
       * docs/manual/compatibility.md. Only the failure is compared. */
      printf("%s: failed\n", name);
    }
    SSL_free(client);
    SSL_free(server);
  }
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

/* A ClientHello, for TLS 1.3, with one key share: `key` of `key_len` bytes in
 * `group`. Returns its length. */
static unsigned char *put16(unsigned char *p, unsigned value) {
  p[0] = (unsigned char)(value >> 8);
  p[1] = (unsigned char)(value & 0xff);
  return p + 2;
}

static size_t client_hello(unsigned char *out, unsigned group,
                           const unsigned char *key, size_t key_len) {
  /* the record and handshake headers come first, and are filled in last */
  unsigned char *body = out + 9, *p = body, *ext_len, *ext_start;
  p = put16(p, 0x0303);
  memset(p, 0x5a, 32); /* the random */
  p += 32;
  *p++ = 0; /* no session ID */
  p = put16(p, 2);
  p = put16(p, 0x1301); /* TLS_AES_128_GCM_SHA256 */
  *p++ = 1;
  *p++ = 0; /* no compression */
  ext_len = p;
  p = put16(p, 0);
  ext_start = p;
  p = put16(p, 43); /* supported_versions: TLS 1.3 */
  p = put16(p, 3);
  *p++ = 2;
  p = put16(p, 0x0304);
  p = put16(p, 10); /* supported_groups: one group */
  p = put16(p, 4);
  p = put16(p, 2);
  p = put16(p, group);
  p = put16(p, 13); /* signature_algorithms: ecdsa_secp256r1_sha256 */
  p = put16(p, 4);
  p = put16(p, 2);
  p = put16(p, 0x0403);
  p = put16(p, 51); /* key_share: one entry */
  p = put16(p, key_len + 6);
  p = put16(p, key_len + 4);
  p = put16(p, group);
  p = put16(p, key_len);
  memcpy(p, key, key_len);
  p += key_len;
  put16(ext_len, (unsigned)(p - ext_start));

  size_t body_len = (size_t)(p - body);
  out[0] = 22; /* handshake record */
  put16(out + 1, 0x0301);
  put16(out + 3, (unsigned)(body_len + 4));
  out[5] = 1; /* ClientHello */
  out[6] = (unsigned char)(body_len >> 16);
  out[7] = (unsigned char)(body_len >> 8);
  out[8] = (unsigned char)body_len;
  return 9 + body_len;
}

/* A server with P-521 and a TLS 1.3 ClientHello with that key share. A share
 * that is refused gives "refused"; a valid one gives "waiting", because the
 * server then waits for the client's Finished. */
static void server_sees_share(const char *name, const unsigned char *key,
                              size_t key_len) {
  unsigned char hello[512];
  size_t len = client_hello(hello, 0x0019, key, key_len); /* P-521 */
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  int ok = ctx != NULL && SSL_CTX_set1_groups_list(ctx, "P-521") == 1 &&
           SSL_CTX_use_certificate_chain_file(
               ctx, "test-ca/ecdsa-p256/server.cert") == 1 &&
           SSL_CTX_use_PrivateKey_file(ctx, "test-ca/ecdsa-p256/server.key",
                                       SSL_FILETYPE_PEM) == 1;
  SSL *ssl = ok ? SSL_new(ctx) : NULL;
  BIO *rbio = BIO_new(BIO_s_mem()), *wbio = BIO_new(BIO_s_mem());
  if (ssl != NULL && rbio != NULL && wbio != NULL &&
      BIO_write(rbio, hello, (int)len) == (int)len) {
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_accept_state(ssl);
    int ret = SSL_do_handshake(ssl);
    int error = SSL_get_error(ssl, ret);
    const char *answer = "refused";
    if (ret == 1) {
      answer = "connected";
    } else if (error == SSL_ERROR_WANT_READ) {
      answer = "waiting";
    }
    printf("%s: %s\n", name, answer);
    rbio = NULL;
    wbio = NULL;
  } else {
    printf("%s: not set up\n", name);
  }
  ERR_clear_error();
  if (rbio != NULL)
    BIO_free(rbio);
  if (wbio != NULL)
    BIO_free(wbio);
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

/* Key shares of P-521, checked by a server: a share of the wrong length, and a
 * point that is not on the curve, are refused. A valid point is not. */
static void shares(void) {
  if (engine_lacks("p-521")) {
    return;
  }
  EVP_PKEY *pkey = EVP_EC_gen("P-521");
  unsigned char *point = NULL;
  size_t len =
      pkey != NULL ? EVP_PKEY_get1_encoded_public_key(pkey, &point) : 0;
  if (len != 133) {
    printf("no P-521 point\n");
    ERR_clear_error();
  } else {
    unsigned char longer[134], off_curve[133] = {4};
    memcpy(longer, point, len);
    longer[133] = 0;
    server_sees_share("P-521 share of 132 bytes", point, 132);
    server_sees_share("P-521 share of 134 bytes", longer, 134);
    server_sees_share("P-521 point not on the curve", off_curve, 133);
    server_sees_share("P-521 valid point", point, 133);
  }
  OPENSSL_free(point);
  EVP_PKEY_free(pkey);
  ERR_clear_error();
}

static void handshakes(void) {
  static const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};
  for (size_t v = 0; v < sizeof(versions) / sizeof(versions[0]); v++) {
    printf("%s\n", versions[v] == TLS1_2_VERSION ? "TLS 1.2" : "TLS 1.3");
    connection("  one group", versions[v], "P-384", "P-384");
    if (!engine_lacks("p-521")) {
      connection("  one group, P-521", versions[v], "P-521", "P-521");
    }
    connection("  first of the client's list", versions[v], "X25519:P-256",
               "P-256:X25519");
    connection("  no shared group", versions[v], "X25519", "P-256");
    connection("  unknown group in the list", versions[v], "nosuchgroup",
               "P-256");
  }
  /* OpenSSL 3.5 has the `*` prefix, and the hybrid group of SecP384r1MLKEM1024
   * from 3.5. The client's first group is the one that it sends a share for,
   * so the server asks for a retry when it wants another one. */
  if (OpenSSL_version_num() >= 0x30500000L && !engine_lacks("p-521")) {
    connection("  retry to P-521", TLS1_3_VERSION, "*X25519:P-521", "P-521");
  }
  if (OpenSSL_version_num() >= 0x30500000L &&
      !engine_lacks("secp384r1mlkem1024")) {
    connection("  SecP384r1MLKEM1024", TLS1_3_VERSION, "SecP384r1MLKEM1024",
               "SecP384r1MLKEM1024");
  }
  shares();
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  printf("unknown group list: %d\n",
         SSL_CTX_set1_groups_list(ctx, "nosuchgroup") == 1);
  ERR_clear_error();
  printf("three groups: %d\n",
         SSL_CTX_set1_groups_list(ctx, "X25519:P-256:P-384") == 1);
  SSL_CTX_free(ctx);
}

int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "capabilities") == 0) {
    capabilities();
    return 0;
  }
  if (argc == 2 && strcmp(argv[1], "handshakes") == 0) {
    handshakes();
    return 0;
  }
  fprintf(stderr, "usage: %s capabilities|handshakes\n", argv[0]);
  return 2;
}
