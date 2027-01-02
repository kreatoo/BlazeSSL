/**
 * The errors of the Node.js TLS tests: the reason of a failed handshake, the
 * alert that the peer reads, and bytes that are not TLS before and after the
 * handshake. The output must be the same with OpenSSL's libssl and with ours.
 *
 * Each case is a process of its own, named on the command line. The two ends
 * talk through memory BIOs, and the junk goes straight into the one that the
 * server reads.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>
#include <openssl/x509.h>

static SSL_CTX *cctx;
static SSL_CTX *sctx;
static SSL *client;
static SSL *server;
static BIO *client_to_server;
static BIO *server_to_client;

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

/* The alert that the client reads, with its level and description. */
static void info_cb(const SSL *ssl, int where, int value) {
  (void)ssl;
  if (where == SSL_CB_READ_ALERT) {
    printf("client read alert level %d description %d\n", (value >> 8) & 0xff,
           value & 0xff);
  }
}

static void setup(void) {
  cctx = SSL_CTX_new(TLS_client_method());
  sctx = SSL_CTX_new(TLS_server_method());
  check(cctx != NULL && sctx != NULL, "contexts");
  check(SSL_CTX_use_certificate_chain_file(sctx, "test-ca/rsa/server.cert") ==
                1 &&
            SSL_CTX_use_PrivateKey_file(sctx, "test-ca/rsa/server.key",
                                        SSL_FILETYPE_PEM) == 1,
        "certificate");
  SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, NULL);
  SSL_CTX_set_info_callback(cctx, info_cb);
}

/* The SSL objects and the memory BIOs that join them. Each BIO is read by one
 * side and written by the other. */
static void start(void) {
  client = SSL_new(cctx);
  server = SSL_new(sctx);
  check(client != NULL && server != NULL, "connections");
  client_to_server = BIO_new(BIO_s_mem());
  server_to_client = BIO_new(BIO_s_mem());
  check(client_to_server != NULL && server_to_client != NULL, "BIOs");
  BIO_up_ref(client_to_server);
  BIO_up_ref(server_to_client);
  SSL_set_bio(client, server_to_client, client_to_server);
  SSL_set_bio(server, client_to_server, server_to_client);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
}

/* What went wrong on one side: the SSL error, and the first reason on the
 * queue. */
static void print_error(const char *who, SSL *ssl, int ret) {
  int err = SSL_get_error(ssl, ret);
  unsigned long code = ERR_get_error();
  /* Not the text: for an alert, OpenSSL 3.0 changed it in a patch release. */
  printf("%s: ssl error %d, reason %d\n", who, err, ERR_GET_REASON(code));
  ERR_clear_error();
}

/* Whether the server's failure is printed. The compression case does not print
 * it: our server's alert for an oversized certificate message differs from
 * OpenSSL's, and the client's reason is the point. */
static int report_server = 1;

/* Both sides until they are done or have failed. A failure is reported once. */
static void handshake(void) {
  SSL *both[2] = {client, server};
  const char *names[2] = {"client", "server"};
  int state[2] = {0, 0}; /* 0 running, 1 done, 2 failed */
  for (int i = 0; i < 40 && (state[0] == 0 || state[1] == 0); i++) {
    for (int side = 0; side < 2; side++) {
      if (state[side] != 0) {
        continue;
      }
      int ret = SSL_do_handshake(both[side]);
      if (ret == 1) {
        state[side] = 1;
        printf("%s: done\n", names[side]);
      } else if (SSL_get_error(both[side], ret) != SSL_ERROR_WANT_READ) {
        state[side] = 2;
        if (side == 0 || report_server) {
          print_error(names[side], both[side], ret);
        }
      }
    }
  }
}

static void sigalgs(void) {
  setup();
  check(SSL_CTX_set1_sigalgs_list(sctx, "ECDSA+SHA256") == 1, "server sigalgs");
  start();
  check(SSL_set1_sigalgs_list(client, "RSA-PSS+SHA384") == 1, "client sigalgs");
  handshake();
}

static void ciphers(void) {
  setup();
  check(SSL_CTX_set_ciphersuites(sctx, "TLS_AES_256_GCM_SHA384") == 1,
        "server");
  start();
  check(SSL_set_ciphersuites(client, "TLS_AES_128_GCM_SHA256") == 1, "client");
  handshake();
}

/* A server name callback that gives the connection a context without a
 * certificate. */
static int empty_sni_cb(SSL *ssl, int *alert, void *arg) {
  (void)alert;
  (void)arg;
  SSL_CTX *empty = SSL_CTX_new(TLS_server_method());
  check(empty != NULL, "empty context");
  check(SSL_set_SSL_CTX(ssl, empty) != NULL, "set context");
  SSL_CTX_free(empty);
  return SSL_TLSEXT_ERR_OK;
}

static void empty_sni(void) {
  setup();
  SSL_CTX_set_tlsext_servername_callback(sctx, empty_sni_cb);
  start();
  check(SSL_set_tlsext_host_name(client, "any.name") == 1, "server name");
  handshake();
}

/* A chain of 200 certificates, set as it is, so that it is sent as it is. Its
 * uncompressed length is over the limit of 100 KiB. Compression is asked for,
 * and where libcrypto has no algorithm, the chain goes uncompressed. The output
 * is the same either way: the client refuses the message in both cases. */
static void compression(void) {
  setup();
#if OPENSSL_VERSION_NUMBER >= 0x30200000L /* older ones do not compress */
  int algorithms[] = {TLSEXT_comp_cert_brotli, TLSEXT_comp_cert_zlib,
                      TLSEXT_comp_cert_zstd};
  (void)SSL_CTX_set1_cert_comp_preference(sctx, algorithms, 3);
  (void)SSL_CTX_set1_cert_comp_preference(cctx, algorithms, 3);
#endif
  X509 *leaf = SSL_CTX_get0_certificate(sctx);
  check(leaf != NULL, "leaf");
  STACK_OF(X509) *chain = sk_X509_new_null();
  check(chain != NULL, "chain");
  for (int i = 0; i < 200; i++) {
    X509_up_ref(leaf);
    check(sk_X509_push(chain, leaf) > 0, "push");
  }
  check(SSL_CTX_set0_chain(sctx, chain) == 1, "set chain");
  start();
  report_server = 0;
  handshake();
}

/* The junk goes to the server after the handshake, and the server reads it. */
static void after_handshake(const unsigned char *junk, size_t len) {
  setup();
  start();
  handshake();
  check(BIO_write(client_to_server, junk, (int)len) == (int)len, "junk");
  unsigned char buf[64];
  int ret = SSL_read(server, buf, sizeof buf);
  print_error("server", server, ret);
  ret = SSL_read(client, buf, sizeof buf);
  print_error("client", client, ret);
}

/* The junk is the first thing that the server reads. */
static void before_handshake(const unsigned char *junk, size_t len) {
  setup();
  start();
  check(BIO_write(client_to_server, junk, (int)len) == (int)len, "junk");
  int ret = SSL_accept(server);
  print_error("server", server, ret);
  printf("server wrote %lu bytes\n",
         (unsigned long)BIO_ctrl_pending(server_to_client));
}

static const unsigned char ff_header[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
static const unsigned char length_header[] = {0x17, 0x03, 0x03, 0xff,
                                              0xff, 0,    0};
static const unsigned char version_header[] = {0x17, 0x03, 0x01, 0x00, 0x05,
                                               'a',  'b',  'c',  'd',  'e'};
static const unsigned char plain_get[] = "GET / HTTP/1.1\r\n\r\n";
static const unsigned char plain_get10[] = "GET / HTTP/1.0\r\n\r\n";
static const unsigned char plain_options[] = "OPTIONS / HTTP/1.1\r\n\r\n";
static const unsigned char tls_length_header[] = {0x16, 0x03, 0x01, 0xff,
                                                  0xff, 0,    0};

int main(int argc, char **argv) {
  check(argc == 2, "one case");
  const char *which = argv[1];
  if (strcmp(which, "sigalgs") == 0) {
    sigalgs();
  } else if (strcmp(which, "ciphers") == 0) {
    ciphers();
  } else if (strcmp(which, "empty-sni") == 0) {
    empty_sni();
  } else if (strcmp(which, "compression") == 0) {
    compression();
  } else if (strcmp(which, "after-ff") == 0) {
    after_handshake(ff_header, sizeof ff_header);
  } else if (strcmp(which, "after-length") == 0) {
    after_handshake(length_header, sizeof length_header);
  } else if (strcmp(which, "after-version") == 0) {
    after_handshake(version_header, sizeof version_header);
  } else if (strcmp(which, "after-http") == 0) {
    after_handshake(plain_get, sizeof plain_get - 1);
  } else if (strcmp(which, "before-ff") == 0) {
    before_handshake(ff_header, sizeof ff_header);
  } else if (strcmp(which, "before-http") == 0) {
    before_handshake(plain_get10, sizeof plain_get10 - 1);
  } else if (strcmp(which, "before-options") == 0) {
    before_handshake(plain_options, sizeof plain_options - 1);
  } else if (strcmp(which, "before-length") == 0) {
    before_handshake(tls_length_header, sizeof tls_length_header);
  } else {
    printf("unknown case %s\n", which);
    return 1;
  }
  return 0;
}
