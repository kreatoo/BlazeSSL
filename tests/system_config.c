/**
 * The `system_default` set of openssl.cnf, which `SSL_CTX_new` applies to each
 * new context. Each case is a process of its own, and it writes its
 * configuration file before OpenSSL first runs. It prints what the new contexts
 * have, and for the handshake case, the version that is negotiated.
 *
 * usage: system_config <case>
 *
 * The output must be the same with OpenSSL's libssl and with ours. Groups and
 * signature algorithms have no getter that BlazeSSL has, so those cases print
 * only that the context was made.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#define LEN(a) (sizeof(a) / sizeof((a)[0]))

#define HEADER                                                                 \
  "openssl_conf = openssl_init\n"                                              \
  "\n"                                                                         \
  "[openssl_init]\n"                                                           \
  "ssl_conf = ssl_sect\n"                                                      \
  "\n"                                                                         \
  "[ssl_sect]\n"                                                               \
  "system_default = system_default_sect\n"                                     \
  "\n"                                                                         \
  "[system_default_sect]\n"

struct system_case {
  const char *name;
  const char *config;
};

static const struct system_case cases[] = {
    {"minimum", HEADER "MinProtocol = TLSv1.2\n"},
    {"maximum", HEADER "MaxProtocol = TLSv1.2\n"},
    {"options", HEADER "Options = -SessionTicket, NoRenegotiation\n"},
    {"cipher_level", HEADER "CipherString = DEFAULT:@SECLEVEL=2\n"},
    {"ciphersuites", HEADER "Ciphersuites = TLS_AES_128_GCM_SHA256\n"},
    {"groups", HEADER "Groups = X25519:P-256\n"},
    {"sigalgs", HEADER "SignatureAlgorithms = ECDSA+SHA256\n"},
    /* A Fedora-like policy: the DTLS bound is ignored on a TLS method. */
    {"fedora",
     HEADER "DTLS.MinProtocol = DTLSv1.2\nTLS.MinProtocol = TLSv1.2\n"},
    /* A command that fails does not stop the others. */
    {"unknown", HEADER "MinProtocol = TLSv1.2\nBogusCommand = 1\n"
                       "MaxProtocol = TLSv1.2\n"},
    /* No `system_default` set: the defaults stay. */
    {"no_set", "# No modules are loaded, so there is no set.\n"},
    {"handshake", HEADER "MaxProtocol = TLSv1.2\n"},
};

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

static void print_ciphers(STACK_OF(SSL_CIPHER) * list) {
  int count = list == NULL ? 0 : sk_SSL_CIPHER_num(list);
  for (int i = 0; i < count; i++) {
    const SSL_CIPHER *cipher = sk_SSL_CIPHER_value(list, i);
    if (strncmp(SSL_CIPHER_get_name(cipher), "TLS_", 4) == 0) {
      printf("  cipher %s\n", SSL_CIPHER_get_name(cipher));
    }
  }
}

static void print_context(SSL_CTX *ctx) {
  printf("  min %ld max %ld\n", (long)SSL_CTX_get_min_proto_version(ctx),
         (long)SSL_CTX_get_max_proto_version(ctx));
  printf("  no ticket %d, no renegotiation %d\n",
         (SSL_CTX_get_options(ctx) & SSL_OP_NO_TICKET) != 0,
         (SSL_CTX_get_options(ctx) & SSL_OP_NO_RENEGOTIATION) != 0);
  printf("  security level %d\n", SSL_CTX_get_security_level(ctx));
  print_ciphers(SSL_CTX_get_ciphers(ctx));
}

/* A handshake over a BIO pair, with the certificates of the test CA. */
static void handshake(SSL_CTX *server_ctx, SSL_CTX *client_ctx) {
  check(SSL_CTX_use_certificate_chain_file(server_ctx,
                                           "test-ca/rsa/server.cert") == 1,
        "server certificate");
  check(SSL_CTX_use_PrivateKey_file(server_ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM) == 1,
        "server key");
  SSL *server = SSL_new(server_ctx);
  SSL *client = SSL_new(client_ctx);
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  int cret = -1, sret = -1;
  for (int i = 0; i < 12; i++) {
    cret = SSL_do_handshake(client);
    sret = SSL_do_handshake(server);
    ERR_clear_error();
  }
  printf("  client %d, server %d\n", cret, sret);
  printf("  version %s\n", SSL_get_version(client));
  SSL_free(client);
  SSL_free(server);
}

int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: system_config <case>\n");
    return 2;
  }
  const struct system_case *chosen = NULL;
  for (size_t i = 0; i < LEN(cases); i++) {
    if (strcmp(cases[i].name, argv[1]) == 0) {
      chosen = &cases[i];
    }
  }
  if (chosen == NULL) {
    fprintf(stderr, "unknown case %s\n", argv[1]);
    return 2;
  }

  /* Written before OpenSSL loads its configuration, which it does on first use.
   */
  char path[64];
  snprintf(path, sizeof path, "/tmp/blazessl-system-%d.cnf", (int)getpid());
  FILE *file = fopen(path, "w");
  check(file != NULL, "config file");
  check(fputs(chosen->config, file) >= 0, "write config");
  check(fclose(file) == 0, "close config");
  check(setenv("OPENSSL_CONF", path, 1) == 0, "setenv");

  printf("case %s\n", chosen->name);
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  check(ctx != NULL, "SSL_CTX_new");
  print_context(ctx);

  if (strcmp(chosen->name, "handshake") == 0) {
    SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
    check(server_ctx != NULL && client_ctx != NULL, "handshake contexts");
    handshake(server_ctx, client_ctx);
    SSL_CTX_free(server_ctx);
    SSL_CTX_free(client_ctx);
  }

  SSL_CTX_free(ctx);
  check(remove(path) == 0, "remove config");
  return 0;
}
