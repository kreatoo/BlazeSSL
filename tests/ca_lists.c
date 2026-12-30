/**
 * Client CA name lists: setting, getting, files, directories, stores, and a
 * real mutual TLS handshake in TLS 1.2 and TLS 1.3.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

// These crash without a file name or a stack.
static int old_openssl(void) { return OpenSSL_version_num() < 0x30200000L; }

static X509 *load_cert(const char *path) {
  BIO *bio = BIO_new_file(path, "r");
  check(bio != NULL, "open certificate");
  X509 *cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
  check(cert != NULL, "read certificate");
  BIO_free(bio);
  return cert;
}

static void print_stack(const char *label, const STACK_OF(X509_NAME) * names) {
  if (names == NULL) {
    printf("  %s: null\n", label);
    return;
  }
  int n = sk_X509_NAME_num(names);
  printf("  %s: %d", label, n);
  for (int i = 0; i < n; i++) {
    X509_NAME *name = sk_X509_NAME_value(names, i);
    char *text = X509_NAME_oneline(name, NULL, 0);
    printf(" [%s]", text);
    OPENSSL_free(text);
  }
  printf("\n");
}

static int compare_text(const void *a, const void *b) {
  return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static void print_sorted(const char *label, const STACK_OF(X509_NAME) * names) {
  if (names == NULL) {
    printf("  %s: null\n", label);
    return;
  }
  int n = sk_X509_NAME_num(names);
  const char **texts = calloc(n > 0 ? (size_t)n : 1, sizeof(*texts));
  check(texts != NULL, "calloc");
  for (int i = 0; i < n; i++) {
    X509_NAME *name = sk_X509_NAME_value(names, i);
    texts[i] = X509_NAME_oneline(name, NULL, 0);
  }
  qsort(texts, (size_t)n, sizeof(*texts), compare_text);
  printf("  %s: %d", label, n);
  for (int i = 0; i < n; i++) {
    printf(" [%s]", texts[i]);
    OPENSSL_free((void *)texts[i]);
  }
  printf("\n");
  free(texts);
}

static void show_error(const char *label) {
  unsigned long e = ERR_peek_error();
  printf("  %s: error %d", label, e != 0);
  if (e != 0) {
    printf(" (lib %d, reason %d)", ERR_GET_LIB(e), ERR_GET_REASON(e));
    ERR_clear_error();
  }
  printf("\n");
}

static void append_file(FILE *out, const char *path) {
  FILE *in = fopen(path, "rb");
  check(in != NULL, "append open");
  char buffer[4096];
  size_t got;
  while ((got = fread(buffer, 1, sizeof(buffer), in)) > 0) {
    check(fwrite(buffer, 1, got, out) == got, "append write");
  }
  check(ferror(in) == 0, "append read");
  fclose(in);
}

static void copy_file(const char *from, const char *to) {
  FILE *out = fopen(to, "wb");
  check(out != NULL, "copy create");
  append_file(out, from);
  fclose(out);
}

static void write_text(const char *path, const char *text) {
  FILE *out = fopen(path, "w");
  check(out != NULL, "text create");
  check(fputs(text, out) >= 0, "text write");
  fclose(out);
}

static void make_multi(const char *path) {
  FILE *out = fopen(path, "wb");
  check(out != NULL, "multi create");
  append_file(out, "test-ca/rsa/ca.cert");
  append_file(out, "test-ca/rsa/inter.cert");
  append_file(out, "test-ca/rsa/ca.cert");
  fclose(out);
}

static void lists(void) {
  printf("lists\n");
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(ctx != NULL, "SSL_CTX_new");
  SSL *ssl = SSL_new(ctx);
  check(ssl != NULL, "SSL_new");

  X509 *ca = load_cert("test-ca/rsa/ca.cert");
  X509 *inter = load_cert("test-ca/rsa/inter.cert");
  X509 *client = load_cert("test-ca/rsa/client.cert");

  print_stack("ctx generic initial", SSL_CTX_get0_CA_list(ctx));
  print_stack("ctx client initial", SSL_CTX_get_client_CA_list(ctx));
  print_stack("ssl generic initial", SSL_get0_CA_list(ssl));
  print_stack("ssl client initial (server)", SSL_get_client_CA_list(ssl));
  print_stack("ssl peer initial", SSL_get0_peer_CA_list(ssl));

  STACK_OF(X509_NAME) *one = SSL_load_client_CA_file("test-ca/rsa/ca.cert");
  check(one != NULL, "load one");
  show_error("load one");
  print_stack("loaded ca", one);
  SSL_CTX_set_client_CA_list(ctx, one);
  printf("  ctx client == set: %d\n", SSL_CTX_get_client_CA_list(ctx) == one);
  print_stack("ctx client replaced", SSL_CTX_get_client_CA_list(ctx));
  print_stack("ctx generic after client", SSL_CTX_get0_CA_list(ctx));

  printf("  add client ca: %d\n", SSL_CTX_add_client_CA(ctx, ca));
  printf("  add client ca duplicate: %d\n", SSL_CTX_add_client_CA(ctx, ca));
  printf("  add client ca other: %d\n", SSL_CTX_add_client_CA(ctx, inter));
  printf("  add client ca null: %d\n", SSL_CTX_add_client_CA(ctx, NULL));
  show_error("add client ca null");
  print_stack("ctx client with duplicates", SSL_CTX_get_client_CA_list(ctx));

  printf("  add ssl client ca: %d\n", SSL_add_client_CA(ssl, client));
  print_stack("ssl client own", SSL_get_client_CA_list(ssl));
  print_stack("ctx client still", SSL_CTX_get_client_CA_list(ctx));

  STACK_OF(X509_NAME) *own = SSL_dup_CA_list(one);
  check(own != NULL, "dup one");
  SSL_set_client_CA_list(ssl, own);
  printf("  ssl client == override: %d\n", SSL_get_client_CA_list(ssl) == own);
  print_stack("ssl client overridden", SSL_get_client_CA_list(ssl));

  SSL *fal = SSL_new(ctx);
  check(fal != NULL, "SSL_new fallback");
  print_stack("fresh ssl client fallback", SSL_get_client_CA_list(fal));
  SSL_CTX_set_client_CA_list(ctx, NULL);
  print_stack("ctx client set null", SSL_CTX_get_client_CA_list(ctx));
  print_stack("fresh ssl client after null", SSL_get_client_CA_list(fal));
  SSL_set_client_CA_list(ssl, NULL);
  print_stack("ssl client set null falls back", SSL_get_client_CA_list(ssl));

  STACK_OF(X509_NAME) *generic =
      SSL_load_client_CA_file("test-ca/rsa/inter.cert");
  check(generic != NULL, "load generic");
  SSL_CTX_set0_CA_list(ctx, generic);
  printf("  ctx generic == set: %d\n", SSL_CTX_get0_CA_list(ctx) == generic);
  print_stack("ctx generic", SSL_CTX_get0_CA_list(ctx));
  print_stack("fresh ssl generic fallback", SSL_get0_CA_list(fal));
  print_stack("ctx client unaffected", SSL_CTX_get_client_CA_list(ctx));

  STACK_OF(X509_NAME) *ssl_generic =
      SSL_load_client_CA_file("test-ca/rsa/client.cert");
  check(ssl_generic != NULL, "load ssl generic");
  SSL_set0_CA_list(fal, ssl_generic);
  printf("  ssl generic == set: %d\n", SSL_get0_CA_list(fal) == ssl_generic);
  print_stack("ssl generic", SSL_get0_CA_list(fal));
  print_stack("ctx generic unchanged", SSL_CTX_get0_CA_list(ctx));
  SSL_set0_CA_list(fal, NULL);
  print_stack("ssl generic set null falls back", SSL_get0_CA_list(fal));

  SSL_CTX_set0_CA_list(ctx, NULL);
  print_stack("ctx generic set null", SSL_CTX_get0_CA_list(ctx));
  print_stack("ssl generic after ctx null", SSL_get0_CA_list(fal));

  ERR_clear_error();
  printf("  add1 ctx: %d\n", SSL_CTX_add1_to_CA_list(ctx, ca));
  printf("  add1 ctx duplicate: %d\n", SSL_CTX_add1_to_CA_list(ctx, ca));
  printf("  add1 ctx null: %d\n", SSL_CTX_add1_to_CA_list(ctx, NULL));
  show_error("add1 null");
  print_stack("ctx generic from add1", SSL_CTX_get0_CA_list(ctx));
  printf("  add1 ssl: %d\n", SSL_add1_to_CA_list(fal, inter));
  print_stack("ssl generic from add1", SSL_get0_CA_list(fal));
  print_stack("ctx generic still", SSL_CTX_get0_CA_list(ctx));
  print_stack("ssl client still ctx", SSL_get_client_CA_list(fal));

  STACK_OF(X509_NAME) *empty = SSL_dup_CA_list(NULL);
  check(empty != NULL, "dup null");
  print_stack("dup null", empty);
  sk_X509_NAME_pop_free(empty, X509_NAME_free);

  SSL_free(ssl);
  SSL_free(fal);
  SSL_CTX_free(ctx);
  X509_free(ca);
  X509_free(inter);
  X509_free(client);
  ERR_clear_error();
}

static void files_and_stores(const char *base) {
  printf("files and stores\n");
  char multi[320], empty_path[320], missing[320], directory[320], sub[320];
  char dir_a[512], dir_b[512], dir_dup[512], dir_text[512], dir_sub_cert[512];
  snprintf(multi, sizeof(multi), "%s/multi.pem", base);
  snprintf(empty_path, sizeof(empty_path), "%s/empty.pem", base);
  snprintf(missing, sizeof(missing), "%s/does-not-exist", base);
  snprintf(directory, sizeof(directory), "%s/dir", base);
  snprintf(sub, sizeof(sub), "%s/dir/sub", base);
  snprintf(dir_a, sizeof(dir_a), "%s/a.pem", directory);
  snprintf(dir_b, sizeof(dir_b), "%s/b.pem", directory);
  snprintf(dir_dup, sizeof(dir_dup), "%s/dup.pem", directory);
  snprintf(dir_text, sizeof(dir_text), "%s/notes.txt", directory);
  snprintf(dir_sub_cert, sizeof(dir_sub_cert), "%s/c.pem", sub);
  make_multi(multi);
  write_text(empty_path, "");
  check(mkdir(directory, 0700) == 0, "mkdir");
  check(mkdir(sub, 0700) == 0, "mkdir sub");
  copy_file("test-ca/rsa/ca.cert", dir_a);
  copy_file("test-ca/rsa/inter.cert", dir_b);
  copy_file("test-ca/rsa/ca.cert", dir_dup);
  write_text(dir_text, "not a certificate\n");
  copy_file("test-ca/rsa/client.cert", dir_sub_cert);

  ERR_clear_error();
  STACK_OF(X509_NAME) *multi_list = SSL_load_client_CA_file(multi);
  check(multi_list != NULL, "load multi");
  show_error("load multi");
  print_stack("multi deduplicated", multi_list);
  STACK_OF(X509_NAME) *copy = SSL_dup_CA_list(multi_list);
  check(copy != NULL, "dup multi");
  print_stack("dup multi", copy);
  sk_X509_NAME_pop_free(multi_list, X509_NAME_free);
  print_stack("dup after original free", copy);
  sk_X509_NAME_pop_free(copy, X509_NAME_free);

  STACK_OF(X509_NAME) *ex = SSL_load_client_CA_file_ex(multi, NULL, NULL);
  check(ex != NULL, "load multi ex");
  show_error("load multi ex");
  print_stack("load ex", ex);
  sk_X509_NAME_pop_free(ex, X509_NAME_free);

  if (!old_openssl()) {
    STACK_OF(X509_NAME) *nul = SSL_load_client_CA_file(NULL);
    printf("  load null: %d\n", nul != NULL);
    show_error("load null");
  }
  STACK_OF(X509_NAME) *gone = SSL_load_client_CA_file(missing);
  printf("  load missing: %d\n", gone != NULL);
  show_error("load missing");
  STACK_OF(X509_NAME) *none = SSL_load_client_CA_file(empty_path);
  printf("  load empty: %d\n", none != NULL);
  show_error("load empty");
  if (!old_openssl()) {
    STACK_OF(X509_NAME) *ex_none = SSL_load_client_CA_file_ex(NULL, NULL, NULL);
    printf("  load ex null: %d\n", ex_none != NULL);
    show_error("load ex null");
  }

  STACK_OF(X509_NAME) *stack = sk_X509_NAME_new_null();
  check(stack != NULL, "new stack");
  printf("  add file ca: %d\n",
         SSL_add_file_cert_subjects_to_stack(stack, "test-ca/rsa/ca.cert"));
  show_error("add file ca");
  print_stack("file stack ca", stack);
  printf("  add file multi: %d\n",
         SSL_add_file_cert_subjects_to_stack(stack, multi));
  show_error("add file multi");
  print_stack("file stack multi", stack);
  printf("  add file empty: %d\n",
         SSL_add_file_cert_subjects_to_stack(stack, empty_path));
  show_error("add file empty");
  print_stack("file stack after empty", stack);
  printf("  add file missing: %d\n",
         SSL_add_file_cert_subjects_to_stack(stack, missing));
  show_error("add file missing");
  if (!old_openssl()) {
    printf("  add file null file: %d\n",
           SSL_add_file_cert_subjects_to_stack(stack, NULL));
    show_error("add file null file");
    printf("  add file null stack: %d\n",
           SSL_add_file_cert_subjects_to_stack(NULL, "test-ca/rsa/ca.cert"));
    show_error("add file null stack");
  }
  sk_X509_NAME_pop_free(stack, X509_NAME_free);

  STACK_OF(X509_NAME) *dir_stack = sk_X509_NAME_new_null();
  check(dir_stack != NULL, "new dir stack");
  ERR_clear_error();
  printf("  add dir: %d\n",
         SSL_add_dir_cert_subjects_to_stack(dir_stack, directory));
  show_error("add dir");
  print_sorted("dir subjects", dir_stack);
  printf("  add dir missing: %d\n",
         SSL_add_dir_cert_subjects_to_stack(dir_stack, missing));
  show_error("add dir missing");
  printf("  add dir null: %d\n",
         SSL_add_dir_cert_subjects_to_stack(dir_stack, NULL));
  show_error("add dir null");
  sk_X509_NAME_pop_free(dir_stack, X509_NAME_free);

  STACK_OF(X509_NAME) *store_stack = sk_X509_NAME_new_null();
  check(store_stack != NULL, "new store stack");
  printf("  add store seed: %d\n", SSL_add_file_cert_subjects_to_stack(
                                       store_stack, "test-ca/rsa/ca.cert"));
  ERR_clear_error();
  printf("  add store: %d\n",
         SSL_add_store_cert_subjects_to_stack(store_stack, multi));
  show_error("add store");
  print_stack("store subjects", store_stack);
  printf("  add store missing: %d\n",
         SSL_add_store_cert_subjects_to_stack(store_stack, missing));
  show_error("add store missing");
  sk_X509_NAME_pop_free(store_stack, X509_NAME_free);

  unlink(dir_sub_cert);
  rmdir(sub);
  unlink(dir_a);
  unlink(dir_b);
  unlink(dir_dup);
  unlink(dir_text);
  rmdir(directory);
  unlink(multi);
  unlink(empty_path);
}

static SSL_CTX *server_context(int version) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(ctx != NULL, "server ctx");
  SSL_CTX_set_min_proto_version(ctx, version);
  SSL_CTX_set_max_proto_version(ctx, version);
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert"),
        "server certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM),
        "server key");
  check(SSL_CTX_load_verify_locations(ctx, "test-ca/rsa/ca.cert", NULL),
        "server CA");
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                     NULL);
  return ctx;
}

static SSL_CTX *client_context(int version) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  check(ctx != NULL, "client ctx");
  SSL_CTX_set_min_proto_version(ctx, version);
  SSL_CTX_set_max_proto_version(ctx, version);
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/client.cert"),
        "client certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/client.key",
                                    SSL_FILETYPE_PEM),
        "client key");
  return ctx;
}

static void handshake(const char *label, int version, int setup) {
  printf("handshake %s (%s)\n", label,
         version == TLS1_3_VERSION ? "1.3" : "1.2");
  SSL_CTX *server_ctx = server_context(version);
  SSL_CTX *client_ctx = client_context(version);

  if (setup == 0 || setup == 2) {
    STACK_OF(X509_NAME) *names =
        setup == 0 ? SSL_load_client_CA_file("test-ca/rsa/ca.cert")
                   : SSL_load_client_CA_file("test-ca/rsa/inter.cert");
    check(names != NULL, "server client list");
    SSL_CTX_set_client_CA_list(server_ctx, names);
  }
  if (setup == 1 || setup == 2 || setup == 3) {
    STACK_OF(X509_NAME) *generic =
        SSL_load_client_CA_file("test-ca/rsa/ca.cert");
    check(generic != NULL, "server generic list");
    SSL_CTX_set0_CA_list(server_ctx, generic);
  }

  if (setup == 5) {
    STACK_OF(X509_NAME) *names = SSL_load_client_CA_file("test-ca/rsa/ca.cert");
    check(names != NULL, "server client list");
    SSL_CTX_set_client_CA_list(server_ctx, names);
    SSL_CTX_set_options(server_ctx, SSL_OP_DISABLE_TLSEXT_CA_NAMES);
  }

  SSL *server = SSL_new(server_ctx);
  SSL *client = SSL_new(client_ctx);
  check(server != NULL && client != NULL, "handshake SSL_new");
  if (setup == 3) {
    STACK_OF(X509_NAME) *ssl_list =
        SSL_load_client_CA_file("test-ca/rsa/inter.cert");
    check(ssl_list != NULL, "ssl client list");
    SSL_set_client_CA_list(server, ssl_list);
  }
  check(SSL_set_tlsext_host_name(client, "localhost"), "host name");

  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);

  int client_done = 0, server_done = 0;
  for (int i = 0; i < 20 && !(client_done && server_done); i++) {
    if (!client_done) {
      client_done = SSL_do_handshake(client) == 1;
    }
    ERR_clear_error();
    if (!server_done) {
      server_done = SSL_do_handshake(server) == 1;
    }
    ERR_clear_error();
  }
  check(client_done && server_done, "handshake");
  show_error("handshake errors");

  print_stack("client peer CA list", SSL_get0_peer_CA_list(client));
  print_stack("client get_client_CA_list", SSL_get_client_CA_list(client));
  print_stack("server get_client_CA_list", SSL_get_client_CA_list(server));
  print_stack("server peer CA list", SSL_get0_peer_CA_list(server));
  X509 *peer = SSL_get1_peer_certificate(server);
  printf("  server verified %ld, peer cert %d\n", SSL_get_verify_result(server),
         peer != NULL);
  X509_free(peer);

  (void)SSL_shutdown(client);
  (void)SSL_shutdown(server);
  (void)SSL_shutdown(client);
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
  ERR_clear_error();
}

int main(void) {
  char base[256];
  snprintf(base, sizeof(base), "/tmp/blaze_ca_lists_%ld", (long)getpid());
  check(mkdir(base, 0700) == 0, "mkdir base");

  lists();
  files_and_stores(base);

  handshake("client list", TLS1_2_VERSION, 0);
  handshake("client list", TLS1_3_VERSION, 0);
  handshake("generic fallback", TLS1_2_VERSION, 1);
  handshake("client list wins", TLS1_3_VERSION, 2);
  handshake("ssl list wins", TLS1_3_VERSION, 3);
  handshake("no names", TLS1_2_VERSION, 4);
  handshake("no names", TLS1_3_VERSION, 4);
  handshake("names disabled", TLS1_2_VERSION, 5);

  rmdir(base);
  ERR_clear_error();
  return 0;
}
