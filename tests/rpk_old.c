/**
 * Raw public keys on OpenSSL 3.0 and 3.1, which have none of them. The
 * functions are looked up by name, as a program built for OpenSSL 3.2 would
 * find them. BlazeSSL exports them on every release, and must refuse them where
 * libcrypto cannot check a raw key.
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

typedef int (*set_list_fn)(SSL *, const unsigned char *, size_t);
typedef int (*expected_fn)(SSL *, EVP_PKEY *);

int main(void) {
  set_list_fn set_client =
      (set_list_fn)dlsym(RTLD_DEFAULT, "SSL_set1_client_cert_type");
  expected_fn expected =
      (expected_fn)dlsym(RTLD_DEFAULT, "SSL_add_expected_rpk");
  printf("present: %d %d\n", set_client != NULL, expected != NULL);
  if (set_client == NULL || expected == NULL) {
    return 0;
  }
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(ctx);
  static const unsigned char rpk[] = {2};
  printf("set1 client: %d\n", set_client(ssl, rpk, sizeof(rpk)));
  printf("error queued: %d\n", ERR_peek_error() != 0);
  ERR_clear_error();
  printf("expected: %d\n", expected(ssl, NULL));
  ERR_clear_error();
  SSL_free(ssl);
  SSL_CTX_free(ctx);
  return 0;
}
