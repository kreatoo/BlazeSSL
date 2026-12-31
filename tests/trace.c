/**
 * SSL_trace. Modes:
 *
 *   direct  Fixed messages of every kind, printed by SSL_trace on fresh objects
 * and on connected ones, in TLS 1.2 (ECDHE, PSK and ECDHE-PSK) and in TLS 1.3,
 * for the client and the server. cut     The same messages cut at every length,
 * on one connected pair of each version. live    A real handshake in TLS 1.2
 * and in TLS 1.3, with SSL_trace as the message callback. The hex dumps are
 * masked, since their bytes are random.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

static BIO *out;

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

/* A message under construction. */
typedef struct {
  unsigned char b[65536];
  size_t n;
} buf_t;

static void u8(buf_t *w, unsigned v) { w->b[w->n++] = (unsigned char)v; }
static void u16(buf_t *w, unsigned v) {
  u8(w, v >> 8);
  u8(w, v);
}
static void u24(buf_t *w, unsigned v) {
  u8(w, v >> 16);
  u16(w, v & 0xffff);
}
static void u32(buf_t *w, unsigned long v) {
  u16(w, (unsigned)(v >> 16));
  u16(w, (unsigned)(v & 0xffff));
}
static void bytes(buf_t *w, const void *p, size_t n) {
  memcpy(w->b + w->n, p, n);
  w->n += n;
}
static void fill(buf_t *w, unsigned v, size_t n) {
  for (size_t i = 0; i < n; i++) {
    u8(w, v + (unsigned)i);
  }
}

/* A length field to patch when its contents are written. */
static size_t mark16(buf_t *w) {
  u16(w, 0);
  return w->n - 2;
}
static size_t mark24(buf_t *w) {
  u24(w, 0);
  return w->n - 3;
}
static void patch16(buf_t *w, size_t at) {
  size_t len = w->n - at - 2;
  w->b[at] = (unsigned char)(len >> 8);
  w->b[at + 1] = (unsigned char)len;
}
static void patch24(buf_t *w, size_t at) {
  size_t len = w->n - at - 3;
  w->b[at] = (unsigned char)(len >> 16);
  w->b[at + 1] = (unsigned char)(len >> 8);
  w->b[at + 2] = (unsigned char)len;
}

/* A handshake message: the type, then the length, which is patched at the end.
 */
static size_t hs_begin(buf_t *w, unsigned type) {
  u8(w, type);
  return mark24(w);
}
static void hs_end(buf_t *w, size_t at) { patch24(w, at); }

/* An extension: its type, then its length. */
static size_t ext_begin(buf_t *w, unsigned type) {
  u16(w, type);
  return mark16(w);
}
static void ext_end(buf_t *w, size_t at) { patch16(w, at); }

static X509 *server_cert;
static X509 *ca_cert;
static unsigned char *server_der;
static int server_der_len;
static unsigned char *ca_name_der;
static int ca_name_len;

/* The fixed messages. The certificate and the names come from the test CA. */

static void client_hello(buf_t *w) {
  size_t h = hs_begin(w, 1);
  u16(w, 0x0303);
  fill(w, 0x11, 32);
  u8(w, 0);
  u16(w, 8);
  u16(w, 0x1301);
  u16(w, 0x1302);
  u16(w, 0xc02b);
  u16(w, 0xc02f);
  u8(w, 1);
  u8(w, 0);
  size_t blk = mark16(w);
  size_t e;
  e = ext_begin(w, 0);
  u16(w, 0);
  ext_end(w, e);
  e = ext_begin(w, 1);
  u8(w, 1);
  ext_end(w, e);
  e = ext_begin(w, 5);
  u8(w, 1);
  u32(w, 0);
  ext_end(w, e);
  e = ext_begin(w, 10);
  u16(w, 4);
  u16(w, 0x001d);
  u16(w, 0x0017);
  ext_end(w, e);
  e = ext_begin(w, 11);
  u8(w, 1);
  u8(w, 0);
  ext_end(w, e);
  e = ext_begin(w, 13);
  u16(w, 6);
  u16(w, 0x0804);
  u16(w, 0x0403);
  u16(w, 0x0401);
  ext_end(w, e);
  e = ext_begin(w, 16);
  u16(w, 3 + 9);
  u8(w, 2);
  bytes(w, "h2", 2);
  u8(w, 8);
  bytes(w, "http/1.1", 8);
  ext_end(w, e);
  e = ext_begin(w, 19);
  u8(w, 1);
  u8(w, 0);
  ext_end(w, e);
  e = ext_begin(w, 20);
  u8(w, 1);
  u8(w, 0);
  ext_end(w, e);
  e = ext_begin(w, 27);
  u8(w, 2);
  u16(w, 1);
  ext_end(w, e);
  e = ext_begin(w, 35);
  ext_end(w, e);
  e = ext_begin(w, 42);
  ext_end(w, e);
  e = ext_begin(w, 43);
  u8(w, 4);
  u16(w, 0x0304);
  u16(w, 0x0303);
  ext_end(w, e);
  e = ext_begin(w, 45);
  u8(w, 1);
  u8(w, 1);
  ext_end(w, e);
  e = ext_begin(w, 51);
  u16(w, 2 + 4 + 32);
  u16(w, 0x001d);
  u16(w, 32);
  fill(w, 0x40, 32);
  ext_end(w, e);
  e = ext_begin(w, 0xfe0d);
  bytes(w, "\x01\x02\x03", 3);
  ext_end(w, e);
  e = ext_begin(w, 0xff01);
  u8(w, 0);
  ext_end(w, e);
  e = ext_begin(w, 0x1234);
  bytes(w, "\x09\x09", 2);
  ext_end(w, e);
  patch16(w, blk);
  hs_end(w, h);
}

/* A ClientHello with the extensions that a TLS 1.2 server sends back. */
static void server_hello12(buf_t *w, unsigned cipher) {
  size_t h = hs_begin(w, 2);
  u16(w, 0x0303);
  fill(w, 0x22, 32);
  u8(w, 32);
  fill(w, 0x30, 32);
  u16(w, cipher);
  u8(w, 0);
  size_t blk = mark16(w);
  size_t e = ext_begin(w, 0xff01);
  u8(w, 24);
  fill(w, 0x50, 24);
  ext_end(w, e);
  e = ext_begin(w, 35);
  ext_end(w, e);
  patch16(w, blk);
  hs_end(w, h);
}

/* A TLS 1.3 ServerHello, or a hello retry request when `retry` is set. */
static void server_hello13(buf_t *w, int retry) {
  size_t h = hs_begin(w, 2);
  u16(w, 0x0303);
  fill(w, 0x22, 32);
  u8(w, 32);
  fill(w, 0x30, 32);
  u16(w, 0x1301);
  u8(w, 0);
  size_t blk = mark16(w);
  size_t e = ext_begin(w, 43);
  u16(w, 0x0304);
  ext_end(w, e);
  e = ext_begin(w, 51);
  if (retry) {
    u16(w, 0x0017);
  } else {
    u16(w, 0x001d);
    u16(w, 32);
    fill(w, 0x60, 32);
  }
  ext_end(w, e);
  patch16(w, blk);
  hs_end(w, h);
}

static void hello_verify(buf_t *w) {
  size_t h = hs_begin(w, 3);
  u16(w, 0x0100);
  u8(w, 4);
  bytes(w, "cook", 4);
  hs_end(w, h);
}

static void encrypted_extensions(buf_t *w) {
  size_t h = hs_begin(w, 8);
  size_t blk = mark16(w);
  size_t e = ext_begin(w, 16);
  u16(w, 3);
  u8(w, 2);
  bytes(w, "h2", 2);
  ext_end(w, e);
  e = ext_begin(w, 1);
  u8(w, 4);
  ext_end(w, e);
  e = ext_begin(w, 20);
  u8(w, 0);
  ext_end(w, e);
  e = ext_begin(w, 19);
  u8(w, 0);
  ext_end(w, e);
  e = ext_begin(w, 42);
  ext_end(w, e);
  e = ext_begin(w, 0xfe0d);
  u8(w, 7);
  ext_end(w, e);
  patch16(w, blk);
  hs_end(w, h);
}

/* The certificate messages, with the test CA's certificates. */
static void certificate12(buf_t *w) {
  size_t h = hs_begin(w, 11);
  size_t list = mark24(w);
  u24(w, (unsigned)server_der_len);
  bytes(w, server_der, (size_t)server_der_len);
  u24(w, (unsigned)server_der_len);
  bytes(w, server_der, (size_t)server_der_len);
  patch24(w, list);
  hs_end(w, h);
}

static void certificate13(buf_t *w) {
  size_t h = hs_begin(w, 11);
  u8(w, 0);
  size_t list = mark24(w);
  u24(w, (unsigned)server_der_len);
  bytes(w, server_der, (size_t)server_der_len);
  size_t blk = mark16(w);
  size_t e = ext_begin(w, 5);
  u8(w, 1);
  u32(w, 0);
  ext_end(w, e);
  patch16(w, blk);
  patch24(w, list);
  hs_end(w, h);
}

/* A certificate that does not parse, and one with bytes after it. */
static void certificate_bad(buf_t *w) {
  size_t h = hs_begin(w, 11);
  size_t list = mark24(w);
  u24(w, 5);
  bytes(w, "\x30\x03\x02\x01\x05", 5);
  u24(w, (unsigned)server_der_len + 2);
  bytes(w, server_der, (size_t)server_der_len);
  bytes(w, "\x01\x02", 2);
  patch24(w, list);
  hs_end(w, h);
}

static void certificate_request12(buf_t *w) {
  size_t h = hs_begin(w, 13);
  u8(w, 2);
  u8(w, 1);
  u8(w, 64);
  u16(w, 4);
  u16(w, 0x0804);
  u16(w, 0x0403);
  size_t dn = mark16(w);
  u16(w, (unsigned)ca_name_len);
  bytes(w, ca_name_der, (size_t)ca_name_len);
  u16(w, 3);
  bytes(w, "\x30\x01\x02", 3);
  u16(w, 0);
  patch16(w, dn);
  hs_end(w, h);
}

static void certificate_request13(buf_t *w) {
  size_t h = hs_begin(w, 13);
  u8(w, 0);
  size_t blk = mark16(w);
  size_t e = ext_begin(w, 13);
  u16(w, 4);
  u16(w, 0x0804);
  u16(w, 0x0403);
  ext_end(w, e);
  e = ext_begin(w, 50);
  u16(w, 0);
  ext_end(w, e);
  patch16(w, blk);
  hs_end(w, h);
}

static void server_key_ecdhe(buf_t *w) {
  size_t h = hs_begin(w, 12);
  u8(w, 3);
  u16(w, 0x001d);
  u8(w, 32);
  fill(w, 0x70, 32);
  u16(w, 0x0804);
  u16(w, 4);
  bytes(w, "\x01\x02\x03\x04", 4);
  hs_end(w, h);
}

static void server_key_explicit(buf_t *w) {
  size_t h = hs_begin(w, 12);
  u8(w, 1);
  fill(w, 0x80, 10);
  hs_end(w, h);
}

static void server_key_bad_curve(buf_t *w) {
  size_t h = hs_begin(w, 12);
  u8(w, 9);
  u16(w, 0x001d);
  hs_end(w, h);
}

static void server_key_psk(buf_t *w) {
  size_t h = hs_begin(w, 12);
  u16(w, 4);
  bytes(w, "hint", 4);
  hs_end(w, h);
}

static void server_key_ecdhe_psk(buf_t *w) {
  size_t h = hs_begin(w, 12);
  u16(w, 4);
  bytes(w, "hint", 4);
  u8(w, 3);
  u16(w, 0x0017);
  u8(w, 4);
  bytes(w, "\x04\x05\x06\x07", 4);
  u16(w, 0x0401);
  u16(w, 2);
  bytes(w, "\x11\x12", 2);
  hs_end(w, h);
}

static void client_key_ecdhe(buf_t *w) {
  size_t h = hs_begin(w, 16);
  u8(w, 65);
  u8(w, 4);
  fill(w, 0x90, 64);
  hs_end(w, h);
}

static void client_key_psk(buf_t *w) {
  size_t h = hs_begin(w, 16);
  u16(w, 4);
  bytes(w, "user", 4);
  hs_end(w, h);
}

static void client_key_ecdhe_psk(buf_t *w) {
  size_t h = hs_begin(w, 16);
  u16(w, 4);
  bytes(w, "user", 4);
  u8(w, 3);
  fill(w, 0xa0, 3);
  hs_end(w, h);
}

static void certificate_verify(buf_t *w) {
  size_t h = hs_begin(w, 15);
  u16(w, 0x0804);
  u16(w, 3);
  bytes(w, "\x01\x02\x03", 3);
  hs_end(w, h);
}

static void finished(buf_t *w) {
  size_t h = hs_begin(w, 20);
  fill(w, 0xb0, 32);
  hs_end(w, h);
}

static void new_session_ticket12(buf_t *w) {
  size_t h = hs_begin(w, 4);
  u32(w, 3600);
  u16(w, 5);
  bytes(w, "ticke", 5);
  hs_end(w, h);
}

static void new_session_ticket13(buf_t *w) {
  size_t h = hs_begin(w, 4);
  u32(w, 7200);
  u32(w, 0xdeadbeef);
  u8(w, 2);
  bytes(w, "ab", 2);
  u16(w, 4);
  bytes(w, "tick", 4);
  size_t blk = mark16(w);
  size_t e = ext_begin(w, 42);
  u32(w, 16384);
  ext_end(w, e);
  e = ext_begin(w, 0x1234);
  u8(w, 1);
  ext_end(w, e);
  patch16(w, blk);
  hs_end(w, h);
}

static void new_session_ticket_empty(buf_t *w) {
  size_t h = hs_begin(w, 4);
  u32(w, 60);
  hs_end(w, h);
}

static void key_update(buf_t *w, unsigned v, size_t extra) {
  size_t h = hs_begin(w, 24);
  u8(w, v);
  fill(w, 0, extra);
  hs_end(w, h);
}

static void empty_handshake(buf_t *w, unsigned type, size_t extra) {
  size_t h = hs_begin(w, type);
  fill(w, 0x55, extra);
  hs_end(w, h);
}

static void compressed12(buf_t *w) {
  size_t h = hs_begin(w, 25);
  u16(w, 0x0007);
  u24(w, 12);
  u24(w, 6);
  fill(w, 0xc0, 6);
  hs_end(w, h);
}

static void compressed_mismatch(buf_t *w) {
  size_t h = hs_begin(w, 25);
  u16(w, 0x0007);
  u24(w, 0);
  u24(w, 3);
  bytes(w, "abc", 3);
  hs_end(w, h);
}

static void record_header(buf_t *w, int typ, unsigned version,
                          unsigned length) {
  u8(w, typ);
  u16(w, version);
  u16(w, length);
}

/* One named message, with the content type that SSL_trace gets for it. */
typedef struct {
  const char *name;
  int content_type;
  buf_t b;
  int needs_cipher;
} message_t;

#define MAX_MESSAGES 80
static message_t messages[MAX_MESSAGES];
static int message_count;

static void add(const char *name, int content_type, int needs_cipher,
                void (*make)(buf_t *)) {
  message_t *m = &messages[message_count++];
  memset(m, 0, sizeof(*m));
  m->name = name;
  m->content_type = content_type;
  m->needs_cipher = needs_cipher;
  make(&m->b);
}

static void make_ch(buf_t *w) { client_hello(w); }
static void make_sh12(buf_t *w) { server_hello12(w, 0xc02f); }
static void make_sh12_psk(buf_t *w) { server_hello12(w, 0x008c); }
static void make_sh13(buf_t *w) { server_hello13(w, 0); }
static void make_hrr(buf_t *w) { server_hello13(w, 1); }
static void make_hv(buf_t *w) { hello_verify(w); }
static void make_ee(buf_t *w) { encrypted_extensions(w); }
static void make_cert12(buf_t *w) { certificate12(w); }
static void make_cert13(buf_t *w) { certificate13(w); }
static void make_cert_bad(buf_t *w) { certificate_bad(w); }
static void make_cr12(buf_t *w) { certificate_request12(w); }
static void make_cr13(buf_t *w) { certificate_request13(w); }
static void make_ske(buf_t *w) { server_key_ecdhe(w); }
static void make_ske_explicit(buf_t *w) { server_key_explicit(w); }
static void make_ske_curve(buf_t *w) { server_key_bad_curve(w); }
static void make_ske_psk(buf_t *w) { server_key_psk(w); }
static void make_ske_ecdhe_psk(buf_t *w) { server_key_ecdhe_psk(w); }
static void make_cke(buf_t *w) { client_key_ecdhe(w); }
static void make_cke_psk(buf_t *w) { client_key_psk(w); }
static void make_cke_ecdhe_psk(buf_t *w) { client_key_ecdhe_psk(w); }
static void make_cv(buf_t *w) { certificate_verify(w); }
static void make_fin(buf_t *w) { finished(w); }
static void make_nst12(buf_t *w) { new_session_ticket12(w); }
static void make_nst13(buf_t *w) { new_session_ticket13(w); }
static void make_nst_empty(buf_t *w) { new_session_ticket_empty(w); }
static void make_ku0(buf_t *w) { key_update(w, 0, 0); }
static void make_ku1(buf_t *w) { key_update(w, 1, 0); }
static void make_ku_bad(buf_t *w) { key_update(w, 2, 0); }
static void make_ku_long(buf_t *w) { key_update(w, 1, 1); }
static void make_shd(buf_t *w) { empty_handshake(w, 14, 0); }
static void make_shd_long(buf_t *w) { empty_handshake(w, 14, 2); }
static void make_eoed(buf_t *w) { empty_handshake(w, 5, 0); }
static void make_eoed_long(buf_t *w) { empty_handshake(w, 5, 1); }
static void make_hello_request(buf_t *w) { empty_handshake(w, 0, 3); }
static void make_cert_url(buf_t *w) { empty_handshake(w, 21, 4); }
static void make_next_proto(buf_t *w) { empty_handshake(w, 67, 4); }
static void make_message_hash(buf_t *w) { empty_handshake(w, 254, 4); }
static void make_comp(buf_t *w) { compressed12(w); }
static void make_comp_bad(buf_t *w) { compressed_mismatch(w); }
static void make_ccs(buf_t *w) { u8(w, 1); }
static void make_ccs_bad(buf_t *w) { u8(w, 2); }
static void make_alert_fatal(buf_t *w) {
  u8(w, 2);
  u8(w, 40);
}
static void make_alert_warn(buf_t *w) {
  u8(w, 1);
  u8(w, 0);
}
static void make_alert_long(buf_t *w) {
  u8(w, 2);
  u8(w, 40);
  u8(w, 0);
}
static void make_alert_unknown(buf_t *w) {
  u8(w, 3);
  u8(w, 250);
}
static void make_header(buf_t *w) { record_header(w, 22, 0x0303, 1234); }
static void make_header_short(buf_t *w) {
  u8(w, 22);
  u8(w, 3);
}
static void make_inner(buf_t *w) { u8(w, 22); }
static void make_app(buf_t *w) { bytes(w, "hello", 5); }
static void make_unknown(buf_t *w) { bytes(w, "\x09\x01\x02\x03", 4); }

static void build_messages(void) {
  add("ClientHello", 22, 0, make_ch);
  add("ServerHello TLS 1.2", 22, 0, make_sh12);
  add("ServerHello TLS 1.2 PSK", 22, 0, make_sh12_psk);
  add("ServerHello TLS 1.3", 22, 0, make_sh13);
  add("HelloRetryRequest", 22, 0, make_hrr);
  add("HelloVerifyRequest", 22, 0, make_hv);
  add("EncryptedExtensions", 22, 0, make_ee);
  add("Certificate TLS 1.2", 22, 0, make_cert12);
  add("Certificate TLS 1.3", 22, 0, make_cert13);
  add("Certificate bad", 22, 0, make_cert_bad);
  add("CertificateRequest TLS 1.2", 22, 0, make_cr12);
  add("CertificateRequest TLS 1.3", 22, 0, make_cr13);
  add("ServerKeyExchange ECDHE", 22, 1, make_ske);
  add("ServerKeyExchange explicit", 22, 1, make_ske_explicit);
  add("ServerKeyExchange curve", 22, 1, make_ske_curve);
  add("ServerKeyExchange PSK", 22, 1, make_ske_psk);
  add("ServerKeyExchange ECDHE PSK", 22, 1, make_ske_ecdhe_psk);
  add("ClientKeyExchange ECDHE", 22, 1, make_cke);
  add("ClientKeyExchange PSK", 22, 1, make_cke_psk);
  add("ClientKeyExchange ECDHE PSK", 22, 1, make_cke_ecdhe_psk);
  add("CertificateVerify", 22, 0, make_cv);
  add("Finished", 22, 0, make_fin);
  add("NewSessionTicket TLS 1.2", 22, 0, make_nst12);
  add("NewSessionTicket TLS 1.3", 22, 0, make_nst13);
  add("NewSessionTicket empty", 22, 0, make_nst_empty);
  add("KeyUpdate not requested", 22, 0, make_ku0);
  add("KeyUpdate requested", 22, 0, make_ku1);
  add("KeyUpdate bad", 22, 0, make_ku_bad);
  add("KeyUpdate long", 22, 0, make_ku_long);
  add("ServerHelloDone", 22, 0, make_shd);
  add("ServerHelloDone long", 22, 0, make_shd_long);
  add("EndOfEarlyData", 22, 0, make_eoed);
  add("EndOfEarlyData long", 22, 0, make_eoed_long);
  add("HelloRequest", 22, 0, make_hello_request);
  add("CertificateUrl", 22, 0, make_cert_url);
  add("NextProto", 22, 0, make_next_proto);
  add("MessageHash", 22, 0, make_message_hash);
  add("CompressedCertificate", 22, 0, make_comp);
  add("CompressedCertificate mismatch", 22, 0, make_comp_bad);
  add("ChangeCipherSpec", 20, 0, make_ccs);
  add("ChangeCipherSpec bad", 20, 0, make_ccs_bad);
  add("Alert fatal", 21, 0, make_alert_fatal);
  add("Alert warning", 21, 0, make_alert_warn);
  add("Alert long", 21, 0, make_alert_long);
  add("Alert unknown", 21, 0, make_alert_unknown);
  add("Record header", 0x100, 0, make_header);
  add("Record header short", 0x100, 0, make_header_short);
  add("Inner content type", 0x101, 0, make_inner);
  add("Application data", 23, 0, make_app);
  add("Unknown content type", 99, 0, make_unknown);
}

/* The client hello with every extension, and a full certificate, in both
 * directions. */
static void load_fixtures(void) {
  FILE *f = fopen("test-ca/rsa/server.cert", "r");
  check(f != NULL, "server certificate");
  server_cert = PEM_read_X509(f, NULL, NULL, NULL);
  fclose(f);
  check(server_cert != NULL, "parse server certificate");
  server_der_len = i2d_X509(server_cert, &server_der);
  check(server_der_len > 0, "encode server certificate");
  f = fopen("test-ca/rsa/ca.cert", "r");
  check(f != NULL, "CA certificate");
  ca_cert = PEM_read_X509(f, NULL, NULL, NULL);
  fclose(f);
  check(ca_cert != NULL, "parse CA certificate");
  ca_name_len = i2d_X509_NAME(X509_get_subject_name(ca_cert), &ca_name_der);
  check(ca_name_len > 0, "encode CA name");
}

static void print_message(SSL *ssl, const message_t *m, int write_p) {
  printf("== %s, %s\n", m->name, write_p ? "write" : "read");
  SSL_trace(write_p, 0x0303, m->content_type, m->b.b, m->b.n, ssl, out);
}

/* Print every message on `ssl`, in both directions. */
static void print_all(SSL *ssl, int connected) {
  for (int i = 0; i < message_count; i++) {
    if (messages[i].needs_cipher && !connected) {
      continue;
    }
    print_message(ssl, &messages[i], 1);
    print_message(ssl, &messages[i], 0);
  }
}

/* Print every prefix of every message. An inner content type with no bytes is
 * left out: C reads the first byte anyway, from past the length that it is
 * given. */
static void print_cut(SSL *ssl) {
  for (int i = 0; i < message_count; i++) {
    message_t *m = &messages[i];
    for (size_t n = 0; n < m->b.n; n++) {
      if (m->content_type == 0x101 && n == 0) {
        continue;
      }
      printf("== %s cut at %zu\n", m->name, n);
      SSL_trace(0, 0x0303, m->content_type, m->b.b, n, ssl, out);
    }
  }
}

/* Connected objects: the handshake is done, so the cipher is known. */
struct pair {
  SSL_CTX *client_ctx;
  SSL_CTX *server_ctx;
  SSL *client;
  SSL *server;
};

static unsigned psk_client(SSL *ssl, const char *hint, char *id,
                           unsigned max_id, unsigned char *psk,
                           unsigned max_psk) {
  (void)ssl;
  (void)hint;
  if (max_id < 5 || max_psk < 4) {
    return 0;
  }
  memcpy(id, "user", 5);
  memcpy(psk, "\x01\x02\x03\x04", 4);
  return 4;
}

static unsigned psk_server(SSL *ssl, const char *identity, unsigned char *psk,
                           unsigned max_psk) {
  (void)ssl;
  (void)identity;
  if (max_psk < 4) {
    return 0;
  }
  memcpy(psk, "\x01\x02\x03\x04", 4);
  return 4;
}

static void versions(SSL_CTX *ctx, int version) {
  check(SSL_CTX_set_min_proto_version(ctx, version) == 1, "min version");
  check(SSL_CTX_set_max_proto_version(ctx, version) == 1, "max version");
}

/* `kind` is "ecdhe", "psk", "ecdhe-psk" or "tls13". */
static struct pair pair_new(const char *kind) {
  struct pair p;
  memset(&p, 0, sizeof(p));
  printf("pair %s\n", kind);
  int tls13 = strcmp(kind, "tls13") == 0;
  p.client_ctx = SSL_CTX_new(TLS_client_method());
  p.server_ctx = SSL_CTX_new(TLS_server_method());
  check(p.client_ctx != NULL && p.server_ctx != NULL, "SSL_CTX_new");
  if (tls13) {
    versions(p.client_ctx, TLS1_3_VERSION);
    versions(p.server_ctx, TLS1_3_VERSION);
  } else {
    /* As tests/psk12.c does: TLS 1.3 is switched off, and the list picks the
     * suites. */
    SSL_CTX_set_options(p.client_ctx, SSL_OP_NO_TLSv1_3);
    SSL_CTX_set_options(p.server_ctx, SSL_OP_NO_TLSv1_3);
  }
  if (tls13) {
    check(SSL_CTX_set_ciphersuites(p.client_ctx, "TLS_AES_128_GCM_SHA256") == 1,
          "suites");
    check(SSL_CTX_set_ciphersuites(p.server_ctx, "TLS_AES_128_GCM_SHA256") == 1,
          "suites");
  } else {
    const char *list = strcmp(kind, "psk") == 0 ? "PSK-AES128-GCM-SHA256"
                       : strcmp(kind, "ecdhe-psk") == 0
                           ? "ECDHE-PSK-CHACHA20-POLY1305"
                           : "ECDHE-RSA-AES128-GCM-SHA256";
    check(SSL_CTX_set_cipher_list(p.client_ctx, list) == 1, "client ciphers");
    check(SSL_CTX_set_cipher_list(p.server_ctx, list) == 1, "server ciphers");
    if (strcmp(kind, "ecdhe") != 0) {
      SSL_CTX_set_psk_client_callback(p.client_ctx, psk_client);
      SSL_CTX_set_psk_server_callback(p.server_ctx, psk_server);
      check(SSL_CTX_use_psk_identity_hint(p.server_ctx, "hint") == 1, "hint");
    }
  }
  if (tls13 || strcmp(kind, "ecdhe") == 0 || strcmp(kind, "ecdhe-psk") == 0) {
    check(SSL_CTX_use_certificate_chain_file(p.server_ctx,
                                             "test-ca/rsa/server.cert") == 1,
          "certificate");
    check(SSL_CTX_use_PrivateKey_file(p.server_ctx, "test-ca/rsa/server.key",
                                      SSL_FILETYPE_PEM) == 1,
          "key");
  }
  BIO *client_end = NULL;
  BIO *server_end = NULL;
  check(BIO_new_bio_pair(&client_end, 0, &server_end, 0) == 1, "bio pair");
  p.client = SSL_new(p.client_ctx);
  p.server = SSL_new(p.server_ctx);
  check(p.client != NULL && p.server != NULL, "SSL_new");
  SSL_set_bio(p.client, client_end, client_end);
  SSL_set_bio(p.server, server_end, server_end);
  return p;
}

static void handshake(struct pair *p) {
  SSL_set_connect_state(p->client);
  SSL_set_accept_state(p->server);
  for (int i = 0; i < 40; i++) {
    int c = SSL_do_handshake(p->client);
    int s = SSL_do_handshake(p->server);
    if (c == 1 && s == 1) {
      return;
    }
    if (c != 1 && SSL_get_error(p->client, c) != SSL_ERROR_WANT_READ &&
        SSL_get_error(p->client, c) != SSL_ERROR_WANT_WRITE) {
      printf("client handshake failed\n");
      ERR_print_errors_fp(stdout);
      exit(1);
    }
    if (s != 1 && SSL_get_error(p->server, s) != SSL_ERROR_WANT_READ &&
        SSL_get_error(p->server, s) != SSL_ERROR_WANT_WRITE) {
      printf("server handshake failed\n");
      ERR_print_errors_fp(stdout);
      exit(1);
    }
  }
  printf("handshake did not finish\n");
  exit(1);
}

static void print_cipher(SSL *ssl) {
  const SSL_CIPHER *c = SSL_get_current_cipher(ssl);
  printf("cipher %s\n", c != NULL ? SSL_CIPHER_get_name(c) : "none");
}

static void direct(void) {
  build_messages();
  printf("%s\n", OpenSSL_version(OPENSSL_VERSION));
  printf("version number %lx\n", OpenSSL_version_num());
  /* Connected objects, in each kind of handshake. */
  /* ECDHE-PSK is left out: BlazeSSL refuses to set up that list, which is
   * reported. */
  const char *kinds[] = {"ecdhe", "psk", "ecdhe-psk", "tls13"};
  for (int k = 0; k < 4; k++) {
    struct pair p = pair_new(kinds[k]);
    handshake(&p);
    printf("kind %s\n", kinds[k]);
    print_cipher(p.client);
    printf("client\n");
    print_all(p.client, 1);
    printf("server\n");
    print_all(p.server, 1);
  }
  /* A fresh object: the cipher is not chosen yet, so the messages that need it
   * are left out. */
  struct pair fresh = pair_new("ecdhe");
  printf("fresh client\n");
  print_all(fresh.client, 0);
  printf("fresh server\n");
  print_all(fresh.server, 0);
}

static void cut(void) {
  build_messages();
  struct pair p = pair_new("ecdhe");
  handshake(&p);
  printf("client tls 1.2\n");
  print_cut(p.client);
  struct pair q = pair_new("tls13");
  handshake(&q);
  printf("server tls 1.3\n");
  print_cut(q.server);
}

/* Keep the lines that the two libraries share. The records, the message types,
 * the change_cipher_spec and the alerts are the same when the peers do the same
 * steps. The contents differ, since the two implementations send different
 * messages, so only the lines at the top of the trace are kept, and the lengths
 * are masked. */
static void shape(const char *text, size_t n, FILE *f) {
  size_t i = 0;
  while (i < n) {
    const char *line = text + i;
    const char *end = memchr(line, '\n', n - i);
    size_t len = end != NULL ? (size_t)(end - line) : n - i;
    size_t indent = 0;
    while (indent < len && line[indent] == ' ') {
      indent++;
    }
    if (indent <= 4) {
      const char *length = NULL;
      for (size_t j = 0; j + 6 <= len; j++) {
        if (memcmp(line + j, "Length", 6) == 0) {
          length = line + j;
          break;
        }
      }
      if (length != NULL) {
        fprintf(f, "%.*sLength <masked>\n", (int)(length - line), line);
      } else {
        fprintf(f, "%.*s\n", (int)len, line);
      }
    }
    i += len + (end != NULL ? 1 : 0);
  }
}

static void live_one(const char *kind) {
  struct pair p = pair_new(kind);
  BIO *log = BIO_new(BIO_s_mem());
  check(log != NULL, "log");
  SSL_set_msg_callback(p.client, SSL_trace);
  SSL_set_msg_callback_arg(p.client, log);
  SSL_set_msg_callback(p.server, SSL_trace);
  SSL_set_msg_callback_arg(p.server, log);
  handshake(&p);
  char *text = NULL;
  long n = BIO_get_mem_data(log, &text);
  printf("live %s\n", kind);
  shape(text, (size_t)n, stdout);
  BIO_free(log);
  SSL_free(p.client);
  SSL_free(p.server);
  SSL_CTX_free(p.client_ctx);
  SSL_CTX_free(p.server_ctx);
}

int main(int argc, char **argv) {
  const char *mode = argc > 1 ? argv[1] : "direct";
  out = BIO_new_fp(stdout, BIO_NOCLOSE);
  check(out != NULL, "stdout BIO");
  load_fixtures();
  if (strcmp(mode, "direct") == 0) {
    direct();
  } else if (strcmp(mode, "cut") == 0) {
    cut();
  } else if (strcmp(mode, "live") == 0) {
    live_one("ecdhe");
    live_one("tls13");
  }
  BIO_free(out);
  return 0;
}
