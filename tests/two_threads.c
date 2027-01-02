/**
 * One SSL object that one thread reads from and another writes to. OpenSSL does
 * not promise that this works, but it does on a blocking socket, and programs
 * rely on it. The output must be the same with OpenSSL's libssl and with ours.
 */

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

struct pair {
  SSL_CTX *client_ctx, *server_ctx;
  SSL *client, *server;
  int client_fd, server_fd;
};

static void *accept_thread(void *arg) {
  check(SSL_accept(arg) == 1, "accept");
  return NULL;
}

static void make_pair(struct pair *p, int version) {
  int fds[2];
  check(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "socketpair");
  p->client_fd = fds[0];
  p->server_fd = fds[1];
  p->client_ctx = SSL_CTX_new(TLS_client_method());
  p->server_ctx = SSL_CTX_new(TLS_server_method());
  check(SSL_CTX_use_certificate_chain_file(
            p->server_ctx, "test-ca/ecdsa-p256/server.cert") == 1 &&
            SSL_CTX_use_PrivateKey_file(p->server_ctx,
                                        "test-ca/ecdsa-p256/server.key",
                                        SSL_FILETYPE_PEM) == 1,
        "certificate");
  SSL_CTX_set_max_proto_version(p->client_ctx, version);
  p->client = SSL_new(p->client_ctx);
  p->server = SSL_new(p->server_ctx);
  SSL_set_fd(p->client, p->client_fd);
  SSL_set_fd(p->server, p->server_fd);
  pthread_t thread;
  check(pthread_create(&thread, NULL, accept_thread, p->server) == 0, "thread");
  check(SSL_connect(p->client) == 1, "connect");
  pthread_join(thread, NULL);
}

static void free_pair(struct pair *p) {
  SSL_free(p->client);
  SSL_free(p->server);
  SSL_CTX_free(p->client_ctx);
  SSL_CTX_free(p->server_ctx);
  close(p->client_fd);
  close(p->server_fd);
}

/* The byte at a place of a stream. */
static unsigned char pattern(size_t at, int seed) {
  return (unsigned char)((at * 31 + (at >> 9) + (size_t)seed) & 0xff);
}

struct job {
  SSL *ssl;
  size_t total;
  int seed;
  size_t done;
  int wrong;
};

static void *read_all(void *arg) {
  struct job *job = arg;
  static _Thread_local unsigned char buf[20000];
  while (job->done < job->total) {
    size_t left = job->total - job->done;
    int want = (int)(left < sizeof(buf) ? left : sizeof(buf));
    int got = SSL_read(job->ssl, buf, want);
    if (got <= 0) {
      job->wrong = -1;
      break;
    }
    for (int i = 0; i < got; i++) {
      job->wrong |= buf[i] != pattern(job->done + (size_t)i, job->seed);
    }
    job->done += (size_t)got;
  }
  return NULL;
}

static void *write_all(void *arg) {
  struct job *job = arg;
  static _Thread_local unsigned char buf[40000];
  while (job->done < job->total) {
    size_t left = job->total - job->done;
    int len = (int)(left < sizeof(buf) ? left : sizeof(buf));
    for (int i = 0; i < len; i++) {
      buf[i] = pattern(job->done + (size_t)i, job->seed);
    }
    if (SSL_write(job->ssl, buf, len) != len) {
      job->wrong = -1;
      break;
    }
    job->done += (size_t)len;
  }
  return NULL;
}

/* The client waits for data in one thread. Only then another thread sends what
 * the server answers. `own` is which of them made the handshake. */
static void blocked_reader(struct pair *p, int own) {
  struct job reader = {p->client, 1000, 1, 0, 0};
  struct job writer = {p->client, 1000, 2, 0, 0};
  struct job server_in = {p->server, 1000, 2, 0, 0};
  struct job server_out = {p->server, 1000, 1, 0, 0};
  pthread_t thread;
  check(pthread_create(&thread, NULL, own ? read_all : write_all,
                       own ? (void *)&reader : (void *)&writer) == 0,
        "thread");
  if (own) {
    usleep(100000);
    write_all(&writer);
    read_all(&server_in);
    write_all(&server_out);
  } else {
    /* This thread is the reader, so another one plays the server. */
    pthread_t server;
    pthread_join(thread, NULL);
    read_all(&server_in);
    check(pthread_create(&server, NULL, write_all, &server_out) == 0, "thread");
    read_all(&reader);
    pthread_join(server, NULL);
  }
  if (own) {
    pthread_join(thread, NULL);
  }
  printf("blocked reader, %d: client read %zu wrong %d, server read %zu wrong "
         "%d\n",
         own, reader.done, reader.wrong, server_in.done, server_in.wrong);
}

/* Both sides send and receive a lot at the same time, in four threads. Nobody
 * could finish if a full socket stopped the reader. */
static void both_directions(struct pair *p, size_t total) {
  struct job jobs[4] = {
      {p->client, total, 3, 0, 0},
      {p->client, total, 4, 0, 0},
      {p->server, total, 4, 0, 0},
      {p->server, total, 3, 0, 0},
  };
  pthread_t threads[4];
  for (int i = 0; i < 4; i++) {
    check(pthread_create(&threads[i], NULL, i % 2 ? read_all : write_all,
                         &jobs[i]) == 0,
          "thread");
  }
  for (int i = 0; i < 4; i++) {
    pthread_join(threads[i], NULL);
    printf("both directions, %d: %zu bytes, wrong %d\n", i, jobs[i].done,
           jobs[i].wrong);
  }
}

static void on_alarm(int sig) { (void)sig; }

static void show(const char *what, SSL *ssl, int ret) {
  int saved = errno;
  printf("%s: %d, error %d, again %d, queued %d\n", what, ret,
         SSL_get_error(ssl, ret), saved == EAGAIN || saved == EINTR,
         ERR_peek_error() != 0);
  ERR_clear_error();
}

/* What a read returns when the wait ends without data. */
static void ends_of_a_wait(struct pair *p) {
  char byte;
  struct timeval limit = {0, 50000}, none = {0, 0};
  setsockopt(p->client_fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
  errno = 0;
  show("read with a time limit", p->client, SSL_read(p->client, &byte, 1));
  setsockopt(p->client_fd, SOL_SOCKET, SO_RCVTIMEO, &none, sizeof(none));

  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_handler = on_alarm;
  sigaction(SIGALRM, &action, NULL);
  struct itimerval timer = {{0, 0}, {0, 50000}};
  setitimer(ITIMER_REAL, &timer, NULL);
  errno = 0;
  show("read with a signal", p->client, SSL_read(p->client, &byte, 1));

  /* Too much for the socket, and nobody reads. */
  static char big[4000000];
  setsockopt(p->client_fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
  errno = 0;
  show("write with a time limit", p->client,
       SSL_write(p->client, big, sizeof(big)));
  setsockopt(p->client_fd, SOL_SOCKET, SO_SNDTIMEO, &none, sizeof(none));
  struct job reader = {p->server, sizeof(big), 0, 0, 0};
  pthread_t thread;
  check(pthread_create(&thread, NULL, read_all, &reader) == 0, "thread");
  int again = SSL_write(p->client, big, sizeof(big));
  pthread_join(thread, NULL);
  printf("the same write again: %d, server read %zu\n", again, reader.done);

  check(SSL_write(p->server, "x", 1) == 1, "write");
  show("read", p->client, SSL_read(p->client, &byte, 1));
  shutdown(p->server_fd, SHUT_WR);
  errno = 0;
  show("read at the end", p->client, SSL_read(p->client, &byte, 1));
}

static void *write_small(void *arg) {
  check(SSL_write(arg, "x", 1) == 1, "small write");
  return NULL;
}

/* A thread waits to write, and the other thread reads key updates, which need
 * an answer. OpenSSL is not safe here, so only BlazeSSL runs this. */
static void key_updates(void) {
  struct pair p;
  make_pair(&p, TLS1_3_VERSION);
  struct job writer = {p.client, 4000000, 5, 0, 0};
  struct job server_in = {p.server, 4000000, 5, 0, 0};
  pthread_t thread;
  check(pthread_create(&thread, NULL, write_all, &writer) == 0, "thread");
  usleep(200000); /* the socket is full now */
  char byte;
  for (int i = 0; i < 3; i++) {
    check(SSL_key_update(p.server, SSL_KEY_UPDATE_REQUESTED) == 1, "update");
    write_small(p.server);
    check(SSL_read(p.client, &byte, 1) == 1, "read");
    /* As in OpenSSL, it cannot make one of its own during a write. */
    check(SSL_key_update(p.client, SSL_KEY_UPDATE_NOT_REQUESTED) == 0,
          "own update");
    ERR_clear_error();
  }
  printf("writer waits %d\n", writer.done < writer.total);
  read_all(&server_in);
  pthread_join(thread, NULL);
  printf("server read %zu wrong %d, writer %zu wrong %d\n", server_in.done,
         server_in.wrong, writer.done, writer.wrong);
  write_small(p.client);
  printf("after: %d\n", SSL_read(p.server, &byte, 1));
  free_pair(&p);
}

/* An application's own BIO on a socket. A read waits for the peer, as a
 * blocking read does, and a write sends all of the data. */
/* Counts the reads that started, so that the writer knows the reader is in its
 * BIO. */
static atomic_int own_reads;
/* When set, the next read of the own BIO returns a retry, without data. */
static atomic_int retry_next;

/* An application's own BIO on a socket. A read waits for the peer, as a
 * blocking read does, and a write sends all of the data. */
static int own_read(BIO *bio, char *out, int len) {
  int fd = (int)(intptr_t)BIO_get_data(bio);
  ssize_t got;
  atomic_fetch_add(&own_reads, 1);
  BIO_clear_retry_flags(bio);
  if (atomic_exchange(&retry_next, 0) == 1) {
    BIO_set_retry_read(bio);
    return -1;
  }
  do {
    got = read(fd, out, (size_t)len);
  } while (got < 0 && errno == EINTR);
  return (int)got;
}

static int own_write(BIO *bio, const char *in, int len) {
  int fd = (int)(intptr_t)BIO_get_data(bio);
  int done = 0;
  BIO_clear_retry_flags(bio);
  while (done < len) {
    ssize_t sent = write(fd, in + done, (size_t)(len - done));
    if (sent < 0 && errno == EINTR) {
      continue;
    }
    if (sent <= 0) {
      return -1;
    }
    done += (int)sent;
  }
  return done;
}

static long own_ctrl(BIO *bio, int cmd, long num, void *ptr) {
  (void)bio;
  (void)num;
  (void)ptr;
  return cmd == BIO_CTRL_FLUSH ? 1 : 0;
}

static BIO_METHOD *own_method(void) {
  static BIO_METHOD *method;
  if (method == NULL) {
    method = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK, "own");
    check(method != NULL, "method");
    check(BIO_meth_set_read(method, own_read) == 1, "read");
    check(BIO_meth_set_write(method, own_write) == 1, "write");
    check(BIO_meth_set_ctrl(method, own_ctrl) == 1, "ctrl");
  }
  return method;
}

static BIO *own_bio(int fd) {
  BIO *bio = BIO_new(own_method());
  check(bio != NULL, "bio");
  BIO_set_data(bio, (void *)(intptr_t)fd);
  BIO_set_init(bio, 1);
  return bio;
}

/* A hang ends the program with a message, so that a test fails instead of
 * waiting. */
static void on_hang(int sig) {
  static const char text[] =
      "hang: a read and a write in two threads did not finish\n";
  ssize_t wrote;
  (void)sig;
  wrote = write(1, text, sizeof(text) - 1);
  (void)wrote;
  _exit(1);
}

struct round_state {
  SSL *client, *server;
  int read_ok, server_ok, retries;
};

static void *reader_thread(void *arg) {
  struct round_state *s = arg;
  char buf[8] = {0};
  int got = SSL_read(s->client, buf, 4);
  s->read_ok = got == 4 && memcmp(buf, "pong", 4) == 0;
  return NULL;
}

/* The reader gets a retry from its BIO, and reads again, as an application
 * does. */
static void *retrying_reader(void *arg) {
  struct round_state *s = arg;
  char buf[8] = {0};
  int got;
  while ((got = SSL_read(s->client, buf, 4)) <= 0 &&
         SSL_get_error(s->client, got) == SSL_ERROR_WANT_READ) {
    s->retries++;
  }
  s->read_ok = got == 4 && memcmp(buf, "pong", 4) == 0;
  return NULL;
}

static void *server_thread(void *arg) {
  struct round_state *s = arg;
  char buf[8] = {0};
  int got = SSL_read(s->server, buf, 4);
  s->server_ok = got == 4 && memcmp(buf, "ping", 4) == 0 &&
                 SSL_write(s->server, "pong", 4) == 4;
  return NULL;
}

/* The reader waits in its own BIO, and the server answers only after the client
 * writes in the other thread. If that write waited for the read, nothing would
 * finish. */
static void ping_round(struct pair *p, const char *name,
                       void *(*reader)(void *)) {
  struct round_state s = {p->client, p->server, 0, 0, 0};
  pthread_t reader_id, server_id;
  atomic_store(&own_reads, 0);
  check(pthread_create(&reader_id, NULL, reader, &s) == 0, "thread");
  check(pthread_create(&server_id, NULL, server_thread, &s) == 0, "thread");
  while (atomic_load(&own_reads) == 0) {
    usleep(1000); /* the reader has called its BIO */
  }
  /* A write that starts as the reader enters SSL_read can be lost in OpenSSL,
   * so the reader is given time to block in its BIO first. */
  usleep(100000);
  int wrote = SSL_write(p->client, "ping", 4);
  pthread_join(reader_id, NULL);
  pthread_join(server_id, NULL);
  printf("%s: wrote %d, server got ping %d, reader got pong %d, retries %d\n",
         name, wrote, s.server_ok, s.read_ok, s.retries);
}

struct close_state {
  SSL *client;
  int got, error;
};

static void *closed_reader(void *arg) {
  struct close_state *s = arg;
  char buf[8];
  s->got = SSL_read(s->client, buf, 4);
  s->error = SSL_get_error(s->client, s->got);
  return NULL;
}

/* The peer closes its socket while the reader waits in its BIO. */
static void peer_closes(struct pair *p) {
  struct close_state s = {p->client, 0, 0};
  pthread_t reader;
  check(pthread_create(&reader, NULL, closed_reader, &s) == 0, "thread");
  usleep(200000); /* the reader waits in its BIO now */
  shutdown(p->server_fd, SHUT_WR);
  pthread_join(reader, NULL);
  printf("peer closed: read %d, error %d\n", s.got, s.error);
  ERR_clear_error();
}

/* The client reads in one thread, and writes in another, through its own BIO.
 */
static void own_bio_mode(void) {
  signal(SIGALRM, on_hang);
  alarm(30);
  struct pair p;
  make_pair(&p, TLS1_3_VERSION);
  SSL_set_bio(p.client, own_bio(p.client_fd), own_bio(p.client_fd));
  for (int round = 0; round < 3; round++) {
    char name[16];
    snprintf(name, sizeof(name), "round %d", round);
    ping_round(&p, name, reader_thread);
  }
  atomic_store(&retry_next, 1);
  ping_round(&p, "retry", retrying_reader);
  peer_closes(&p);
  alarm(0);
  free_pair(&p);
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  if (argc == 2 && strcmp(argv[1], "key-updates") == 0) {
    key_updates();
    return 0;
  }
  if (argc == 2 && strcmp(argv[1], "own-bio") == 0) {
    own_bio_mode();
    return 0;
  }
  static const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};
  for (int v = 0; v < 2; v++) {
    printf("version %x\n", versions[v]);
    struct pair p;
    make_pair(&p, versions[v]);
    blocked_reader(&p, 1);
    blocked_reader(&p, 0);
    both_directions(&p, 8000000);
    free_pair(&p);
    make_pair(&p, versions[v]);
    ends_of_a_wait(&p);
    free_pair(&p);
  }
  return 0;
}
