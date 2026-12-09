/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (C) 2026 KernelPatch Contributors.
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "http_range.h"
#include "common.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <wincrypt.h>
typedef SOCKET net_sock_t;
#define NET_INVALID_SOCK INVALID_SOCKET
#define net_close(s) closesocket(s)
#define strcasecmp _stricmp
#define strncasecmp _strnicmp
#else
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netdb.h>
#include <signal.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
typedef int net_sock_t;
#define NET_INVALID_SOCK (-1)
#define net_close(s) close(s)
#endif

#include "lib/bearssl/bearssl.h"

#define HTTP_DEFAULT_RETRIES 5
#define HTTP_DEFAULT_TIMEOUT 10
#define HTTP_MAX_REDIRECTS 8
#define HTTP_IO_BUF_SIZE 16384
#define HTTP_MAX_HDR_BYTES 65536

typedef struct {
    bool is_https;
    char host[256];
    char port[16];
    char path[4096];
} http_url_t;

typedef struct {
    br_x509_trust_anchor *items;
    size_t count;
    size_t cap;
} ta_vec_t;

typedef struct {
    unsigned char *data;
    size_t len;
    size_t cap;
    bool oom;
} byte_vec_t;

typedef struct {
    const br_x509_class *vtable;
    br_x509_decoder_context dc;
    br_x509_pkey pkey;
    bool have_ee;
    bool pkey_ok;
} insecure_x509_ctx_t;

typedef struct {
    net_sock_t sock;
    bool tls_active;
    br_ssl_client_context sc;
    br_x509_minimal_context xc;
    insecure_x509_ctx_t insecure_xc;
    br_sslio_context ioc;
    unsigned char iobuf[BR_SSL_BUFSIZE_BIDI];
    char rx_buf[HTTP_IO_BUF_SIZE];
    size_t rx_pos;
    size_t rx_len;
} net_conn_t;

struct http_range_client {
    http_url_t url;
    http_url_t proxy;
    bool has_proxy;
    http_range_opts_t opts;
    ta_vec_t tas;
    bool tas_loaded;
    net_conn_t conn;
    uint64_t total_size;
    uint64_t transferred_bytes;
    http_progress_cb_t progress_cb;
    void *progress_ctx;
};

/* --- Platform socket initialization and raw I/O --- */

static void net_global_init(void)
{
#ifdef _WIN32
    static bool initialized = false;
    if (!initialized) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            initialized = true;
        }
    }
#else
    static bool sigpipe_ignored = false;
    if (!sigpipe_ignored) {
        signal(SIGPIPE, SIG_IGN);
        sigpipe_ignored = true;
    }
#endif
}

static bool is_transient_sock_err(void)
{
#ifdef _WIN32
    int e = WSAGetLastError();
    return e == WSAEINTR || e == WSAETIMEDOUT || e == WSAECONNRESET;
#else
    return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNRESET;
#endif
}

static int sock_low_read(void *ctx, unsigned char *buf, size_t len)
{
    net_sock_t sock = *(net_sock_t *)ctx;
    for (;;) {
#ifdef _WIN32
        int r = recv(sock, (char *)buf, (int)(len > 0x7fffffffu ? 0x7fffffffu : len), 0);
#else
        ssize_t r = recv(sock, buf, len, 0);
#endif
        if (r > 0) return (int)r;
        if (r == 0) return -1;
        if (!is_transient_sock_err()) return -1;
#ifdef _WIN32
        if (WSAGetLastError() != WSAEINTR) return -1;
#else
        if (errno != EINTR) return -1;
#endif
    }
}

static int sock_low_write(void *ctx, const unsigned char *buf, size_t len)
{
    net_sock_t sock = *(net_sock_t *)ctx;
    for (;;) {
#ifdef _WIN32
        int r = send(sock, (const char *)buf, (int)(len > 0x7fffffffu ? 0x7fffffffu : len), 0);
#else
        ssize_t r = send(sock, buf, len, 0);
#endif
        if (r >= 0) return (int)r;
#ifdef _WIN32
        if (WSAGetLastError() != WSAEINTR) return -1;
#else
        if (errno != EINTR) return -1;
#endif
    }
}

static int set_sock_timeout(net_sock_t sock, int timeout_sec)
{
    if (timeout_sec <= 0) timeout_sec = HTTP_DEFAULT_TIMEOUT;
#ifdef _WIN32
    DWORD tv = (DWORD)timeout_sec * 1000u;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv = { .tv_sec = timeout_sec, .tv_usec = 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#ifdef SO_NOSIGPIPE
    int yes = 1;
    setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));
#endif
#endif
    return 0;
}

static uint64_t http_monotonic_ms(void)
{
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000L);
#endif
}

static int connect_with_timeout(net_sock_t sock, const struct sockaddr *addr, socklen_t addrlen, int timeout_ms)
{
    if (timeout_ms <= 0) timeout_ms = HTTP_DEFAULT_TIMEOUT * 1000;
#ifdef _WIN32
    u_long nb = 1;
    if (ioctlsocket(sock, FIONBIO, &nb) != 0) return -1;
    int rc = connect(sock, addr, (int)addrlen);
    if (rc == SOCKET_ERROR) {
        if (WSAGetLastError() != WSAEWOULDBLOCK) return -1;
        fd_set wfds, efds;
        FD_ZERO(&wfds);
        FD_ZERO(&efds);
        FD_SET(sock, &wfds);
        FD_SET(sock, &efds);
        struct timeval tv = {
            .tv_sec = timeout_ms / 1000,
            .tv_usec = (timeout_ms % 1000) * 1000,
        };
        int sel = select(0, NULL, &wfds, &efds, &tv);
        if (sel <= 0 || !FD_ISSET(sock, &wfds)) return -1;
        int so_err = 0;
        int slen = sizeof(so_err);
        if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)&so_err, &slen) != 0 || so_err != 0) {
            return -1;
        }
    }
    nb = 0;
    ioctlsocket(sock, FIONBIO, &nb);
    return 0;
#else
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) != 0) return -1;

    int rc = connect(sock, addr, addrlen);
    if (rc < 0) {
        if (errno != EINPROGRESS) {
            fcntl(sock, F_SETFL, flags);
            return -1;
        }
        uint64_t deadline = http_monotonic_ms() + (uint64_t)timeout_ms;
        for (;;) {
            uint64_t now = http_monotonic_ms();
            if (now >= deadline) {
                fcntl(sock, F_SETFL, flags);
                return -1;
            }
            uint64_t rem = deadline - now;
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(sock, &wfds);
            struct timeval tv = {
                .tv_sec = (time_t)(rem / 1000),
                .tv_usec = (suseconds_t)((rem % 1000) * 1000),
            };
            int sel = select(sock + 1, NULL, &wfds, NULL, &tv);
            if (sel < 0 && errno == EINTR) continue;
            if (sel <= 0) {
                fcntl(sock, F_SETFL, flags);
                return -1;
            }
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
                fcntl(sock, F_SETFL, flags);
                return -1;
            }
            break;
        }
    }
    if (fcntl(sock, F_SETFL, flags) != 0) return -1;
    return 0;
#endif
}

static net_sock_t tcp_connect(const char *host, const char *port, int timeout_sec)
{
    if (timeout_sec <= 0) timeout_sec = HTTP_DEFAULT_TIMEOUT;
    struct addrinfo hints;
    struct addrinfo *res = NULL, *it = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    int gai = getaddrinfo(host, port, &hints, &res);
    if (gai != 0) {
        tools_loge("DNS lookup failed for %s:%s (%s)\n", host, port, gai_strerror(gai));
        return NET_INVALID_SOCK;
    }

    int n_addrs = 0;
    for (it = res; it != NULL; it = it->ai_next) n_addrs++;
    uint64_t deadline = http_monotonic_ms() + (uint64_t)timeout_sec * 1000ull;

    net_sock_t sock = NET_INVALID_SOCK;
    for (it = res; it != NULL; it = it->ai_next) {
        uint64_t now = http_monotonic_ms();
        if (now >= deadline) break;
        uint64_t rem = deadline - now;
        int slice_ms = (int)(rem / (uint64_t)(n_addrs > 0 ? n_addrs : 1));
        if (slice_ms < 2000) slice_ms = (int)rem;
        if (slice_ms > (int)rem) slice_ms = (int)rem;
        n_addrs--;

        sock = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (sock == NET_INVALID_SOCK) continue;
        set_sock_timeout(sock, timeout_sec);
        if (connect_with_timeout(sock, it->ai_addr, (socklen_t)it->ai_addrlen, slice_ms) == 0) break;
        net_close(sock);
        sock = NET_INVALID_SOCK;
    }
    freeaddrinfo(res);
    return sock;
}

/* --- Insecure X.509 stub for explicit --insecure / -I mode --- */

static void insec_start_chain(const br_x509_class **ctx, const char *server_name)
{
    insecure_x509_ctx_t *ic = (insecure_x509_ctx_t *)ctx;
    (void)server_name;
    ic->have_ee = false;
    ic->pkey_ok = false;
    memset(&ic->pkey, 0, sizeof(ic->pkey));
}

static void insec_start_cert(const br_x509_class **ctx, uint32_t length)
{
    insecure_x509_ctx_t *ic = (insecure_x509_ctx_t *)ctx;
    (void)length;
    if (!ic->have_ee) {
        br_x509_decoder_init(&ic->dc, NULL, NULL);
    }
}

static void insec_append(const br_x509_class **ctx, const unsigned char *buf, size_t len)
{
    insecure_x509_ctx_t *ic = (insecure_x509_ctx_t *)ctx;
    if (!ic->have_ee) {
        br_x509_decoder_push(&ic->dc, buf, len);
    }
}

static void insec_end_cert(const br_x509_class **ctx)
{
    insecure_x509_ctx_t *ic = (insecure_x509_ctx_t *)ctx;
    if (!ic->have_ee) {
        ic->have_ee = true;
        br_x509_pkey *pk = br_x509_decoder_get_pkey(&ic->dc);
        if (pk != NULL) {
            ic->pkey = *pk;
            ic->pkey_ok = true;
        }
    }
}

static unsigned insec_end_chain(const br_x509_class **ctx)
{
    insecure_x509_ctx_t *ic = (insecure_x509_ctx_t *)ctx;
    return ic->pkey_ok ? 0 : BR_ERR_X509_EMPTY_CHAIN;
}

static const br_x509_pkey *insec_get_pkey(const br_x509_class *const *ctx, unsigned *usages)
{
    const insecure_x509_ctx_t *ic = (const insecure_x509_ctx_t *)ctx;
    if (!ic->pkey_ok) return NULL;
    if (usages) *usages = BR_KEYTYPE_KEYX | BR_KEYTYPE_SIGN;
    return &ic->pkey;
}

static const br_x509_class insecure_x509_vtable = {
    sizeof(insecure_x509_ctx_t),
    insec_start_chain,
    insec_start_cert,
    insec_append,
    insec_end_cert,
    insec_end_chain,
    insec_get_pkey,
};

/* --- CA trust anchor loader --- */

static void byte_vec_append(void *ctx, const void *buf, size_t len)
{
    byte_vec_t *v = (byte_vec_t *)ctx;
    if (v->oom || len == 0) return;
    if (v->len + len > v->cap) {
        size_t ncap = v->cap ? v->cap * 2 : 512;
        while (ncap < v->len + len) ncap *= 2;
        unsigned char *nbuf = (unsigned char *)realloc(v->data, ncap);
        if (!nbuf) {
            v->oom = true;
            return;
        }
        v->data = nbuf;
        v->cap = ncap;
    }
    memcpy(v->data + v->len, buf, len);
    v->len += len;
}

static void *blob_dup(const void *src, size_t len)
{
    if (!src || len == 0) return NULL;
    void *dst = malloc(len);
    if (dst) memcpy(dst, src, len);
    return dst;
}

static void free_ta_vec(ta_vec_t *vec)
{
    for (size_t i = 0; i < vec->count; i++) {
        br_x509_trust_anchor *ta = &vec->items[i];
        free(ta->dn.data);
        if (ta->pkey.key_type == BR_KEYTYPE_RSA) {
            free(ta->pkey.key.rsa.n);
            free(ta->pkey.key.rsa.e);
        } else if (ta->pkey.key_type == BR_KEYTYPE_EC) {
            free(ta->pkey.key.ec.q);
        }
    }
    free(vec->items);
    vec->items = NULL;
    vec->count = 0;
    vec->cap = 0;
}

static int ta_vec_push_der(ta_vec_t *vec, const unsigned char *der, size_t der_len)
{
    br_x509_decoder_context dc;
    byte_vec_t dn = { 0 };
    br_x509_decoder_init(&dc, byte_vec_append, &dn);
    br_x509_decoder_push(&dc, der, der_len);
    br_x509_pkey *pk = br_x509_decoder_get_pkey(&dc);
    if (!pk || dn.oom || dn.len == 0) {
        free(dn.data);
        return -1;
    }

    br_x509_trust_anchor ta;
    memset(&ta, 0, sizeof(ta));
    ta.dn.data = dn.data;
    ta.dn.len = dn.len;
    if (br_x509_decoder_isCA(&dc)) ta.flags |= BR_X509_TA_CA;

    if (pk->key_type == BR_KEYTYPE_RSA) {
        ta.pkey.key_type = BR_KEYTYPE_RSA;
        ta.pkey.key.rsa.n = (unsigned char *)blob_dup(pk->key.rsa.n, pk->key.rsa.nlen);
        ta.pkey.key.rsa.nlen = pk->key.rsa.nlen;
        ta.pkey.key.rsa.e = (unsigned char *)blob_dup(pk->key.rsa.e, pk->key.rsa.elen);
        ta.pkey.key.rsa.elen = pk->key.rsa.elen;
        if (!ta.pkey.key.rsa.n || !ta.pkey.key.rsa.e) goto fail;
    } else if (pk->key_type == BR_KEYTYPE_EC) {
        ta.pkey.key_type = BR_KEYTYPE_EC;
        ta.pkey.key.ec.curve = pk->key.ec.curve;
        ta.pkey.key.ec.q = (unsigned char *)blob_dup(pk->key.ec.q, pk->key.ec.qlen);
        ta.pkey.key.ec.qlen = pk->key.ec.qlen;
        if (!ta.pkey.key.ec.q) goto fail;
    } else {
        goto fail;
    }

    if (vec->count == vec->cap) {
        size_t ncap = vec->cap ? vec->cap * 2 : 64;
        br_x509_trust_anchor *nitems = (br_x509_trust_anchor *)realloc(vec->items, ncap * sizeof(*nitems));
        if (!nitems) goto fail;
        vec->items = nitems;
        vec->cap = ncap;
    }
    vec->items[vec->count++] = ta;
    return 0;

fail:
    free(ta.dn.data);
    if (ta.pkey.key_type == BR_KEYTYPE_RSA) {
        free(ta.pkey.key.rsa.n);
        free(ta.pkey.key.rsa.e);
    } else if (ta.pkey.key_type == BR_KEYTYPE_EC) {
        free(ta.pkey.key.ec.q);
    }
    return -1;
}

static size_t load_ca_pem_mem(ta_vec_t *vec, const unsigned char *buf, size_t len)
{
    br_pem_decoder_context pc;
    byte_vec_t obj = { 0 };
    bool in_cert = false;
    size_t added = 0;

    br_pem_decoder_init(&pc);
    size_t off = 0;
    while (off < len) {
        size_t used = br_pem_decoder_push(&pc, buf + off, len - off);
        off += used;
        int ev = br_pem_decoder_event(&pc);
        if (ev == BR_PEM_BEGIN_OBJ) {
            const char *name = br_pem_decoder_name(&pc);
            obj.len = 0;
            obj.oom = false;
            in_cert = (strcmp(name, "CERTIFICATE") == 0 || strcmp(name, "X509 CERTIFICATE") == 0);
            br_pem_decoder_setdest(&pc, in_cert ? byte_vec_append : NULL, &obj);
        } else if (ev == BR_PEM_END_OBJ) {
            if (in_cert && !obj.oom && obj.len > 0) {
                if (ta_vec_push_der(vec, obj.data, obj.len) == 0) added++;
            }
            in_cert = false;
        } else if (ev == BR_PEM_ERROR) {
            in_cert = false;
        } else if (used == 0) {
            break;
        }
    }
    /* Flush trailing PEM state if file did not end with newline */
    unsigned char nl = '\n';
    br_pem_decoder_push(&pc, &nl, 1);
    if (br_pem_decoder_event(&pc) == BR_PEM_END_OBJ && in_cert && !obj.oom && obj.len > 0) {
        if (ta_vec_push_der(vec, obj.data, obj.len) == 0) added++;
    }
    free(obj.data);
    return added;
}

static size_t load_ca_file(ta_vec_t *vec, const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return 0;
    }
    long fsz = ftell(fp);
    if (fsz <= 0 || fsz > 32 * 1024 * 1024L || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return 0;
    }
    unsigned char *buf = (unsigned char *)malloc((size_t)fsz);
    if (!buf) {
        fclose(fp);
        return 0;
    }
    size_t nread = fread(buf, 1, (size_t)fsz, fp);
    fclose(fp);
    if (nread == 0) {
        free(buf);
        return 0;
    }

    size_t added = load_ca_pem_mem(vec, buf, nread);
    if (added == 0 && buf[0] == 0x30) {
        if (ta_vec_push_der(vec, buf, nread) == 0) added = 1;
    }
    free(buf);
    return added;
}

static size_t load_ca_path(ta_vec_t *vec, const char *path)
{
    if (!path || !path[0]) return 0;
#ifdef _WIN32
    return load_ca_file(vec, path);
#else
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    if (!S_ISDIR(st.st_mode)) return load_ca_file(vec, path);

    DIR *dir = opendir(path);
    if (!dir) return 0;
    size_t added = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        char full[1024];
        int n = snprintf(full, sizeof(full), "%s/%s", path, ent->d_name);
        if (n <= 0 || (size_t)n >= sizeof(full)) continue;
        struct stat est;
        if (stat(full, &est) == 0 && S_ISREG(est.st_mode)) {
            added += load_ca_file(vec, full);
        }
    }
    closedir(dir);
    return added;
#endif
}

#ifdef _WIN32
static size_t load_ca_win32_store(ta_vec_t *vec)
{
    typedef HCERTSTORE(WINAPI *pfn_CertOpenSystemStoreA)(HCRYPTPROV_LEGACY, LPCSTR);
    typedef PCCERT_CONTEXT(WINAPI *pfn_CertEnumCertificatesInStore)(HCERTSTORE, PCCERT_CONTEXT);
    typedef BOOL(WINAPI *pfn_CertCloseStore)(HCERTSTORE, DWORD);

    HMODULE hCrypt = LoadLibraryA("crypt32.dll");
    if (!hCrypt) return 0;
    pfn_CertOpenSystemStoreA pOpen =
        (pfn_CertOpenSystemStoreA)(void *)GetProcAddress(hCrypt, "CertOpenSystemStoreA");
    pfn_CertEnumCertificatesInStore pEnum =
        (pfn_CertEnumCertificatesInStore)(void *)GetProcAddress(hCrypt, "CertEnumCertificatesInStore");
    pfn_CertCloseStore pClose =
        (pfn_CertCloseStore)(void *)GetProcAddress(hCrypt, "CertCloseStore");

    size_t added = 0;
    if (pOpen && pEnum && pClose) {
        HCERTSTORE store = pOpen(0, "ROOT");
        if (store) {
            PCCERT_CONTEXT cert = NULL;
            while ((cert = pEnum(store, cert)) != NULL) {
                if (cert->dwCertEncodingType == X509_ASN_ENCODING &&
                    ta_vec_push_der(vec, cert->pbCertEncoded, cert->cbCertEncoded) == 0) {
                    added++;
                }
            }
            pClose(store, 0);
        }
    }
    FreeLibrary(hCrypt);
    return added;
}
#endif

static int ensure_trust_anchors(http_range_client_t *c)
{
    if (c->opts.insecure || c->tas_loaded) return 0;

    if (c->opts.ca_cert_path && c->opts.ca_cert_path[0]) {
        if (load_ca_path(&c->tas, c->opts.ca_cert_path) == 0) {
            tools_loge("failed to load CA certificates from %s\n", c->opts.ca_cert_path);
            return -1;
        }
        c->tas_loaded = true;
        return 0;
    }

    const char *env_file = getenv("SSL_CERT_FILE");
    const char *env_dir = getenv("SSL_CERT_DIR");
    if (env_file) load_ca_path(&c->tas, env_file);
    if (env_dir) load_ca_path(&c->tas, env_dir);

    if (c->tas.count == 0) {
        static const char *const default_ca_paths[] = {
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
            "/usr/ssl/certs/ca-bundle.crt",
            "/apex/com.android.conscrypt/cacerts",
            "/system/etc/security/cacerts",
            "/etc/ssl/certs",
        };
        for (size_t i = 0; i < sizeof(default_ca_paths) / sizeof(default_ca_paths[0]); i++) {
            load_ca_path(&c->tas, default_ca_paths[i]);
            if (c->tas.count > 0) break;
        }
    }
#ifdef _WIN32
    if (c->tas.count == 0) {
        load_ca_win32_store(&c->tas);
    }
#endif

    if (c->tas.count == 0) {
        tools_loge("no system CA certificates found (specify --ca-cert, SSL_CERT_FILE, or -I/--insecure)\n");
        return -1;
    }
    c->tas_loaded = true;
    return 0;
}

/* --- URL & proxy parsing --- */

static bool has_unsafe_url_chars(const char *s, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch <= 0x20 || ch == 0x7f) return true;
    }
    return false;
}

static int parse_url(const char *raw, http_url_t *out)
{
    memset(out, 0, sizeof(*out));
    const char *p = raw;
    if (strncasecmp(p, "https://", 8) == 0) {
        out->is_https = true;
        p += 8;
    } else if (strncasecmp(p, "http://", 7) == 0) {
        out->is_https = false;
        p += 7;
    } else {
        return -1;
    }

    const char *slash = strchr(p, '/');
    const char *qmark = strchr(p, '?');
    const char *hash = strchr(p, '#');
    const char *auth_end = p + strlen(p);
    if (slash && slash < auth_end) auth_end = slash;
    if (qmark && qmark < auth_end) auth_end = qmark;
    if (hash && hash < auth_end) auth_end = hash;

    if (auth_end == p) return -1;

    /* Strip optional userinfo@ if present */
    const char *at = (const char *)memchr(p, '@', (size_t)(auth_end - p));
    if (at) p = at + 1;

    const char *host_start = p;
    const char *host_end = auth_end;
    const char *port_start = NULL;

    if (*p == '[') {
        const char *rb = (const char *)memchr(p, ']', (size_t)(auth_end - p));
        if (!rb) return -1;
        host_start = p + 1;
        host_end = rb;
        if (rb + 1 < auth_end) {
            if (rb[1] != ':') return -1;
            port_start = rb + 2;
        }
    } else {
        const char *colon = (const char *)memchr(p, ':', (size_t)(auth_end - p));
        if (colon) {
            host_end = colon;
            port_start = colon + 1;
        }
    }

    size_t hlen = (size_t)(host_end - host_start);
    if (hlen == 0 || hlen >= sizeof(out->host) || has_unsafe_url_chars(host_start, hlen)) return -1;
    memcpy(out->host, host_start, hlen);
    out->host[hlen] = '\0';

    if (port_start && port_start < auth_end) {
        size_t plen = (size_t)(auth_end - port_start);
        if (plen == 0 || plen >= sizeof(out->port)) return -1;
        for (size_t i = 0; i < plen; i++) {
            if (!isdigit((unsigned char)port_start[i])) return -1;
        }
        memcpy(out->port, port_start, plen);
        out->port[plen] = '\0';
    } else {
        snprintf(out->port, sizeof(out->port), "%s", out->is_https ? "443" : "80");
    }

    if (*auth_end == '\0' || *auth_end == '#') {
        snprintf(out->path, sizeof(out->path), "/");
    } else {
        size_t max_path = hash ? (size_t)(hash - auth_end) : strlen(auth_end);
        if (has_unsafe_url_chars(auth_end, max_path)) return -1;
        if (*auth_end == '?') {
            if (max_path + 2 > sizeof(out->path)) return -1;
            out->path[0] = '/';
            memcpy(out->path + 1, auth_end, max_path);
            out->path[max_path + 1] = '\0';
        } else {
            if (max_path >= sizeof(out->path)) return -1;
            memcpy(out->path, auth_end, max_path);
            out->path[max_path] = '\0';
        }
    }
    return 0;
}

static bool host_matches_no_proxy(const char *host)
{
    const char *np = getenv("NO_PROXY");
    if (!np || !np[0]) np = getenv("no_proxy");
    if (!np || !np[0]) return false;

    size_t hlen = strlen(host);
    const char *p = np;
    while (*p) {
        while (*p == ',' || isspace((unsigned char)*p)) p++;
        if (!*p) break;
        const char *end = p;
        while (*end && *end != ',') end++;
        const char *tok_end = end;
        while (tok_end > p && isspace((unsigned char)tok_end[-1])) tok_end--;

        size_t tlen = (size_t)(tok_end - p);
        if (tlen == 1 && p[0] == '*') return true;
        if (tlen > 0) {
            if (p[0] == '.') {
                if (hlen >= tlen && strcasecmp(host + hlen - tlen, p) == 0) return true;
            } else if (hlen == tlen && strncasecmp(host, p, tlen) == 0) {
                return true;
            } else if (hlen > tlen && host[hlen - tlen - 1] == '.' &&
                       strncasecmp(host + hlen - tlen, p, tlen) == 0) {
                return true;
            }
        }
        p = end;
    }
    return false;
}

static void resolve_proxy(http_range_client_t *c)
{
    c->has_proxy = false;
    if (host_matches_no_proxy(c->url.host)) return;

    const char *raw = c->opts.proxy_url;
    if (!raw || !raw[0]) {
        raw = c->url.is_https ? getenv("HTTPS_PROXY") : getenv("HTTP_PROXY");
        if (!raw || !raw[0]) raw = c->url.is_https ? getenv("https_proxy") : getenv("http_proxy");
        if (!raw || !raw[0]) raw = getenv("ALL_PROXY");
        if (!raw || !raw[0]) raw = getenv("all_proxy");
    }
    if (!raw || !raw[0]) return;

    if (parse_url(raw, &c->proxy) == 0) {
        c->has_proxy = true;
    } else {
        /* Also accept host:port without scheme */
        char tmp[300];
        snprintf(tmp, sizeof(tmp), "http://%s", raw);
        if (parse_url(tmp, &c->proxy) == 0) {
            c->has_proxy = true;
        }
    }
}

/* --- Connection & buffered stream helpers --- */

static void conn_close(net_conn_t *conn)
{
    if (conn->sock != NET_INVALID_SOCK) {
        net_close(conn->sock);
        conn->sock = NET_INVALID_SOCK;
    }
    conn->tls_active = false;
    conn->rx_pos = 0;
    conn->rx_len = 0;
}

static int conn_send_all(net_conn_t *conn, const void *data, size_t len)
{
    if (conn->tls_active) {
        if (br_sslio_write_all(&conn->ioc, data, len) != 0) return -1;
        if (br_sslio_flush(&conn->ioc) != 0) return -1;
        return 0;
    }
    const unsigned char *p = (const unsigned char *)data;
    size_t off = 0;
    while (off < len) {
        int r = sock_low_write(&conn->sock, p + off, len - off);
        if (r <= 0) return -1;
        off += (size_t)r;
    }
    return 0;
}

static int conn_refill(net_conn_t *conn)
{
    conn->rx_pos = 0;
    conn->rx_len = 0;
    int r;
    if (conn->tls_active) {
        r = br_sslio_read(&conn->ioc, conn->rx_buf, sizeof(conn->rx_buf));
    } else {
        r = sock_low_read(&conn->sock, (unsigned char *)conn->rx_buf, sizeof(conn->rx_buf));
    }
    if (r <= 0) return -1;
    conn->rx_len = (size_t)r;
    return 0;
}

static int conn_read_byte(net_conn_t *conn)
{
    if (conn->rx_pos >= conn->rx_len && conn_refill(conn) != 0) return -1;
    return (unsigned char)conn->rx_buf[conn->rx_pos++];
}

static int conn_read_line(net_conn_t *conn, char *buf, size_t cap)
{
    size_t len = 0;
    for (;;) {
        int ch = conn_read_byte(conn);
        if (ch < 0) return -1;
        if (ch == '\n') {
            if (len > 0 && buf[len - 1] == '\r') len--;
            buf[len] = '\0';
            return (int)len;
        }
        if (len + 1 >= cap) return -1;
        buf[len++] = (char)ch;
    }
}

static int conn_read_exact_cb(net_conn_t *conn, void *dst, size_t size, size_t *out_read,
                              http_progress_cb_t cb, void *cb_ctx)
{
    unsigned char *out = (unsigned char *)dst;
    size_t got = 0;
    while (got < size) {
        if (conn->rx_pos < conn->rx_len) {
            size_t avail = conn->rx_len - conn->rx_pos;
            size_t take = avail < (size - got) ? avail : (size - got);
            memcpy(out + got, conn->rx_buf + conn->rx_pos, take);
            conn->rx_pos += take;
            got += take;
            if (cb) cb(take, cb_ctx);
        } else if (conn_refill(conn) != 0) {
            if (out_read) *out_read = got;
            return -1;
        }
    }
    if (out_read) *out_read = got;
    return 0;
}

static int conn_read_exact(net_conn_t *conn, void *dst, size_t size, size_t *out_read)
{
    return conn_read_exact_cb(conn, dst, size, out_read, NULL, NULL);
}

static int tunnel_proxy_connect(net_conn_t *conn, const http_url_t *target)
{
    char req[1024];
    int n;
    if (strchr(target->host, ':')) {
        n = snprintf(req, sizeof(req),
                     "CONNECT [%s]:%s HTTP/1.1\r\nHost: [%s]:%s\r\nProxy-Connection: keep-alive\r\n\r\n",
                     target->host, target->port, target->host, target->port);
    } else {
        n = snprintf(req, sizeof(req),
                     "CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\nProxy-Connection: keep-alive\r\n\r\n",
                     target->host, target->port, target->host, target->port);
    }
    if (n <= 0 || (size_t)n >= sizeof(req)) return -1;
    if (conn_send_all(conn, req, (size_t)n) != 0) return -1;

    char line[2048];
    if (conn_read_line(conn, line, sizeof(line)) < 0) return -1;
    int status = 0;
    if (sscanf(line, "HTTP/%*d.%*d %d", &status) != 1 || status != 200) {
        tools_loge("proxy CONNECT failed: %s\n", line);
        return -1;
    }
    while (conn_read_line(conn, line, sizeof(line)) > 0) {
    }
    return 0;
}

static bool is_ip_literal(const char *host)
{
    unsigned char buf[16];
    return inet_pton(AF_INET, host, buf) == 1 || inet_pton(AF_INET6, host, buf) == 1;
}

static int ensure_connected(http_range_client_t *c)
{
    if (c->conn.sock != NET_INVALID_SOCK) return 0;

    if (c->url.is_https && ensure_trust_anchors(c) != 0) return -1;

    const char *dial_host = c->has_proxy ? c->proxy.host : c->url.host;
    const char *dial_port = c->has_proxy ? c->proxy.port : c->url.port;
    c->conn.sock = tcp_connect(dial_host, dial_port, c->opts.timeout_sec);
    if (c->conn.sock == NET_INVALID_SOCK) {
        tools_loge("failed to connect to %s:%s\n", dial_host, dial_port);
        return -1;
    }

    if (c->has_proxy && c->url.is_https) {
        if (tunnel_proxy_connect(&c->conn, &c->url) != 0) {
            conn_close(&c->conn);
            return -1;
        }
    }

    if (c->url.is_https) {
        br_ssl_client_init_full(&c->conn.sc, &c->conn.xc, c->tas.items, c->tas.count);
        if (c->opts.insecure) {
            c->conn.insecure_xc.vtable = &insecure_x509_vtable;
            br_ssl_engine_set_x509(&c->conn.sc.eng, &c->conn.insecure_xc.vtable);
        }
        br_ssl_engine_set_buffer(&c->conn.sc.eng, c->conn.iobuf, sizeof(c->conn.iobuf), 1);
        const char *sni = is_ip_literal(c->url.host) ? NULL : c->url.host;
        if (!br_ssl_client_reset(&c->conn.sc, sni, 0)) {
            conn_close(&c->conn);
            return -1;
        }
        br_sslio_init(&c->conn.ioc, &c->conn.sc.eng, sock_low_read, &c->conn.sock, sock_low_write, &c->conn.sock);
        c->conn.tls_active = true;
    }
    return 0;
}

/* --- HTTP request / response handling --- */

typedef struct {
    int status;
    bool accept_ranges;
    bool has_content_length;
    uint64_t content_length;
    bool has_content_range;
    uint64_t range_start;
    uint64_t range_end;
    uint64_t total_length;
    bool chunked;
    bool close_after;
    char location[4096];
} http_resp_t;

static void format_host_header(const http_url_t *u, char *out, size_t cap)
{
    bool default_port = (!u->is_https && strcmp(u->port, "80") == 0) ||
                        (u->is_https && strcmp(u->port, "443") == 0);
    bool is_v6 = strchr(u->host, ':') != NULL;
    if (default_port) {
        snprintf(out, cap, is_v6 ? "[%s]" : "%s", u->host);
    } else {
        snprintf(out, cap, is_v6 ? "[%s]:%s" : "%s:%s", u->host, u->port);
    }
}

static int send_http_request(http_range_client_t *c, const char *method, const char *range_hdr)
{
    char host_hdr[320];
    format_host_header(&c->url, host_hdr, sizeof(host_hdr));

    char target[4600];
    if (c->has_proxy && !c->url.is_https) {
        snprintf(target, sizeof(target), "http://%s%s", host_hdr, c->url.path);
    } else {
        snprintf(target, sizeof(target), "%s", c->url.path);
    }

    char req[8192];
    int pos = snprintf(req, sizeof(req),
                       "%s %s HTTP/1.1\r\n"
                       "Host: %s\r\n"
                       "User-Agent: kptools\r\n"
                       "Accept: */*\r\n"
                       "Connection: keep-alive\r\n",
                       method, target, host_hdr);
    if (pos < 0 || (size_t)pos >= sizeof(req)) return -1;

    if (range_hdr && range_hdr[0]) {
        int n = snprintf(req + pos, sizeof(req) - (size_t)pos, "Range: %s\r\n", range_hdr);
        if (n < 0 || (size_t)(pos + n) >= sizeof(req)) return -1;
        pos += n;
    }

    for (int i = 0; i < c->opts.num_extra_headers; i++) {
        const char *h = c->opts.extra_headers[i];
        if (!h || !h[0]) continue;
        int n = snprintf(req + pos, sizeof(req) - (size_t)pos, "%s\r\n", h);
        if (n < 0 || (size_t)(pos + n) >= sizeof(req)) return -1;
        pos += n;
    }

    if ((size_t)pos + 3 > sizeof(req)) return -1;
    req[pos++] = '\r';
    req[pos++] = '\n';
    req[pos] = '\0';

    return conn_send_all(&c->conn, req, (size_t)pos);
}

static char *trim_ws(char *s)
{
    while (*s && isspace((unsigned char)*s)) s++;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) s[--len] = '\0';
    return s;
}

static int parse_http_headers(net_conn_t *conn, http_resp_t *resp)
{
    memset(resp, 0, sizeof(*resp));
    char line[4096];
    if (conn_read_line(conn, line, sizeof(line)) < 0) return -1;
    if (sscanf(line, "HTTP/%*d.%*d %d", &resp->status) != 1) return -1;

    size_t hdr_bytes = strlen(line);
    for (;;) {
        int len = conn_read_line(conn, line, sizeof(line));
        if (len < 0) return -1;
        if (len == 0) break;
        hdr_bytes += (size_t)len;
        if (hdr_bytes > HTTP_MAX_HDR_BYTES) return -1;

        char *colon = strchr(line, ':');
        if (!colon) continue;
        *colon = '\0';
        char *key = trim_ws(line);
        char *val = trim_ws(colon + 1);

        if (strcasecmp(key, "Content-Length") == 0) {
            if (isdigit((unsigned char)val[0])) {
                char *endp = NULL;
                errno = 0;
                uint64_t v = strtoull(val, &endp, 10);
                if (errno == 0 && endp && endp > val && *endp == '\0') {
                    resp->has_content_length = true;
                    resp->content_length = v;
                }
            }
        } else if (strcasecmp(key, "Accept-Ranges") == 0) {
            if (strcasecmp(val, "bytes") == 0) resp->accept_ranges = true;
        } else if (strcasecmp(key, "Content-Range") == 0) {
            uint64_t rs = 0, re = 0, tot = 0;
            if (sscanf(val, "bytes %" SCNu64 "-%" SCNu64 "/%" SCNu64, &rs, &re, &tot) == 3) {
                resp->has_content_range = true;
                resp->range_start = rs;
                resp->range_end = re;
                resp->total_length = tot;
            }
        } else if (strcasecmp(key, "Transfer-Encoding") == 0) {
            if (strstr(val, "chunked") || strstr(val, "CHUNKED")) resp->chunked = true;
        } else if (strcasecmp(key, "Connection") == 0) {
            if (strcasecmp(val, "close") == 0) resp->close_after = true;
        } else if (strcasecmp(key, "Location") == 0) {
            snprintf(resp->location, sizeof(resp->location), "%s", val);
        }
    }
    return 0;
}

static int drain_response_body(net_conn_t *conn, const http_resp_t *resp)
{
    char discard[4096];
    if (resp->chunked) {
        char line[128];
        for (;;) {
            if (conn_read_line(conn, line, sizeof(line)) < 0) return -1;
            unsigned long chunk_sz = strtoul(line, NULL, 16);
            if (chunk_sz == 0) {
                while (conn_read_line(conn, line, sizeof(line)) > 0) {
                }
                return 0;
            }
            size_t rem = chunk_sz;
            while (rem > 0) {
                size_t step = rem < sizeof(discard) ? rem : sizeof(discard);
                if (conn_read_exact(conn, discard, step, NULL) != 0) return -1;
                rem -= step;
            }
            if (conn_read_line(conn, line, sizeof(line)) != 0) return -1;
        }
    }
    if (resp->has_content_length) {
        uint64_t rem = resp->content_length;
        while (rem > 0) {
            size_t step = rem < sizeof(discard) ? (size_t)rem : sizeof(discard);
            if (conn_read_exact(conn, discard, step, NULL) != 0) return -1;
            rem -= step;
        }
    } else {
        conn_close(conn);
    }
    return 0;
}

static int read_response_body(http_range_client_t *c, const http_resp_t *resp,
                              unsigned char *dst, size_t expected, size_t *out_got)
{
    *out_got = 0;
    if (resp->chunked) {
        char line[128];
        while (*out_got < expected) {
            if (conn_read_line(&c->conn, line, sizeof(line)) < 0) return -1;
            unsigned long chunk_sz = strtoul(line, NULL, 16);
            if (chunk_sz == 0) {
                while (conn_read_line(&c->conn, line, sizeof(line)) > 0) {
                }
                return (*out_got == expected) ? 0 : -1;
            }
            if (chunk_sz > expected - *out_got) return -1;
            size_t got_chunk = 0;
            int rc = conn_read_exact_cb(&c->conn, dst + *out_got, chunk_sz, &got_chunk,
                                        c->progress_cb, c->progress_ctx);
            *out_got += got_chunk;
            c->transferred_bytes += got_chunk;
            if (rc != 0) return -1;
            if (conn_read_line(&c->conn, line, sizeof(line)) != 0) return -1;
        }
        /* Consume terminal zero-length chunk and optional trailers if cleanly framed */
        int term_len = conn_read_line(&c->conn, line, sizeof(line));
        if (term_len > 0 && strtoul(line, NULL, 16) == 0) {
            while (conn_read_line(&c->conn, line, sizeof(line)) > 0) {
            }
        } else {
            conn_close(&c->conn);
        }
        return 0;
    }

    if (resp->has_content_length && resp->content_length != expected) {
        return -1;
    }

    size_t got = 0;
    int rc = conn_read_exact_cb(&c->conn, dst, expected, &got, c->progress_cb, c->progress_ctx);
    *out_got = got;
    c->transferred_bytes += got;
    return rc;
}

static int apply_redirect(http_range_client_t *c, const char *location)
{
    if (!location || !location[0]) return -1;

    if (location[0] == '/' && location[1] == '/') {
        char full[4600];
        int n = snprintf(full, sizeof(full), "%s:%s", c->url.is_https ? "https" : "http", location);
        if (n <= 0 || (size_t)n >= sizeof(full)) return -1;
        location = full;
        http_url_t next;
        if (parse_url(location, &next) != 0) return -1;
        bool same_origin = (c->url.is_https == next.is_https &&
                            strcasecmp(c->url.host, next.host) == 0 &&
                            strcmp(c->url.port, next.port) == 0);
        c->url = next;
        if (!same_origin) {
            conn_close(&c->conn);
            resolve_proxy(c);
        }
        return 0;
    }

    if (strncasecmp(location, "http://", 7) == 0 || strncasecmp(location, "https://", 8) == 0) {
        http_url_t next;
        if (parse_url(location, &next) != 0) return -1;
        bool same_origin = (c->url.is_https == next.is_https &&
                            strcasecmp(c->url.host, next.host) == 0 &&
                            strcmp(c->url.port, next.port) == 0);
        c->url = next;
        if (!same_origin) {
            conn_close(&c->conn);
            resolve_proxy(c);
        }
        return 0;
    }

    size_t loc_len = strlen(location);
    if (has_unsafe_url_chars(location, loc_len)) return -1;
    int n;
    if (location[0] == '/') {
        n = snprintf(c->url.path, sizeof(c->url.path), "%s", location);
    } else {
        n = snprintf(c->url.path, sizeof(c->url.path), "/%s", location);
    }
    return (n > 0 && (size_t)n < sizeof(c->url.path)) ? 0 : -1;
}

static int probe_remote(http_range_client_t *c)
{
    bool use_get_probe = false;
    for (int hop = 0; hop <= HTTP_MAX_REDIRECTS; hop++) {
        if (ensure_connected(c) != 0) return -1;

        const char *method = use_get_probe ? "GET" : "HEAD";
        const char *range_hdr = use_get_probe ? "bytes=0-0" : NULL;
        if (send_http_request(c, method, range_hdr) != 0) {
            conn_close(&c->conn);
            if (hop < HTTP_MAX_REDIRECTS) continue;
            return -1;
        }

        http_resp_t resp;
        if (parse_http_headers(&c->conn, &resp) != 0) {
            conn_close(&c->conn);
            if (hop < HTTP_MAX_REDIRECTS) continue;
            return -1;
        }

        if (use_get_probe) {
            if (drain_response_body(&c->conn, &resp) != 0 || resp.close_after) conn_close(&c->conn);
        } else if (resp.close_after) {
            conn_close(&c->conn);
        }

        if (resp.status >= 300 && resp.status < 400 && resp.location[0]) {
            if (apply_redirect(c, resp.location) != 0) return -1;
            continue;
        }

        if (!use_get_probe &&
            (resp.status == 403 || resp.status == 405 || resp.status == 501 ||
             (resp.status == 200 && (!resp.accept_ranges || !resp.has_content_length)))) {
            use_get_probe = true;
            continue;
        }

        if (!use_get_probe && resp.status == 200) {
            if (!resp.accept_ranges || !resp.has_content_length || resp.content_length == 0) {
                tools_loge("remote does not support byte ranges or lacks Content-Length\n");
                return -1;
            }
            c->total_size = resp.content_length;
            return 0;
        }

        if (use_get_probe && resp.status == 206 && resp.has_content_range && resp.total_length > 0) {
            c->total_size = resp.total_length;
            return 0;
        }

        tools_loge("unexpected HTTP response %d during probe\n", resp.status);
        return -1;
    }
    tools_loge("too many HTTP redirects\n");
    return -1;
}

/* --- Public API --- */

int http_range_open(const char *url, const http_range_opts_t *opts, http_range_client_t **out_client)
{
    if (!url || !out_client) return -1;
    *out_client = NULL;
    net_global_init();

    http_range_client_t *c = (http_range_client_t *)calloc(1, sizeof(*c));
    if (!c) return -1;
    c->conn.sock = NET_INVALID_SOCK;
    if (opts) c->opts = *opts;
    if (c->opts.max_retries <= 0) c->opts.max_retries = HTTP_DEFAULT_RETRIES;
    if (c->opts.timeout_sec <= 0) c->opts.timeout_sec = HTTP_DEFAULT_TIMEOUT;

    if (parse_url(url, &c->url) != 0) {
        tools_loge("invalid URL: %s\n", url);
        free(c);
        return -1;
    }
    resolve_proxy(c);

    if (probe_remote(c) != 0) {
        http_range_close(c);
        return -1;
    }
    *out_client = c;
    return 0;
}

int http_range_read(http_range_client_t *c, uint64_t offset, size_t size, void *out_buf)
{
    if (!c || (!out_buf && size > 0)) return -1;
    if (size == 0) return 0;
    if (offset >= c->total_size || size > c->total_size - offset) {
        tools_loge("range read out of bounds: off=%" PRIu64 " len=%zu total=%" PRIu64 "\n",
                   offset, size, c->total_size);
        return -1;
    }

    uint64_t end_pos = offset + (uint64_t)size - 1;
    size_t received = 0;
    int retries = 0;
    int redirects = 0;

    while (received < size) {
        if (ensure_connected(c) != 0) {
            if (++retries > c->opts.max_retries) return -1;
            continue;
        }

        char range_hdr[96];
        snprintf(range_hdr, sizeof(range_hdr), "bytes=%" PRIu64 "-%" PRIu64,
                 offset + (uint64_t)received, end_pos);
        if (send_http_request(c, "GET", range_hdr) != 0) {
            conn_close(&c->conn);
            if (++retries > c->opts.max_retries) return -1;
            continue;
        }

        http_resp_t resp;
        if (parse_http_headers(&c->conn, &resp) != 0) {
            conn_close(&c->conn);
            if (++retries > c->opts.max_retries) return -1;
            continue;
        }

        if (resp.status >= 300 && resp.status < 400 && resp.location[0]) {
            if (drain_response_body(&c->conn, &resp) != 0 || resp.close_after) conn_close(&c->conn);
            if (++redirects > HTTP_MAX_REDIRECTS || apply_redirect(c, resp.location) != 0) return -1;
            continue;
        }

        if (resp.status != 206) {
            tools_loge("expected HTTP 206 Partial Content, got %d for %s\n", resp.status, range_hdr);
            conn_close(&c->conn);
            return -1;
        }
        uint64_t expected_start = offset + (uint64_t)received;
        if (resp.has_content_range &&
            (resp.range_start != expected_start || resp.range_end != end_pos)) {
            tools_loge("unexpected Content-Range %" PRIu64 "-%" PRIu64 " (expected %" PRIu64 "-%" PRIu64 ")\n",
                       resp.range_start, resp.range_end, expected_start, end_pos);
            conn_close(&c->conn);
            return -1;
        }

        size_t need = size - received;
        size_t got = 0;
        int rc = read_response_body(c, &resp, (unsigned char *)out_buf + received, need, &got);
        received += got;
        if (resp.close_after || rc != 0) conn_close(&c->conn);

        if (rc != 0) {
            if (++retries > c->opts.max_retries) {
                tools_loge("range read failed after %d retries (got %zu/%zu)\n",
                           c->opts.max_retries, received, size);
                return -1;
            }
            continue;
        }
    }
    return 0;
}

void http_range_set_progress_cb(http_range_client_t *c, http_progress_cb_t cb, void *ctx)
{
    if (!c) return;
    c->progress_cb = cb;
    c->progress_ctx = ctx;
}

uint64_t http_range_size(const http_range_client_t *c)
{
    return c ? c->total_size : 0;
}

uint64_t http_range_transferred(const http_range_client_t *c)
{
    return c ? c->transferred_bytes : 0;
}

void http_range_close(http_range_client_t *c)
{
    if (!c) return;
    conn_close(&c->conn);
    free_ta_vec(&c->tas);
    free(c);
}
