/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (C) 2026 KernelPatch Contributors.
 */

#ifndef _KP_TOOL_HTTP_RANGE_H_
#define _KP_TOOL_HTTP_RANGE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HTTP_MAX_EXTRA_HEADERS 32

typedef void (*http_progress_cb_t)(size_t bytes_delta, void *ctx);

typedef struct {
    const char *proxy_url;
    const char *ca_cert_path;
    const char *extra_headers[HTTP_MAX_EXTRA_HEADERS];
    int num_extra_headers;
    int max_retries;
    int timeout_sec;
    bool insecure;
} http_range_opts_t;

typedef struct http_range_client http_range_client_t;

/* Opens a seekable HTTP/1.1 or HTTPS Range reader for url, validating Range support
 * and probing total remote content size. Returns 0 on success, -1 on error. */
int http_range_open(const char *url, const http_range_opts_t *opts, http_range_client_t **out_client);

/* Registers an optional incremental byte-progress callback invoked during range reads. */
void http_range_set_progress_cb(http_range_client_t *client, http_progress_cb_t cb, void *ctx);

/* Reads exactly size bytes starting at remote offset into out_buf, automatically
 * reusing keep-alive connections and retrying/resuming on transient failures.
 * Returns 0 on success, -1 on error. */
int http_range_read(http_range_client_t *client, uint64_t offset, size_t size, void *out_buf);

/* Returns the total remote resource size in bytes. */
uint64_t http_range_size(const http_range_client_t *client);

/* Returns the total payload bytes received from network across all Range reads. */
uint64_t http_range_transferred(const http_range_client_t *client);

/* Closes network connections and frees all resources associated with client. */
void http_range_close(http_range_client_t *client);

#ifdef __cplusplus
}
#endif

#endif
