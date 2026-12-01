/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (C) 2026 KernelPatch Contributors.
 */

#ifndef _KP_TOOL_PAYLOAD_H_
#define _KP_TOOL_PAYLOAD_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *source;      /* http://, https://, or local .zip / payload.bin path */
    const char *partitions;  /* comma-separated list, "all", or NULL/"" (defaults to "boot") */
    const char *out_path;    /* output file (for single partition) or directory */
    const char *proxy_url;
    const char *ca_cert_path;
    const char **headers;
    int num_headers;
    int timeout_sec;
    bool list_only;
    bool insecure;
    bool verify_hash;
} payload_dump_opts_t;

/* Opens local or remote OTA source (ZIP64/ZIP or raw CrAU payload.bin) and lists or extracts partitions.
 * Returns 0 on success, non-zero on failure. */
int payload_dump(const payload_dump_opts_t *opts);

#ifdef __cplusplus
}
#endif

#endif
