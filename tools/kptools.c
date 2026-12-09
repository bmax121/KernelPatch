/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 */

#include <fcntl.h>
#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>

#include "../version"
#include "bootimg.h"
#include "preset.h"
#include "image.h"
#include "order.h"
#include "kallsym.h"
#include "patch.h"
#include "common.h"
#include "kpm.h"
#include "x86_64.h"
#include "payload.h"

uint32_t version = 0;
const char *program_name = NULL;

void print_usage(char **argv)
{
    char *c =
        "Kernel Image Patch Tools. version: %x\n"
        "\n"
        "Usage: %s COMMAND [Options...]\n"
        "\n"
        "COMMAND:\n"
        "  -h, --help                       Print this message.\n"
        "  -v, --version                    Print version number. Print kpimg version if -k specified.\n"

        "  -p, --patch                      Patch or Update patch of kernel image(-i) with specified kpimg(-k) and superkey(-s).\n"
        "                                   If -i is an Android boot image (ANDROID! magic), the kernel is extracted,\n"
        "                                   patched and the boot image is repacked automatically in one step.\n"
        "  -u, --unpatch                    Unpatch patched kernel image(-i).\n"
        "  -r, --reset-skey                 Reset superkey of patched image(-i).\n"
        "  -d, --dump                       Dump kallsyms infomations of kernel image(-i).\n"
        "  -f, --flag                       Dump ikconfig infomations of kernel image(-i).\n"
        "  -l, --list                       Print all patch informations of kernel image if (-i) specified.\n"
        "                                   Print extra item informations if (-M) specified.\n"
        "                                   Print KernelPatch image informations if (-k) specified.\n"
        "Unpack kernel: unpack <boot.img>\n"
        "  Repack Kernel: repack <boot.img> [-i kernel] [-o new-boot.img] [-c cert] [-k key] [--avb-key key] [--avb-algo algo]\n"
        "  Verify AVB 2.0: avb-verify <boot.img>\n"
        "  Generate ML-DSA key: avb-keygen <MLDSA65|MLDSA87> <out.pem>\n"
        "Unpack x86 bzImage: unpack-bzimage <bzImage> <kernel>\n"
        "Repack x86 bzImage: repack-bzimage <bzImage> <output>\n"
        "Extract OTA payload: dump-ota <url_or_file> [-p boot] [-o out] [-l] [-x proxy] [-I]\n"
        "Options:\n"
        "  -i, --image PATH                 Kernel image path.\n"
        "  -k, --kpimg PATH                 KernelPatch image path.\n"
        "  -s, --skey KEY                   Set the superkey and save it directly in the boot.img.\n"
        "  -S, --root-skey KEY              Set the root-superkey useing hash verification, and the superkey can be changed dynamically.\n"
        "  -o, --out PATH                   Patched image path.\n"
        "  -a  --addition KEY=VALUE         Add additional information.\n"

        "  -K, --kpatch PATH                Embed kpatch executable binary into patches.\n"

        "  -M, --embed-extra-path PATH      Embed new extra item.\n"
        "  -E, --embeded-extra-name NAME    Preserve and modifiy embedded extra item.\n"

        "  -T, --extra-type TYPE            Set type of previous extra item.\n"
        "  -N, --extra-name NAME            Set name of previous extra item.\n"
        "  -V, --extra-event EVENT          Set trigger event of previous extra item.\n"
        "  -A, --extra-args ARGS            Set arguments of previous extra item.\n"
        "  -D, --extra-detach               Detach previous extra item from patches.\n"
        "  -c, --cert PATH                  X.509 certificate (PEM/DER, used for BootSignature v1 boot images).\n"
        "      --key PATH                   Private key (follows original boot.img format: AVB 2.0 if AVBf present, else BootSignature v1).\n"
        "      --sign-name NAME             BootSignature target name (default: /boot) or AVB partition name.\n"
        "      --sign-v1                    Force BootSignature v1 even if original boot.img uses AVB 2.0.\n"
        "      --avb-key PATH               Private key for AVB 2.0 (1.0-1.4) signing (RSA-2048/4096/8192, ML-DSA-65/87).\n"
        "      --avb-algo ALGO              AVB 2.0 algo: AUTO, NONE, SHA256_RSA2048/4096/8192, SHA512_RSA2048/4096/8192, MLDSA65, MLDSA87.\n"
        "      --avb-hash-algo ALGO         AVB HashDescriptor digest algorithm: sha256 or sha512.\n"
        "      --avb-rollback-index N       Override AVB VBMeta rollback_index.\n"
        "      --avb-rollback-loc N         Override AVB 1.2 rollback_index_location.\n"
        "      --avb-flags N                Override AVB VBMeta flags.\n"
        "      --avb-hash-flags N           Override AVB 1.1 HashDescriptor flags.\n"
        "\n";
    fprintf(stdout, c, version, program_name);
}

static void print_dump_ota_usage(const char *prog)
{
    fprintf(stdout,
            "Usage: %s dump-ota <URL_OR_FILE> [Options...]\n\n"
            "Extract partitions (default: boot) directly from a remote HTTP/HTTPS OTA ZIP\n"
            "via HTTP Range requests or from a local OTA ZIP / payload.bin.\n\n"
            "Options:\n"
            "  -p, --partitions LIST   Comma-separated partitions or 'all' (default: boot)\n"
            "  -o, --out PATH          Output file (single partition) or directory\n"
            "  -l, --list              List partitions and hashes in payload manifest\n"
            "  -H, --header HDR        Extra HTTP header, e.g. 'Cookie: ...' (repeatable)\n"
            "  -x, --proxy URL         HTTP proxy URL (or set HTTPS_PROXY / HTTP_PROXY)\n"
            "  -t, --timeout SEC       Network connect/IO timeout in seconds (default: 10)\n"
            "  -C, --ca-cert PATH      CA certificate file or directory\n"
            "  -I, --insecure          Skip TLS certificate verification\n"
            "      --no-verify         Skip SHA-256 verification\n"
            "  -h, --help              Print this message\n",
            prog);
}

static int handle_dump_ota(const char *prog, int argc, char *argv[])
{
    const char *headers[32] = { 0 };
    payload_dump_opts_t opts = {
        .partitions = "boot",
        .headers = headers,
        .timeout_sec = 10,
        .verify_hash = true,
    };

    enum { OPT_NO_VERIFY = 1000 };
    static const struct option longopts[] = {
        { "help", no_argument, NULL, 'h' },
        { "list", no_argument, NULL, 'l' },
        { "partitions", required_argument, NULL, 'p' },
        { "out", required_argument, NULL, 'o' },
        { "header", required_argument, NULL, 'H' },
        { "proxy", required_argument, NULL, 'x' },
        { "timeout", required_argument, NULL, 't' },
        { "ca-cert", required_argument, NULL, 'C' },
        { "insecure", no_argument, NULL, 'I' },
        { "no-verify", no_argument, NULL, OPT_NO_VERIFY },
        { 0, 0, 0, 0 },
    };

    optind = 1;
    for (;;) {
        int c = getopt_long(argc, argv, "hlp:o:H:x:t:C:I", longopts, NULL);
        if (c == -1) {
            if (optind < argc && !opts.source) {
                opts.source = argv[optind++];
                continue;
            }
            break;
        }
        switch (c) {
        case 'h':
            print_dump_ota_usage(prog);
            return 0;
        case 'l':
            opts.list_only = true;
            break;
        case 'p':
            opts.partitions = optarg;
            break;
        case 'o':
            opts.out_path = optarg;
            break;
        case 'H':
            if (opts.num_headers < 32) headers[opts.num_headers++] = optarg;
            break;
        case 'x':
            opts.proxy_url = optarg;
            break;
        case 't':
            opts.timeout_sec = atoi(optarg);
            if (opts.timeout_sec <= 0) opts.timeout_sec = 10;
            break;
        case 'C':
            opts.ca_cert_path = optarg;
            break;
        case 'I':
            opts.insecure = true;
            break;
        case OPT_NO_VERIFY:
            opts.verify_hash = false;
            break;
        default:
            print_dump_ota_usage(prog);
            return 1;
        }
    }

    if (!opts.source) {
        print_dump_ota_usage(prog);
        return 1;
    }
    if (opts.partitions && (strncmp(opts.partitions, "http://", 7) == 0 ||
                            strncmp(opts.partitions, "https://", 8) == 0 ||
                            strstr(opts.partitions, "://") != NULL)) {
        tools_loge_exit("invalid -p/--partitions value '%s' (use -x/--proxy for proxy URL)\n", opts.partitions);
    }

    set_log_enable(true);
    return payload_dump(&opts) == 0 ? 0 : 1;
}

static void print_repack_usage(const char *prog)
{
    fprintf(stdout,
            "Usage: %s repack <orig_boot.img> [Options...]\n\n"
            "Repack an Android boot image with a new kernel into -o (without modifying orig_boot.img),\n"
            "optionally re-signing it. By default, signing follows orig_boot.img's format:\n"
            "AVB 2.0 (libavb 1.0 - 1.4) if orig_boot.img has an AVBf footer, otherwise BootSignature v1.\n\n"
            "Options:\n"
            "  -i, --kernel PATH             New kernel image path (default: kernel)\n"
            "  -o, --out PATH                Output boot image path (default: new-boot.img)\n"
            "  -c, --cert PATH               X.509 certificate (PEM/DER, for BootSignature v1)\n"
            "  -k, --key PATH                Private key (follows orig_boot.img: AVB 2.0 or BootSignature v1)\n"
            "  -n, --sign-name NAME          BootSignature target name (default: /boot) or AVB partition name\n"
            "      --sign-v1                 Force BootSignature v1 even if orig_boot.img uses AVB 2.0\n"
            "      --avb-key PATH            Private key for AVB 2.0 signing (RSA-2048/4096/8192, ML-DSA-65/87)\n"
            "      --avb-algo ALGO           Override AVB 2.0 algorithm: AUTO, NONE, SHA256_RSA2048/4096/8192,\n"
            "                                SHA512_RSA2048/4096/8192, MLDSA65, MLDSA87\n"
            "      --avb-hash-algo ALGO      Override AVB HashDescriptor hash algorithm: sha256 or sha512\n"
            "      --avb-rollback-index N    Override AVB VBMeta rollback_index\n"
            "      --avb-rollback-loc N      Override AVB 1.2 rollback_index_location\n"
            "      --avb-flags N             Override AVB VBMeta flags\n"
            "      --avb-hash-flags N        Override AVB 1.1 HashDescriptor flags\n"
            "  -h, --help                    Print this message\n",
            prog);
}

static int parse_u64_arg(const char *s, uint64_t *out)
{
    if (!s || !s[0]) return -1;
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 0);
    if (errno != 0 || !end || *end != '\0') return -1;
    *out = (uint64_t)v;
    return 0;
}

static int finalize_sign_opts(bootsign_opts_t *sign_opts, bool *out_active)
{
    *out_active = false;
    bool has_cert = sign_opts->cert_path != NULL;
    bool has_key = sign_opts->key_path != NULL;

    if (sign_opts->avb_sign && sign_opts->force_v1) {
        tools_loge("cannot combine --sign-v1 with AVB 2.0 (--avb-*)\n");
        return -1;
    }
    if (sign_opts->force_v1 && (!has_cert || !has_key)) {
        tools_loge("--sign-v1 requires both -c/--cert and --key\n");
        return -1;
    }
    if (sign_opts->avb_sign) {
        if (!sign_opts->avb.key_path && has_key) {
            sign_opts->avb.key_path = sign_opts->key_path;
            sign_opts->key_path = NULL;
        }
        if (sign_opts->target_name && !sign_opts->avb.partition_name) {
            sign_opts->avb.partition_name = sign_opts->target_name;
        }
        *out_active = true;
        return 0;
    }

    if (has_cert && !has_key) {
        tools_loge("signing with -c/--cert also requires --key\n");
        return -1;
    }
    if (has_key || has_cert) {
        *out_active = true;
    }
    return 0;
}

static int handle_repack(const char *prog, int argc, char *argv[])
{
    const char *orig_boot = NULL;
    const char *kernel_path = "kernel";
    const char *out_path = "new-boot.img";
    bootsign_opts_t sign_opts = { 0 };
    sign_opts.avb.algo = AVB_ALGO_AUTO;

    enum {
        OPT_SIGN_V1 = 1009,
        OPT_AVB_KEY = 1010,
        OPT_AVB_ALGO,
        OPT_AVB_HASH_ALGO,
        OPT_AVB_RBI,
        OPT_AVB_RBI_LOC,
        OPT_AVB_FLAGS,
        OPT_AVB_HASH_FLAGS,
    };

    static const struct option longopts[] = {
        { "help", no_argument, NULL, 'h' },
        { "kernel", required_argument, NULL, 'i' },
        { "out", required_argument, NULL, 'o' },
        { "cert", required_argument, NULL, 'c' },
        { "key", required_argument, NULL, 'k' },
        { "sign-name", required_argument, NULL, 'n' },
        { "sign-v1", no_argument, NULL, OPT_SIGN_V1 },
        { "avb-key", required_argument, NULL, OPT_AVB_KEY },
        { "avb-algo", required_argument, NULL, OPT_AVB_ALGO },
        { "avb-hash-algo", required_argument, NULL, OPT_AVB_HASH_ALGO },
        { "avb-rollback-index", required_argument, NULL, OPT_AVB_RBI },
        { "avb-rollback-loc", required_argument, NULL, OPT_AVB_RBI_LOC },
        { "avb-flags", required_argument, NULL, OPT_AVB_FLAGS },
        { "avb-hash-flags", required_argument, NULL, OPT_AVB_HASH_FLAGS },
        { 0, 0, 0, 0 },
    };

    optind = 1;
    for (;;) {
        int c = getopt_long(argc, argv, "hi:o:c:k:n:", longopts, NULL);
        if (c == -1) {
            if (optind < argc && !orig_boot) {
                orig_boot = argv[optind++];
                continue;
            }
            break;
        }
        uint64_t uval = 0;
        switch (c) {
        case 'h':
            print_repack_usage(prog);
            return 0;
        case 'i':
            kernel_path = optarg;
            break;
        case 'o':
            out_path = optarg;
            break;
        case 'c':
            sign_opts.cert_path = optarg;
            break;
        case 'k':
            sign_opts.key_path = optarg;
            break;
        case 'n':
            sign_opts.target_name = optarg;
            break;
        case OPT_SIGN_V1:
            sign_opts.force_v1 = true;
            break;
        case OPT_AVB_KEY:
            sign_opts.avb_sign = true;
            sign_opts.avb.key_path = optarg;
            break;
        case OPT_AVB_ALGO: {
            int a = avbsign_parse_algo(optarg);
            if (a == -2) {
                tools_loge("invalid --avb-algo: %s\n", optarg);
                return 1;
            }
            sign_opts.avb_sign = true;
            sign_opts.avb.algo = (avb_algo_t)a;
            break;
        }
        case OPT_AVB_HASH_ALGO:
            sign_opts.avb_sign = true;
            sign_opts.avb.hash_algo = optarg;
            break;
        case OPT_AVB_RBI:
            if (parse_u64_arg(optarg, &uval) != 0) {
                tools_loge("invalid --avb-rollback-index: %s\n", optarg);
                return 1;
            }
            sign_opts.avb_sign = true;
            sign_opts.avb.has_rollback_index = true;
            sign_opts.avb.rollback_index = uval;
            break;
        case OPT_AVB_RBI_LOC:
            if (parse_u64_arg(optarg, &uval) != 0 || uval > 0xffffffffULL) {
                tools_loge("invalid --avb-rollback-loc: %s\n", optarg);
                return 1;
            }
            sign_opts.avb_sign = true;
            sign_opts.avb.has_rollback_loc = true;
            sign_opts.avb.rollback_index_loc = (uint32_t)uval;
            break;
        case OPT_AVB_FLAGS:
            if (parse_u64_arg(optarg, &uval) != 0 || uval > 0xffffffffULL) {
                tools_loge("invalid --avb-flags: %s\n", optarg);
                return 1;
            }
            sign_opts.avb_sign = true;
            sign_opts.avb.has_flags = true;
            sign_opts.avb.flags = (uint32_t)uval;
            break;
        case OPT_AVB_HASH_FLAGS:
            if (parse_u64_arg(optarg, &uval) != 0 || uval > 0xffffffffULL) {
                tools_loge("invalid --avb-hash-flags: %s\n", optarg);
                return 1;
            }
            sign_opts.avb_sign = true;
            sign_opts.avb.has_hash_flags = true;
            sign_opts.avb.hash_flags = (uint32_t)uval;
            break;
        default:
            print_repack_usage(prog);
            return 1;
        }
    }

    if (!orig_boot) {
        print_repack_usage(prog);
        return 1;
    }

    bool sign_active = false;
    if (finalize_sign_opts(&sign_opts, &sign_active) != 0) {
        return 1;
    }

    set_log_enable(true);
    return repack_bootimg_signed(orig_boot, kernel_path, out_path, sign_active ? &sign_opts : NULL);
}

int main(int argc, char *argv[])
{
    version = (MAJOR << 16) + (MINOR << 8) + PATCH;
    program_name = argv[0];
    if (argc >= 2 && strcmp(argv[1], "dump-ota") == 0) {
        return handle_dump_ota(argv[0], argc - 1, argv + 1);
    }
    if (argc >= 2 && strcmp(argv[1], "repack") == 0) {
        return handle_repack(argv[0], argc - 1, argv + 1);
    }
    if (argc >= 3 && strcmp(argv[1], "avb-verify") == 0) {
        set_log_enable(true);
        return avbsign_verify_bootimg(argv[2]) == 0 ? 0 : 1;
    }
    if (argc >= 4 && strcmp(argv[1], "avb-keygen") == 0) {
        set_log_enable(true);
        int a = avbsign_parse_algo(argv[2]);
        if (a != AVB_ALGO_MLDSA65 && a != AVB_ALGO_MLDSA87) {
            tools_loge("avb-keygen supports MLDSA65 or MLDSA87 (got '%s')\n", argv[2]);
            return 1;
        }
        if (avbsign_generate_mldsa_pem((avb_algo_t)a, argv[3]) != 0) {
            tools_loge("avb-keygen failed writing %s\n", argv[3]);
            return 1;
        }
        tools_logi("Generated %s PKCS#8 PEM private key: %s\n", avbsign_algo_name((avb_algo_t)a), argv[3]);
        return 0;
    }
    if (argc > 3 && strcmp(argv[1], "unpack-bzimage") == 0) {
        set_log_enable(true);
        x86_bzimage_t image;
        if (load_x86_bzimage(argv[2], &image)) {
            tools_loge("load x86 bzImage failed: %s\n", argv[2]);
            return 1;
        }
        write_file(argv[3], image.flat, image.flat_size, false);
        tools_logi("x86 flat kernel written: %s, size: 0x%zx\n", argv[3], image.flat_size);
        free_x86_bzimage(&image);
        return 0;
    }
    if (argc > 3 && strcmp(argv[1], "repack-bzimage") == 0) {
        set_log_enable(true);
        x86_bzimage_t image;
        if (load_x86_bzimage(argv[2], &image)) {
            tools_loge("load x86 bzImage failed: %s\n", argv[2]);
            return 1;
        }
        int rc = write_x86_bzimage(&image, argv[3]);
        free_x86_bzimage(&image);
        return rc ? 1 : 0;
    }
    if (argc > 2){
        
        if (strcmp(argv[1], "unpack") == 0) {
            set_log_enable(true);
            return extract_kernel(argv[2]);
        }
        if (strcmp(argv[1], "unpacknolog") == 0) {
            return extract_kernel(argv[2]);
        } 
        if (strcmp(argv[1], "sha1") == 0) {
            return cacluate_sha1(argv[2]);
        }
    }
    enum {
        OPT_SIGN_KEY = 1001,
        OPT_SIGN_NAME = 1002,
        OPT_SIGN_V1 = 1009,
        OPT_AVB_KEY = 1010,
        OPT_AVB_ALGO,
        OPT_AVB_HASH_ALGO,
        OPT_AVB_RBI,
        OPT_AVB_RBI_LOC,
        OPT_AVB_FLAGS,
        OPT_AVB_HASH_FLAGS,
    };
    struct option longopts[] = { { "help", no_argument, NULL, 'h' },
                                 { "version", no_argument, NULL, 'v' },

                                 { "patch", no_argument, NULL, 'p' },
                                 { "unpatch", no_argument, NULL, 'u' },
                                 { "resetkey", no_argument, NULL, 'r' },
                                 { "dump", no_argument, NULL, 'd' },
                                 { "flag", no_argument, NULL, 'f' },
                                 { "list", no_argument, NULL, 'l' },

                                 { "image", required_argument, NULL, 'i' },
                                 { "kpimg", required_argument, NULL, 'k' },
                                 { "skey", required_argument, NULL, 's' },
                                 { "root-skey", required_argument, NULL, 'S' },
                                 { "out", required_argument, NULL, 'o' },
                                 { "addition", required_argument, NULL, 'a' },

                                 { "cert", required_argument, NULL, 'c' },
                                 { "key", required_argument, NULL, OPT_SIGN_KEY },
                                 { "sign-name", required_argument, NULL, OPT_SIGN_NAME },
                                 { "sign-v1", no_argument, NULL, OPT_SIGN_V1 },
                                 { "avb-key", required_argument, NULL, OPT_AVB_KEY },
                                 { "avb-algo", required_argument, NULL, OPT_AVB_ALGO },
                                 { "avb-hash-algo", required_argument, NULL, OPT_AVB_HASH_ALGO },
                                 { "avb-rollback-index", required_argument, NULL, OPT_AVB_RBI },
                                 { "avb-rollback-loc", required_argument, NULL, OPT_AVB_RBI_LOC },
                                 { "avb-flags", required_argument, NULL, OPT_AVB_FLAGS },
                                 { "avb-hash-flags", required_argument, NULL, OPT_AVB_HASH_FLAGS },

                                 { "embed-extra-path", required_argument, NULL, 'M' },
                                 { "embeded-extra-name", required_argument, NULL, 'E' },
                                 { "extra-type", required_argument, NULL, 'T' },
                                 { "extra-name", required_argument, NULL, 'N' },
                                 { "extra-event", required_argument, NULL, 'V' },
                                 { "extra-args", required_argument, NULL, 'A' },
                                 { 0, 0, 0, 0 } };
    char *optstr = "hvpurdfli:s:S:k:o:a:c:M:E:T:N:V:A:";

    char *kimg_path = NULL;
    char *kpimg_path = NULL;
    char *out_path = NULL;
    char *superkey = NULL;
    bool root_skey = false;
    bootsign_opts_t sign_opts = { 0 };
    sign_opts.avb.algo = AVB_ALGO_AUTO;

    int additional_num = 0;
    const char *additional[16] = { 0 };

    int extra_config_num = 0;
    extra_config_t *extra_configs = (extra_config_t *)malloc(sizeof(extra_config_t) * EXTRA_ITEM_MAX_NUM);
    memset(extra_configs, 0, sizeof(extra_config_t) * EXTRA_ITEM_MAX_NUM);
    extra_config_t *config = NULL;

    char cmd = '\0';
    int opt = -1;
    int opt_index = -1;

    while ((opt = getopt_long(argc, argv, optstr, longopts, &opt_index)) != -1) {
        switch (opt) {
        case 'h':
        case 'v':
        case 'p':
        case 'u':
        case 'r':
        case 'd':
        case 'f':
        case 'l':
            cmd = opt;
            break;
        case 'i':
            kimg_path = optarg;
            break;
        case 'k':
            kpimg_path = optarg;
            break;
        case 'S':
            root_skey = true;
        case 's':
            superkey = optarg;
            break;
        case 'o':
            out_path = optarg;
            break;
        case 'a':
            additional[additional_num++] = optarg;
            break;
        case 'c':
            sign_opts.cert_path = optarg;
            break;
        case OPT_SIGN_KEY:
            sign_opts.key_path = optarg;
            break;
        case OPT_SIGN_NAME:
            sign_opts.target_name = optarg;
            break;
        case OPT_SIGN_V1:
            sign_opts.force_v1 = true;
            break;
        case OPT_AVB_KEY:
            sign_opts.avb_sign = true;
            sign_opts.avb.key_path = optarg;
            break;
        case OPT_AVB_ALGO: {
            int a = avbsign_parse_algo(optarg);
            if (a == -2) tools_loge_exit("invalid --avb-algo: %s\n", optarg);
            sign_opts.avb_sign = true;
            sign_opts.avb.algo = (avb_algo_t)a;
            break;
        }
        case OPT_AVB_HASH_ALGO:
            sign_opts.avb_sign = true;
            sign_opts.avb.hash_algo = optarg;
            break;
        case OPT_AVB_RBI: {
            uint64_t uval = 0;
            if (parse_u64_arg(optarg, &uval) != 0) tools_loge_exit("invalid --avb-rollback-index: %s\n", optarg);
            sign_opts.avb_sign = true;
            sign_opts.avb.has_rollback_index = true;
            sign_opts.avb.rollback_index = uval;
            break;
        }
        case OPT_AVB_RBI_LOC: {
            uint64_t uval = 0;
            if (parse_u64_arg(optarg, &uval) != 0 || uval > 0xffffffffULL)
                tools_loge_exit("invalid --avb-rollback-loc: %s\n", optarg);
            sign_opts.avb_sign = true;
            sign_opts.avb.has_rollback_loc = true;
            sign_opts.avb.rollback_index_loc = (uint32_t)uval;
            break;
        }
        case OPT_AVB_FLAGS: {
            uint64_t uval = 0;
            if (parse_u64_arg(optarg, &uval) != 0 || uval > 0xffffffffULL)
                tools_loge_exit("invalid --avb-flags: %s\n", optarg);
            sign_opts.avb_sign = true;
            sign_opts.avb.has_flags = true;
            sign_opts.avb.flags = (uint32_t)uval;
            break;
        }
        case OPT_AVB_HASH_FLAGS: {
            uint64_t uval = 0;
            if (parse_u64_arg(optarg, &uval) != 0 || uval > 0xffffffffULL)
                tools_loge_exit("invalid --avb-hash-flags: %s\n", optarg);
            sign_opts.avb_sign = true;
            sign_opts.avb.has_hash_flags = true;
            sign_opts.avb.hash_flags = (uint32_t)uval;
            break;
        }
        case 'M':
            config = &extra_configs[extra_config_num++];
            config->is_path = true;
            config->path = optarg;
            break;
        case 'E':
            config = &extra_configs[extra_config_num++];
            config->is_path = false;
            config->name = optarg;
            break;
        case 'T':
            config->extra_type = extra_str_type(optarg);
            if (config->extra_type == EXTRA_TYPE_NONE) {
                tools_loge_exit("invalid extra type: %s\n", optarg);
            }
            break;
        case 'V':
            config->set_event = optarg;
            break;
        case 'N':
            config->name = optarg;
            break;
        case 'A':
            config->set_args = optarg;
            break;
        default:
            break;
        }
    }
    int ret = 0;

    if (cmd == 'h') {
        print_usage(argv);
    } else if (cmd == 'v') {
        if (kpimg_path)
            fprintf(stdout, "%x\n", get_kpimg_version(kpimg_path));
        else
            fprintf(stdout, "%x\n", version);
    } else if (cmd == 'p') {
        if (!superkey) root_skey = true;
        set_log_enable(true);
        bool sign_active = false;
        if (finalize_sign_opts(&sign_opts, &sign_active) != 0) {
            ret = 1;
        } else if (kimg_path && is_bootimg(kimg_path)) {
            tools_logi("detected Android boot image, patching kernel in place\n");
            ret = patch_bootimg_signed(kimg_path, kpimg_path, out_path, superkey, root_skey, additional, extra_configs,
                                       extra_config_num, sign_active ? &sign_opts : NULL);
        } else {
            if (sign_active) {
                tools_loge("boot signing options are only supported when patching an Android boot image\n");
                ret = 1;
            } else {
                ret = patch_update_img(kimg_path, kpimg_path, out_path, superkey, root_skey, additional, extra_configs,
                                       extra_config_num);
            }
        }
    } else if (cmd == 'd') {
        ret = dump_kallsym(kimg_path);
    } else if (cmd == 'f') {
        ret = dump_ikconfig(kimg_path);
    } else if (cmd == 'u') {
        ret = unpatch_img(kimg_path, out_path);
    } else if (cmd == 'r') {
        ret = reset_key(kimg_path, out_path, superkey);
    } else if (cmd == 'l') {
        if (kimg_path) return print_image_patch_info_path(kimg_path);
        if (config && config->path) return print_kpm_info_path(config->path);
        if (kpimg_path) return print_kp_image_info_path(kpimg_path);
    }

    else {
        print_usage(argv);
    }

    free(extra_configs);

    return ret;
}
