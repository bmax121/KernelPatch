/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Compile the actual tools implementation with a small kallsyms fixture. */
#include <assert.h>
#include <sys/wait.h>
#include <unistd.h>
#include "../tools/symbol.c"

bool log_enable = false;
static int32_t anchor;
static struct { int32_t offset; char type; } fixture[8];
static int fixture_count;
static char image[0x6000];
static char original[sizeof(image)];

int get_symbol_offset(kallsym_t *info, char *img, char *name)
{
    return strcmp(name, "tcp_init_sock") == 0 ? anchor : -1;
}

int on_each_symbol(kallsym_t *info, char *img, void *userdata,
                   int32_t (*fn)(int32_t, char, const char *, int32_t, void *))
{
    for (int i = 0; i < fixture_count; i++)
        if (fn(i, fixture[i].type, "fixture", fixture[i].offset, userdata)) return 1;
    return 0;
}

static void put(int offset, uint32_t value) { memcpy(image + offset, &value, 4); }
static uint32_t get(int offset) { uint32_t value; memcpy(&value, image + offset, 4); return value; }
static void reset(int start, int end)
{
    for (unsigned i = 0; i < sizeof(image); i += 4) put(i, 0xd503201f);
    anchor = start;
    fixture_count = 3;
    fixture[0].offset = start; fixture[0].type = 'T';
    fixture[1].offset = end; fixture[1].type = 't';
    fixture[2].offset = 0x2010; fixture[2].type = 'd';
}
static void patch(void)
{
    kallsym_t info = {0}; int32_t start, size;
    select_map_area(&info, image, sizeof(image), &start, &size, true);
    assert(start == (anchor & ~15));
    assert(size == 0x1000);
}

static void check_failure_left_image_unchanged(void)
{
    assert(memcmp(image, original, sizeof(image)) == 0);
}

static void expect_boundary_failure(void)
{
    memcpy(original, image, sizeof(image));
    pid_t child = fork(); assert(child >= 0);
    if (!child) {
        assert(atexit(check_failure_left_image_unchanged) == 0);
        patch();
        _exit(0);
    }
    int status; assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) != 0);
}

int main(void)
{
    /* Even total: a noreturn function masks the unfinished last function. */
    reset(0x1000, 0x2080);
    put(0x1000, 0xd503233f); put(0x1010, 0xd50323bf);
    put(0x1100, 0xd503233f); /* noreturn: no AUT */
    put(0x1ff0, 0xd503233f); put(0x2020, 0xd50323bf);
    put(0x2080, 0xd503233f); put(0x2090, 0xd50323bf);
    patch();
    assert(get(0x1ff0) == 0xd503245f && get(0x2020) == 0xd503201f);
    assert(get(0x2080) == 0xd503233f && get(0x2090) == 0xd50323bf);

    /* Multiple return paths require every epilogue, not just the first. */
    reset(0x1000, 0x2100);
    put(0x1ff0, 0xd503233f); put(0x2020, 0xd50323bf); put(0x2080, 0xd50323bf);
    patch(); assert(get(0x2020) == 0xd503201f && get(0x2080) == 0xd503201f);

    /* The next function begins exactly at the actual aligned hole end. */
    reset(0x1004, 0x2000);
    put(0x1004, 0xd503233f); put(0x1ff0, 0xd50323bf);
    put(0x2000, 0xd503233f); put(0x2010, 0xd50323bf);
    patch(); assert(get(0x2000) == 0xd503233f && get(0x2010) == 0xd50323bf);

    /* B-key signing and authentication retain a BTI landing pad. */
    reset(0x1000, 0x2080);
    put(0x1ff0, 0xd503237f); put(0x2020, 0xd50323ff);
    patch(); assert(get(0x1ff0) == 0xd503245f && get(0x2020) == 0xd503201f);

    /* An image with no PAC hints is unchanged. */
    reset(0x1000, 0x2080); patch();
    for (unsigned i = 0; i < sizeof(image); i += 4) assert(get(i) == 0xd503201f);

    /* Non-GKI behavior is unchanged. */
    reset(0x1004, 0x2080); put(0x1004, 0xd503233f);
    kallsym_t info = {0}; int32_t start, size;
    select_map_area(&info, image, sizeof(image), &start, &size, false);
    assert(start == 0x1010 && size == 0x1000 && get(0x1004) == 0xd503233f);

    /* Missing boundary must fail before any partial rewrite. */
    reset(0x1000, 0x2080); fixture_count = 0; put(0x1000, 0xd503233f);
    expect_boundary_failure();

    /* Symbol enumeration order and aliases do not select a later function. */
    reset(0x1000, 0x2200);
    fixture_count = 5;
    fixture[3].offset = 0x2080; fixture[3].type = 'T';
    fixture[4].offset = 0x2080; fixture[4].type = 't';
    put(0x1ff0, 0xd503233f); put(0x2020, 0xd50323bf);
    put(0x2080, 0xd503233f); put(0x2090, 0xd50323bf);
    patch(); assert(get(0x2020) == 0xd503201f);
    assert(get(0x2080) == 0xd503233f && get(0x2090) == 0xd50323bf);

    /* Weak code symbols also provide an exclusive end boundary. */
    reset(0x1000, 0x2080); fixture[1].type = 'W';
    put(0x1ff0, 0xd503233f); put(0x2020, 0xd50323bf); put(0x2080, 0xd503233f);
    patch(); assert(get(0x2020) == 0xd503201f && get(0x2080) == 0xd503233f);

    /* Reject unaligned text boundaries before modifying PAC instructions. */
    reset(0x1000, 0x2081); put(0x1000, 0xd503233f);
    expect_boundary_failure();

    /* A symbol outside the image is not a usable bound. */
    reset(0x1000, 0x7000); put(0x1000, 0xd503233f);
    expect_boundary_failure();

    /* The alignment prefix before the selected function remains unchanged. */
    reset(0x100c, 0x2080);
    put(0x1000, 0xd50323bf); put(0x100c, 0xd503233f); put(0x2020, 0xd50323bf);
    patch(); assert(get(0x1000) == 0xd50323bf && get(0x100c) == 0xd503245f);
    assert(get(0x2020) == 0xd503201f);

    puts("PASS: 12 map PAC boundary cases");
    return 0;
}
