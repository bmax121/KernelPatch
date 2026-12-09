CFLAGS = -std=c11 -Wall -Wextra -Wno-unused -Wno-unused-parameter

CFLAGS += -I. -I./lib -I./lib/bearssl -I./lib/zstd -DBZ_NO_STDIO -DXZ_DEC_ANY_CHECK -DZSTD_DISABLE_ASM
LDFLAGS = -lz

ifdef DEBUG
    CFLAGS += -DDEBUG -g
endif

OBJS := image.o kallsym.o kptools.o order.o insn.o patch.o symbol.o kpm.o common.o bootimg.o bootsign.o avbsign.o x86_64.o http_range.o payload.o

LIB_SRCS := $(wildcard lib/*.c) $(wildcard lib/*/*.c)
LIB_OBJS := $(LIB_SRCS:.c=.o)


ALL_OBJS := $(OBJS) $(LIB_OBJS)

.PHONY: all
all: kptools

kptools: $(ALL_OBJS)
	$(CC) -o $@ $^ $(LDFLAGS)


%.o : %.c
	$(CC) -c $(CFLAGS) $(CPPFLAGS) $< -o $@

.PHONY: clean
clean:
	rm -rf kptools
	rm -f *.o
	rm -f lib/bearssl/*.o
	rm -f lib/bz2/*.o
	rm -f lib/lz4/*.o
	rm -f lib/mldsa/*.o
	rm -f lib/sha/*.o
	rm -f lib/xz/*.o
	rm -f lib/zstd/*.o
