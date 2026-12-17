ARM_BUILD_GOALS := all kpimg kpimg.elf
ifeq ($(strip $(MAKECMDGOALS)),)
    NEED_ARM_BUILD := 1
else ifneq ($(filter $(ARM_BUILD_GOALS),$(MAKECMDGOALS)),)
    NEED_ARM_BUILD := 1
endif

ifdef NEED_ARM_BUILD
    ifndef TARGET_COMPILE
        $(error TARGET_COMPILE not set)
    endif
endif

TARGET=kpimg
X86_TARGET=kpimg-x86

CC = $(TARGET_COMPILE)gcc
LD = $(TARGET_COMPILE)ld
AS = $(TARGET_COMPILE)as
OBJCOPY = $(TARGET_COMPILE)objcopy

X86_CC ?= gcc
X86_LD ?= ld
X86_OBJCOPY ?= objcopy
# Object files are per-arch; keep the x86 tree out of the way so switching
# between the two builds never reuses a foreign object.
X86_OBJDIR := .x86obj

CFLAGS += -Wall -fno-builtin -std=gnu11 -nostdinc -mgeneral-regs-only -ffixed-x18
CFLAGS += -g

X86_CFLAGS := -Wall -Wextra -Wno-unused-parameter -fno-builtin -fpie -fvisibility=hidden
X86_CFLAGS += -fno-stack-protector -fcf-protection=none -m64 -mno-red-zone
X86_CFLAGS += -mgeneral-regs-only -ffixed-r11 -std=gnu11 -nostdinc -Oz
# One function/data item per section so --gc-sections can drop the parts of the
# shared helpers this port never calls; the payload has to fit the fixed bzImage
# slot and the unused half of baselib is the largest single contributor.
X86_CFLAGS += -ffunction-sections -fdata-sections
X86_CFLAGS += -DCONFIG_X86_64

ifdef DEBUG
	CFLAGS += -DDEBUG -DMAP_DEBUG -g
	X86_CFLAGS += -DDEBUG -g
endif

ifdef ANDROID
	CFLAGS += -DANDROID
	X86_CFLAGS += -DANDROID
endif

# KPM_ONLY: build only the KPM host (supercall KPM cmds, module loader, event
# dispatch). Drops the SELinux policy/hide code and the Android user daemon.
ifdef KPM_ONLY
	CFLAGS += -DKPM_ONLY
	X86_CFLAGS += -DKPM_ONLY
endif

INCLUDE := -I. -Iinclude -Ipatch/include -Ilinux -Ilinux/include -Ilinux/arch/arm64/include -Ilinux/tools/arch/arm64/include

X86_INCLUDE := -I. -Iinclude -Ix86 -Ipatch/include -Ilinux/include -Ilinux/include/uapi/asm-generic -Ilinux/tools/arch/arm64/include

BASE_SRCS += base/setup.c
BASE_SRCS += base/setup1.S
BASE_SRCS += base/cache.S
BASE_SRCS += base/tlsf.c
BASE_SRCS += base/start.c 
BASE_SRCS += base/map.c 
BASE_SRCS += base/map1.S 
BASE_SRCS += base/hook.c 
BASE_SRCS += base/fphook.c 
BASE_SRCS += base/hotpatch.c 
BASE_SRCS += base/hmem.c 
BASE_SRCS += base/predata.c 
BASE_SRCS += base/puff/puff.c
BASE_SRCS += base/puff/setjmp_aarch64.S
BASE_SRCS += base/symbol.c 
BASE_SRCS += base/baselib.c 
BASE_SRCS += base/sha256.c 

BASE_SRCS += $(wildcard patch/*.c)
BASE_SRCS += $(wildcard patch/common/*.c)
BASE_SRCS += $(wildcard patch/module/*.c)
BASE_SRCS += $(wildcard patch/ksyms/*.c)

ifdef ANDROID
	BASE_SRCS += $(wildcard patch/android/*.c)
endif

# KPM_ONLY: SELinux policy snapshot + hide, task_ext observer, and the Android
# user daemon (su / trusted manager / AP package config / boot-stage events)
# are not part of the KPM host, so keep them out of the link.
ifdef KPM_ONLY
	BASE_SRCS := $(filter-out patch/common/accctl.c patch/common/selinux_sepolicy.c patch/common/selinux_hide.c patch/common/sucompat.c patch/common/supercmd.c patch/common/taskob.c patch/common/user_event.c patch/android/sepolicy_flags.c patch/android/userd.c,$(BASE_SRCS))
endif

SRCS += $(BASE_SRCS)
SRCS += $(LINUX_SRCS)

OBJS := $(SRCS:.c=.o)
OBJS := $(OBJS:.S=.o)

# ---- x86 payload ---------------------------------------------------------
# Only the architecture-independent helpers are shared with arm64; the hook
# engine, the hotpatch primitive and the bootstrap are x86-specific, while
# base/*.c files that are portable are compiled from the same sources.

X86_SRCS := \
	x86/setup.c \
	x86/x86_start.c \
	x86/x86_runtime.c \
	x86/x86_insn.c \
	x86/x86_hook.c \
	x86/x86_hotpatch.c \
	base/baselib.c \
	base/sha256.c \
	base/hmem.c


X86_ASM := \
	x86/entry.S

X86_OBJS := $(patsubst %.c,$(X86_OBJDIR)/%.o,$(X86_SRCS:.S=.o)) \
            $(patsubst %.S,$(X86_OBJDIR)/%.o,$(X86_ASM))

all: hdr ${TARGET} ${X86_TARGET}

${TARGET}: ${TARGET}.elf
	${OBJCOPY} -O binary -S $^ $@

${TARGET}.elf: ${OBJS}
	${LD} -nostdlib -static -no-pie -Tkpimg.lds -o $@ $^

${X86_TARGET}: ${X86_TARGET}.elf
	${X86_OBJCOPY} -O binary -S $^ $@

${X86_TARGET}.elf: ${X86_OBJS} kpimg-x86.lds
	${X86_LD} -m elf_x86_64 -nostdlib -static -no-pie --no-relax --gc-sections -Tkpimg-x86.lds -o $@ ${X86_OBJS}

$(X86_OBJDIR)/%.o: %.c
	@mkdir -p $(dir $@)
	${X86_CC} $(X86_CFLAGS) $(X86_INCLUDE) -c -o $@ $<

$(X86_OBJDIR)/%.o: %.S
	@mkdir -p $(dir $@)
	${X86_CC} $(X86_CFLAGS) $(X86_INCLUDE) -c -o $@ $<

%.o: %.c
	${CC} $(CFLAGS) $(INCLUDE) -c -O2 -o $@ $<

base/sha256.o: base/sha256.c
	${CC} $(CFLAGS) $(INCLUDE) -c -O0 -o $@ $<

base/puff/puff.o: base/puff/puff.c
	${CC} $(CFLAGS) $(INCLUDE) -c -O2 -DINFLATE_ALLOW_INVALID_DISTANCE_TOOFAR_ARRR -o $@ $<

%.o: %.S
	${CC} $(CFLAGS) $(INCLUDE) -c -o $@ $<

.PHONY: hdr x86
hdr:
	cp -Rf patch/include/uapi ../user/
	cp -f ../version ../user/
	cp -f include/preset.h ../tools/

x86: hdr ${X86_TARGET}

.PHONY: clean
clean:
	rm -rf kpimg kpimg.elf kpimg-x86 kpimg-x86.elf $(X86_OBJDIR)
	find . -name '*.o' | xargs rm -f
