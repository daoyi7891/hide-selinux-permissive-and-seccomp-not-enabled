ifndef KP_DIR
    KP_DIR = ./KernelPatch
endif

TARGET_COMPILE ?= aarch64-linux-gnu-
CC = $(TARGET_COMPILE)gcc
LD = $(TARGET_COMPILE)ld

INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

CFLAGS := -Wall -O2 -fno-PIC -fno-asynchronous-unwind-tables -fno-stack-protector -fno-common -mgeneral-regs-only -mno-outline-atomics $(INCLUDE_FLAGS)
LDFLAGS := -r

OBJS := hide_se_scp.o

all: hide_se_scp.kpm

hide_se_scp.kpm: $(OBJS)
	$(LD) $(LDFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -rf *.kpm *.o
