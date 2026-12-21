ifndef KP_DIR
    KP_DIR = ./KernelPatch
endif

TARGET_COMPILE ?= aarch64-linux-gnu-
CC = $(TARGET_COMPILE)gcc
LD = $(TARGET_COMPILE)ld

INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

# 严格遵循 KernelPatch 0.13.x KPM 编译选项
CFLAGS := -Wall -O2 -fno-PIC -fno-asynchronous-unwind-tables -fno-stack-protector -fno-common -mgeneral-regs-only -mno-outline-atomics -ffreestanding $(INCLUDE_FLAGS)

# 检查官方 SDK 是否包含 kpm.lds 链接脚本
LDS_FILE := $(wildcard $(KP_DIR)/kernel/patch/kpm/kpm.lds $(KP_DIR)/kpms/kpm.lds)
ifneq ($(LDS_FILE),)
    LDFLAGS := -r -T $(firstword $(LDS_FILE))
else
    LDFLAGS := -r
endif

OBJS := hide_se_scp.o

all: hide_se_scp.kpm

hide_se_scp.kpm: $(OBJS)
	$(LD) $(LDFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -rf *.kpm *.o
