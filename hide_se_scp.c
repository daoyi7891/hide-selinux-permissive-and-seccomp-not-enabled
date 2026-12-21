#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <linux/err.h>
#include <linux/string.h>
#include <kallsyms.h>
#include <hook.h>
#include <kputils.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <uapi/asm-generic/errno.h>

KPM_NAME("hide_selinux_seccomp_mt6762");
KPM_VERSION("2.2.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("User");
KPM_DESCRIPTION("Full SELinux Enforcing & Seccomp Spoof for MT6762 4.19");

static void *orig_sel_read_enforce = NULL;
static void *orig_prctl_get_seccomp = NULL;
static void *orig_seq_read = NULL;

// 动态查找内核原生的 _copy_from_user (兼容 ARM64 4.19 内核)
typedef unsigned long (*copy_from_user_t)(void *to, const void __user *from, unsigned long n);
static copy_from_user_t kf_copy_from_user = NULL;

// 在 KernelPatch SDK 中，current_uid() 直接返回 uid_t 整数
static inline bool is_target_app(void)
{
    return (current_uid() >= 10000);
}

// 在缓冲区中查找并替换字符串（不足部分用空格填充，保持长度严格一致）
static void patch_str_padded(char *buf, size_t len, const char *target, const char *replacement)
{
    size_t tlen = strlen(target);
    size_t rlen = strlen(replacement);
    size_t i;

    if (len < tlen || rlen > tlen) return;

    for (i = 0; i <= len - tlen; i++) {
        if (memcmp(buf + i, target, tlen) == 0) {
            memcpy(buf + i, replacement, rlen);
            if (tlen > rlen) {
                memset(buf + i + rlen, ' ', tlen - rlen);
            }
        }
    }
}

// 1. 拦截 /sys/fs/selinux/enforce 读取 -> 强制返回 '1'
static void after_sel_read_enforce(hook_fargs4_t *args, void *udata)
{
    ssize_t ret = (ssize_t)args->ret;
    char __user *buf = (char __user *)args->arg1;

    if (ret > 0 && buf && is_target_app() && kf_copy_from_user) {
        char kbuf[4] = {0};
        if (kf_copy_from_user(kbuf, buf, 1) == 0 && kbuf[0] == '0') {
            kbuf[0] = '1';
            compat_copy_to_user(buf, kbuf, 1);
        }
    }
}

// 2. 拦截 prctl(PR_GET_SECCOMP) -> 强制返回 2 (SECCOMP_MODE_FILTER)
static void after_prctl_get_seccomp(hook_fargs0_t *args, void *udata)
{
    if ((int)args->ret == 0 && is_target_app()) {
        args->ret = 2;
    }
}

// 3. 拦截 seq_read，直接根据特征关键字过滤 status / cmdline / mounts
// 不依赖 struct file 内部字段，100% 兼容 MT6762 4.19 结构体布局
static void after_seq_read(hook_fargs4_t *args, void *udata)
{
    ssize_t ret = (ssize_t)args->ret;
    char __user *ubuf = (char __user *)args->arg1;

    if (ret <= 0 || ret > 4096 || !ubuf || !is_target_app() || !kf_copy_from_user) {
        return;
    }

    char kbuf[4096];
    if (kf_copy_from_user(kbuf, ubuf, ret) == 0) {
        bool modified = false;

        // 特征 1: /proc/[pid]/status 中的 Seccomp 字段
        if (memmem(kbuf, ret, "Seccomp:\t0", 10)) {
            patch_str_padded(kbuf, ret, "Seccomp:\t0", "Seccomp:\t2");
            patch_str_padded(kbuf, ret, "Seccomp_filters:\t0", "Seccomp_filters:\t1");
            modified = true;
        }

        // 特征 2: /proc/cmdline 中的 SELinux 启动参数
        if (memmem(kbuf, ret, "selinux=", 8)) {
            patch_str_padded(kbuf, ret, "androidboot.selinux=permissive", "androidboot.selinux=enforcing ");
            patch_str_padded(kbuf, ret, "androidboot.selinux=disabled", "                            ");
            patch_str_padded(kbuf, ret, "selinux=0", "selinux=1");
            modified = true;
        }

        // 特征 3: /proc/mounts 中的模拟挂载类型
        if (memmem(kbuf, ret, "tmpfs /sys/fs/selinux tmpfs", 27)) {
            patch_str_padded(kbuf, ret, "tmpfs /sys/fs/selinux tmpfs", "selinuxfs /sys/fs/selinux selinuxfs");
            modified = true;
        }

        if (modified) {
            compat_copy_to_user(ubuf, kbuf, ret);
        }
    }
}

static long hide_init(const char *args, const char *event, void *__user reserved)
{
    // 查找内核 copy_from_user 符号 (4.19 ARM64 通常为 __arch_copy_from_user 或 _copy_from_user)
    kf_copy_from_user = (copy_from_user_t)kallsyms_lookup_name("__arch_copy_from_user");
    if (!kf_copy_from_user) {
        kf_copy_from_user = (copy_from_user_t)kallsyms_lookup_name("_copy_from_user");
    }

    orig_sel_read_enforce = (void *)kallsyms_lookup_name("sel_read_enforce");
    if (orig_sel_read_enforce) {
        hook_wrap4(orig_sel_read_enforce, NULL, after_sel_read_enforce, NULL);
    }

    orig_prctl_get_seccomp = (void *)kallsyms_lookup_name("prctl_get_seccomp");
    if (orig_prctl_get_seccomp) {
        hook_wrap0(orig_prctl_get_seccomp, NULL, after_prctl_get_seccomp, NULL);
    }

    orig_seq_read = (void *)kallsyms_lookup_name("seq_read");
    if (orig_seq_read) {
        hook_wrap4(orig_seq_read, NULL, after_seq_read, NULL);
    }

    pr_info("[hide_se_scp] MT6762 Full Hide initialized\n");
    return 0;
}

static long hide_exit(void *__user reserved)
{
    if (orig_sel_read_enforce) {
        hook_unwrap(orig_sel_read_enforce, NULL, after_sel_read_enforce);
    }
    if (orig_prctl_get_seccomp) {
        hook_unwrap(orig_prctl_get_seccomp, NULL, after_prctl_get_seccomp);
    }
    if (orig_seq_read) {
        hook_unwrap(orig_seq_read, NULL, after_seq_read);
    }
    return 0;
}

KPM_INIT(hide_init);
KPM_EXIT(hide_exit);
