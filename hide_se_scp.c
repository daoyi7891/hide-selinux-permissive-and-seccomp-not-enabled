#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <kallsyms.h>
#include <hook.h>
#include <kputils.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <kpmalloc.h>

KPM_NAME("hide_selinux_seccomp_mt6762");
KPM_VERSION("2.4.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("User");
KPM_DESCRIPTION("Zero-dependency SELinux & Seccomp Hide for MT6762 4.19");

static void *orig_sel_read_enforce = NULL;
static void *orig_prctl_get_seccomp = NULL;
static void *orig_seq_read = NULL;

typedef unsigned long (*copy_from_user_t)(void *to, const void __user *from, unsigned long n);
static copy_from_user_t kf_copy_from_user = NULL;

// --- 纯手写基础内存函数，避免内核符号缺失导致加载报 -1 ---
static size_t my_strlen(const char *s)
{
    size_t len = 0;
    while (s[len]) len++;
    return len;
}

static int my_memcmp(const void *s1, const void *s2, size_t n)
{
    const unsigned char *p1 = (const unsigned char *)s1;
    const unsigned char *p2 = (const unsigned char *)s2;
    size_t i;
    for (i = 0; i < n; i++) {
        if (p1[i] != p2[i]) return (int)p1[i] - (int)p2[i];
    }
    return 0;
}

static void my_memcpy(void *dest, const void *src, size_t n)
{
    unsigned char *d = (unsigned char *)dest;
    const unsigned char *s = (const unsigned char *)src;
    size_t i;
    for (i = 0; i < n; i++) d[i] = s[i];
}

static void my_memset(void *s, int c, size_t n)
{
    unsigned char *p = (unsigned char *)s;
    size_t i;
    for (i = 0; i < n; i++) p[i] = (unsigned char)c;
}

static void *my_memmem(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen)
{
    const char *h = (const char *)haystack;
    const char *n = (const char *)needle;
    size_t i;

    if (needlelen == 0) return (void *)h;
    if (haystacklen < needlelen) return NULL;

    for (i = 0; i <= haystacklen - needlelen; i++) {
        if (my_memcmp(h + i, n, needlelen) == 0) {
            return (void *)(h + i);
        }
    }
    return NULL;
}

static void patch_str_padded(char *buf, size_t len, const char *target, const char *replacement)
{
    size_t tlen = my_strlen(target);
    size_t rlen = my_strlen(replacement);
    size_t i;

    if (len < tlen || rlen > tlen) return;

    for (i = 0; i <= len - tlen; i++) {
        if (my_memcmp(buf + i, target, tlen) == 0) {
            my_memcpy(buf + i, replacement, rlen);
            if (tlen > rlen) {
                my_memset(buf + i + rlen, ' ', tlen - rlen);
            }
        }
    }
}

static inline bool is_target_app(void)
{
    return (current_uid() >= 10000);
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

// 2. 拦截 prctl(PR_GET_SECCOMP) -> 强制返回 2
static void after_prctl_get_seccomp(hook_fargs0_t *args, void *udata)
{
    if ((int)args->ret == 0 && is_target_app()) {
        args->ret = 2;
    }
}

// 3. 拦截 seq_read，改用动态内存 kp_malloc 避免大栈帧
static void after_seq_read(hook_fargs4_t *args, void *udata)
{
    ssize_t ret = (ssize_t)args->ret;
    char __user *ubuf = (char __user *)args->arg1;
    char *kbuf = NULL;

    if (ret <= 0 || ret > 4096 || !ubuf || !is_target_app() || !kf_copy_from_user) {
        return;
    }

    kbuf = (char *)kp_malloc(ret);
    if (!kbuf) return;

    if (kf_copy_from_user(kbuf, ubuf, ret) == 0) {
        bool modified = false;

        if (my_memmem(kbuf, ret, "Seccomp:\t0", 10)) {
            patch_str_padded(kbuf, ret, "Seccomp:\t0", "Seccomp:\t2");
            patch_str_padded(kbuf, ret, "Seccomp_filters:\t0", "Seccomp_filters:\t1");
            modified = true;
        }

        if (my_memmem(kbuf, ret, "selinux=", 8)) {
            patch_str_padded(kbuf, ret, "androidboot.selinux=permissive", "androidboot.selinux=enforcing ");
            patch_str_padded(kbuf, ret, "androidboot.selinux=disabled", "                            ");
            patch_str_padded(kbuf, ret, "selinux=0", "selinux=1");
            modified = true;
        }

        if (modified) {
            compat_copy_to_user(ubuf, kbuf, ret);
        }
    }

    kp_free(kbuf);
}

static long hide_init(const char *args, const char *event, void *__user reserved)
{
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
