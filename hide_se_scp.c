#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <kallsyms.h>
#include <hook.h>
#include <kputils.h>

KPM_NAME("hide_selinux_seccomp");
KPM_VERSION("4.1.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("User");
KPM_DESCRIPTION("Spoof SELinux Enforcing & Seccomp Filter for MT6762");

static void *orig_sel_read_enforce = NULL;
static void *orig_prctl_get_seccomp = NULL;
static void *orig_seq_read = NULL;

typedef unsigned long (*copy_from_user_t)(void *to, const void __user *from, unsigned long n);
typedef unsigned long (*copy_to_user_t)(void __user *to, const void *from, unsigned long n);

static copy_from_user_t kf_copy_from_user = NULL;
static copy_to_user_t kf_copy_to_user = NULL;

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

// 1. 拦截 /sys/fs/selinux/enforce -> 将 '0' (Permissive) 替换为 '1' (Enforcing)
static void after_sel_read_enforce(hook_fargs4_t *args, void *udata)
{
    ssize_t ret = (ssize_t)args->ret;
    char __user *buf = (char __user *)args->arg1;

    if (ret > 0 && buf && kf_copy_from_user && kf_copy_to_user) {
        char kbuf[4] = {0};
        if (kf_copy_from_user(kbuf, buf, 1) == 0 && kbuf[0] == '0') {
            kbuf[0] = '1';
            kf_copy_to_user(buf, kbuf, 1);
        }
    }
}

// 2. 拦截 prctl(PR_GET_SECCOMP) -> 将 0 (未开启) 替换为 2 (过滤模式)
static void after_prctl_get_seccomp(hook_fargs0_t *args, void *udata)
{
    if ((int)args->ret == 0) {
        args->ret = 2;
    }
}

// 3. 拦截 seq_read，过滤 /proc/[pid]/status 与 /proc/cmdline 泄漏
static void after_seq_read(hook_fargs4_t *args, void *udata)
{
    ssize_t ret = (ssize_t)args->ret;
    char __user *ubuf = (char __user *)args->arg1;
    ssize_t offset = 0;

    if (ret <= 0 || ret > 8192 || !ubuf || !kf_copy_from_user || !kf_copy_to_user) {
        return;
    }

    char s_sec[]  = "Seccomp:\t0";
    char r_sec[]  = "Seccomp:\t2";
    char s_flt[]  = "Seccomp_filters:\t0";
    char r_flt[]  = "Seccomp_filters:\t1";
    char s_sel[]  = "selinux=";
    char s_perm[] = "androidboot.selinux=permissive";
    char r_perm[] = "androidboot.selinux=enforcing ";
    char s_dis[]  = "androidboot.selinux=disabled";
    char r_dis[]  = "                            ";
    char s_s0[]   = "selinux=0";
    char r_s0[]   = "selinux=1";

    while (offset < ret) {
        size_t chunk = (ret - offset > 512) ? 512 : (size_t)(ret - offset);
        char kbuf[512];

        if (kf_copy_from_user(kbuf, ubuf + offset, chunk) == 0) {
            bool modified = false;

            if (my_memmem(kbuf, chunk, s_sec, 10)) {
                patch_str_padded(kbuf, chunk, s_sec, r_sec);
                patch_str_padded(kbuf, chunk, s_flt, r_flt);
                modified = true;
            }

            if (my_memmem(kbuf, chunk, s_sel, 8)) {
                patch_str_padded(kbuf, chunk, s_perm, r_perm);
                patch_str_padded(kbuf, chunk, s_dis, r_dis);
                patch_str_padded(kbuf, chunk, s_s0, r_s0);
                modified = true;
            }

            if (modified) {
                kf_copy_to_user(ubuf + offset, kbuf, chunk);
            }
        }
        if (offset + 512 >= ret) break;
        offset += 480;
    }
}

static long hide_init(const char *args, const char *event, void *__user reserved)
{
    char sym_cfu1[] = "__arch_copy_from_user";
    char sym_cfu2[] = "_copy_from_user";
    char sym_ctu1[] = "__arch_copy_to_user";
    char sym_ctu2[] = "_copy_to_user";
    char sym_sel[]  = "sel_read_enforce";
    char sym_scp[]  = "prctl_get_seccomp";
    char sym_seq[]  = "seq_read";

    kf_copy_from_user = (copy_from_user_t)kallsyms_lookup_name(sym_cfu1);
    if (!kf_copy_from_user) {
        kf_copy_from_user = (copy_from_user_t)kallsyms_lookup_name(sym_cfu2);
    }

    kf_copy_to_user = (copy_to_user_t)kallsyms_lookup_name(sym_ctu1);
    if (!kf_copy_to_user) {
        kf_copy_to_user = (copy_to_user_t)kallsyms_lookup_name(sym_ctu2);
    }

    orig_sel_read_enforce = (void *)kallsyms_lookup_name(sym_sel);
    if (orig_sel_read_enforce) {
        hook_wrap4(orig_sel_read_enforce, NULL, after_sel_read_enforce, NULL);
    }

    orig_prctl_get_seccomp = (void *)kallsyms_lookup_name(sym_scp);
    if (orig_prctl_get_seccomp) {
        hook_wrap0(orig_prctl_get_seccomp, NULL, after_prctl_get_seccomp, NULL);
    }

    orig_seq_read = (void *)kallsyms_lookup_name(sym_seq);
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
