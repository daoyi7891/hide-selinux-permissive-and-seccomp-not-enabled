#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <kallsyms.h>
#include <hook.h>
#include <syscall.h>
#include <kputils.h>
#include <linux/cred.h>
#include <linux/sched.h>

KPM_NAME("path_hide_redirect");
KPM_VERSION("6.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("github-daoyi7891");
KPM_DESCRIPTION("Read-only user memory safe path hide & redirect");

#define MAX_RULES 32
#define MAX_PATH_LEN 256

#define SYS_FACCESSAT_NR  48
#define SYS_OPENAT_NR     56
#define SYS_NEWFSTATAT_NR 79

struct hide_rule {
    int active;
    int is_redirect;
    char src_path[MAX_PATH_LEN];
    char src_dir[MAX_PATH_LEN];
    char dst_path[MAX_PATH_LEN];
};

static struct hide_rule rules[MAX_RULES];
static int rule_count = 0;
static int hide_for_root = 0;

static int hooked_openat = 0;
static int hooked_faccessat = 0;
static int hooked_newfstatat = 0;
static void *orig_getname_flags = 0;

typedef unsigned long (*copy_from_user_t)(void *to, const void *from, unsigned long n);
static copy_from_user_t kf_copy_from_user = 0;

void *memset(void *s, int c, unsigned long n)
{
    unsigned char *p = (unsigned char *)s;
    unsigned long i;
    for (i = 0; i < n; i++) p[i] = (unsigned char)c;
    return s;
}

void *memcpy(void *dest, const void *src, unsigned long n)
{
    unsigned char *d = (unsigned char *)dest;
    const unsigned char *s = (const unsigned char *)src;
    unsigned long i;
    for (i = 0; i < n; i++) d[i] = s[i];
    return dest;
}

static unsigned long my_strlen(const char *s)
{
    unsigned long len = 0;
    while (s[len]) len++;
    return len;
}

static int my_strcmp(const char *s1, const char *s2)
{
    while (*s1 && (*s1 == *s2)) {
        s1++;
        s2++;
    }
    return *(const unsigned char *)s1 - *(const unsigned char *)s2;
}

static int my_strncmp(const char *s1, const char *s2, unsigned long n)
{
    unsigned long i;
    for (i = 0; i < n; i++) {
        if (s1[i] != s2[i]) return (unsigned char)s1[i] - (unsigned char)s2[i];
        if (s1[i] == 0) return 0;
    }
    return 0;
}

static void my_strcpy(char *dst, const char *src, unsigned long max_len)
{
    unsigned long i = 0;
    while (src[i] && i + 1 < max_len) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = 0;
}

static inline int should_apply_hide(void)
{
    if (hide_for_root) return 1;
    return (current_uid() >= 10000);
}

static void get_parent_dir(const char *full, char *dir_out)
{
    unsigned long len = my_strlen(full);
    long last_slash = -1;
    long i;

    for (i = (long)len - 1; i >= 0; i--) {
        if (full[i] == '/') {
            last_slash = i;
            break;
        }
    }

    if (last_slash <= 0) {
        dir_out[0] = '/';
        dir_out[1] = 0;
    } else {
        unsigned long dlen = (unsigned long)last_slash;
        if (dlen >= MAX_PATH_LEN) dlen = MAX_PATH_LEN - 1;
        memcpy(dir_out, full, dlen);
        dir_out[dlen] = 0;
    }
}

static void add_single_rule(const char *line)
{
    char p1[MAX_PATH_LEN];
    char op[16];
    char p2[MAX_PATH_LEN];
    unsigned long i = 0, j = 0;

    memset(p1, 0, sizeof(p1));
    memset(op, 0, sizeof(op));
    memset(p2, 0, sizeof(p2));

    while (line[i] == ' ' || line[i] == '\t' || line[i] == '\r') i++;
    if (line[i] == 0) return;

    while (line[i] && line[i] != ' ' && line[i] != '\t' && line[i] != '\r' && j + 1 < MAX_PATH_LEN) {
        p1[j++] = line[i++];
    }
    p1[j] = 0;
    if (j > 1 && p1[j - 1] == '/') p1[j - 1] = 0;

    char kw_root[] = "root";
    char kw_noroot[] = "noroot";
    char kw_hide[] = "hide";

    if (my_strcmp(p1, kw_root) == 0) {
        hide_for_root = 1;
        return;
    }
    if (my_strcmp(p1, kw_noroot) == 0) {
        hide_for_root = 0;
        return;
    }

    while (line[i] == ' ' || line[i] == '\t') i++;
    j = 0;
    while (line[i] && line[i] != ' ' && line[i] != '\t' && line[i] != '\r' && j + 1 < 16) {
        op[j++] = line[i++];
    }
    op[j] = 0;

    if (my_strcmp(op, kw_hide) != 0 || p1[0] != '/') return;

    while (line[i] == ' ' || line[i] == '\t') i++;
    j = 0;
    while (line[i] && line[i] != ' ' && line[i] != '\t' && line[i] != '\r' && j + 1 < MAX_PATH_LEN) {
        p2[j++] = line[i++];
    }
    p2[j] = 0;
    if (j > 1 && p2[j - 1] == '/') p2[j - 1] = 0;

    int slot = -1;
    int k;
    for (k = 0; k < MAX_RULES; k++) {
        if (rules[k].active && my_strcmp(rules[k].src_path, p1) == 0) {
            slot = k;
            break;
        }
    }
    if (slot == -1) {
        for (k = 0; k < MAX_RULES; k++) {
            if (!rules[k].active) {
                slot = k;
                rule_count++;
                break;
            }
        }
    }
    if (slot == -1) return;

    rules[slot].active = 1;
    my_strcpy(rules[slot].src_path, p1, MAX_PATH_LEN);
    get_parent_dir(p1, rules[slot].src_dir);

    if (p2[0] != 0) {
        rules[slot].is_redirect = 1;
        if (p2[0] != '/') {
            unsigned long dlen = my_strlen(rules[slot].src_dir);
            my_strcpy(rules[slot].dst_path, rules[slot].src_dir, MAX_PATH_LEN);
            if (dlen + 1 < MAX_PATH_LEN) {
                rules[slot].dst_path[dlen] = '/';
                my_strcpy(rules[slot].dst_path + dlen + 1, p2, MAX_PATH_LEN - dlen - 1);
            }
        } else {
            my_strcpy(rules[slot].dst_path, p2, MAX_PATH_LEN);
        }
    } else {
        rules[slot].is_redirect = 0;
        rules[slot].dst_path[0] = 0;
    }
}

// 1. 原子拦截 openat / faccessat / newfstatat 的彻底隐藏规则（绝不写入只读用户态指针）
static void handle_hide_syscall(hook_fargs4_t *args)
{
    if (rule_count == 0 || !should_apply_hide() || !kf_copy_from_user) return;

    const char *ufilename = (const char *)syscall_argn(args, 1);
    if (!ufilename) return;

    char kpath[MAX_PATH_LEN];
    memset(kpath, 0, MAX_PATH_LEN);
    if (kf_copy_from_user(kpath, ufilename, MAX_PATH_LEN - 1) != 0) {
        if (kpath[0] != '/') return;
    }

    int i;
    for (i = 0; i < MAX_RULES; i++) {
        if (!rules[i].active || rules[i].is_redirect) continue;

        unsigned long slen = my_strlen(rules[i].src_path);
        if (my_strcmp(kpath, rules[i].src_path) == 0 ||
            (my_strncmp(kpath, rules[i].src_path, slen) == 0 && kpath[slen] == '/')) {
            args->skip_origin = 1;
            args->ret = -2; // -ENOENT
            break;
        }
    }
}

static void before_openat(hook_fargs4_t *args, void *udata)
{
    handle_hide_syscall(args);
}

static void before_faccessat(hook_fargs4_t *args, void *udata)
{
    handle_hide_syscall(args);
}

static void before_newfstatat(hook_fargs4_t *args, void *udata)
{
    handle_hide_syscall(args);
}

// 2. 在内核刚分配出可写副本的 getname_flags 返回处处理重定向（安全修改内核可写缓冲区）
// struct filename *getname_flags(const char __user *filename, int flags, int *empty)
static void after_getname_flags(hook_fargs3_t *args, void *udata)
{
    void *res = (void *)args->ret;
    // 排除错误指针 (IS_ERR)
    if (!res || (unsigned long)res >= (unsigned long)-4095L) return;
    if (rule_count == 0 || !should_apply_hide()) return;

    const char **name_ptr = (const char **)res;
    char *kname = (char *)(*name_ptr);
    if (!kname || kname[0] != '/') return;

    int i;
    for (i = 0; i < MAX_RULES; i++) {
        if (!rules[i].active || !rules[i].is_redirect) continue;

        unsigned long slen = my_strlen(rules[i].src_path);
        if (my_strcmp(kname, rules[i].src_path) == 0 ||
            (my_strncmp(kname, rules[i].src_path, slen) == 0 && kname[slen] == '/')) {
            unsigned long dlen = my_strlen(rules[i].dst_path);
            // getname_flags 分配的内核缓冲固定为 PATH_MAX (4096 字节) 可写内存，直接安全覆盖
            char suffix[MAX_PATH_LEN];
            suffix[0] = 0;
            if (kname[slen] == '/') {
                my_strcpy(suffix, kname + slen, MAX_PATH_LEN);
            }
            my_strcpy(kname, rules[i].dst_path, MAX_PATH_LEN);
            if (suffix[0] != 0 && dlen + 1 < MAX_PATH_LEN) {
                my_strcpy(kname + dlen, suffix, MAX_PATH_LEN - dlen);
            }
            break;
        }
    }
}

static long hide_ctl0(const char *args, char *out_msg, int outlen)
{
    if (!args) return -1;

    char kw_clear[] = "clear";
    if (my_strcmp(args, kw_clear) == 0) {
        memset(rules, 0, sizeof(rules));
        rule_count = 0;
        if (out_msg && outlen > 10) {
            char msg[] = "cleared\n";
            compat_copy_to_user(out_msg, msg, 9);
        }
        return 0;
    }

    char line[MAX_PATH_LEN * 2 + 16];
    unsigned long i = 0, j = 0;
    while (1) {
        char c = args[i];
        if (c == '\n' || c == 0) {
            line[j] = 0;
            if (j > 0) {
                add_single_rule(line);
            }
            j = 0;
            if (c == 0) break;
        } else if (j + 1 < sizeof(line)) {
            line[j++] = c;
        }
        i++;
    }

    if (out_msg && outlen > 24) {
        if (hide_for_root) {
            char msg[] = "ok (mode: root)\n";
            compat_copy_to_user(out_msg, msg, 17);
        } else {
            char msg[] = "ok (mode: noroot)\n";
            compat_copy_to_user(out_msg, msg, 19);
        }
    }
    return 0;
}

static long hide_init(const char *args, const char *event, void *reserved)
{
    memset(rules, 0, sizeof(rules));

    char sym_cfu1[] = "__arch_copy_from_user";
    char sym_cfu2[] = "_copy_from_user";
    char sym_gn[]   = "getname_flags";

    kf_copy_from_user = (copy_from_user_t)kallsyms_lookup_name(sym_cfu1);
    if (!kf_copy_from_user) {
        kf_copy_from_user = (copy_from_user_t)kallsyms_lookup_name(sym_cfu2);
    }

    if (hook_syscalln(SYS_OPENAT_NR, 4, before_openat, 0, 0) == HOOK_NO_ERR) {
        hooked_openat = 1;
    }
    if (hook_syscalln(SYS_FACCESSAT_NR, 4, before_faccessat, 0, 0) == HOOK_NO_ERR) {
        hooked_faccessat = 1;
    }
    if (hook_syscalln(SYS_NEWFSTATAT_NR, 4, before_newfstatat, 0, 0) == HOOK_NO_ERR) {
        hooked_newfstatat = 1;
    }
    orig_getname_flags = (void *)kallsyms_lookup_name(sym_gn);
if (orig_getname_flags) {
hook_wrap(orig_getname_flags, 3, 0, after_getname_flags, 0);
}
if (args && args[0]) {
hide_ctl0(args, 0, 0);
}
return 0;
}
static long hide_exit(void *reserved)
{
if (hooked_openat) {
unhook_syscalln(SYS_OPENAT_NR, before_openat, 0);
hooked_openat = 0;
}
if (hooked_faccessat) {
unhook_syscalln(SYS_FACCESSAT_NR, before_faccessat, 0);
hooked_faccessat = 0;
}
if (hooked_newfstatat) {
unhook_syscalln(SYS_NEWFSTATAT_NR, before_newfstatat, 0);
hooked_newfstatat = 0;
}
if (orig_getname_flags) {
hook_unwrap(orig_getname_flags, 0, after_getname_flags);
}
return 0;
}
KPM_INIT(hide_init);
KPM_CTL0(hide_ctl0);
KPM_EXIT(hide_exit);
