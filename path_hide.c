#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <kallsyms.h>
#include <hook.h>
#include <kputils.h>
#include <linux/cred.h>
#include <linux/sched.h>

KPM_NAME("path_hide_redirect");
KPM_VERSION("8.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("github-daoyi7891");
KPM_DESCRIPTION("Ultra-safe VFS path hide for MT6762 4.19");

#define MAX_RULES 32
#define MAX_PATH_LEN 256

struct hide_rule {
    int active;
    char src_path[MAX_PATH_LEN];
};

static struct hide_rule rules[MAX_RULES];
static int rule_count = 0;
static int hide_for_root = 0;

static void *orig_user_path_at_empty = 0;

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

static void add_single_rule(const char *line)
{
    char p1[MAX_PATH_LEN];
    char op[16];
    unsigned long i = 0, j = 0;

    memset(p1, 0, sizeof(p1));
    memset(op, 0, sizeof(op));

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
}

// 挂钩 user_path_at_empty(int dfd, const char __user *name, unsigned flags, struct path *path, int *empty)
// stat、access、lstat 等所有探测路径存在性的操作均汇总到此函数，只读检查并返回 -ENOENT，绝对不改任何内存
static void before_user_path_at_empty(hook_fargs5_t *args, void *udata)
{
    const char *uname = (const char *)args->arg1;
    if (!uname || rule_count == 0 || !should_apply_hide() || !kf_copy_from_user) {
        return;
    }

    char kpath[MAX_PATH_LEN];
    memset(kpath, 0, MAX_PATH_LEN);
    if (kf_copy_from_user(kpath, uname, MAX_PATH_LEN - 1) != 0) {
        if (kpath[0] != '/') return;
    }

    int i;
    for (i = 0; i < MAX_RULES; i++) {
        if (!rules[i].active) continue;

        unsigned long slen = my_strlen(rules[i].src_path);
        if (my_strcmp(kpath, rules[i].src_path) == 0 ||
            (my_strncmp(kpath, rules[i].src_path, slen) == 0 && kpath[slen] == '/')) {
            args->skip_origin = 1;
            args->ret = -2; // -ENOENT (文件或文件夹不存在)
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

    char line[MAX_PATH_LEN + 32];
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
    char sym_upat[] = "user_path_at_empty";

    kf_copy_from_user = (copy_from_user_t)kallsyms_lookup_name(sym_cfu1);
    if (!kf_copy_from_user) {
        kf_copy_from_user = (copy_from_user_t)kallsyms_lookup_name(sym_cfu2);
    }

    orig_user_path_at_empty = (void *)kallsyms_lookup_name(sym_upat);
    if (orig_user_path_at_empty) {
        hook_wrap(orig_user_path_at_empty, 5, before_user_path_at_empty, 0, 0);
    }

    if (args && args[0]) {
        hide_ctl0(args, 0, 0);
    }

    return 0;
}

static long hide_exit(void *reserved)
{
    if (orig_user_path_at_empty) {
        hook_unwrap(orig_user_path_at_empty, before_user_path_at_empty, 0);
    }
    return 0;
}

KPM_INIT(hide_init);
KPM_CTL0(hide_ctl0);
KPM_EXIT(hide_exit);
