#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <kallsyms.h>
#include <hook.h>
#include <kputils.h>

KPM_NAME("path_hide_redirect");
KPM_VERSION("14.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("github-daoyi7891");
KPM_DESCRIPTION("Zero-struct-offset safe dir hide for MT6762");

#define MAX_RULES 32
#define MAX_PATH_LEN 256

struct hide_rule {
    int active;
    char src_path[MAX_PATH_LEN];
    char src_name[96];
};

static struct hide_rule rules[MAX_RULES];
static int rule_count = 0;
static int hide_enabled = 1;

static void *orig_filldir64 = 0;
static void *orig_filldir = 0;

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

static void extract_name(const char *full, char *name_out)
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
    my_strcpy(name_out, (last_slash >= 0) ? (full + last_slash + 1) : full, 96);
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

    char kw_hide[] = "hide";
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
    extract_name(p1, rules[slot].src_name);
}

// filldir64 / filldir 第 2 个参数直接是 const char *name，第 3 个参数直接是 int namlen
// 完全不解引用任何内核结构体，零偏移风险！
static void check_filldir(hook_fargs6_t *args)
{
    if (!hide_enabled || rule_count == 0) return;

    const char *name = (const char *)args->arg1;
    int namlen = (int)args->arg2;
    if (!name || namlen <= 0 || namlen >= 96) return;

    int i;
    for (i = 0; i < MAX_RULES; i++) {
        if (!rules[i].active) continue;
        unsigned long rlen = my_strlen(rules[i].src_name);
        if ((int)rlen == namlen && my_strncmp(name, rules[i].src_name, rlen) == 0) {
            args->skip_origin = 1;
            args->ret = 0;
            return;
        }
    }
}

static void before_filldir64(hook_fargs6_t *args, void *udata)
{
    check_filldir(args);
}

static void before_filldir(hook_fargs6_t *args, void *udata)
{
    check_filldir(args);
}

static long hide_ctl0(const char *args, char *out_msg, int outlen)
{
    if (!args) return -1;

    char kw_clear[] = "clear";
    char kw_off[] = "off";
    char kw_on[] = "on";

    if (my_strcmp(args, kw_clear) == 0) {
        memset(rules, 0, sizeof(rules));
        rule_count = 0;
        if (out_msg && outlen > 10) {
            char msg[] = "cleared\n";
            compat_copy_to_user(out_msg, msg, 9);
        }
        return 0;
    }
    if (my_strcmp(args, kw_off) == 0) {
        hide_enabled = 0;
        return 0;
    }
    if (my_strcmp(args, kw_on) == 0) {
        hide_enabled = 1;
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

    if (out_msg && outlen > 16) {
        char msg[] = "ok\n";
        compat_copy_to_user(out_msg, msg, 4);
    }
    return 0;
}

static long hide_init(const char *args, const char *event, void *reserved)
{
    memset(rules, 0, sizeof(rules));

    char sym_fd64[] = "filldir64";
    char sym_fd[]   = "filldir";

    orig_filldir64 = (void *)kallsyms_lookup_name(sym_fd64);
    if (orig_filldir64) {
        hook_wrap(orig_filldir64, 6, before_filldir64, 0, 0);
    }

    orig_filldir = (void *)kallsyms_lookup_name(sym_fd);
    if (orig_filldir) {
        hook_wrap(orig_filldir, 6, before_filldir, 0, 0);
    }

    return 0;
}

static long hide_exit(void *reserved)
{
    if (orig_filldir64) {
        hook_unwrap(orig_filldir64, before_filldir64, 0);
    }
    if (orig_filldir) {
        hook_unwrap(orig_filldir, before_filldir, 0);
    }
    return 0;
}

KPM_INIT(hide_init);
KPM_CTL0(hide_ctl0);
KPM_EXIT(hide_exit);
