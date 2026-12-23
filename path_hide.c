#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <kallsyms.h>
#include <hook.h>
#include <kputils.h>
#include <linux/cred.h>
#include <linux/sched.h>

KPM_NAME("path_hide_redirect");
KPM_VERSION("2.3.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("github-daoyi7891");
KPM_DESCRIPTION("Safe Hide/Redirect files & dirs (open/stat/filldir64)");

#define MAX_RULES 32
#define MAX_PATH_LEN 160

struct hide_rule {
    int active;
    int is_redirect; // 0 = 彻底隐藏, 1 = 重定向
    char src_path[MAX_PATH_LEN];
    char src_dir[MAX_PATH_LEN];
    char src_name[96];
    char dst_path[MAX_PATH_LEN];
};

static struct hide_rule rules[MAX_RULES];
static int rule_count = 0;
static int hide_for_root = 0;

static void *orig_do_filp_open = 0;
static void *orig_vfs_statx = 0;
static void *orig_filldir64 = 0;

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

static void split_path(const char *full, char *dir_out, char *name_out)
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
        my_strcpy(name_out, (last_slash == 0) ? (full + 1) : full, 96);
    } else {
        unsigned long dlen = (unsigned long)last_slash;
        if (dlen >= MAX_PATH_LEN) dlen = MAX_PATH_LEN - 1;
        memcpy(dir_out, full, dlen);
        dir_out[dlen] = 0;
        my_strcpy(name_out, full + last_slash + 1, 96);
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

    if (my_strcmp(p1, "root") == 0) {
        hide_for_root = 1;
        return;
    }
    if (my_strcmp(p1, "noroot") == 0) {
        hide_for_root = 0;
        return;
    }

    while (line[i] == ' ' || line[i] == '\t') i++;
    j = 0;
    while (line[i] && line[i] != ' ' && line[i] != '\t' && line[i] != '\r' && j + 1 < 16) {
        op[j++] = line[i++];
    }
    op[j] = 0;

    if (my_strcmp(op, "hide") != 0 || p1[0] != '/') return;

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
    split_path(p1, rules[slot].src_dir, rules[slot].src_name);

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

// 1. 挂钩 do_filp_open
static char fake_hidden_path[] = "/__kpm_hidden_nonexistent__";
static char redirect_pool[8][MAX_PATH_LEN];
static unsigned int pool_idx = 0;

static void before_do_filp_open(hook_fargs3_t *args, void *udata)
{
    void *pathname = (void *)args->arg1;
    args->local.data0 = 0;

    if (!pathname || rule_count == 0 || !should_apply_hide()) return;

    const char **name_field = (const char **)pathname;
    const char *orig_name = *name_field;
    if (!orig_name || orig_name[0] != '/') return;

    int i;
    for (i = 0; i < MAX_RULES; i++) {
        if (!rules[i].active) continue;

        unsigned long slen = my_strlen(rules[i].src_path);
        if (my_strcmp(orig_name, rules[i].src_path) == 0 ||
            (my_strncmp(orig_name, rules[i].src_path, slen) == 0 && orig_name[slen] == '/')) {
            args->local.data0 = (uint64_t)orig_name;
            if (!rules[i].is_redirect) {
                *name_field = fake_hidden_path;
            } else {
                unsigned int idx = (__sync_fetch_and_add(&pool_idx, 1)) & 7;
                char *buf = redirect_pool[idx];
                unsigned long dlen = my_strlen(rules[i].dst_path);
                my_strcpy(buf, rules[i].dst_path, MAX_PATH_LEN);
                if (orig_name[slen] == '/' && dlen + 1 < MAX_PATH_LEN) {
                    my_strcpy(buf + dlen, orig_name + slen, MAX_PATH_LEN - dlen);
                }
                *name_field = buf;
            }
            break;
        }
    }
}

static void after_do_filp_open(hook_fargs3_t *args, void *udata)
{
    if (args->local.data0) {
        void *pathname = (void *)args->arg1;
        if (pathname) {
            const char **name_field = (const char **)pathname;
            *name_field = (const char *)args->local.data0;
        }
    }
}

// 2. 挂钩 vfs_statx
static void before_vfs_statx(hook_fargs5_t *args, void *udata)
{
    const char *ufilename = (const char *)args->arg1;
    args->local.data0 = 0;

    if (!ufilename || rule_count == 0 || !should_apply_hide() || !kf_copy_from_user) return;

    char kpath[MAX_PATH_LEN];
    memset(kpath, 0, MAX_PATH_LEN);
    if (kf_copy_from_user(kpath, ufilename, MAX_PATH_LEN - 1) != 0) {
        if (kpath[0] != '/') return;
    }

    int i;
    for (i = 0; i < MAX_RULES; i++) {
        if (!rules[i].active) continue;
        unsigned long slen = my_strlen(rules[i].src_path);
        if (my_strcmp(kpath, rules[i].src_path) == 0 ||
            (my_strncmp(kpath, rules[i].src_path, slen) == 0 && kpath[slen] == '/')) {
            if (!rules[i].is_redirect) {
                args->local.data0 = 1;
            } else {
                unsigned long dlen = my_strlen(rules[i].dst_path);
                if (dlen <= slen) {
                    char patched[MAX_PATH_LEN];
                    my_strcpy(patched, rules[i].dst_path, MAX_PATH_LEN);
                    if (kpath[slen] == '/') {
                        my_strcpy(patched + dlen, kpath + slen, MAX_PATH_LEN - dlen);
                    }
                    compat_copy_to_user((void *)ufilename, patched, my_strlen(patched) + 1);
                }
            }
            break;
        }
    }
}

static void after_vfs_statx(hook_fargs5_t *args, void *udata)
{
    if (args->local.data0 == 1) {
        args->ret = -2;
    }
}

// 3. 安全挂钩 filldir64(struct dir_context *ctx, const char *name, int namlen, loff_t offset, u64 ino, unsigned int d_type)
// 零内存拷贝直接跳过隐藏条目，让文件/文件夹从目录列表中彻底消失
static void before_filldir64(hook_fargs6_t *args, void *udata)
{
    const char *name = (const char *)args->arg1;
    int namlen = (int)args->arg2;

    if (!name || namlen <= 0 || namlen >= 96 || rule_count == 0 || !should_apply_hide()) {
        return;
    }

    int i;
    for (i = 0; i < MAX_RULES; i++) {
        if (!rules[i].active || rules[i].is_redirect) continue;
        unsigned long rlen = my_strlen(rules[i].src_name);
        if ((int)rlen == namlen && my_strncmp(name, rules[i].src_name, rlen) == 0) {
            args->ret = 0;
            args->skip_origin = 1; // 直接跳过 filldir64，不把该文件填入目录列表
            return;
        }
    }
}

// 4. 控制参数接口 (KPM_CTL0)
static long hide_ctl0(const char *args, char *out_msg, int outlen)
{
    if (!args) return -1;

    if (my_strcmp(args, "clear") == 0) {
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
char sym_open[] = "do_filp_open";
char sym_stat[] = "vfs_statx";
char sym_fill[] = "filldir64";
kf_copy_from_user = (copy_from_user_t)kallsyms_lookup_name(sym_cfu1);
if (!kf_copy_from_user) {
kf_copy_from_user = (copy_from_user_t)kallsyms_lookup_name(sym_cfu2);
}
orig_do_filp_open = (void *)kallsyms_lookup_name(sym_open);
if (orig_do_filp_open) {
hook_wrap(orig_do_filp_open, 3, before_do_filp_open, after_do_filp_open, 0);
}
orig_vfs_statx = (void *)kallsyms_lookup_name(sym_stat);
if (orig_vfs_statx) {
hook_wrap(orig_vfs_statx, 5, before_vfs_statx, after_vfs_statx, 0);
}
orig_filldir64 = (void *)kallsyms_lookup_name(sym_fill);
if (orig_filldir64) {
hook_wrap(orig_filldir64, 6, before_filldir64, 0, 0);
}
if (args && args[0]) {
hide_ctl0(args, 0, 0);
}
return 0;
}
static long hide_exit(void *reserved)
{
if (orig_do_filp_open) {
hook_unwrap(orig_do_filp_open, before_do_filp_open, after_do_filp_open);
}
if (orig_vfs_statx) {
hook_unwrap(orig_vfs_statx, before_vfs_statx, after_vfs_statx);
}
if (orig_filldir64) {
hook_unwrap(orig_filldir64, before_filldir64, 0);
}
return 0;
}
KPM_INIT(hide_init);
KPM_CTL0(hide_ctl0);
KPM_EXIT(hide_exit);
