#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <kallsyms.h>
#include <hook.h>
#include <kputils.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <kpmalloc.h>

KPM_NAME("path_hide_redirect");
KPM_VERSION("2.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("github-daoyi7891");
KPM_DESCRIPTION("Hide/redirect files & dirs (open/stat/getdents64) with root/noroot switch");

#define MAX_RULES 32
#define MAX_PATH_LEN 192

struct hide_rule {
    int active;
    int is_redirect; // 0 = 彻底隐藏, 1 = 重定向为另一个文件/文件夹
    char src_path[MAX_PATH_LEN];
    char src_dir[MAX_PATH_LEN];
    char src_name[96];
    char dst_path[MAX_PATH_LEN];
    char dst_name[96];
};

// Linux 标准 linux_dirent64 结构体定义
struct my_linux_dirent64 {
    unsigned long long d_ino;
    long long d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[];
};

// ARM64 pt_regs 前 6 个通用寄存器用于提取系统调用参数
struct my_pt_regs {
    unsigned long regs[31];
};

static struct hide_rule rules[MAX_RULES];
static int rule_count = 0;

// 0 = noroot (仅对 UID >= 10000 生效，默认), 1 = root (对包括 root 在内的所有进程生效)
static int hide_for_root = 0;

static void *orig_do_filp_open = 0;
static void *orig_vfs_statx = 0;
static void *orig_sys_getdents64 = 0;
static int is_pt_regs_wrapper = 1;

typedef unsigned long (*copy_from_user_t)(void *to, const void *from, unsigned long n);
static copy_from_user_t kf_copy_from_user = 0;

// 吸收 GCC 隐式内存调用，防止加载报 -1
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

    // 支持单行独立切换 root / noroot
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
            my_strcpy(rules[slot].dst_name, p2, 96);
        } else {
            char tmp_dir[MAX_PATH_LEN];
            my_strcpy(rules[slot].dst_path, p2, MAX_PATH_LEN);
            split_path(p2, tmp_dir, rules[slot].dst_name);
        }
    } else {
        rules[slot].is_redirect = 0;
        rules[slot].dst_path[0] = 0;
        rules[slot].dst_name[0] = 0;
    }
}

static int match_and_rewrite_filename(void *filename_ptr, char *temp_buf)
{
    if (!filename_ptr || rule_count == 0 || !should_apply_hide()) return 0;

    const char **name_field = (const char **)filename_ptr;
    const char *orig_name = *name_field;
    if (!orig_name) return 0;

    int i;
    for (i = 0; i < MAX_RULES; i++) {
        if (!rules[i].active) continue;

        unsigned long slen = my_strlen(rules[i].src_path);
        if (my_strcmp(orig_name, rules[i].src_path) == 0 ||
            (my_strncmp(orig_name, rules[i].src_path, slen) == 0 && orig_name[slen] == '/')) {
            if (!rules[i].is_redirect) {
                char fake[] = "/__kpm_hidden_nonexistent__";
                my_strcpy(temp_buf, fake, MAX_PATH_LEN);
                *name_field = temp_buf;
                return 1;
            } else {
                unsigned long dlen = my_strlen(rules[i].dst_path);
                my_strcpy(temp_buf, rules[i].dst_path, MAX_PATH_LEN);
                if (orig_name[slen] == '/' && dlen + 1 < MAX_PATH_LEN) {
                    my_strcpy(temp_buf + dlen, orig_name + slen, MAX_PATH_LEN - dlen);
                }
                *name_field = temp_buf;
                return 1;
            }
        }
    }
    return 0;
}

// ==========================================================
// 1. 挂钩 do_filp_open：拦截打开文件或目录
// ==========================================================
static void before_do_filp_open(hook_fargs3_t *args, void *udata)
{
    void *pathname = (void *)args->arg1;
    if (!pathname) return;

    const char **name_field = (const char **)pathname;
    const char *saved = *name_field;
    char new_path[MAX_PATH_LEN];

    if (match_and_rewrite_filename(pathname, new_path)) {
        args->local.data0 = (uint64_t)saved;
    } else {
        args->local.data0 = 0;
    }
}

static void after_do_filp_open(hook_fargs3_t *args, void *udata)
{
    if (args->local.data0) {
        void *pathname = (void *)args->arg1;
        const char **name_field = (const char **)pathname;
        *name_field = (const char *)args->local.data0;
    }
}

// ==========================================================
// 2. 挂钩 vfs_statx：拦截文件/文件夹存在性探测
// ==========================================================
static void before_vfs_statx(hook_fargs5_t *args, void *udata)
{
    const char __user *ufilename = (const char __user *)args->arg1;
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
        args->ret = -2; // -ENOENT
    }
}

// ==========================================================
// 3. 挂钩 getdents64：从目录列表中抹除隐藏项或替换重定向名称
// ==========================================================
static void before_getdents64(hook_fargs3_t *args, void *udata)
{
if (is_pt_regs_wrapper) {
struct my_pt_regs *regs = (struct my_pt_regs *)args->arg0;
if (regs) {
args->local.data0 = regs->regs[1]; // dirent 用户空间缓冲区指针
} else {
args->local.data0 = 0;
}
} else {
args->local.data0 = args->arg1;
}
}
static void after_getdents64(hook_fargs3_t *args, void *udata)
{
long ret = (long)args->ret;
void __user *udirent = (void __user *)args->local.data0;
if (ret <= 0 || ret > 65536 || !udirent || rule_count == 0 || !should_apply_hide() || !kf_copy_from_user) {
return;
}
char *kbuf = (char *)kp_malloc((unsigned long)ret);
if (!kbuf) return;
char *out_buf = (char *)kp_malloc((unsigned long)ret);
if (!out_buf) {
kp_free(kbuf);
return;
}
if (kf_copy_from_user(kbuf, udirent, (unsigned long)ret) == 0) {
long in_pos = 0;
long out_pos = 0;
int modified = 0;
while (in_pos + (long)sizeof(struct my_linux_dirent64) <= ret) {
struct my_linux_dirent64 *d = (struct my_linux_dirent64 *)(kbuf + in_pos);
unsigned short reclen = d->d_reclen;
if (reclen < sizeof(struct my_linux_dirent64) || in_pos + reclen > ret) {
break;
}
int action = 0; // 0 = 原样保留, 1 = 抹除隐藏, 2 = 替换新名称
const char *new_name = 0;
int i;
for (i = 0; i < MAX_RULES; i++) {
if (!rules[i].active) continue;
if (my_strcmp(d->d_name, rules[i].src_name) == 0) {
if (!rules[i].is_redirect) {
action = 1;
} else {
action = 2;
new_name = rules[i].dst_name;
}
break;
}
}
if (action == 1) {
// 彻底隐藏：跳过该条目，不写入 out_buf
modified = 1;
} else if (action == 2 && new_name) {
// 重定向名称：按 8 字节对齐计算新条目长度并写入 out_buf
unsigned long nlen = my_strlen(new_name);
unsigned short new_reclen = (unsigned short)((sizeof(struct my_linux_dirent64) + nlen + 1 + 7) & ~7UL);
if (out_pos + new_reclen <= ret) {
struct my_linux_dirent64 *od = (struct my_linux_dirent64 *)(out_buf + out_pos);
od->d_ino = d->d_ino;
od->d_off = d->d_off;
od->d_reclen = new_reclen;
od->d_type = d->d_type;
memset(od->d_name, 0, new_reclen - sizeof(struct my_linux_dirent64));
memcpy(od->d_name, new_name, nlen);
out_pos += new_reclen;
modified = 1;
}
} else {
// 原样保留
if (out_pos + reclen <= ret) {
memcpy(out_buf + out_pos, d, reclen);
out_pos += reclen;
}
}

in_pos += reclen;
}
if (modified) {
compat_copy_to_user(udirent, out_buf, (unsigned long)out_pos);
args->ret = out_pos;
}
}
kp_free(out_buf);
kp_free(kbuf);
}
// ==========================================================
// 4. 控制参数接口 (KPM_CTL0)：支持首行 root/noroot + 多行批量规则
// ==========================================================
static long hide_ctl0(const char *args, char *__user out_msg, int outlen)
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
char sym_gd1[]  = "__arm64_sys_getdents64";
char sym_gd2[]  = "sys_getdents64";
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
orig_sys_getdents64 = (void *)kallsyms_lookup_name(sym_gd1);
if (orig_sys_getdents64) {
is_pt_regs_wrapper = 1;
hook_wrap(orig_sys_getdents64, 1, before_getdents64, after_getdents64, 0);
} else {
orig_sys_getdents64 = (void *)kallsyms_lookup_name(sym_gd2);
if (orig_sys_getdents64) {
is_pt_regs_wrapper = 0;
hook_wrap(orig_sys_getdents64, 3, before_getdents64, after_getdents64, 0);
}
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
if (orig_sys_getdents64) {
hook_unwrap(orig_sys_getdents64, before_getdents64, after_getdents64);
}
return 0;
}
KPM_INIT(hide_init);
KPM_CTL0(hide_ctl0);
KPM_EXIT(hide_exit);
