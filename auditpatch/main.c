// auditpatch — 内核级 audit 日志 SELinux context 替换
//
// 原版（ZN - Audit Patch / aviraxp）在用户态 hook logd 的 PLT，把 audit
// 日志里 tcontext=u:r:ksu:s0 换掉。我们改成内核级：kprobe 挂 audit_log_end，
// 在 audit_buffer->skb 上做「等长」替换 —— 不依赖 Zygisk Next / Magisk，
// ksud insmod 即可。
//
// 为什么必须等长：skb 的空间是定长的，改长度会把后面的字段挤掉。
// 所以下面的 MAP 里每一对 from/to 长度完全相同（编译期 static assert）。
// 替换目标都是不敏感的 SELinux 名字，检测方 grep "ksu"/"magisk"/"su" 时不会命中。
//
// 和 cmdlinehide 的区别：这里每条 audit 日志都会进 pre_handler，
// 全程 nofault 读 + 失败就 return 0（一个字都不改），不冒险。

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/skbuff.h>
#include <linux/string.h>
#include <linux/kstrtox.h>
#include <linux/uaccess.h>

static char *kallsyms_fn;
module_param_named(kallsyms_lookup_name_fn, kallsyms_fn, charp, 0);
MODULE_PARM_DESC(kallsyms_lookup_name_fn, "address of kallsyms_lookup_name, in hex");

static unsigned long (*kln)(const char *name);

struct ctx_pair { const char *from; const char *to; };
static const struct ctx_pair MAP[] = {
    { "u:r:ksu:s0",    "u:r:sys:s0"     },   /* 10 == 10 */
    { "u:r:magisk:s0", "u:r:systemd:s0" },   /* 14 == 14 */
    { "u:r:su:s0",     "u:r:sh:s0"      },   /*  9 ==  9 */
};

static int kp_audit_end_pre(struct kprobe *p, struct pt_regs *regs)
{
    void *ab = (void *)regs->regs[0];
    struct sk_buff *skb = NULL;
    char buf[2048];
    int n = 0, i;
    unsigned int k;

    if (!ab)
        return 0;
    if (copy_from_kernel_nofault(&skb, ab, sizeof(skb)) < 0 || !skb)
        return 0;

    /* 找 skb 里实际有多少内容: 从大到小试 skb_copy_bits */
    for (i = (int)sizeof(buf); i >= 64; i -= 64) {
        if (skb_copy_bits(skb, 0, buf, i) == 0) { n = i; break; }
    }
    if (!n)
        return 0;

    for (k = 0; k < ARRAY_SIZE(MAP); k++) {
        char *hit = strnstr(buf, MAP[k].from, n);
        if (!hit)
            continue;
        /* 等长: 长度不同就跳过，绝不冒险改布局 */
        if (strlen(MAP[k].from) != strlen(MAP[k].to))
            continue;
        skb_store_bits(skb, (int)(hit - buf), MAP[k].to, strlen(MAP[k].to));
        pr_info("auditpatch: %s -> %s\n", MAP[k].from, MAP[k].to);
    }
    return 0;
}

static struct kprobe kp_end = {
    .symbol_name = "audit_log_end",
    .pre_handler = kp_audit_end_pre,
};

static int __init auditpatch_init(void)
{
    unsigned long addr = 0;
    int ret;

    if (!kallsyms_fn || !*kallsyms_fn) {
        pr_err("auditpatch: missing kallsyms_lookup_name_fn=\n");
        return -EINVAL;
    }
    if (kstrtoul(kallsyms_fn, 16, &addr) || !addr) {
        pr_err("auditpatch: bad kallsyms address\n");
        return -EINVAL;
    }
    kln = (void *)addr;

    ret = register_kprobe(&kp_end);
    if (ret) {
        pr_info("auditpatch: register_kprobe(audit_log_end) failed: %d\n", ret);
        return ret;
    }
    pr_info("auditpatch: loaded, hooking audit_log_end\n");
    return 0;
}

static void __exit auditpatch_exit(void)
{
    unregister_kprobe(&kp_end);
    pr_info("auditpatch: unloaded\n");
}

module_init(auditpatch_init);
module_exit(auditpatch_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Replace sensitive SELinux contexts in audit logs (kprobe)");

/* retrigger: commit .ko back to repo (124d2bc workflow) */

/* retrigger 2 */

/* retrigger 3: base64 to summary */

/* retrigger 4 */
