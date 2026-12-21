#ifndef __KSU_H_KLOG
#define __KSU_H_KLOG
#include <linux/version.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(3, 10, 0)
// for 3.10-
// https://github.com/torvalds/linux/commit/154c2670087bd7f54688274aca627433e4a7c181
// https://github.com/torvalds/linux/commit/1b2c289b4f9018f4bd54d22ab54aaeda9181cd2a
// The linux kernel below 3.10 may not include them, manually backport the 2 commit for them
#include <stdarg.h>
#include <linux/linkage.h>
#endif

#include <linux/printk.h>

/*
 * 隐藏性开关。
 *
 * 驱动里大约 600 处 pr_info/pr_err，pr_fmt 前缀写死 "KernelSU: "，
 * 开机和日常使用会在 dmesg 里留下大量可被用户态直接读到的特征行
 * （KernelSU: Initialized with driver version...、sucompat、umount 等）。
 * 这是最容易被 root 检测类 app 抓到的一条面。
 *
 * CONFIG_KSU_STEALTH=y 时：
 *   1. 前缀不再带 "KernelSU: "，即便偶有输出也不带品牌字样；
 *   2. pr_info/pr_debug 整体编译成空语句（不产生格式串，也不进 dmesg）；
 *   3. pr_err/pr_warn 仍保留但去掉前缀 —— 真正的错误还是要知道，
 *      但不主动暴露身份。
 *
 * 只影响驱动自身的日志，不改变任何功能路径。
 */
#ifdef CONFIG_KSU_STEALTH
#define pr_fmt(fmt) fmt

/*
 * pr_info 在 include/linux/printk.h 里是宏：no_printk 在 !DEBUG 时展开为
 * do { } while (0)，参数不会被求值，所以不会有未使用变量告警。
 */
#undef pr_info
#define pr_info(fmt, ...) no_printk(fmt, ##__VA_ARGS__)
#undef pr_debug
#define pr_debug(fmt, ...) no_printk(fmt, ##__VA_ARGS__)
#undef pr_info_ratelimited
#define pr_info_ratelimited(fmt, ...) no_printk(fmt, ##__VA_ARGS__)
#else
#ifdef pr_fmt
#undef pr_fmt
#define pr_fmt(fmt) "KernelSU: " fmt
#endif
#endif /* CONFIG_KSU_STEALTH */

#endif
