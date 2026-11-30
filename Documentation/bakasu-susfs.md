# BakaSU + SUSFS 集成说明（sdm660 / Linux 4.4.302）

分支 `lineage-18.1-bakasu`。参考实现是本地 `android_kernel_oppo_msm8937`
仓库的 `bakasu-susfs-bpf` 分支。

## 版本

| 组件 | 版本 |
|---|---|
| BakaSU（KernelSU 内核侧） | main @ `516d3e87`，KSU_VERSION 35257，tag `v4.2.0-rc3` |
| SUSFS | v2.4.0 |
| hook 模式 | SUSFS inline（非 tracepoint / 非 manual） |

版本号在 `KernelSU/kernel/Kbuild` 里**硬编码**，不做联网查询。上游原版会
从 GitHub API 取上游发行版的 versionCode 来对齐管理器；这条路在 CI 里不可靠
（限流、离线、上游改资产名），而且本仓库是把驱动 vendored 进来的、
没有 `KernelSU/.git`，所以上游那段「必须以 submodule 形式存在」的
`$(error)` 检查和基于 git 历史的版本推导都被去掉了，改成钉死数值。

## 目录与接线

```
KernelSU/                     驱动源码（vendored，2.3MB）
drivers/kernelsu -> ../KernelSU/kernel   软链（git mode 120000）
fs/susfs.c                    2223 行
include/linux/susfs.h
include/linux/susfs_def.h
```

三处接线：

- `drivers/Kconfig` → `source "drivers/kernelsu/Kconfig"`
- `drivers/Makefile` → `obj-$(CONFIG_KSU) += kernelsu/`
- `fs/Makefile` → `obj-$(CONFIG_KSU_SUSFS) += susfs.o`

## 内核侧钩子

### 7 个 BakaSU 强制钩子

`KernelSU/kernel/tools/inline_hook_check.mk` 在编译期 grep 这些符号，
缺任何一个直接 `$(error)` 中断构建。所以这不是可选项：

| 文件 | 符号 |
|---|---|
| `kernel/sys.c` | `ksu_handle_setresuid` |
| `fs/exec.c` | `ksu_handle_execveat` |
| `fs/open.c` | `ksu_handle_faccessat` |
| `fs/read_write.c` | `ksu_handle_sys_read` |
| `fs/stat.c` | `ksu_handle_stat` |
| `kernel/reboot.c` | `ksu_handle_sys_reboot` |
| `drivers/input/input.c` | `ksu_handle_input_handle_event` |

全部包在 `#ifdef CONFIG_KSU` 内，不开 KSU 时零影响。

与 4.9 参考实现的差异：

- `fs/stat.c`：4.4 是 `vfs_fstatat(dfd, filename, stat, flag)`，没有 4.9 的
  `request_mask` 参数，钩子调用相应简化为传 `&flag`。
- `fs/read_write.c`：挂在 `SYSCALL_DEFINE3(read)` 而不是 `vfs_read()`。
- `fs/exec.c`：只调 `ksu_handle_execveat` 一次。BakaSU 内部已含 su-compat
  分派，同时调 `ksu_handle_execveat_sucompat` 会让同一次 exec 被处理两遍。

### 4 个 SUSFS 需要、但 BakaSU 自检不查的符号

这几个**不在**那 7 个钩子清单里，只接 7 个钩子能编过所有单文件，
但链 `vmlinux` 时会报 undefined reference（第一次 CI 就是卡在这里）：

| 符号 | 提供位置 | 说明 |
|---|---|---|
| `statfs_by_dentry_wrapper` | `fs/statfs.c` | 转发 `statfs_by_dentry`（4.4 里是 static） |
| `calculate_f_flags_wrapper` | `fs/statfs.c` | 转发 `calculate_f_flags`（4.4 里是 static） |
| `susfs_get_non_sus_mnt_id_from_mnt` | `fs/namespace.c` | 沿 `mnt_parent` 回溯到真实 mnt_id |
| `susfs_get_non_sus_vfsmnt_from_vfsmnt` | `fs/namespace.c` | 同上，返回带引用的 vfsmount |

两个 wrapper 没有把原函数的 `static` 去掉——那会改动原有调用点的可见性，
另加一层转发影响面更小。范围限在 `CONFIG_KSU_SUSFS_SUS_KSTAT` /
`CONFIG_KSU_SUSFS` 内。

## 驱动源码的两处 4.4 适配

1. `KernelSU/kernel/core/init.c` 的 `#include <generated/compile.h>`

   4.4 的 `scripts/mkcompile_h` 会写 `UTS_MACHINE`/`UTS_VERSION`/
   `LINUX_COMPILE_*`，但顶层 Makefile 没有把结果装到
   `include/generated/compile.h`（那个目标更新的内核才有）。该文件只用到
   `UTS_MACHINE` 一个宏，所以 4.4 上直接补定义。

   顺带把 `<linux/version.h>` 的 include 提到条件判断之前——否则
   `LINUX_VERSION_CODE` 在 `#if` 里还没定义。

2. `KernelSU/kernel/Kbuild` 的 SELinux 头文件路径

   `flask.h` / `av_permissions.h` 是构建期由 `scripts/selinux/genheaders`
   生成到 `$(objtree)/security/selinux/` 的，不在源码树。原来只加
   `srctree` 路径，包含 `avc.h` 时报 `flask.h: No such file or directory`。
   补上 objtree 路径。

## SUSFS 在 4.4 上为什么能直接编

`include/linux/susfs_def.h` 自己带了下游兼容分支：

```c
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 7, 0)
#define d_in_lookup(dentry) (0)
#define d_lookup_done(dentry) do {} while (0)
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 7, 0)
#define GFP_KERNEL_ACCOUNT GFP_KERNEL
#endif
```

4.4 上用到的基础 API（`vfs_getattr_nosec`、`vfs_statfs`、`kern_path`、
`set_fs_pwd`、`from_kuid`、`i_state`、`task_work_add`）都存在，
`THREAD_INFO_IN_TASK` 在 arm64 上已 `select`，满足 `KSU_SUSFS` 的
`depends on THREAD_INFO_IN_TASK && 64BIT`。

### 1 个「配置开了但没钩子就等于没开」的钩子

`CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y` 的实际生效点在
`kernel/kallsyms.c` 的 `s_show()` 里 —— 它按前缀过滤 `ksu_`/`susfs_`/
`kernelsu` 等符号，命中就直接 `return 0` 不输出。

**这个钩子不在 BakaSU 的 7 项自检里**，也不在链接期的未定义符号里
（`susfs_starts_with` 是 `susfs_def.h` 里的 static inline，不会产生
外部引用）。也就是说：只开配置不打钩子，编译链接全过，功能静默失效。

已补入 `kernel/kallsyms.c`，并在 CI 里加了对应断言。

## 配置

`arch/arm64/configs/vendor/eebbk/sdm660-common.config` 末尾：

```
CONFIG_KSU=y
CONFIG_KSU_SUSFS=y
CONFIG_KSU_SUSFS_SUS_PATH=y
CONFIG_KSU_SUSFS_SUS_MOUNT=y
CONFIG_KSU_SUSFS_SUS_KSTAT=y
CONFIG_KSU_SUSFS_SPOOF_UNAME=y
CONFIG_KSU_SUSFS_ENABLE_LOG=y
CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y
CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG=y
CONFIG_KSU_SUSFS_OPEN_REDIRECT=y
CONFIG_KSU_SUSFS_SUS_MAP=y
# CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER is not set
```

`PRIORITY_UID_FILTER` 保持关闭：v2.4.0 新特性，需要配套 userspace
（`ksu_susfs` 工具）下发 app_strings，本仓库不带该工具。

CI 里对这 10 项逐个断言必须真的是 `=y`，并断言 hook 模式为 SUSFS inline
（排除 tracepoint / manual），另外静态检查 7 个钩子源码与三处构建接线。

## 验证结果

- CI 全量构建通过（gcc-9）：`drivers/kernelsu/*.o` 全部编译 → `kernelsu.o`
  参与链接 → `LINK vmlinux` 成功 → 12M `Image.gz-dtb` → AnyKernel3 打包
- BakaSU 自检输出确认：`BakaSU version code: 35257`、
  `version name: v4.2.0-rc3-516d3e87`、`using SuSFS Inline hook`
- 本地单目标验证：`fs/susfs.o` 与 `drivers/kernelsu/kernelsu.o` 交叉编译
  零错误；`nm` 确认 7 个 `ksu_handle_*` 均为 `T`（全局定义）
- 本机只有 3.5G 内存，`-j8` 全量构建会被 OOM kill，所以全量一律交给
  Actions，不在本机跑

## 未验证 / 风险

**真机启动行为没有测过。** 这一条必须说清楚：能编译通过、能链接，
不等于能在设备上正常启动。

具体风险点：

1. `susfs_get_non_sus_vfsmnt_from_vfsmnt()` 里沿 `mnt_parent` 回溯的逻辑
   是按 4.9 的 mount 树结构写的。4.4 的 `struct mount` 有 `mnt_id` 字段，
   但 `mnt_parent` 链的行为、`lock_mount_hash()` 的语义是否完全一致，
   没有验证过。极端情况下可能拿到错误的挂载点或死循环。

2. 参考实现在 `fs/statfs.c`、`fs/super.c`、`fs/readdir.c`、
   `fs/proc_namespace.c` 等文件里还有更多 SUSFS 钩子（挂载隐藏、
   路径隐藏的实际生效点）。本次只接入了 BakaSU 自检强制的 7 个
   + 链接必需的 4 个符号。**SUSFS 的路径隐藏、open_redirect、
   sus_mount 等高级功能可能不生效**，因为它们各自的生效钩子大多还没打。

3. `kernel/kallsyms.c` 的符号隐藏钩子**已补**（见下节）。

建议：先真机刷入验证能否正常启动，再逐项验证 SUSFS 功能，
缺哪项就补哪项对应的钩子。
