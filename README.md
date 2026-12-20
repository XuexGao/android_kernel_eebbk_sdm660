# 步步高 S5（H7000）内核源码

Linux 4.4.153-perf · ARM64

| 分支 | 内核配置 |
| --- | --- |
| [main](https://github.com/loveElysia123456/android_kernel_eebbk_sdm660/tree/main) | 标准内核 |
| [sukisu-nova](https://github.com/loveElysia123456/android_kernel_eebbk_sdm660/tree/sukisu-nova) | 集成 SukiSU Nova（KernelSU 35189） |

## 编译 Image.gz

在区分大小写并支持符号链接的 Linux 文件系统上检出所需分支。使用 Android AArch64 GCC 4.9 工具链，将其 `bin` 目录加入 PATH。需要 GNU make、主机 GCC、Perl、Python 3、bc、OpenSSL 开发文件等常用内核构建依赖。

在仓库根目录执行以下命令。切换分支后请使用新的输出目录。

```bash
export ARCH=arm64
export CROSS_COMPILE=aarch64-linux-android-
OUT="$PWD/out-$(git branch --show-current)"
mkdir -p "$OUT"
cp arch/arm64/configs/h7000_defconfig "$OUT/.config"
make O="$OUT" olddefconfig
make O="$OUT" -j"$(nproc)" Image.gz
```

编译 `sukisu-nova` 分支时，可用以下命令替换最后一行，固定 KernelSU 版本信息。

```bash
make O="$OUT" -j"$(nproc)" Image.gz \
  CURL_BIN=false KSU_VERSION=35189 \
  KSU_VERSION_FULL='v3.0.0-r1-abe7e07b@h7000-4.4.153-secctx'
```

输出文件为 `$OUT/arch/arm64/boot/Image.gz`。

## 来源与许可

基于 [EEBBK-QMUR-Devs/android_kernel_eebbk_sdm660](https://github.com/EEBBK-QMUR-Devs/android_kernel_eebbk_sdm660) 的 4.4.153 源码，基线提交为 `abe7e07b90738956d70eb71e52ae6b5f8a620dbd`。

Linux 内核许可见 [COPYING](COPYING)。各组件保留原作者的版权和许可声明。
