# BPF 支持现状与移植说明（sdm660 / Linux 4.4.302）

本文记录这棵树在 BPF 上做了什么、还差什么、以及为什么某些东西**不能**照搬
参考树。参考树是同一台机器上的 `android_kernel_oppo_msm8937`（Linux 4.9.337）。

## 为什么不是「把 4.9 的 kernel/bpf/ 拷过来」

参考树那套 4.19 级别的 BPF 是一次 305 文件、+40k 行的大移植
（`2bd43f510 bpf: backport the BPF subsystem to 4.19 level`）。它自己
commit message 里写了关键一条：**只导入 kernel/bpf/ 加头文件是不够的**，
剩下 174 个编译错误全部来自核心数据结构（`struct sock` 的
`sk_bpf_storage`、`tcp_sock` 的 bpf 字段、`net_device_ops` 的
`ndo_xdp_*`、`qdisc_skb_cb` 的 `flow_keys`、`kernfs_node` 的 `id`、
`PERF_BPF_EVENT_*` 等）。也就是说，4.19 级别的 BPF 必然拖着网络核心一起改。

4.4 和 4.9 之间还差一层更根本的东西。举两个这次实际踩到的：

- `struct bpf_map_ops` 的形态不同。4.4 是
  `map_alloc` / `map_release` / `map_fd_get_ptr` 这一套；4.9 增加了
  `map_alloc_check` / `map_release_uref` / `map_push_elem` / `map_pop_elem` /
  `map_peek_elem` / `map_gen_lookup` / `map_seq_show_elem` / `map_check_btf` /
  `map_mmap` / `map_poll`。
- 寄存器边界模型不同。4.4 是「单区间 `min_value`/`max_value` + 一个
  `value_from_signed` 标志」；4.9 是 `umin`/`umax`/`smin`/`smax` 四界模型。
  所以 verifier 的 `reg_set_min_max()` 只能按 4.4 的语义重写，不能照抄。

结论：按「逐个功能移植、每步能编译验证」推进，而不是整块搬。

## 已经做完的

### 1. verifier 补齐 JLT/JLE/JSLT/JSLE

解释器（`kernel/bpf/core.c`）和 arm64 JIT（`arch/arm64/net/bpf_jit_comp.c`）
本来就支持这四个跳转，但 verifier 会一律拒绝。根因是编码判断写错了：

```c
if (opcode > BPF_EXIT) {          /* BPF_EXIT == 0x90 */
        verbose("invalid BPF_JMP opcode %x\n", opcode);
        return -EINVAL;
}
```

`BPF_JLT=0xa0`、`BPF_JLE=0xb0`、`BPF_JSLT=0xc0`、`BPF_JSLE=0xd0` 全部大于
`0x90`，于是被当成非法操作码。改成按已知操作码白名单判断
（`BPF_EXIT` / `BPF_JA` 在这之前已经分流，不在 `check_cond_jmp_op()` 里）。

上游那次提交（`5ca5889b971f bpf: add BPF_J{LT,LE,SLT,SLE} instructions`）
只动了 `core.c`、`test_bpf.c`、`filter.c`、uapi 头，没碰 verifier —— 因为
上游主线当时的 verifier 判断的是 `opcode > BPF_JMP32` 之类的集合，
不是 `> BPF_EXIT`。属于这棵树的移植遗漏。

同时把边界推导补进 `reg_set_min_max()` 和 `reg_set_min_max_inv()`：
真分支/假分支各收紧哪一侧的上界下界，按 4.4 的单区间语义写；无符号
（`JLT`/`JLE`）额外把下界钉在 0。

### 2. tracing 侧的 BPF（kprobe / tracepoint）

原来 `CONFIG_KPROBES` 是关的，kprobe 类程序一直没法用。补上依赖链：

```
KPROBES -> KPROBE_EVENT -> BPF_EVENTS（自动 =y）
```

`BPF_EVENTS` 的 Kconfig 条件是 `(KPROBE_EVENT || UPROBE_EVENT) && PERF_EVENTS`。

**没有**写 `CONFIG_UPROBES` / `CONFIG_UPROBE_EVENT`：本树 arm64 没有声明
`ARCH_SUPPORTS_UPROBES`（只有 arm/mips/x86/s390/powerpc 声明），
`UPROBE_EVENT` 依赖它，写了也只会被 Kconfig 静默丢掉。

### 3. `BPF_JIT_ALWAYS_ON`

Kconfig 里早就有这个选项，一直没选。关掉解释器只走 JIT，少一条投机执行面；
Android GKI 也是强制打开。CI 里有断言确保它保持 `=y`。

### 4. `BPF_UNPRIV_DEFAULT_OFF` 显式保持关闭

Kconfig 默认就是 n，但这里在 fragment 里显式写出，并在 CI 里断言不得为 y。
设成 y 会把 `unprivileged_bpf_disabled` 置 2，netd/netbpfload 的 `bpf()`
直接 `-EPERM`；而本机 SELinux policy 没定义 capability2 的 bpf 权限
（日志里 `Permission bpf in class capability2 not defined in policy`），
`CAP_BPF` 那条路也堵着，两条都堵死就只能按 `reboot_on_failure` 重启。

### 5. `BPF_MAP_TYPE_LPM_TRIE`

从参考树移植 `kernel/bpf/lpm_trie.c`。适配点：

| 4.9 写法 | 4.4 处理 |
|---|---|
| `bpf_map_types[]` 静态数组按枚举下标取 ops | 改成 `bpf_map_type_list` + `late_initcall` 注册（`bpf_register_map_type()`） |
| `bpf_map_init_from_attr()` | 逐字段赋值 |
| `kmalloc_node(..., map->numa_node)` | `kmalloc(...)`（4.4 的 bpf_map 无 `numa_node`） |
| `BPF_F_NUMA_NODE` 参与 `LPM_CREATE_FLAG_MASK` | 去掉（4.4 uapi 无此标志） |
| `trie_check_btf()` + `.map_check_btf` | 整段去掉（4.4 无 BTF 基础设施） |

`trie_delete_elem()` 在 4.9 上游就是 TODO（直接返回 `-ENOSYS`），原样保留。

### 6. `bpf_lru_list.c`

LRU 哈希表的通用淘汰逻辑，依赖只有 `list.h` / `spinlock.h` / `percpu.h`，
**原样编译通过**，已接入构建。但目前还没有 LRU_HASH/LRU_PERCPU_HASH
的 map 类型消费它，所以实际不会被链接进 vmlinux —— 这是为下一步准备的地基。

## 还差的（按难度递增）

### 可以直接做，但需要连带改 UAPI 和 syscall 分发

- **`BPF_MAP_TYPE_LRU_HASH` / `LRU_PERCPU_HASH`**
  底层 `bpf_lru_list.c` 已就位。需要把参考树 4.9 的 `hashtab.c` 的 LRU
  分支搬过来，难点是 4.9 的 hashtab 引入了 `htab_elem` 的
  `struct bpf_htab_elem` 布局变化和 `bpf_map_inc_not_zero()`。

- **`BPF_MAP_TYPE_QUEUE` / `STACK`**
  已试过移植 `queue_stack_maps.c`：`bpf_map_ops` 在 4.4 没有
  `map_push_elem`/`map_pop_elem`/`map_peek_elem`，syscall 也没有
  `BPF_MAP_*_ELEM` 的 push/pop 命令，**必须同时扩 UAPI 枚举 + syscall
  分发 + verifier 的 helper 表**，单独加一个 .c 文件是接不上的，所以先撤了。

### 需要先搬 BTF

- `BPF_MAP_TYPE_ARRAY_OF_MAPS` / `HASH_OF_MAPS`（map-in-map）
  参考树实现依赖 `map->inner_map_meta`、`map->spin_lock_off`、
  `bpf_map_inc()`（4.9 起是单参）、`BPF_OBJ_NAME_LEN` 等，4.4 都没有。

- `BPF_MAP_TYPE_RINGBUF`、`BPF_MAP_TYPE_SK_STORAGE`、`CGROUP_STORAGE`
  都依赖 BTF 或 cgroup 存储框架。

### 需要动网络核心，不建议在这棵树上做

- `DEVMAP` / `CPUMAP` / `SOCKMAP` / `SOCKHASH` / `DEVMAP_HASH`
  这几个是参考树那次 305 文件移植的核心部分，必然牵动
  `net_device_ops` 的 `ndo_xdp_*`、`struct sock` 的 bpf 字段、
  `sk_msg` 等。在 4.4 上追这些等于做一次同等规模的网络栈移植，
  风险远大于收益。

- XDP 本身（`netif_receive_generic_xdp` / `bpf_prog_run_xdp`）在 4.4 也不存在。

## 配置清单（`arch/arm64/configs/vendor/eebbk/sdm660-common.config`）

```
CONFIG_BPF_JIT=y
CONFIG_BPF_SYSCALL=y
CONFIG_BPF_JIT_ALWAYS_ON=y
CONFIG_CGROUP_BPF=y
CONFIG_NET_ACT_BPF=y
CONFIG_NET_CLS_BPF=y
CONFIG_NETFILTER_XT_MATCH_BPF=y
CONFIG_KPROBES=y
CONFIG_KPROBE_EVENT=y
CONFIG_PERF_EVENTS=y
# CONFIG_BPF_UNPRIV_DEFAULT_OFF is not set
```

CI（`.github/workflows/build.yml`）里对这九项逐个断言必须真的是 `=y`，
并断言 `BPF_UNPRIV_DEFAULT_OFF` 不得为 y —— fragment 里写了不代表生效，
依赖不满足时 Kconfig 会静默丢弃。

## 验证方式与局限

本机能跑的只有 gcc-13 交叉编译（4.4 的正经工具链是 gcc-9，但预编译包是
x86-64 主机程序，在这台 ARM 手机上跑不了）。所以：

- 单目录/单文件级别：本地 gcc-13 交叉编译，`kernel/bpf/` 整目录零警告。
- 全量 `Image.gz-dtb`：交给 GitHub Actions 的 gcc-9 跑，这才是有权威性的验证。

注意 gcc-13 有几个 gcc-9 没有的告警类别（如 `-Wenum-int-mismatch`），
本地看到的差异不能直接外推到 CI。
