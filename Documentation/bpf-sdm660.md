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

### 6. `BPF_MAP_TYPE_QUEUE` / `STACK`

这两种 map 没有 key，存取语义是 push/pop/peek，所以**必须连带改四处**才能
接上，单纯加一个 .c 文件会编译过但用不起来：

1. `bpf_map_ops` 补 `map_push_elem`/`map_pop_elem`/`map_peek_elem`
2. 新增三个 helper 与 `sk_filter_func_proto()` 分派
3. syscall 补 `map_push_elem()`/`map_pop_elem()`，并补
   `BPF_MAP_LOOKUP_AND_DELETE_ELEM`(=21) 命令枚举与
   `BPF_MAP_LOOKUP_AND_DELETE_ELEM_LAST_FIELD`
4. `queue_stack_maps.c` 按 4.4 接口移植（无 `map_alloc_check`、
   无 `bpf_map_init_from_attr`、无 `BPF_F_NUMA_NODE`）

一个需要记录的取舍：4.9 的 pop/peek 用
`ARG_PTR_TO_UNINIT_MAP_VALUE`，4.4 没有这个 arg 类型，退回
`ARG_PTR_TO_MAP_VALUE`。这比上游略严（要求调用方先初始化目标区），
但方向安全，不新造 4.4 里不存在的 arg 语义。

### 7. `BPF_MAP_TYPE_LRU_HASH` / `LRU_PERCPU_HASH`

底层 `bpf_lru_list.c`（LRU 淘汰逻辑，依赖只有 `list.h`/`spinlock.h`/`percpu.h`）
原样编译通过；`hashtab.c` 侧接上了两种 LRU map 类型。

这一项不像 LPM trie 那样「加个文件就行」，它改动了 4.4 hashtab 的元素生命周期：

4.4 的 `struct htab_elem` 里有个 `enum extra_elem_state state`，用途是
「更新已存在元素但表满时，借用本 CPU 的备用整元素」。而 LRU 需要在这个
union 位置放 `bpf_lru_node`，两者冲突。

4.9 的解法是去掉 state：`extra_elems` 从「每 CPU 一个整元素」改成
「每 CPU 一个指针」，初始化时从 freelist 预借 `num_possible_cpus()` 个元素
（`prealloc_init` 里多分配的那部分）；更新时新旧元素互换
（`*pl_new = old_elem`），旧元素 RCU 回收后自然回池。这样 union 位置
就腾给了 `lru_node`。

连带必须处理的点：

- **syscall 的 per-cpu 分派要认 LRU**。原来只判断
  `map_type == BPF_MAP_TYPE_PERCPU_HASH`，LRU 版本会被当成普通 map，
  把 per-cpu 区当连续内存读写 —— 这是读出错误数据，不是性能问题。
  `bpf_percpu_hash_update()` 内部同样要按 `htab_is_lru()` 分派。
- **LRU 必须 prealloc**（淘汰只能在已分配元素里挑），创建时强制校验。
- **LRU 的分配要在拿 bucket 锁之前**，因为 `bpf_lru_pop_free()` 可能触发
  淘汰，淘汰回调 `htab_lru_map_delete_node()` 要拿同一个 bucket 锁，
  顺序反了会死锁。
- UAPI 补 `BPF_F_NO_COMMON_LRU (1U << 1)`，放在 uapi 而非 .c 里临时定义，
  因为它是用户可见的 map_flags 位。

结构体偏移核对过：`offsetof(hash) - offsetof(lru_node)` 等于
`sizeof(struct bpf_lru_node)` = 24，正是传给 `bpf_lru_init()` 的
`hash_offset`；`BUILD_BUG_ON` 要求的
`offsetof(htab) == offsetof(fnode.next)` 也成立。

**这次重构踩到并修掉的两处真实缺陷**（都影响所有 prealloc 的普通
hash map，不只 LRU；而且都是编译和 CI 发现不了、只在运行时才触发的类型）：

1. **元素双重持有**

4.4 的 `htab_elem` 靠 `extra_elem_state state` 区分「这是本 CPU 的备用
元素，别推回 freelist」。去掉 state 换成 `bpf_lru_node` 之后，这个保护
没了，但 `htab_map_update_elem()` 里仍对 `l_old` 无条件调
`free_htab_elem()`。而 `alloc_htab_elem()` 在 prealloc + 替换旧元素时
已经把 `l_old` 换进了备用槽 —— 同一元素同时被备用槽和 freelist 持有，
之后可能被分配给两个不同的 key，造成内存踩踏。

修法与 4.9 一致：只对非 prealloc 才真正释放。

2. **`prealloc_init()` / `alloc_extra_elems()` 调用顺序**

4.9 的 `alloc_extra_elems()` 靠 `pcpu_freelist_pop()` 从 freelist 里借
元素放进 per-cpu 槽，而 freelist 只有 `prealloc_init()` 才初始化。
先调 `alloc_extra_elems()` 等于在**未初始化的** freelist 上 pop，
拿到野指针。

修法：改成先 `prealloc_init()`，成功后再 `alloc_extra_elems()`；
失败清理标签同步改为先 `prealloc_destroy()` 再释放 `extra_elems`。

共同教训：**为腾 union 位置而删除状态字段这类重构，必须同步检查所有
依赖该字段的调用点，以及所有依赖「某结构已被初始化」的调用顺序**，
不能只改结构体定义。

4.4 的 `htab_elem` 靠 `extra_elem_state state` 区分「这是本 CPU 的备用元素，
别推回 freelist」。去掉 state 换成 `bpf_lru_node` 之后，这个保护没了，
但更新路径没跟着改：`htab_map_update_elem()` 里仍然对 `l_old` 无条件调用
`free_htab_elem()`。而 `alloc_htab_elem()` 在 prealloc + 替换旧元素时
已经把 `l_old` 换进了备用槽 —— 同一元素同时被备用槽和 freelist 持有，
之后可能被分配给两个不同的 key，造成内存踩踏。

修法与 4.9 一致：只对非 prealloc 才真正释放。这个坑说明「为腾 union 位置
而删除状态字段」这类重构，必须同步检查**所有**依赖该字段的调用点，
不能只改结构体定义。

### 8. `BPF_MAP_TYPE_ARRAY_OF_MAPS`（map-in-map）

value 是「另一个 map 的 fd」，用于批量切换内层 map。跨四个层面：
`struct bpf_map` 加 `inner_map_meta`、`bpf_attr` 加 `inner_map_fd`、
新增 `map_in_map.c`、`arraymap.c` 加 `ARRAY_OF_MAPS`、verifier 的
`mark_map_reg()` 补 inner_map_meta 处理。

verifier 那处是让 map-in-map 真正可用的关键：lookup 外层 map 拿到的
`PTR_TO_MAP_VALUE` 实际是指向内层 map 的指针，必须改标成
`CONST_PTR_TO_MAP` 并挂上内层元信息，否则后续拿它做 map 操作会失败。

**一处防漏洞的改动**：syscall 的 `map_lookup_elem` 对 ARRAY_OF_MAPS
直接返回 `-EOPNOTSUPP`。ARRAY_OF_MAPS 的 value 是内核指针，不走特判
就会落进通用 else 分支，把内核地址 `copy_to_user` 出去 —— 信息泄露，
还等于给用户态一个内核指针。4.9 用 `bpf_map_fd_sys_lookup_elem()`
把指针换成 `map->id`，而 4.4 整棵树没有 map ID 基础设施
（无 `map_idr` / `BPF_MAP_GET_FD_BY_ID` / `bpf_map.id`），做不了这个转换。
宁可显式拒绝也不留这条路；BPF 程序内的 lookup 不受影响。

另一个容易漏的点：`BPF_MAP_CREATE_LAST_FIELD` 必须从 `map_flags` 改成
`inner_map_fd`。`CHECK_ATTR` 把「末字段之后」当保留区要求全零，
若还停在 `map_flags`，合法的 `inner_map_fd` 会被判成非法。

## 还差的（按难度递增）

### 需要补底层设施（mmap/poll、cgroup 存储、hash 版 map-in-map）

- `BPF_MAP_TYPE_HASH_OF_MAPS`（map-in-map 的 hash 版）
  `ARRAY_OF_MAPS` 已移植，hash 版还需要 hashtab 侧的内层 map 支持
  （`htab_of_map_alloc` + `bpf_fd_htab_map_*`）。

- `BPF_MAP_TYPE_SK_STORAGE`、`CGROUP_STORAGE`
  依赖 cgroup 存储框架与 `struct sock` 的 bpf 字段。

- `BPF_MAP_TYPE_RINGBUF`
  注意：它**并不真的依赖 BTF**（源码里只是 `#include <linux/btf.h>`，
  没有任何 btf_* 调用）。真正的阻碍在 map 的 mmap/poll 那一层：
  4.4 的 `bpf_map_ops` 没有 `map_mmap`/`map_poll`，`bpf_map_fops` 也没有
  `.mmap`/`.poll`；而 4.9 的 `bpf_map_mmap()` 依赖
  `map->freeze_mutex` / `frozen` / `writecnt` 三个 4.4 没有的字段
  （那套是配合 `BPF_MAP_FREEZE` 的）。要移植得先把这层补上，
  或者写一个不带 freeze 语义的简化版。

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
