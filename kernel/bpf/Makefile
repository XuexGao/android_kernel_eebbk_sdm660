obj-y := core.o
CFLAGS_core.o += $(call cc-disable-warning, override-init)

obj-$(CONFIG_BPF_SYSCALL) += syscall.o verifier.o inode.o helpers.o
obj-$(CONFIG_BPF_SYSCALL) += hashtab.o arraymap.o percpu_freelist.o
# bpf_lru_list: LRU 哈希表的通用淘汰逻辑，从 4.9 移植。
# 目前还没有 LRU_HASH/LRU_PERCPU_HASH 这两个 map 类型接进来，
# 先把底层链表准备好；没有消费者时它不会被链接进 vmlinux。
obj-$(CONFIG_BPF_SYSCALL) += bpf_lru_list.o
# lpm_trie: 最长前缀匹配 map（BPF_MAP_TYPE_LPM_TRIE），从 4.9 移植。
obj-$(CONFIG_BPF_SYSCALL) += lpm_trie.o
# queue_stack_maps: BPF_MAP_TYPE_QUEUE / STACK，从 4.9 移植。
obj-$(CONFIG_BPF_SYSCALL) += queue_stack_maps.o
# map_in_map: map-in-map（ARRAY_OF_MAPS）的内层 map 元信息管理。
obj-$(CONFIG_BPF_SYSCALL) += map_in_map.o
ifeq ($(CONFIG_PERF_EVENTS),y)
obj-$(CONFIG_BPF_SYSCALL) += stackmap.o
endif
obj-$(CONFIG_CGROUP_BPF) += cgroup.o
