obj-y := core.o
CFLAGS_core.o += $(call cc-disable-warning, override-init)

obj-$(CONFIG_BPF_SYSCALL) += syscall.o verifier.o inode.o helpers.o
obj-$(CONFIG_BPF_SYSCALL) += hashtab.o arraymap.o percpu_freelist.o
# bpf_lru_list: LRU 哈希表的通用淘汰逻辑，从 4.9 移植。
# 目前还没有 LRU_HASH/LRU_PERCPU_HASH 这两个 map 类型接进来，
# 先把底层链表准备好；没有消费者时它不会被链接进 vmlinux。
obj-$(CONFIG_BPF_SYSCALL) += bpf_lru_list.o
ifeq ($(CONFIG_PERF_EVENTS),y)
obj-$(CONFIG_BPF_SYSCALL) += stackmap.o
endif
obj-$(CONFIG_CGROUP_BPF) += cgroup.o
