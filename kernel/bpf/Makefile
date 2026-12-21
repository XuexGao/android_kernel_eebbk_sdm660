obj-y := core.o

obj-$(CONFIG_BPF_SYSCALL) += syscall.o verifier.o inode.o helpers.o
obj-$(CONFIG_BPF_SYSCALL) += hashtab.o arraymap.o percpu_freelist.o
# lpm_trie: 最长前缀匹配 map（BPF_MAP_TYPE_LPM_TRIE），从 4.9 移植。
obj-$(CONFIG_BPF_SYSCALL) += lpm_trie.o
# queue_stack_maps: BPF_MAP_TYPE_QUEUE / STACK，从 4.9 移植。
obj-$(CONFIG_BPF_SYSCALL) += queue_stack_maps.o
# bpf_lru_list: LRU 哈希表（LRU_HASH / LRU_PERCPU_HASH）的通用淘汰逻辑。
obj-$(CONFIG_BPF_SYSCALL) += bpf_lru_list.o
