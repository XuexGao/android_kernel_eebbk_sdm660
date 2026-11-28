/* Copyright (c) 2017 Facebook
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of version 2 of the GNU General Public
 * License as published by the Free Software Foundation.
 */
#include <linux/slab.h>
#include <linux/bpf.h>

#include "map_in_map.h"

struct bpf_map *bpf_map_meta_alloc(int inner_map_ufd)
{
	struct bpf_map *inner_map, *inner_map_meta;
	u32 inner_map_meta_size;
	struct fd f;

	f = fdget(inner_map_ufd);
	inner_map = __bpf_map_get(f);
	if (IS_ERR(inner_map))
		return inner_map;

	/* prog_array->owner_prog_type and owner_jited
	 * is a runtime binding.  Doing static check alone
	 * in the verifier is not enough.
	 */
	/* 4.4 没有 CGROUP_STORAGE，只排除 PROG_ARRAY */
	if (inner_map->map_type == BPF_MAP_TYPE_PROG_ARRAY) {
		fdput(f);
		return ERR_PTR(-ENOTSUPP);
	}

	/* Does not support >1 level map-in-map */
	if (inner_map->inner_map_meta) {
		fdput(f);
		return ERR_PTR(-EINVAL);
	}

	/* 4.9 在 inner map 是数组时会把 meta 按 sizeof(struct bpf_array)
	 * 分配，因为那边的 verifier 会越过 bpf_map 去读 index_mask
	 * （map_gen_lookup 直接访存优化）。4.4 没有 map_gen_lookup，
	 * verifier 里唯一读 index_mask 的地方（tail_call 越界防护）由
	 * map_ptr->unpriv_array 门控，而 meta 里该字段恒为 0，
	 * 因此这里按基础大小分配即可。
	 */
	inner_map_meta_size = sizeof(*inner_map_meta);

	inner_map_meta = kzalloc(inner_map_meta_size, GFP_USER);
	if (!inner_map_meta) {
		fdput(f);
		return ERR_PTR(-ENOMEM);
	}

	inner_map_meta->map_type = inner_map->map_type;
	inner_map_meta->key_size = inner_map->key_size;
	inner_map_meta->value_size = inner_map->value_size;
	inner_map_meta->map_flags = inner_map->map_flags;
	inner_map_meta->max_entries = inner_map->max_entries;

	/* Misc members not needed in bpf_map_meta_equal() check. */
	inner_map_meta->ops = inner_map->ops;

	fdput(f);
	return inner_map_meta;
}

void bpf_map_meta_free(struct bpf_map *map_meta)
{
	kfree(map_meta);
}

bool bpf_map_meta_equal(const struct bpf_map *meta0,
			const struct bpf_map *meta1)
{
	/* No need to compare ops because it is covered by map_type */
	return meta0->map_type == meta1->map_type &&
		meta0->key_size == meta1->key_size &&
		meta0->value_size == meta1->value_size &&
		meta0->map_flags == meta1->map_flags &&
		meta0->max_entries == meta1->max_entries;
}

void *bpf_map_fd_get_ptr(struct bpf_map *map,
			 struct file *map_file /* not used */,
			 int ufd)
{
	struct bpf_map *inner_map;
	struct fd f;

	f = fdget(ufd);
	inner_map = __bpf_map_get(f);
	if (IS_ERR(inner_map))
		return inner_map;

	/* 4.4 的 bpf_map_inc() 是双参 (map, uref)；4.9 起才是单参。
	 * 这里拿用户引用（uref=true），与 fd 持有关系一致。
	 */
	if (bpf_map_meta_equal(map->inner_map_meta, inner_map)) {
		inner_map = bpf_map_inc(inner_map, true);
		if (IS_ERR(inner_map)) {
			fdput(f);
			return inner_map;
		}
	} else {
		inner_map = ERR_PTR(-EINVAL);
	}

	fdput(f);
	return inner_map;
}

void bpf_map_fd_put_ptr(void *ptr)
{
	/* ptr->ops->map_free() has to go through one
	 * rcu grace period by itself.
	 */
	bpf_map_put(ptr);
}

/* 4.9 有这个函数（返回 map->id 供 seq_file 展示）；4.4 的 bpf_map
 * 没有 id 字段，也没有调用点，所以不提供。
 */
