/* SPDX-License-Identifier: GPL-2.0 */
/*
 * H7000 charge diagnostic v3 decision helper (logging suppression only).
 * Header-only so it can be shared by qpnp-smb2.c, qpnp-fg-gen3.c,
 * battery.c, power_supply_sysfs.c and offline userspace tests. No charging logic.
 *
 * v3 fixes from stage-3 review:
 *  - literal "\n" in the kernel format string (v2 printed "\x5cn" text);
 *  - H7000_DIAG_NA is "not captured" and is NEVER counted as a real error
 *    (no fail/repeat_fail/recover transitions based on unknown rc);
 *  - per-translation-unit spinlock protects table update; printk/dump_stack
 *    stay outside the lock; first-2.9A dump uses atomic cmpxchg once flag.
 */
#ifndef H7000_CHG_DIAG_H
#define H7000_CHG_DIAG_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/ktime.h>
#include <linux/kernel.h>
#include <linux/printk.h>
#include <linux/spinlock.h>
#include <linux/atomic.h>
#else
#include <stdbool.h>
#endif

#define H7000_DIAG_NA (-999999)
#define H7000_DIAG_SLOTS 12
#define H7000_DIAG_SAME_FAIL_REPEAT_MS 30000ULL
#define H7000_DIAG_TARGET_2900 2900000
#define H7000_DIAG_TARGET_FV_4400 4400000
#define H7000_DIAG_TARGET_FCC_2000 2000000

enum h7000_diag_source {
	H7000_DIAG_SRC_UNKNOWN = 0,
	H7000_DIAG_SRC_INIT = 1,
	H7000_DIAG_SRC_FG_NOTIFY = 2,
	H7000_DIAG_SRC_BATT_SETTER = 3,
	H7000_DIAG_SRC_QNOVO = 4,
	H7000_DIAG_SRC_SYSFS_STORE = 5,
	H7000_DIAG_SRC_MAIN_SETTER = 6,
	H7000_DIAG_SRC_BATTERY_VOTER = 7,
};

enum h7000_diag_prop {
	H7000_DIAG_PROP_UNKNOWN = 0,
	H7000_DIAG_PROP_FV = 1,
	H7000_DIAG_PROP_FCC = 2,
	H7000_DIAG_PROP_QNOVO_FV = 3,
	H7000_DIAG_PROP_QNOVO_FCC = 4,
};

enum h7000_diag_reason {
	H7000_DIAG_REASON_NONE = 0,
	H7000_DIAG_REASON_FIRST = 1,
	H7000_DIAG_REASON_CHANGE = 2,
	H7000_DIAG_REASON_FAIL = 3,
	H7000_DIAG_REASON_RECOVER = 4,
	H7000_DIAG_REASON_REPEAT_FAIL = 5,
};

struct h7000_diag_entry {
	const void *instance;
	int source;
	int prop;
	bool seen;
	int last_old;
	int last_req;
	bool last_enabled;
	int last_rc;
	int last_eff;
	unsigned long long last_ms;
};

struct h7000_diag_table {
	struct h7000_diag_entry slots[H7000_DIAG_SLOTS];
};

#ifdef __KERNEL__
/* One lock per translation unit; every static diagnostic table lives in one TU. */
static DEFINE_SPINLOCK(h7000_diag_lock);
#endif

/* H7000_DIAG_NA means "not captured"; only a real non-zero rc is an error. */
static inline bool h7000_diag_rc_is_error(int rc)
{
	return rc != 0 && rc != H7000_DIAG_NA;
}

#ifdef __KERNEL__
typedef atomic_t h7000_diag_once_t;
#define H7000_DIAG_ONCE_INIT ATOMIC_INIT(0)
#else
typedef int h7000_diag_once_t;
#define H7000_DIAG_ONCE_INIT 0
#endif

static inline const char *h7000_diag_source_name(int source)
{
	switch (source) {
	case H7000_DIAG_SRC_INIT: return "init";
	case H7000_DIAG_SRC_FG_NOTIFY: return "fg_notify";
	case H7000_DIAG_SRC_BATT_SETTER: return "batt_setter";
	case H7000_DIAG_SRC_QNOVO: return "qnovo";
	case H7000_DIAG_SRC_SYSFS_STORE: return "sysfs_store";
	case H7000_DIAG_SRC_MAIN_SETTER: return "main_setter";
	case H7000_DIAG_SRC_BATTERY_VOTER: return "battery_voter";
	default: return "unknown";
	}
}

static inline const char *h7000_diag_prop_name(int prop)
{
	switch (prop) {
	case H7000_DIAG_PROP_FV: return "fv";
	case H7000_DIAG_PROP_FCC: return "fcc";
	case H7000_DIAG_PROP_QNOVO_FV: return "qnovo_fv";
	case H7000_DIAG_PROP_QNOVO_FCC: return "qnovo_fcc";
	default: return "unknown";
	}
}

static inline const char *h7000_diag_reason_name(int reason)
{
	switch (reason) {
	case H7000_DIAG_REASON_FIRST: return "first";
	case H7000_DIAG_REASON_CHANGE: return "change";
	case H7000_DIAG_REASON_FAIL: return "fail";
	case H7000_DIAG_REASON_RECOVER: return "recover";
	case H7000_DIAG_REASON_REPEAT_FAIL: return "repeat_fail";
	default: return "none";
	}
}

static inline struct h7000_diag_entry *h7000_diag_find(struct h7000_diag_table *t,
		const void *instance, int source, int prop)
{
	int i;
	struct h7000_diag_entry *free_slot = NULL;

	for (i = 0; i < H7000_DIAG_SLOTS; i++) {
		struct h7000_diag_entry *e = &t->slots[i];

		if (e->seen && e->instance == instance && e->source == source && e->prop == prop)
			return e;
		if (!e->seen && !free_slot)
			free_slot = e;
	}
	if (!free_slot)
		return NULL;
	free_slot->seen = true;
	free_slot->instance = instance;
	free_slot->source = source;
	free_slot->prop = prop;
	return free_slot;
}

/*
 * Decide whether an event must be logged.
 * - first event for (instance, source, property): FIRST
 * - any change of old/request/enabled/rc/effective: FAIL/RECOVER/CHANGE
 * - unknown rc (H7000_DIAG_NA) is a CHANGE, never FAIL/RECOVER/REPEAT_FAIL
 * - exact duplicate (including same-value failure): suppressed
 * - same-value REAL failure may repeat at most once per 30 s (rate limit)
 * Caller must serialize table access (kernel h7000_diag_log does; host test is single-threaded).
 */
static inline enum h7000_diag_reason h7000_diag_check(struct h7000_diag_table *t,
		const void *instance, int source, int prop, int old_val,
		int request, bool enabled, int rc, int effective,
		unsigned long long now_ms)
{
	struct h7000_diag_entry *e;
	bool same;
	int prev_rc;
	bool prev_err, cur_err;

	if (!t)
		return H7000_DIAG_REASON_NONE;
	e = h7000_diag_find(t, instance, source, prop);
	if (!e)
		return H7000_DIAG_REASON_NONE;
	if (e->last_ms == 0) {
		/* first observation for this (instance, source, property) */
		e->last_old = old_val;
		e->last_req = request;
		e->last_enabled = enabled;
		e->last_rc = rc;
		e->last_eff = effective;
		e->last_ms = now_ms ? now_ms : 1;
		return H7000_DIAG_REASON_FIRST;
	}
	same = e->last_old == old_val && e->last_req == request
		&& e->last_enabled == enabled && e->last_rc == rc
		&& e->last_eff == effective;
	if (same) {
		if (h7000_diag_rc_is_error(rc) && now_ms >= e->last_ms
				&& now_ms - e->last_ms >= H7000_DIAG_SAME_FAIL_REPEAT_MS) {
			e->last_ms = now_ms;
			return H7000_DIAG_REASON_REPEAT_FAIL;
		}
		return H7000_DIAG_REASON_NONE;
	}
	prev_rc = e->last_rc;
	e->last_old = old_val;
	e->last_req = request;
	e->last_enabled = enabled;
	e->last_rc = rc;
	e->last_eff = effective;
	e->last_ms = now_ms;
	prev_err = h7000_diag_rc_is_error(prev_rc);
	cur_err = h7000_diag_rc_is_error(rc);
	if (prev_err && rc == 0)
		return H7000_DIAG_REASON_RECOVER;
	if (cur_err)
		return H7000_DIAG_REASON_FAIL;
	return H7000_DIAG_REASON_CHANGE;
}

static inline int h7000_diag_last_request(struct h7000_diag_table *t,
		const void *instance, int source, int prop)
{
	struct h7000_diag_entry *e;
	int ret = H7000_DIAG_NA;
#ifdef __KERNEL__
	unsigned long flags;
#endif

	if (!t)
		return H7000_DIAG_NA;
#ifdef __KERNEL__
	spin_lock_irqsave(&h7000_diag_lock, flags);
#endif
	e = h7000_diag_find(t, instance, source, prop);
	if (e && e->last_ms != 0)
		ret = e->last_req;
#ifdef __KERNEL__
	spin_unlock_irqrestore(&h7000_diag_lock, flags);
#endif
	return ret;
}

/* Return true only once on the first observed transition to 2,900,000 uA. */
static inline bool h7000_diag_should_dump_2900(int old_val, int new_val,
		h7000_diag_once_t *already)
{
	if (!already)
		return false;
	if (old_val == H7000_DIAG_TARGET_2900 || new_val != H7000_DIAG_TARGET_2900)
		return false;
#ifdef __KERNEL__
	return atomic_cmpxchg(already, 0, 1) == 0;
#else
	if (*already)
		return false;
	*already = 1;
	return true;
#endif
}

#ifdef __KERNEL__
static inline void h7000_diag_log(struct h7000_diag_table *t, const void *inst,
		int source, int prop, int old_val, int request, bool enabled,
		int rc, int effective, const char *tag, bool want_stack)
{
	enum h7000_diag_reason reason;
	unsigned long long now_ms = (unsigned long long)ktime_to_ms(ktime_get());
	unsigned long flags;

	spin_lock_irqsave(&h7000_diag_lock, flags);
	reason = h7000_diag_check(t, inst, source, prop, old_val, request,
			enabled, rc, effective, now_ms);
	spin_unlock_irqrestore(&h7000_diag_lock, flags);
	if (reason == H7000_DIAG_REASON_NONE)
		return;
	tag = tag ? tag : "none";
	pr_info("H7000CHG_DIAG: reason=%s src=%s prop=%s tag=%s inst=%p caller=%s pid=%d tgid=%d uid=%u enabled=%d old=%d req=%d rc=%d eff=%d t_ms=%llu%s\n",
		h7000_diag_reason_name(reason), h7000_diag_source_name(source),
		h7000_diag_prop_name(prop), tag, inst, current->comm,
		current->pid, current->tgid, (unsigned int)current_uid().val,
		enabled ? 1 : 0, old_val, request, rc, effective, now_ms,
		want_stack ? " [first-2900: stack follows]" : "");
	if (want_stack)
		dump_stack();
}
#endif

#endif /* H7000_CHG_DIAG_H */
