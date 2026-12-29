/* rkpvb2.c (v3) - 1-slot/2-slot ARM64 HW_BREAKPOINT_X kernel module with
 * pre-seeded sig_hex, Binder-triggered temporal arming window, and
 * isolatedProcess (90000..99999) grant-child tracking.
 * Built specifically against /sys/kernel/btf/vmlinux of 6.6.89-android15-8-o-4k. */

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef signed char        s8;
typedef int                s32;
typedef long               ssize_t;
typedef unsigned long      size_t;
typedef int                pid_t;

#define NULL ((void *)0)
#define EFAULT 14
#define EINVAL 22
#define GFP_ATOMIC_ZERO 0x920U
#define GFP_KERNEL_ZERO 0xdc0U
#define TWA_RESUME 1
#define PF_EXITING 0x00000004U
#define PF_KTHREAD 0x00200000U
#define TIF_SINGLESTEP_BIT 21
#define TIF_SINGLESTEP_MASK (1UL << 21)
#define DBG_SPSR_SS (1ULL << 21)
#define ARM_MAX_BRP 16
#define BCR_E 0x1ULL
#define BCR_PMC_MASK (0x3ULL << 1)
#define BCR_PMC_EL0  (0x2ULL << 1)

#define AID_KEYSTORE        1017U
#define ISO_UID_MIN         90000U
#define ISO_UID_MAX         99999U
#define ISO_WINDOW_MS       5000
#define KS_RECENT_MS        30000U

#define WORK_DATA_INIT_VAL  0xfffffffe0L
#define WORK_CPU_UNBOUND    32
#define TIMER_IRQSAFE_FLAG  0x200000U

/* Exact BTF-verified offsets for 6.6.89-android15-8-o-4k */
#define OFF_TI_FLAGS        0x0000
#define OFF_TASK_USAGE      0x0040
#define OFF_TASK_FLAGS      0x0044
#define OFF_TASK_TASKS      0x0550
#define OFF_TASK_MM         0x05a0
#define OFF_TASK_EXIT_STATE 0x05b0
#define OFF_TASK_PID        0x0618
#define OFF_TASK_TGID       0x061c
#define OFF_TASK_RPARENT    0x0628
#define OFF_TASK_LEADER     0x0658
#define OFF_TASK_THREAD_PID 0x0680
#define OFF_TASK_TNODE      0x06d8
#define OFF_TASK_START_TIME 0x0758
#define OFF_TASK_REAL_CRED  0x0818
#define OFF_TASK_SIGNAL     0x0878
#define OFF_TASK_DBG_STEP   0x1108
#define OFF_TASK_DBG_BPSD   0x110c
#define OFF_TASK_DBG_WPSD   0x1110
#define OFF_SIGNAL_THEAD    0x0010
#define OFF_CRED_UID        0x0008

/* Exact BTF-verified binder offsets for 6.6.89-android15-8-o-4k */
#define OFF_BTX_FROM_PID    0x0030
#define OFF_BTX_SENDER_EUID 0x0084
#define OFF_BPROC_CRED      0x0050

/* Opaque/minimal kernel structs with EXACT tag names for kCFI hashes */
struct list_head { struct list_head *next, *prev; };
struct task_struct { u8 _pad[0x12c0]; };
struct cred { u8 _pad[0xb8]; };
struct perf_event;
struct perf_sample_data;
struct workqueue_struct;

struct work_struct {
	long data;
	struct list_head entry;
	void (*func)(struct work_struct *work);
	u64 kabi[2];
};

struct timer_list {
	u8 _pad[0x38];
};

struct delayed_work {
	struct work_struct work;
	struct timer_list timer;
	struct workqueue_struct *wq;
	int cpu;
	int _pad;
	u64 kabi[2];
};

_Static_assert(sizeof(struct work_struct) == 0x30, "work_struct size");
_Static_assert(sizeof(struct timer_list) == 0x38, "timer_list size");
_Static_assert(sizeof(struct delayed_work) == 0x88, "delayed_work size");

struct pt_regs {
	u64 regs[31];
	u64 sp;
	u64 pc;
	u64 pstate;
	u8  _rest[0x150 - 0x110];
};

struct callback_head {
	struct callback_head *next;
	void (*func)(struct callback_head *head);
};

struct kprobe {
	u8 _pad0[0x30];
	const char *symbol_name;
	u32 offset;
	u32 _pad1;
	int (*pre_handler)(struct kprobe *, struct pt_regs *);
	void (*post_handler)(struct kprobe *, struct pt_regs *, unsigned long);
	u8 _pad2[0x80 - 0x50];
};

struct perf_event_attr {
	u32 type;
	u32 size;
	u64 config;
	u64 sample_period;
	u64 sample_type;
	u64 read_format;
	u64 flags;
	u32 wakeup_events;
	u32 bp_type;
	u64 bp_addr;
	u64 bp_len;
	u8  _rest[0x88 - 0x48];
};

struct mutex {
	long owner;
	u32 wait_lock;
	u32 osq;
	struct list_head wait_list;
	u64 oem_data[2];
};

struct spinlock { u32 raw; };

struct module;
struct kernel_param;
struct kernel_param_ops {
	u32 flags;
	int (*set)(const char *val, const struct kernel_param *kp);
	int (*get)(char *buffer, const struct kernel_param *kp);
	void (*free)(void *arg);
};
struct kernel_param {
	const char *name;
	struct module *mod;
	const struct kernel_param_ops *ops;
	const u16 perm;
	s8 level;
	u8 flags;
	void *arg;
};

/* Kernel exports */
extern int _printk(const char *fmt, ...);
extern void *__kmalloc(size_t size, u32 flags);
extern void kfree(const void *objp);
extern void *memcpy(void *dst, const void *src, size_t n);
extern void *memmove(void *dst, const void *src, size_t n);
extern void *memset(void *dst, int c, size_t n);
extern int scnprintf(char *buf, size_t size, const char *fmt, ...);
extern void msleep(unsigned int msecs);
extern void mutex_lock(struct mutex *lock);
extern void mutex_unlock(struct mutex *lock);
extern unsigned long _raw_spin_lock_irqsave(struct spinlock *lock);
extern void _raw_spin_unlock_irqrestore(struct spinlock *lock, unsigned long flags);
extern void __rcu_read_lock(void);
extern void __rcu_read_unlock(void);
extern void synchronize_rcu(void);
extern int register_kprobe(struct kprobe *p);
extern void unregister_kprobe(struct kprobe *p);
extern struct perf_event *register_user_hw_breakpoint(
	struct perf_event_attr *attr,
	void (*triggered)(struct perf_event *, struct perf_sample_data *, struct pt_regs *),
	void *context, struct task_struct *tsk);
extern void unregister_hw_breakpoint(struct perf_event *bp);
extern int task_work_add(struct task_struct *task, struct callback_head *work, int notify);
extern void __put_task_struct(struct task_struct *t);
extern long copy_from_user_nofault(void *dst, const void *src, size_t size);
extern long copy_to_user_nofault(void *dst, const void *src, size_t size);
extern struct task_struct init_task;
extern const struct kernel_param_ops param_ops_ulong;
extern const struct kernel_param_ops param_ops_int;

extern struct workqueue_struct *system_wq;
extern volatile unsigned long jiffies;
extern unsigned long __msecs_to_jiffies(const unsigned int m);
extern int queue_work_on(int cpu, struct workqueue_struct *wq, struct work_struct *work);
extern int mod_delayed_work_on(int cpu, struct workqueue_struct *wq,
                               struct delayed_work *dwork, unsigned long delay);
extern int cancel_work_sync(struct work_struct *work);
extern int cancel_delayed_work_sync(struct delayed_work *dwork);
extern void delayed_work_timer_fn(struct timer_list *t);
extern void init_timer_key(struct timer_list *timer, void (*func)(struct timer_list *),
                           u32 flags, const char *name, void *key);

static int my_memcmp(const void *a, const void *b, size_t n)
{
	const u8 *p = (const u8 *)a, *q = (const u8 *)b;
	size_t i;
	for (i = 0; i < n; i++) {
		if (p[i] != q[i])
			return (int)p[i] - (int)q[i];
	}
	return 0;
}
#define memcmp my_memcmp
#include "rkpvb2_der.h"
#undef memcmp

#define READ_ONCE(x) (*(const volatile __typeof__(x) *)&(x))
#define WRITE_ONCE(x, v) (*(volatile __typeof__(x) *)&(x) = (v))
#define time_after_eq(a, b) ((long)((a) - (b)) >= 0)
#define time_before(a, b)   ((long)((a) - (b)) < 0)

static inline struct task_struct *get_current_task(void)
{
	struct task_struct *t;
	__asm__ volatile("mrs %0, sp_el0" : "=r"(t));
	return t;
}

#define FIELD_PTR(base, off, type) ((type *)((u8 *)(base) + (off)))
static inline pid_t task_pid(struct task_struct *t)   { return *FIELD_PTR(t, OFF_TASK_PID, pid_t); }
static inline pid_t task_tgid(struct task_struct *t)  { return *FIELD_PTR(t, OFF_TASK_TGID, pid_t); }
static inline u32   task_flags(struct task_struct *t) { return *FIELD_PTR(t, OFF_TASK_FLAGS, u32); }
static inline int   task_exit_state(struct task_struct *t) { return *FIELD_PTR(t, OFF_TASK_EXIT_STATE, int); }
static inline void *task_thread_pid(struct task_struct *t) { return READ_ONCE(*FIELD_PTR(t, OFF_TASK_THREAD_PID, void *)); }
static inline struct task_struct *task_rparent(struct task_struct *t) { return READ_ONCE(*FIELD_PTR(t, OFF_TASK_RPARENT, struct task_struct *)); }
static inline struct task_struct *task_leader(struct task_struct *t) { return *FIELD_PTR(t, OFF_TASK_LEADER, struct task_struct *); }
static inline u64   task_born(struct task_struct *t)  { return *FIELD_PTR(task_leader(t), OFF_TASK_START_TIME, u64); }
static inline u32   cred_uid(const struct cred *c)    { return *FIELD_PTR(c, OFF_CRED_UID, u32); }
static inline u32   task_uid(struct task_struct *t)
{
	const struct cred *c = READ_ONCE(*FIELD_PTR(t, OFF_TASK_REAL_CRED, const struct cred *));
	return c ? cred_uid(c) : 0xffffffffU;
}

static inline int is_isolated_uid(u32 uid)
{
	return uid >= ISO_UID_MIN && uid <= ISO_UID_MAX;
}

static inline void get_task_ref(struct task_struct *t)
{
	int *u = FIELD_PTR(t, OFF_TASK_USAGE, int);
	__atomic_fetch_add(u, 1, __ATOMIC_RELAXED);
}

static inline void put_task_ref(struct task_struct *t)
{
	int *u = FIELD_PTR(t, OFF_TASK_USAGE, int);
	if (__atomic_sub_fetch(u, 1, __ATOMIC_RELEASE) == 0) {
		__atomic_thread_fence(__ATOMIC_ACQUIRE);
		__put_task_struct(t);
	}
}

static inline unsigned long untagged(unsigned long addr)
{
	return addr & 0x00ffffffffffffffUL;
}

static inline int peek_u(void *dst, unsigned long uaddr, size_t n)
{
	unsigned long a = untagged(uaddr);
	if (!a || a >= 0x8000000000UL || n > 0x8000000000UL - a)
		return -EFAULT;
	return copy_from_user_nofault(dst, (const void *)a, n) ? -EFAULT : 0;
}

static inline int poke_u(unsigned long uaddr, const void *src, size_t n)
{
	unsigned long a = untagged(uaddr);
	if (!a || a >= 0x8000000000UL || n > 0x8000000000UL - a)
		return -EFAULT;
	return copy_to_user_nofault((void *)a, src, n) ? -EFAULT : 0;
}

/* ---- ARM64 HW breakpoint single-step helper ---- */
#define BCR_R(n) case n: __asm__ volatile("mrs %0, dbgbcr" #n "_el1" : "=r"(v)); break
#define BCR_W(n) case n: __asm__ volatile("msr dbgbcr" #n "_el1, %0" :: "r"(v)); break

static u64 bcr_read(int n)
{
	u64 v = 0;
	switch (n) {
	BCR_R(0); BCR_R(1); BCR_R(2); BCR_R(3); BCR_R(4); BCR_R(5); BCR_R(6); BCR_R(7);
	BCR_R(8); BCR_R(9); BCR_R(10); BCR_R(11); BCR_R(12); BCR_R(13); BCR_R(14); BCR_R(15);
	}
	return v;
}

static void bcr_write(int n, u64 v)
{
	switch (n) {
	BCR_W(0); BCR_W(1); BCR_W(2); BCR_W(3); BCR_W(4); BCR_W(5); BCR_W(6); BCR_W(7);
	BCR_W(8); BCR_W(9); BCR_W(10); BCR_W(11); BCR_W(12); BCR_W(13); BCR_W(14); BCR_W(15);
	}
}

static int brps_here(void)
{
	u64 dfr0;
	int n;
	__asm__ volatile("mrs %0, id_aa64dfr0_el1" : "=r"(dfr0));
	n = (int)((dfr0 >> 12) & 0xf) + 1;
	return n > ARM_MAX_BRP ? ARM_MAX_BRP : n;
}

static void step_over(struct pt_regs *regs)
{
	struct task_struct *cur = get_current_task();
	int *bpsd = FIELD_PTR(cur, OFF_TASK_DBG_BPSD, int);
	int *wpsd = FIELD_PTR(cur, OFF_TASK_DBG_WPSD, int);
	int *sstep = FIELD_PTR(cur, OFF_TASK_DBG_STEP, int);
	unsigned long *tif = FIELD_PTR(cur, OFF_TI_FLAGS, unsigned long);
	int i, n;

	if ((regs->pstate & 0xfULL) != 0 || *bpsd)
		return;

	*bpsd = 1;
	n = brps_here();
	for (i = 0; i < n; i++) {
		u64 ctrl = bcr_read(i);
		if ((ctrl & BCR_E) && (ctrl & BCR_PMC_MASK) == BCR_PMC_EL0)
			bcr_write(i, ctrl & ~BCR_E);
	}

	if (*wpsd)
		return;

	if (READ_ONCE(*tif) & TIF_SINGLESTEP_MASK) {
		*sstep = 1;
	} else {
		__atomic_fetch_or(tif, TIF_SINGLESTEP_MASK, __ATOMIC_RELAXED);
		regs->pstate |= DBG_SPSR_SS;
	}
}

/* ---- Module parameters & shared state ---- */
static unsigned long bp_d2i;
static unsigned long bp_ecdsa;
static int debug;
static int d2i_patched;
static int sb_leaf_patched;
static int ecdsa_ok;
static int sb_ecdsa_ok;
static int sb_boot_pl;
static int window_ms = 2000;
static int grace_ms  = 0;
static int armed_now;
static int win_arms;
static int win_disarms;
static u8 shutting_down;
static u8 mod_ready;

static unsigned long last_target_ks;
static u8 last_target_ks_valid;

#define MAX_UIDS 16
static u32 target_uids[MAX_UIDS];
static int target_uid_cnt;
static struct spinlock cfg_lock;

#define MAX_SIGS    8
#define SB_MAX_SIGS 32
struct sig_slot {
	int len;
	u8  data[RKPVB2_SIG_MAX];
};
static struct sig_slot sig_ring[MAX_SIGS];
static int sig_next;
static struct sig_slot sb_sig_ring[SB_MAX_SIGS];
static int sb_sig_next;
static struct spinlock sig_lock;

static u8 sb_rot_vbk[32];
static u8 sb_rot_vbh[32];
static u8 sb_rot_ready;
static struct spinlock rot_lock;

#define MAX_TRACKED 64
struct tracked_proc {
	pid_t tgid;
	u64 born;
	u64 last;
	u8 active;
};
static struct tracked_proc tracked[MAX_TRACKED];
static u64 tracked_tick;
static struct spinlock tracked_lock;

#define MAX_WIN 16
struct win_slot {
	pid_t tgid;
	u32 uid;
	unsigned long deadline;
	u8 active;
	u8 armed;
	u8 need_arm;
};
static struct win_slot win_table[MAX_WIN];
static struct spinlock win_lock;
static struct work_struct win_arm_work;
static struct delayed_work win_disarm_dwork;

struct armed_entry {
	struct list_head node;
	struct perf_event *bp0; /* d2i_X509 */
	struct perf_event *bp1; /* ECDSA_verify */
	struct task_struct *task;
};

static struct list_head armed_list = { &armed_list, &armed_list };
static struct mutex armed_lock = {
	.owner = 0, .wait_lock = 0, .osq = 0,
	.wait_list = { &armed_lock.wait_list, &armed_lock.wait_list },
};
static int pending_tw;

static int is_target_uid(u32 uid)
{
	unsigned long flags;
	int i, found = 0;
	flags = _raw_spin_lock_irqsave(&cfg_lock);
	for (i = 0; i < target_uid_cnt; i++) {
		if (target_uids[i] == uid) {
			found = 1;
			break;
		}
	}
	_raw_spin_unlock_irqrestore(&cfg_lock, flags);
	return found;
}

static int target_ks_recent(void)
{
	unsigned long last;
	if (!READ_ONCE(last_target_ks_valid))
		return 0;
	last = READ_ONCE(last_target_ks);
	return time_before(jiffies, last + __msecs_to_jiffies(KS_RECENT_MS));
}

static int is_tracked(pid_t tgid, u64 born)
{
	unsigned long flags;
	int i, ok = 0;
	flags = _raw_spin_lock_irqsave(&tracked_lock);
	for (i = 0; i < MAX_TRACKED; i++) {
		if (tracked[i].active && tracked[i].tgid == tgid && tracked[i].born == born) {
			ok = 1;
			break;
		}
	}
	_raw_spin_unlock_irqrestore(&tracked_lock, flags);
	return ok;
}

static void mark_tracked(pid_t tgid, u64 born)
{
	unsigned long flags;
	int i, slot = -1, lru = 0;
	flags = _raw_spin_lock_irqsave(&tracked_lock);
	for (i = 0; i < MAX_TRACKED; i++) {
		if (tracked[i].active && tracked[i].tgid == tgid && tracked[i].born == born) {
			tracked[i].last = ++tracked_tick;
			goto out;
		}
		if (!tracked[i].active && slot < 0)
			slot = i;
		else if (tracked[i].active && tracked[i].last < tracked[lru].last)
			lru = i;
	}
	if (slot < 0) slot = lru;
	tracked[slot].tgid = tgid;
	tracked[slot].born = born;
	tracked[slot].active = 1;
	tracked[slot].last = ++tracked_tick;
out:
	_raw_spin_unlock_irqrestore(&tracked_lock, flags);
}

static int is_win_active(pid_t tgid)
{
	unsigned long flags;
	int i, ok = 0;
	flags = _raw_spin_lock_irqsave(&win_lock);
	for (i = 0; i < MAX_WIN; i++) {
		if (win_table[i].active && win_table[i].tgid == tgid) {
			ok = 1;
			break;
		}
	}
	_raw_spin_unlock_irqrestore(&win_lock, flags);
	return ok;
}

static int is_bp_allowed(struct task_struct *cur)
{
	u32 u = task_uid(cur);
	if (is_target_uid(u))
		return 1;
	if (is_isolated_uid(u)) {
		if (is_win_active(task_tgid(cur)))
			return 1;
		if (READ_ONCE(window_ms) == 0 && is_tracked(task_tgid(cur), task_born(cur)))
			return 1;
	}
	return 0;
}

static unsigned long calc_earliest_delay_locked(unsigned long now, int *has_any)
{
	int i, any = 0;
	unsigned long earliest = 0;
	for (i = 0; i < MAX_WIN; i++) {
		if (!win_table[i].active)
			continue;
		if (!any || time_before(win_table[i].deadline, earliest)) {
			earliest = win_table[i].deadline;
			any = 1;
		}
	}
	*has_any = any;
	if (!any) return 0;
	if (time_after_eq(now, earliest)) return 1;
	return earliest - now;
}

static void win_trigger_ex(pid_t tgid, u32 uid, int wms, int already_arming_via_tw)
{
	unsigned long flags, now = jiffies, dl, delay, edelay;
	int i, slot = -1, oldest = 0, do_arm = 0, has_any = 0;

	if (wms < 50) wms = 50;
	if (wms > 60000) wms = 60000;
	delay = __msecs_to_jiffies((unsigned int)wms);
	if (delay < 2) delay = 2;
	dl = now + delay;

	flags = _raw_spin_lock_irqsave(&win_lock);
	for (i = 0; i < MAX_WIN; i++) {
		if (win_table[i].active && win_table[i].tgid == tgid) {
			slot = i;
			break;
		}
		if (!win_table[i].active && slot < 0)
			slot = i;
		else if (win_table[i].active && time_before(win_table[i].deadline, win_table[oldest].deadline))
			oldest = i;
	}
	if (slot < 0) slot = oldest;

	if (win_table[slot].active && win_table[slot].tgid == tgid) {
		if (time_before(win_table[slot].deadline, dl))
			win_table[slot].deadline = dl;
		win_table[slot].uid = uid;
		if (already_arming_via_tw) {
			win_table[slot].armed = 1;
			win_table[slot].need_arm = 0;
		} else if (!win_table[slot].armed) {
			win_table[slot].need_arm = 1;
			do_arm = 1;
		}
	} else {
		win_table[slot].tgid = tgid;
		win_table[slot].uid = uid;
		win_table[slot].deadline = dl;
		win_table[slot].active = 1;
		win_table[slot].armed = already_arming_via_tw ? 1 : 0;
		win_table[slot].need_arm = already_arming_via_tw ? 0 : 1;
		do_arm = already_arming_via_tw ? 0 : 1;
	}
	edelay = calc_earliest_delay_locked(now, &has_any);
	_raw_spin_unlock_irqrestore(&win_lock, flags);

	if (do_arm)
		queue_work_on(WORK_CPU_UNBOUND, system_wq, &win_arm_work);
	if (has_any)
		mod_delayed_work_on(WORK_CPU_UNBOUND, system_wq, &win_disarm_dwork, edelay);
}

static void win_adjust(pid_t tgid, int extend_only, int ms)
{
	unsigned long flags, now = jiffies, dl, delay, edelay = 0;
	int i, changed = 0, has_any = 0;

	if (ms < 50) ms = 50;
	if (ms > 60000) ms = 60000;
	delay = __msecs_to_jiffies((unsigned int)ms);
	if (delay < 2) delay = 2;
	dl = now + delay;

	flags = _raw_spin_lock_irqsave(&win_lock);
	for (i = 0; i < MAX_WIN; i++) {
		if (win_table[i].active && win_table[i].tgid == tgid) {
			if (extend_only) {
				if (time_before(win_table[i].deadline, dl)) {
					win_table[i].deadline = dl;
					changed = 1;
				}
			} else {
				if (time_before(dl, win_table[i].deadline)) {
					win_table[i].deadline = dl;
					changed = 1;
				}
			}
			break;
		}
	}
	if (changed)
		edelay = calc_earliest_delay_locked(now, &has_any);
	_raw_spin_unlock_irqrestore(&win_lock, flags);

	if (changed && has_any)
		mod_delayed_work_on(WORK_CPU_UNBOUND, system_wq, &win_disarm_dwork, edelay);
}

static void save_sig_to(struct sig_slot *ring, int cap, int *next_ptr, const u8 *sig, int len)
{
	unsigned long flags;
	int i;
	if (len < 48 || len > RKPVB2_SIG_MAX)
		return;
	flags = _raw_spin_lock_irqsave(&sig_lock);
	for (i = 0; i < cap; i++) {
		if (ring[i].len == len && my_memcmp(ring[i].data, sig, len) == 0)
			goto out;
	}
	i = (*next_ptr) % cap;
	(*next_ptr)++;
	ring[i].len = len;
	memcpy(ring[i].data, sig, len);
out:
	_raw_spin_unlock_irqrestore(&sig_lock, flags);
}

static int cert_is_strongbox(const u8 *der, int len)
{
	static const u8 pat[9] = { 'S','t','r','o','n','g','B','o','x' };
	int i;
	for (i = 0; i + 9 <= len; i++) {
		if (my_memcmp(der + i, pat, 9) == 0)
			return 1;
	}
	return 0;
}

static int match_sig_in(struct sig_slot *ring, int cap, const u8 *sig, int len)
{
	unsigned long flags;
	int i, ok = 0;
	if (len < 48 || len > RKPVB2_SIG_MAX)
		return 0;
	flags = _raw_spin_lock_irqsave(&sig_lock);
	for (i = 0; i < cap; i++) {
		if (ring[i].len == len && my_memcmp(ring[i].data, sig, len) == 0) {
			ok = 1;
			break;
		}
	}
	_raw_spin_unlock_irqrestore(&sig_lock, flags);
	return ok;
}

static int active_sig_count_ring(struct sig_slot *ring, int cap);

/* ---- Breakpoint Handler 0: d2i_X509(X509 **px, const u8 **inp, long len) ---- */
static void bp_d2i_handler(struct perf_event *bp, struct perf_sample_data *data,
                           struct pt_regs *regs)
{
	struct task_struct *cur = get_current_task();
	unsigned long inp_ptr = (unsigned long)regs->regs[1];
	long len = (long)regs->regs[2];
	unsigned long der_uaddr = 0;
	u8 kbuf[2048];
	struct rkpvb2_der_res res;

	(void)bp; (void)data;
	if (is_bp_allowed(cur) && inp_ptr && len >= 128 && len <= 2048) {
		if (peek_u(&der_uaddr, inp_ptr, sizeof(der_uaddr)) == 0 && der_uaddr) {
			if (peek_u(kbuf, der_uaddr, (size_t)len) == 0) {
				if (rkpvb2_process_cert_der(kbuf, (int)len, &res) && res.edited) {
					int is_sb = cert_is_strongbox(kbuf, (int)len);
					/* When TEE keybox is native green (sig_hex empty) and we are in 2-slot SB-HW mode,
					 * only rewrite StrongBox OID .30 certs so legacy persisted TEE sentinel chains stay immutable. */
					if ((is_sb || active_sig_count_ring(sig_ring, MAX_SIGS) > 0 || !READ_ONCE(sb_rot_ready)) &&
					    poke_u(der_uaddr, kbuf, (size_t)len) == 0) {
						if (is_sb)
							save_sig_to(sb_sig_ring, SB_MAX_SIGS, &sb_sig_next, res.sig, res.sig_len);
						else
							save_sig_to(sig_ring, MAX_SIGS, &sig_next, res.sig, res.sig_len);
						__atomic_fetch_add(&d2i_patched, 1, __ATOMIC_RELAXED);
						if (READ_ONCE(window_ms) > 0 || is_isolated_uid(task_uid(cur))) {
							int gms = READ_ONCE(grace_ms);
							win_adjust(task_tgid(cur), 1, gms > 800 ? gms : 800);
						}
						if (READ_ONCE(debug))
							_printk("\x01" "6rkpvb2: d2i patched %s pid=%d uid=%u len=%ld sig=%d\n",
							        is_sb ? "sb" : "tee", task_tgid(cur), task_uid(cur), len, res.sig_len);
					}
				} else if (READ_ONCE(sb_rot_ready)) {
					u8 vbk[32], vbh[32];
					unsigned long rflags = _raw_spin_lock_irqsave(&rot_lock);
					int rdy = sb_rot_ready;
					if (rdy) {
						memcpy(vbk, sb_rot_vbk, 32);
						memcpy(vbh, sb_rot_vbh, 32);
					}
					_raw_spin_unlock_irqrestore(&rot_lock, rflags);
					if (rdy && rkpvb2_process_sb_leaf_der(kbuf, (int)len, vbk, vbh,
					                                      (unsigned int)READ_ONCE(sb_boot_pl), &res) &&
					    res.edited) {
						if (poke_u(der_uaddr, kbuf, (size_t)len) == 0) {
							save_sig_to(sb_sig_ring, SB_MAX_SIGS, &sb_sig_next, res.sig, res.sig_len);
							__atomic_fetch_add(&sb_leaf_patched, 1, __ATOMIC_RELAXED);
							if (READ_ONCE(window_ms) > 0 || is_isolated_uid(task_uid(cur))) {
								int gms = READ_ONCE(grace_ms);
								win_adjust(task_tgid(cur), 1, gms > 800 ? gms : 800);
							}
							if (READ_ONCE(debug))
								_printk("\x01" "6rkpvb2: sb_leaf patched pid=%d uid=%u len=%ld sig=%d\n",
								        task_tgid(cur), task_uid(cur), len, res.sig_len);
						}
					}
				}
			}
		}
	}
	step_over(regs);
}

/* ---- Breakpoint Handler 1: ECDSA_verify(type, dgst, dlen, sig, siglen, key) ---- */
static void bp_ecdsa_handler(struct perf_event *bp, struct perf_sample_data *data,
                             struct pt_regs *regs)
{
	struct task_struct *cur = get_current_task();
	unsigned long sig_uaddr = (unsigned long)regs->regs[3];
	unsigned long sig_len   = (unsigned long)regs->regs[4];
	u8 sig_buf[RKPVB2_SIG_MAX];

	(void)bp; (void)data;
	if (is_bp_allowed(cur) && sig_uaddr && sig_len >= 48 && sig_len <= RKPVB2_SIG_MAX) {
		if (peek_u(sig_buf, sig_uaddr, (size_t)sig_len) == 0) {
			int hit_tee = match_sig_in(sig_ring, MAX_SIGS, sig_buf, (int)sig_len);
			int hit_sb  = (!hit_tee) && match_sig_in(sb_sig_ring, SB_MAX_SIGS, sig_buf, (int)sig_len);
			if (hit_tee || hit_sb) {
				if (hit_sb)
					__atomic_fetch_add(&sb_ecdsa_ok, 1, __ATOMIC_RELAXED);
				else
					__atomic_fetch_add(&ecdsa_ok, 1, __ATOMIC_RELAXED);
				if ((READ_ONCE(window_ms) > 0 || is_isolated_uid(task_uid(cur))) && READ_ONCE(grace_ms) > 0)
					win_adjust(task_tgid(cur), 0, READ_ONCE(grace_ms));
				if (READ_ONCE(debug))
					_printk("\x01" "6rkpvb2: %s ecdsa ok pid=%d uid=%u sig_len=%lu\n",
					        hit_sb ? "sb" : "tee", task_tgid(cur), task_uid(cur), sig_len);
				regs->regs[0] = 1;
				regs->pc = regs->regs[30];
				return;
			}
		}
	}
	step_over(regs);
}

/* ---- List helpers & arming / disarming ---- */
static void list_add_head(struct list_head *n, struct list_head *head)
{
	struct list_head *next = head->next;
	next->prev = n;
	n->next = next;
	n->prev = head;
	head->next = n;
}

static void list_del_entry(struct list_head *e)
{
	e->prev->next = e->next;
	e->next->prev = e->prev;
	e->next = e;
	e->prev = e;
}

static void arm_free_locked(struct armed_entry *a)
{
	list_del_entry(&a->node);
	__atomic_sub_fetch(&armed_now, 1, __ATOMIC_RELAXED);
	if (a->bp0) unregister_hw_breakpoint(a->bp0);
	if (a->bp1) unregister_hw_breakpoint(a->bp1);
	put_task_ref(a->task);
	kfree(a);
}

static void reap_dead_locked(void)
{
	struct list_head *cur = armed_list.next, *nxt;
	while (cur != &armed_list) {
		struct armed_entry *a = (struct armed_entry *)cur;
		nxt = cur->next;
		if (task_exit_state(a->task) || !task_thread_pid(a->task))
			arm_free_locked(a);
		cur = nxt;
	}
}

static int is_armed_locked(struct task_struct *t)
{
	struct list_head *cur;
	for (cur = armed_list.next; cur != &armed_list; cur = cur->next) {
		struct armed_entry *a = (struct armed_entry *)cur;
		if (a->task == t)
			return 1;
	}
	return 0;
}

static int is_err_or_null(const void *p)
{
	unsigned long v = (unsigned long)p;
	return !v || v >= (unsigned long)-4095L;
}

static void arm_task(struct task_struct *t)
{
	struct perf_event_attr attr0, attr1;
	struct perf_event *bp0 = NULL, *bp1;
	struct armed_entry *a;
	int keep = 0;

	if (READ_ONCE(shutting_down) || !bp_ecdsa)
		return;

	mutex_lock(&armed_lock);
	reap_dead_locked();
	if (is_armed_locked(t)) {
		mutex_unlock(&armed_lock);
		return;
	}
	mutex_unlock(&armed_lock);

	a = (struct armed_entry *)__kmalloc(sizeof(*a), GFP_KERNEL_ZERO);
	if (!a) return;

	if (bp_d2i) {
		memset(&attr0, 0, sizeof(attr0));
		attr0.type = 5;
		attr0.size = sizeof(attr0);
		attr0.sample_period = 1;
		attr0.flags = 0x4ULL; /* pinned=1 */
		attr0.bp_type = 4;    /* HW_BREAKPOINT_X */
		attr0.bp_addr = bp_d2i;
		attr0.bp_len = 4;

		bp0 = register_user_hw_breakpoint(&attr0, bp_d2i_handler, NULL, t);
		if (is_err_or_null(bp0)) {
			kfree(a);
			return;
		}
	}

	memset(&attr1, 0, sizeof(attr1));
	attr1.type = 5;
	attr1.size = sizeof(attr1);
	attr1.sample_period = 1;
	attr1.flags = 0x4ULL;
	attr1.bp_type = 4;
	attr1.bp_addr = bp_ecdsa;
	attr1.bp_len = 4;

	bp1 = register_user_hw_breakpoint(&attr1, bp_ecdsa_handler, NULL, t);
	if (is_err_or_null(bp1)) {
		if (bp0) unregister_hw_breakpoint(bp0);
		kfree(a);
		return;
	}

	get_task_ref(t);
	a->bp0 = bp0;
	a->bp1 = bp1;
	a->task = t;

	mutex_lock(&armed_lock);
	if (!READ_ONCE(shutting_down) && !is_armed_locked(t)) {
		list_add_head(&a->node, &armed_list);
		__atomic_fetch_add(&armed_now, 1, __ATOMIC_RELAXED);
		keep = 1;
	}
	mutex_unlock(&armed_lock);

	if (!keep) {
		if (bp0) unregister_hw_breakpoint(bp0);
		unregister_hw_breakpoint(bp1);
		put_task_ref(t);
		kfree(a);
		return;
	}
	if (READ_ONCE(debug))
		_printk("\x01" "6rkpvb2: armed tid=%d tgid=%d (uid=%u slots=%d)\n",
		        task_pid(t), task_tgid(t), task_uid(t), bp0 ? 2 : 1);
}

static void disarm_tgid(pid_t tgid)
{
	struct list_head *cur, *nxt;
	int cnt = 0;

	mutex_lock(&armed_lock);
	reap_dead_locked();
	cur = armed_list.next;
	while (cur != &armed_list) {
		struct armed_entry *a = (struct armed_entry *)cur;
		nxt = cur->next;
		if (task_tgid(a->task) == tgid) {
			arm_free_locked(a);
			cnt++;
		}
		cur = nxt;
	}
	mutex_unlock(&armed_lock);

	if (cnt && READ_ONCE(debug))
		_printk("\x01" "6rkpvb2: disarmed tgid=%d threads=%d\n", tgid, cnt);
}

static void disarm_all(void)
{
	struct list_head *cur, *nxt;
	mutex_lock(&armed_lock);
	cur = armed_list.next;
	while (cur != &armed_list) {
		nxt = cur->next;
		arm_free_locked((struct armed_entry *)cur);
		cur = nxt;
	}
	mutex_unlock(&armed_lock);
}

static void arm_tgid(pid_t tgid, u32 uid)
{
	struct task_struct *batch[128];
	pid_t iso_tgids[8];
	u32   iso_uids[8];
	int n = 0, iso_cnt = 0, i;
	struct list_head *head = FIELD_PTR(&init_task, OFF_TASK_TASKS, struct list_head);
	struct list_head *pos;
	int want_iso_sweep = is_target_uid(uid);

	__rcu_read_lock();
	for (pos = READ_ONCE(head->next); pos != head; pos = READ_ONCE(pos->next)) {
		struct task_struct *g = (struct task_struct *)((u8 *)pos - OFF_TASK_TASKS);
		void *sig;
		struct list_head *thead, *tpos;
		u32 gu;
		int match = 0;

		if (task_flags(g) & (PF_KTHREAD | PF_EXITING))
			continue;
		gu = task_uid(g);

		if (task_tgid(g) == tgid && gu == uid && (is_target_uid(gu) || is_isolated_uid(gu))) {
			match = 1;
		} else if (want_iso_sweep && is_isolated_uid(gu)) {
			/* Also arm warm isolated children spawned by this target app's app_zygote */
			struct task_struct *rp = task_rparent(g);
			if (rp && task_uid(rp) == uid) {
				match = 1;
				if (iso_cnt < 8) {
					iso_tgids[iso_cnt] = task_tgid(g);
					iso_uids[iso_cnt] = gu;
					iso_cnt++;
				}
			}
		}
		if (!match)
			continue;

		sig = *FIELD_PTR(g, OFF_TASK_SIGNAL, void *);
		if (!sig) continue;
		thead = FIELD_PTR(sig, OFF_SIGNAL_THEAD, struct list_head);
		for (tpos = READ_ONCE(thead->next); tpos != thead; tpos = READ_ONCE(tpos->next)) {
			struct task_struct *t = (struct task_struct *)((u8 *)tpos - OFF_TASK_TNODE);
			if (task_flags(t) & PF_EXITING) continue;
			if (n < 128) {
				get_task_ref(t);
				batch[n++] = t;
			}
		}
	}
	__rcu_read_unlock();

	/* Ensure swept isolated children are tracked in win_table so they auto-disarm */
	for (i = 0; i < iso_cnt; i++) {
		int wms = READ_ONCE(window_ms);
		win_trigger_ex(iso_tgids[i], iso_uids[i], wms > ISO_WINDOW_MS ? wms : ISO_WINDOW_MS, 1);
	}

	for (i = 0; i < n; i++) {
		arm_task(batch[i]);
		put_task_ref(batch[i]);
	}
	if (n > 0)
		__atomic_fetch_add(&win_arms, 1, __ATOMIC_RELAXED);
	if (READ_ONCE(debug))
		_printk("\x01" "6rkpvb2: win_arm tgid=%d uid=%u threads=%d iso=%d\n",
		        tgid, uid, n, iso_cnt);
}

static void win_arm_fn(struct work_struct *work)
{
	pid_t tgids[MAX_WIN];
	u32 uids_local[MAX_WIN];
	int cnt = 0, i;
	unsigned long flags;
	(void)work;

	if (READ_ONCE(shutting_down))
		return;

	flags = _raw_spin_lock_irqsave(&win_lock);
	for (i = 0; i < MAX_WIN; i++) {
		if (win_table[i].active && win_table[i].need_arm) {
			tgids[cnt] = win_table[i].tgid;
			uids_local[cnt] = win_table[i].uid;
			win_table[i].need_arm = 0;
			win_table[i].armed = 1;
			cnt++;
		}
	}
	_raw_spin_unlock_irqrestore(&win_lock, flags);

	for (i = 0; i < cnt; i++) {
		arm_tgid(tgids[i], uids_local[i]);
		if (!is_win_active(tgids[i]) || READ_ONCE(shutting_down))
			disarm_tgid(tgids[i]);
	}
}

static void win_disarm_fn(struct work_struct *work)
{
	pid_t expired[MAX_WIN];
	int cnt = 0, i, has_any = 0;
	unsigned long flags, now = jiffies, edelay = 0;
	(void)work;

	if (READ_ONCE(shutting_down))
		return;

	flags = _raw_spin_lock_irqsave(&win_lock);
	for (i = 0; i < MAX_WIN; i++) {
		if (win_table[i].active && time_after_eq(now, win_table[i].deadline)) {
			expired[cnt++] = win_table[i].tgid;
			win_table[i].active = 0;
			win_table[i].armed = 0;
			win_table[i].need_arm = 0;
		}
	}
	edelay = calc_earliest_delay_locked(now, &has_any);
	_raw_spin_unlock_irqrestore(&win_lock, flags);

	for (i = 0; i < cnt; i++) {
		disarm_tgid(expired[i]);
		__atomic_fetch_add(&win_disarms, 1, __ATOMIC_RELAXED);
	}
	if (has_any && !READ_ONCE(shutting_down))
		mod_delayed_work_on(WORK_CPU_UNBOUND, system_wq, &win_disarm_dwork, edelay);
}

static void arm_tw(struct callback_head *head)
{
	struct task_struct *cur = get_current_task();
	if (!(task_flags(cur) & PF_EXITING)) {
		if (READ_ONCE(window_ms) == 0 || is_win_active(task_tgid(cur)))
			arm_task(cur);
	}
	kfree(head);
	__atomic_sub_fetch(&pending_tw, 1, __ATOMIC_RELEASE);
}

static void queue_arm(struct task_struct *t)
{
	struct callback_head *tw;
	if (READ_ONCE(shutting_down))
		return;
	tw = (struct callback_head *)__kmalloc(sizeof(*tw), GFP_ATOMIC_ZERO);
	if (!tw) return;
	tw->next = NULL;
	tw->func = arm_tw;
	__atomic_fetch_add(&pending_tw, 1, __ATOMIC_RELAXED);
	if (task_work_add(t, tw, TWA_RESUME)) {
		__atomic_sub_fetch(&pending_tw, 1, __ATOMIC_RELEASE);
		kfree(tw);
	}
}

/* ---- Kprobes ---- */
static int kp_commit_creds(struct kprobe *p, struct pt_regs *regs)
{
	struct task_struct *cur = get_current_task();
	const struct cred *newc = (const struct cred *)regs->regs[0];
	u32 old_u, new_u;
	(void)p;
	if (!newc || READ_ONCE(shutting_down))
		return 0;
	old_u = task_uid(cur);
	new_u = cred_uid(newc);

	if (is_target_uid(new_u) && !is_target_uid(old_u)) {
		mark_tracked(task_tgid(cur), task_born(cur));
		if (READ_ONCE(window_ms) == 0)
			queue_arm(cur);
		if (READ_ONCE(debug))
			_printk("\x01" "6rkpvb2: tracking pid=%d uid=%u (win=%d)\n",
			        task_tgid(cur), new_u, READ_ONCE(window_ms));
	} else if (is_isolated_uid(new_u) && !is_isolated_uid(old_u) &&
	           (is_target_uid(old_u) || target_ks_recent())) {
		/* Ephemeral isolated grantee spawned by whitelisted app_zygote or during KS scan */
		int wms = READ_ONCE(window_ms);
		mark_tracked(task_tgid(cur), task_born(cur));
		win_trigger_ex(task_tgid(cur), new_u, wms > ISO_WINDOW_MS ? wms : ISO_WINDOW_MS, 1);
		queue_arm(cur);
		__atomic_fetch_add(&win_arms, 1, __ATOMIC_RELAXED);
		if (READ_ONCE(debug))
			_printk("\x01" "6rkpvb2: iso arm pid=%d uid=%u (from=%u)\n",
			        task_tgid(cur), new_u, old_u);
	}
	return 0;
}

static int kp_wake_new(struct kprobe *p, struct pt_regs *regs)
{
	struct task_struct *t = (struct task_struct *)regs->regs[0];
	(void)p;
	if (!t || READ_ONCE(shutting_down))
		return 0;
	if (task_tgid(t) == task_pid(t))
		return 0;
	if (READ_ONCE(window_ms) == 0) {
		if (is_tracked(task_tgid(t), task_born(t)))
			queue_arm(t);
	} else {
		if (is_win_active(task_tgid(t)))
			queue_arm(t);
	}
	return 0;
}

static int kp_binder_tx(struct kprobe *p, struct pt_regs *regs)
{
	const u8 *t = (const u8 *)regs->regs[0];
	const u8 *proc = (const u8 *)regs->regs[1];
	int wms = READ_ONCE(window_ms);
	u32 suid;
	pid_t from_pid;
	const struct cred *pcred;
	int is_tgt, is_iso;
	(void)p;

	if (READ_ONCE(shutting_down) || !READ_ONCE(mod_ready) || !t || !proc)
		return 0;

	suid = *(const u32 *)(t + OFF_BTX_SENDER_EUID);
	is_tgt = is_target_uid(suid);
	is_iso = (!is_tgt && is_isolated_uid(suid) && target_ks_recent());
	if (!is_tgt && !is_iso)
		return 0;

	pcred = READ_ONCE(*(const struct cred * const *)(proc + OFF_BPROC_CRED));
	if (!pcred || cred_uid(pcred) != AID_KEYSTORE)
		return 0;

	if (is_tgt) {
		WRITE_ONCE(last_target_ks, jiffies);
		WRITE_ONCE(last_target_ks_valid, 1);
	}

	if (wms <= 0 && !is_iso)
		return 0;

	from_pid = *(const pid_t *)(t + OFF_BTX_FROM_PID);
	if (from_pid <= 0)
		from_pid = task_tgid(get_current_task());
	if (from_pid <= 0)
		return 0;

	win_trigger_ex(from_pid, suid, wms > 0 ? wms : ISO_WINDOW_MS, 0);
	return 0;
}

static struct kprobe kp_cc = { .symbol_name = "commit_creds",            .pre_handler = kp_commit_creds };
static struct kprobe kp_wn = { .symbol_name = "wake_up_new_task",        .pre_handler = kp_wake_new };
static struct kprobe kp_bt = { .symbol_name = "binder_proc_transaction", .pre_handler = kp_binder_tx };
static u8 kp_cc_on, kp_wn_on, kp_bt_on;

/* ---- Scan currently running processes (legacy window_ms=0 mode only) ---- */
static void scan_running(void)
{
	struct task_struct *batch[128];
	int n = 0, i;
	struct list_head *head = FIELD_PTR(&init_task, OFF_TASK_TASKS, struct list_head);
	struct list_head *pos;

	__rcu_read_lock();
	for (pos = READ_ONCE(head->next); pos != head; pos = READ_ONCE(pos->next)) {
		struct task_struct *g = (struct task_struct *)((u8 *)pos - OFF_TASK_TASKS);
		void *sig;
		struct list_head *thead, *tpos;
		if ((task_flags(g) & (PF_KTHREAD | PF_EXITING)) || !is_target_uid(task_uid(g)))
			continue;
		mark_tracked(task_tgid(g), task_born(g));
		sig = *FIELD_PTR(g, OFF_TASK_SIGNAL, void *);
		if (!sig) continue;
		thead = FIELD_PTR(sig, OFF_SIGNAL_THEAD, struct list_head);
		for (tpos = READ_ONCE(thead->next); tpos != thead; tpos = READ_ONCE(tpos->next)) {
			struct task_struct *t = (struct task_struct *)((u8 *)tpos - OFF_TASK_TNODE);
			if (task_flags(t) & PF_EXITING) continue;
			if (n < 128) {
				get_task_ref(t);
				batch[n++] = t;
			}
		}
	}
	__rcu_read_unlock();

	for (i = 0; i < n; i++) {
		arm_task(batch[i]);
		put_task_ref(batch[i]);
	}
}

static void clear_win_table(void)
{
	unsigned long flags;
	flags = _raw_spin_lock_irqsave(&win_lock);
	memset(win_table, 0, sizeof(win_table));
	_raw_spin_unlock_irqrestore(&win_lock, flags);
}

/* ---- uids parameter (runtime writable) ---- */
static int uids_set(const char *val, const struct kernel_param *kp)
{
	u32 parsed[MAX_UIDS];
	int cnt = 0;
	const char *p = val;
	unsigned long flags;
	(void)kp;

	while (p && *p && cnt < MAX_UIDS) {
		u32 v = 0;
		int any = 0;
		while (*p == ' ' || *p == ',' || *p == '\n' || *p == '\r') p++;
		while (*p >= '0' && *p <= '9') {
			v = v * 10 + (u32)(*p - '0');
			any = 1;
			p++;
		}
		if (any) parsed[cnt++] = v;
		while (*p && *p != ',' && *p != '\n') p++;
	}
	flags = _raw_spin_lock_irqsave(&cfg_lock);
	memcpy(target_uids, parsed, sizeof(u32) * cnt);
	target_uid_cnt = cnt;
	_raw_spin_unlock_irqrestore(&cfg_lock, flags);

	if (READ_ONCE(mod_ready) && !READ_ONCE(shutting_down)) {
		struct list_head *cur, *nxt;
		mutex_lock(&armed_lock);
		cur = armed_list.next;
		while (cur != &armed_list) {
			struct armed_entry *a = (struct armed_entry *)cur;
			nxt = cur->next;
			if (!is_target_uid(task_uid(a->task)))
				arm_free_locked(a);
			cur = nxt;
		}
		mutex_unlock(&armed_lock);
		if (READ_ONCE(window_ms) == 0)
			scan_running();
	}
	return 0;
}

static int uids_get(char *buf, const struct kernel_param *kp)
{
	unsigned long flags;
	int i, pos = 0;
	(void)kp;
	flags = _raw_spin_lock_irqsave(&cfg_lock);
	for (i = 0; i < target_uid_cnt; i++)
		pos += scnprintf(buf + pos, 4096 - pos, "%s%u", i ? "," : "", target_uids[i]);
	_raw_spin_unlock_irqrestore(&cfg_lock, flags);
	pos += scnprintf(buf + pos, 4096 - pos, "\n");
	return pos;
}

static const struct kernel_param_ops uids_ops = {
	.set = uids_set,
	.get = uids_get,
};

/* ---- window_ms parameter (live switch between 0=always and >0=on-demand) ---- */
static int win_ms_set(const char *val, const struct kernel_param *kp)
{
	const char *p = val;
	int v = 0;
	(void)kp;
	while (p && (*p == ' ' || *p == '\t')) p++;
	while (p && *p >= '0' && *p <= '9') {
		v = v * 10 + (*p - '0');
		if (v > 60000) v = 60000;
		p++;
	}
	WRITE_ONCE(window_ms, v);
	if (READ_ONCE(mod_ready) && !READ_ONCE(shutting_down)) {
		clear_win_table();
		cancel_work_sync(&win_arm_work);
		cancel_delayed_work_sync(&win_disarm_dwork);
		if (v == 0) {
			scan_running();
		} else {
			disarm_all();
		}
	}
	return 0;
}

static int win_ms_get(char *buf, const struct kernel_param *kp)
{
	(void)kp;
	return scnprintf(buf, 32, "%d\n", READ_ONCE(window_ms));
}

static const struct kernel_param_ops win_ms_ops = {
	.set = win_ms_set,
	.get = win_ms_get,
};

/* ---- sig_hex parameter (pre-seeded DER ECDSA signatures, runtime writable) ---- */
static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
	return -1;
}

static int sig_hex_set_ring(const char *val, struct sig_slot *ring, int cap, int *next_ptr)
{
	unsigned long flags;
	const char *p = val;
	int cnt = 0, i;

	flags = _raw_spin_lock_irqsave(&sig_lock);
	for (i = 0; i < cap; i++)
		ring[i].len = 0;
	*next_ptr = 0;

	while (p && *p && cnt < cap) {
		int blen = 0;
		int bad = 0;
		while (*p == ' ' || *p == ',' || *p == '\n' || *p == '\r' || *p == '\t')
			p++;
		if (!*p) break;
		while (*p && *p != ',' && *p != '\n' && *p != '\r' && *p != ' ' && *p != '\t') {
			int hi = hex_nibble(p[0]);
			int lo = p[1] ? hex_nibble(p[1]) : -1;
			if (hi < 0 || lo < 0 || blen >= RKPVB2_SIG_MAX) {
				bad = 1;
				break;
			}
			ring[cnt].data[blen++] = (u8)((hi << 4) | lo);
			p += 2;
		}
		if (!bad && blen >= 48 && blen <= RKPVB2_SIG_MAX) {
			ring[cnt].len = blen;
			cnt++;
		} else {
			ring[cnt].len = 0;
		}
		while (*p && *p != ',' && *p != '\n' && *p != '\r')
			p++;
	}
	*next_ptr = cnt;
	_raw_spin_unlock_irqrestore(&sig_lock, flags);
	return 0;
}

static int sig_hex_get_ring(char *buf, struct sig_slot *ring, int cap)
{
	unsigned long flags;
	int i, j, pos = 0, emitted = 0;

	flags = _raw_spin_lock_irqsave(&sig_lock);
	for (i = 0; i < cap; i++) {
		if (ring[i].len < 48 || ring[i].len > RKPVB2_SIG_MAX)
			continue;
		if (emitted && pos < 4094)
			buf[pos++] = ',';
		for (j = 0; j < ring[i].len && pos < 4092; j++)
			pos += scnprintf(buf + pos, 4096 - pos, "%02x", ring[i].data[j]);
		emitted++;
	}
	_raw_spin_unlock_irqrestore(&sig_lock, flags);
	pos += scnprintf(buf + pos, 4096 - pos, "\n");
	return pos;
}

static int sig_hex_set(const char *val, const struct kernel_param *kp)
{
	(void)kp;
	return sig_hex_set_ring(val, sig_ring, MAX_SIGS, &sig_next);
}

static int sig_hex_get(char *buf, const struct kernel_param *kp)
{
	(void)kp;
	return sig_hex_get_ring(buf, sig_ring, MAX_SIGS);
}

static int sb_sig_hex_set(const char *val, const struct kernel_param *kp)
{
	(void)kp;
	return sig_hex_set_ring(val, sb_sig_ring, SB_MAX_SIGS, &sb_sig_next);
}

static int sb_sig_hex_get(char *buf, const struct kernel_param *kp)
{
	(void)kp;
	return sig_hex_get_ring(buf, sb_sig_ring, SB_MAX_SIGS);
}

static int sb_rot_hex_set(const char *val, const struct kernel_param *kp)
{
	unsigned long flags;
	const char *p = val;
	u8 tmp[64];
	int n = 0;
	(void)kp;

	while (p && *p && n < 64) {
		while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ':' || *p == ',')
			p++;
		if (!*p) break;
		{
			int hi = hex_nibble(p[0]);
			int lo = p[1] ? hex_nibble(p[1]) : -1;
			if (hi < 0 || lo < 0)
				break;
			tmp[n++] = (u8)((hi << 4) | lo);
			p += 2;
		}
	}
	flags = _raw_spin_lock_irqsave(&rot_lock);
	if (n == 64) {
		memcpy(sb_rot_vbk, tmp, 32);
		memcpy(sb_rot_vbh, tmp + 32, 32);
		WRITE_ONCE(sb_rot_ready, 1);
	} else {
		memset(sb_rot_vbk, 0, 32);
		memset(sb_rot_vbh, 0, 32);
		WRITE_ONCE(sb_rot_ready, 0);
	}
	_raw_spin_unlock_irqrestore(&rot_lock, flags);
	return 0;
}

static int sb_rot_hex_get(char *buf, const struct kernel_param *kp)
{
	unsigned long flags;
	int i, pos = 0;
	(void)kp;

	flags = _raw_spin_lock_irqsave(&rot_lock);
	if (sb_rot_ready) {
		for (i = 0; i < 32; i++)
			pos += scnprintf(buf + pos, 4096 - pos, "%02x", sb_rot_vbk[i]);
		for (i = 0; i < 32; i++)
			pos += scnprintf(buf + pos, 4096 - pos, "%02x", sb_rot_vbh[i]);
	}
	_raw_spin_unlock_irqrestore(&rot_lock, flags);
	pos += scnprintf(buf + pos, 4096 - pos, "\n");
	return pos;
}

static const struct kernel_param_ops sig_hex_ops = {
	.set = sig_hex_set,
	.get = sig_hex_get,
};

static const struct kernel_param_ops sb_sig_hex_ops = {
	.set = sb_sig_hex_set,
	.get = sb_sig_hex_get,
};

static const struct kernel_param_ops sb_rot_hex_ops = {
	.set = sb_rot_hex_set,
	.get = sb_rot_hex_get,
};

static int active_sig_count_ring(struct sig_slot *ring, int cap)
{
	unsigned long flags;
	int i, n = 0;
	flags = _raw_spin_lock_irqsave(&sig_lock);
	for (i = 0; i < cap; i++) {
		if (ring[i].len >= 48)
			n++;
	}
	_raw_spin_unlock_irqrestore(&sig_lock, flags);
	return n;
}

static void init_work_item(struct work_struct *w, void (*fn)(struct work_struct *))
{
	memset(w, 0, sizeof(*w));
	w->data = WORK_DATA_INIT_VAL;
	w->entry.next = &w->entry;
	w->entry.prev = &w->entry;
	w->func = fn;
}

static void init_dwork_item(struct delayed_work *dw, void (*fn)(struct work_struct *))
{
	memset(dw, 0, sizeof(*dw));
	init_work_item(&dw->work, fn);
	init_timer_key(&dw->timer, delayed_work_timer_fn, TIMER_IRQSAFE_FLAG, NULL, NULL);
}

/* ---- Init / Exit ---- */
static int layout_ok(void)
{
	struct task_struct *cur = get_current_task();
	if (task_pid(cur) <= 0 || task_tgid(cur) <= 0) return 0;
	if (!task_leader(cur)) return 0;
	if (task_uid(cur) != 0) return 0;
	if (brps_here() < (bp_d2i ? 2 : 1)) return 0;
	return 1;
}

int init_module(void) __attribute__((section(".init.text")));
void cleanup_module(void) __attribute__((section(".exit.text")));

int init_module(void)
{
	int rc;
	if (!layout_ok()) {
		_printk("\x01" "3rkpvb2: layout_ok failed (brps=%d)\n", brps_here());
		return -EINVAL;
	}
	if (!bp_ecdsa) {
		_printk("\x01" "3rkpvb2: bp_ecdsa required\n");
		return -EINVAL;
	}

	init_work_item(&win_arm_work, win_arm_fn);
	init_dwork_item(&win_disarm_dwork, win_disarm_fn);

	rc = register_kprobe(&kp_cc);
	if (rc) {
		_printk("\x01" "3rkpvb2: kp_cc failed %d\n", rc);
		return rc;
	}
	kp_cc_on = 1;

	rc = register_kprobe(&kp_wn);
	if (rc) {
		unregister_kprobe(&kp_cc);
		kp_cc_on = 0;
		_printk("\x01" "3rkpvb2: kp_wn failed %d\n", rc);
		return rc;
	}
	kp_wn_on = 1;

	rc = register_kprobe(&kp_bt);
	if (rc) {
		unregister_kprobe(&kp_wn); kp_wn_on = 0;
		unregister_kprobe(&kp_cc); kp_cc_on = 0;
		_printk("\x01" "3rkpvb2: kp_bt failed %d\n", rc);
		return rc;
	}
	kp_bt_on = 1;

	WRITE_ONCE(mod_ready, 1);
	if (READ_ONCE(window_ms) == 0)
		scan_running();

	_printk("\x01" "6rkpvb2: loaded v3.2 bp_d2i=0x%lx bp_ecdsa=0x%lx sigs=%d sb_sigs=%d sb_rot=%d sb_pl=%d uids=%d window_ms=%d grace_ms=%d brps=%d\n",
	        bp_d2i, bp_ecdsa, active_sig_count_ring(sig_ring, MAX_SIGS),
	        active_sig_count_ring(sb_sig_ring, SB_MAX_SIGS),
	        (int)READ_ONCE(sb_rot_ready), READ_ONCE(sb_boot_pl),
	        target_uid_cnt, READ_ONCE(window_ms), READ_ONCE(grace_ms), brps_here());
	return 0;
}

void cleanup_module(void)
{
	int tries = 200;

	WRITE_ONCE(shutting_down, 1);
	if (kp_bt_on) { unregister_kprobe(&kp_bt); kp_bt_on = 0; }
	if (kp_cc_on) { unregister_kprobe(&kp_cc); kp_cc_on = 0; }
	if (kp_wn_on) { unregister_kprobe(&kp_wn); kp_wn_on = 0; }
	synchronize_rcu();

	cancel_work_sync(&win_arm_work);
	cancel_delayed_work_sync(&win_disarm_dwork);
	clear_win_table();

	while (__atomic_load_n(&pending_tw, __ATOMIC_ACQUIRE) > 0 && tries-- > 0)
		msleep(10);

	disarm_all();
	_printk("\x01" "6rkpvb2: unloaded v3.2 (d2i_patched=%d sb_leaf_patched=%d ecdsa_ok=%d sb_ecdsa_ok=%d win_arms=%d win_disarms=%d)\n",
	        d2i_patched, sb_leaf_patched, ecdsa_ok, sb_ecdsa_ok, win_arms, win_disarms);
}

/* ---- Module descriptor, params, modinfo ---- */
struct this_mod_layout {
	u8  pad0[0x18];
	char name[56];
	u8  pad1[0x188 - 0x18 - 56];
	int (*init)(void);
	u8  pad2[0x5b8 - 0x188 - 8];
	void (*exit)(void);
	u8  pad3[0x600 - 0x5b8 - 8];
};

__attribute__((section(".gnu.linkonce.this_module"), aligned(64), used))
struct this_mod_layout __this_module = {
	.name = "rkpvb2",
	.init = init_module,
	.exit = cleanup_module,
};

#define DEF_PARAM(pname, ops_ptr, perm_val, arg_ptr) \
	static const char __pstr_##pname[] __attribute__((section(".rodata"))) = #pname; \
	static const struct kernel_param __param_##pname \
	__attribute__((section("__param"), aligned(8), used)) = { \
		.name = __pstr_##pname, \
		.mod = (struct module *)&__this_module, \
		.ops = (ops_ptr), \
		.perm = (perm_val), \
		.level = -1, \
		.flags = 0, \
		.arg = (void *)(arg_ptr), \
	}

DEF_PARAM(bp_d2i,      &param_ops_ulong, 0444, &bp_d2i);
DEF_PARAM(bp_ecdsa,    &param_ops_ulong, 0444, &bp_ecdsa);
DEF_PARAM(debug,       &param_ops_int,   0644, &debug);
DEF_PARAM(d2i_patched,     &param_ops_int,   0444, &d2i_patched);
DEF_PARAM(sb_leaf_patched, &param_ops_int,   0444, &sb_leaf_patched);
DEF_PARAM(ecdsa_ok,        &param_ops_int,   0444, &ecdsa_ok);
DEF_PARAM(sb_ecdsa_ok,     &param_ops_int,   0444, &sb_ecdsa_ok);
DEF_PARAM(sb_boot_pl,      &param_ops_int,   0644, &sb_boot_pl);
DEF_PARAM(window_ms,       &win_ms_ops,      0644, NULL);
DEF_PARAM(grace_ms,        &param_ops_int,   0644, &grace_ms);
DEF_PARAM(armed_now,       &param_ops_int,   0444, &armed_now);
DEF_PARAM(win_arms,        &param_ops_int,   0444, &win_arms);
DEF_PARAM(win_disarms,     &param_ops_int,   0444, &win_disarms);
DEF_PARAM(uids,            &uids_ops,        0600, NULL);
DEF_PARAM(sig_hex,         &sig_hex_ops,     0600, NULL);
DEF_PARAM(sb_sig_hex,      &sb_sig_hex_ops,  0600, NULL);
DEF_PARAM(sb_rot_hex,      &sb_rot_hex_ops,  0600, NULL);

static const char __modinfo_vermagic[] __attribute__((section(".modinfo"), used)) =
	"vermagic=6.6.89-android15-8-o-4k SMP preempt mod_unload modversions aarch64";
static const char __modinfo_name[]     __attribute__((section(".modinfo"), used)) = "name=rkpvb2";
static const char __modinfo_license[]  __attribute__((section(".modinfo"), used)) = "license=GPL";
static const char __modinfo_depends[]  __attribute__((section(".modinfo"), used)) = "depends=";

__asm__(
	".section .plt,\"ax\",@progbits\n.balign 16\n.byte 0\n"
	".section .init.plt,\"ax\",@progbits\n.balign 16\n.byte 0\n"
	".section __versions,\"a\",@progbits\n.balign 8\n"
	".previous\n"
);
