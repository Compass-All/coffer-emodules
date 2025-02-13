#include "futex.h"
#include "emodules/emod_futex/emod_futex.h"
#include "emodules/grand_lock.h"
#include "lock.h"
#include "message/short_message.h"
#include "types.h"
#include "atomic.h"
#include <util/list.h>
#include <memory/memory.h>
#include <enclave/enclave_ops.h>
#include <enclave/threads.h>
#include <util/errno.h>
#include <util/gnu_attribute.h>
#include "dependency.h"

#define list_head           uk_list_head
#define list_for_each       uk_list_for_each
#define list_for_each_safe  uk_list_for_each_safe
#define list_entry          uk_list_entry
#define list_add_tail       uk_list_add_tail
#define list_del            uk_list_del
#define list_move_tail      uk_list_move_tail
#define INIT_LIST_HEAD      UK_INIT_LIST_HEAD
#define ARRAY_SIZE(x) 	(sizeof(x) / sizeof((x)[0]))

/* These mutexes are a very simple counter: the winner is the one who
     decrements from 1 to 0.    The counter starts at 1 when the lock is
     free.    A value other than 0 or 1 means someone may be sleeping.
     This is simple enough to work on all architectures, but has the
     problem that if we never "up" the semaphore it could eventually
     wrap around. */

/* FIXME: This may be way too small. --RR */
#define FUTEX_HASHBITS 6

/* We use this instead of a normal wait_queue_t, so we can wake only
     the relevent ones (hashed queues may be shared) */
struct futex_q {
    struct list_head list;
    u64 tid;
    /* Page struct and offset within it. */
    vaddr_t uaddr;
    // struct page *page;
    // unsigned int offset;
};

/* The key for the hash is the address + index + offset within page */
static struct list_head futex_queues[1 << FUTEX_HASHBITS];
static spinlock_t futex_lock = SPIN_LOCK_INITIALIZER;

static inline unsigned long hash_long(unsigned long val, unsigned int bits) {
    unsigned long hash = val * 0x61C8864680B583EBull;
    return hash >> (64 - bits);
}

__unused static inline struct list_head *hash_futex(vaddr_t uaddr) {
    /* struct page is shared, so we can hash on its address */
    return &futex_queues[hash_long(uaddr, FUTEX_HASHBITS)];
}

static inline void wake_one_waiter(struct list_head *head, vaddr_t uaddr) {
    struct list_head *i;

    show(head);
    spin_lock(&futex_lock);
    list_for_each(i, head) {
        struct futex_q *this = list_entry(i, struct futex_q, list);
        show(i);
        show(i->next);
        show(this);

        if (this->uaddr == uaddr) {
            __ecall_ebi_unblock_threads(1UL << this->tid);
            break;
        }
    }
    spin_unlock(&futex_lock);
}

static inline void __queue_me(struct list_head *head, struct futex_q *q)
{
    list_add_tail(&q->list, head);
}

static inline void __unqueue_me(struct futex_q *q) {
    list_del(&q->list);
}


/* Add at end to avoid starvation */
static inline void queue_me(struct list_head *head, struct futex_q *q,
    vaddr_t uaddr)
{
    show(q);
    show(head);

    info("CP1\n");

    q->tid = __ecall_ebi_get_tid();
    q->uaddr = uaddr;

    spin_lock(&futex_lock);
    list_add_tail(&q->list, head);

    // struct list_head *i;
    // list_for_each(i, head) {
    //     show(i);
    //     show(i->next);
    // }

    spin_unlock(&futex_lock);
    info("CP2\n");
}

static inline void unqueue_me(struct futex_q *q) {
    spin_lock(&futex_lock);
    list_del(&q->list);

    // struct list_head *i;
    // list_for_each(i, q->list.prev) {
    //     show(i);
    //     show(i->next);
    // }
    spin_unlock(&futex_lock);
}

/* Try to decrement the user count to zero. */
static int decrement_to_zero(vaddr_t uaddr) {
    atomic_t *count;
    count = (void *)uaddr;
    int ret = 0;

    int cur_val = atomic_read(count);
    if (cur_val >= 0 && atomic_sub_return(count, 1) == 0)
        ret = 1;

    info("Futex at 0x%lx current value: 0x%lx\n", uaddr, cur_val);
    cur_val = atomic_read(count);
    info("Futex at 0x%lx changed to 0x%lx\n", uaddr, cur_val);

    return ret;
}

/* Simplified from arch/ppc/kernel/semaphore.c: Paul M. is a genius. */
__unused int futex_down(struct list_head *head, vaddr_t uaddr, int val) {
    int retval = 0;
    struct futex_q q;
    u64 tid = __ecall_ebi_get_tid();
    int first = 1;
    info("thread %lu getting down\n", tid);

    show(head);
    show(uaddr);
    show(val);

    queue_me(head, &q, uaddr);

    info("CP1\n");

    while (!decrement_to_zero(uaddr)) {
        if (first) {
            // __ecall_ebi_block_thread(tid);
            first = 0;
        }
        spin_unlock_grand();
        __ecall_ebi_suspend(BLOCKED);
        spin_lock_grand_suspend();
    }

    info("CP2\n");

    unqueue_me(&q);
    info("CP3\n");

    /* If we were signalled, we might have just been woken: we
         must wake another one.    Otherwise we need to wake someone
         else (if they are waiting) so they drop the count below 0,
         and when we "up" in userspace, we know there is a
         waiter. */
    wake_one_waiter(head, uaddr);
    info("CP4\n");
    return retval;
}

__unused int futex_up(struct list_head *head, vaddr_t uaddr, int val) {
    atomic_t *count;

    count = (void *)uaddr;
    atomic_write(count, val);
    smp_wmb();
    wake_one_waiter(head, uaddr);
    return 0;
}

static int futex_wait(vaddr_t uaddr, u32 val)
{
    smp_mb();
    atomic_t *atom_val = (void *)uaddr;

    int cur_val = atomic_read(atom_val);
    debug("val = %u, cur_val = %d\n", val, cur_val);

    if (cur_val != val) {
        return -EWOULDBLOCK;
    }

    struct list_head* head = hash_futex(uaddr);
    struct futex_q entry;
    entry.tid = __ecall_ebi_get_tid();
    entry.uaddr = uaddr;
    smp_mb();
    spin_lock(&futex_lock);
    __queue_me(head, &entry);
    __ecall_ebi_block_thread(entry.tid);
    smp_wmb();
    spin_unlock(&futex_lock);
    // warn("Waiting thread %lu\n", entry.tid);
    
    spin_unlock_grand();
    __ecall_ebi_suspend(BLOCKED);
    smp_mb();
    spin_lock_grand_suspend(); 

    smp_rmb();
    spin_lock(&futex_lock);
    __unqueue_me(&entry);
    // warn("Unqueue thread %lu\n", entry.tid);
    smp_wmb();
    spin_unlock(&futex_lock);
    smp_mb();
    
    return 0;
}

static int futex_wake(vaddr_t uaddr, int nr_wake)
{
    smp_mb();
    int woken = 0;
    u64 threads_to_unblock = 0UL;
    struct list_head *i, *n, *head = hash_futex(uaddr);
    smp_rmb();
    spin_lock(&futex_lock);
    list_for_each_safe(i, n, head) {
        smp_rmb();
        struct futex_q *this = list_entry(i, struct futex_q, list);
        if (this->uaddr == uaddr) {
            __unqueue_me((struct futex_q *)&(this->list));
            __ecall_ebi_unblock_threads(1UL << this->tid);
            smp_wmb();
            // warn("Waking thread %lu\n", this->tid);
            threads_to_unblock |= 1UL << this->tid;
            woken++;
            if (woken >= nr_wake)
                break;
            smp_mb();
        }
    }
    
    // if (woken) {
    //     warn("Waking threads 0x%lx (woken=%d)\n", threads_to_unblock, woken);
    //     __ecall_ebi_unblock_threads(threads_to_unblock);
    // }

    smp_mb();
    spin_unlock(&futex_lock);
    smp_mb();
    return woken;
}

static int futex_requeue(vaddr_t uaddr, int nr_wake, vaddr_t uaddr2, int nr_requeue)
{
    smp_mb();
    struct list_head *h1 = hash_futex(uaddr);
    struct list_head *h2 = hash_futex(uaddr2);
    struct list_head *i, *n;
    // LOG(h1);
    //     list_for_each(i, h1) {
    //     LOG(i);
    //     struct futex_q *this = list_entry(i, struct futex_q, list);
    //     LOG(this->tid);
    //     LOG(this->uaddr);
    //     LOG(i->next);        
    // }

    // LOG(h2);
    // list_for_each(i, h2) {
    //     LOG(i);
    //     struct futex_q *this = list_entry(i, struct futex_q, list);
    //     LOG(this->tid);
    //     LOG(this->uaddr);
    //     LOG(i->next);        
    // }
    // DEBUG("CP1\n");

    int woken = 0, requeued = 0;
    u64 threads_to_unblock = 0UL;
    smp_rmb();
    spin_lock(&futex_lock);
    list_for_each_safe(i, n, h1) {
        smp_rmb();
        struct futex_q *this = list_entry(i, struct futex_q, list);
        // LOG(i);  // BUG: stuck in this loop.
        if (this->uaddr == uaddr) {
            if (woken < nr_wake) {   
                __unqueue_me((struct futex_q *)&(this->list));
                __ecall_ebi_unblock_threads(1UL << this->tid);
                smp_wmb();
                threads_to_unblock |= 1UL << this->tid;
                woken++;
                // warn("Waking thread %lu\n", this->tid);
            }
            else if (requeued < nr_requeue) {
                this->uaddr = uaddr2;
                list_move_tail(&this->list, h2);
                smp_wmb();
                requeued++;
                // warn("Requeueing thread %lu from 0x%lx to 0x%lx\n", this->tid, uaddr, uaddr2);
            }
            else {
                break;
            }
            smp_mb();
        }
    }

    // h1 = hash_futex(uaddr);
    // h2 = hash_futex(uaddr2);
    // LOG(h1);
    //     list_for_each(i, h1) {
    //     LOG(i);
    //     struct futex_q *this = list_entry(i, struct futex_q, list);
    //     LOG(this->tid);
    //     LOG(this->uaddr);
    //     LOG(i->next);        
    // }

    // LOG(h2);
    // list_for_each(i, h2) {
    //     LOG(i);
    //     struct futex_q *this = list_entry(i, struct futex_q, list);
    //     LOG(this->tid);
    //     LOG(this->uaddr);
    //     LOG(i->next);        
    // }
    // DEBUG("CP2\n");

    // if (woken) {
    //     __ecall_ebi_unblock_threads(threads_to_unblock);
    //     warn("Waking threads 0x%lx (woken=%d)\n", threads_to_unblock, woken);
    // }
    smp_mb();
    spin_unlock(&futex_lock);
    smp_mb();
    return woken;
}

// shall we duplicate kernel stack?

static int sys_futex(vaddr_t uaddr, int op, uint32_t val,
                    uint32_t val2, vaddr_t uaddr2, uint32_t val3)
{
    int ret;
    unsigned long pos_in_page;

    pos_in_page = ((unsigned long)uaddr) % PAGE_SIZE;

    // atomic_t *atom_val = (void *)uaddr;
    // int cur_val = atomic_read(atom_val);  // atomic memory access
    // DEBUG("op=%d, uaddr=0x%lx(cur_val=%d), val=%d\n", op, uaddr, cur_val, val);

    /* Must be "naturally" aligned, and not on page boundary. */
    if ((pos_in_page % __alignof__(atomic_t)) != 0 ||
            pos_in_page + sizeof(atomic_t) > PAGE_SIZE)
        return -EINVAL;

    switch (op & 0x7f) {  // 0x80 - 1
    case FUTEX_WAIT:
        ret = futex_wait(uaddr, val);
        break;
    case FUTEX_WAKE:
        ret = futex_wake(uaddr, val);
        break;
    case FUTEX_REQUEUE:
        ret = futex_requeue(uaddr, val, uaddr2, val2);
        break;
    /* Add other lock types here... */
    default:
        ret = -EINVAL;
    }

    smp_mb();
    return ret;
}

// long syscall(SYS_futex, uint32_t *uaddr, int futex_op, uint32_t val,
// 		const struct timespec *timeout,   /* or: uint32_t _val2_ */
//         uint32_t *uaddr2, uint32_t val3)
int sys_futex_handler(uint32_t *uaddr, int futex_op, uint32_t val,
    uintptr_t _2, uint32_t *_3, uint32_t _4)
{

    show(uaddr);
    show(futex_op);
    show(val);
    return sys_futex((vaddr_t)uaddr, futex_op, val, _2, (vaddr_t)_3, _4);
}

int futex_init(void) {
    unsigned int i;

    for (i = 0; i < ARRAY_SIZE(futex_queues); i++)
        INIT_LIST_HEAD(&futex_queues[i]);
    return 0;
}
