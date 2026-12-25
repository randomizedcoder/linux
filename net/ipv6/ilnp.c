// SPDX-License-Identifier: GPL-2.0-only
/* Per-network namespace ILNPv6 communication cache. */
#include <linux/init.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <net/ilnp.h>
#include <net/ipv6.h>
#include <net/netns/generic.h>

#define ILNP_MAX_SESSIONS 256
#define ILNP_MAX_PENDING 32

static unsigned int ilnp_net_id __read_mostly;

struct ilnp_net {
	spinlock_t lock; /* protects membership and counters */
	struct list_head sessions;
	unsigned int count;
	unsigned int pending;
	bool stopping;
	struct delayed_work gc;
};

#define ILNP_PENDING_LIFE (30 * HZ)

struct ilnp_snapshot {
	struct rcu_head rcu;
	struct ilnp_path path;
};

struct ilnp_session {
	struct list_head node;
	struct ilnp_net *owner;
	refcount_t refs; /* cache plus one per caller */
	unsigned long expires;
	struct ilnp_nonce tx;
	struct ilnp_nonce rx; /* zero length until confirmed */
	spinlock_t lock; /* path writers */
	struct ilnp_snapshot __rcu *snapshot;
};

static bool valid_nonce(const struct ilnp_nonce *nonce)
{
	return nonce && (nonce->len == 4 || nonce->len == 12);
}

static bool same_node(const struct in6_addr *a, const struct in6_addr *b)
{
	return !memcmp(&a->s6_addr32[2], &b->s6_addr32[2], 8);
}

void ilnp_read_path(struct ilnp_session *s, struct ilnp_path *path)
{
	rcu_read_lock();
	*path = rcu_dereference(s->snapshot)->path;
	rcu_read_unlock();
}

int ilnp_replace_path(struct ilnp_session *s, const struct ilnp_path *path)
{
	struct ilnp_snapshot *next, *old;
	int err = 0;

	next = kmalloc_obj(*next, GFP_ATOMIC);
	if (!next)
		return -ENOMEM;
	next->path = *path;
	next->path.generation++;
	spin_lock_bh(&s->lock);
	old = rcu_dereference_protected(s->snapshot, lockdep_is_held(&s->lock));
	if (old->path.generation != path->generation)
		err = -EAGAIN;
	else if (!same_node(&old->path.local, &path->local) ||
		 !same_node(&old->path.peer, &path->peer))
		err = -EINVAL;
	else
		rcu_assign_pointer(s->snapshot, next);
	spin_unlock_bh(&s->lock);
	if (err)
		kfree(next);
	else
		kfree_rcu(old, rcu);
	return err;
}

void ilnp_put(struct ilnp_session *s)
{
	if (refcount_dec_and_test(&s->refs)) {
		/* Every reader holds a reference for its whole read section. */
		kfree(rcu_access_pointer(s->snapshot));
		kfree(s);
	}
}

/* One session per NID pair in this profile. A second flow takes a
 * reference via lookup. Never guess among ambiguous pending handshakes.
 * Callers keep their namespace alive while using its sessions.
 */
struct ilnp_session *ilnp_begin(struct net *net, const struct ilnp_path *path,
				const struct ilnp_nonce *tx)
{
	struct ilnp_net *in = net_generic(net, ilnp_net_id);
	struct ilnp_snapshot *initial;
	struct ilnp_session *s, *other;
	struct ilnp_path current_path;
	int err;

	if (!valid_nonce(tx))
		return ERR_PTR(-EINVAL);
	s = kzalloc_obj(*s, GFP_ATOMIC);
	if (!s)
		return ERR_PTR(-ENOMEM);
	initial = kmalloc_obj(*initial, GFP_ATOMIC);
	if (!initial) {
		kfree(s);
		return ERR_PTR(-ENOMEM);
	}
	initial->path = *path;
	initial->path.generation = 1;
	RCU_INIT_POINTER(s->snapshot, initial);
	spin_lock_init(&s->lock);
	s->owner = in;
	s->tx = *tx;
	refcount_set(&s->refs, 2);

	spin_lock_bh(&in->lock);
	err = -ESHUTDOWN;
	if (in->stopping)
		goto fail;
	err = -ENOSPC;
	if (in->pending >= ILNP_MAX_PENDING || in->count >= ILNP_MAX_SESSIONS)
		goto fail;
	err = -EEXIST;
	list_for_each_entry(other, &in->sessions, node) {
		ilnp_read_path(other, &current_path);
		if (same_node(&path->local, &current_path.local) &&
		    same_node(&path->peer, &current_path.peer))
			goto fail;
	}
	s->expires = jiffies + ILNP_PENDING_LIFE;
	list_add(&s->node, &in->sessions);
	in->count++;
	in->pending++;
	schedule_delayed_work(&in->gc, HZ);
	spin_unlock_bh(&in->lock);
	return s;
fail:
	spin_unlock_bh(&in->lock);
	kfree(initial);
	kfree(s);
	return ERR_PTR(err);
}

int ilnp_confirm(struct ilnp_session *s, const struct ilnp_nonce *rx)
{
	struct ilnp_net *in = s->owner;
	int err = 0;

	if (!valid_nonce(rx))
		return -EINVAL;
	spin_lock_bh(&in->lock);
	if (s->rx.len)
		err = -EALREADY;
	else if (in->stopping || list_empty(&s->node) ||
		 time_after_eq(jiffies, s->expires))
		err = -ETIMEDOUT;
	else {
		s->rx = *rx;
		in->pending--;
	}
	spin_unlock_bh(&in->lock);
	return err;
}

struct ilnp_session *ilnp_lookup(struct net *net, const struct in6_addr *local,
				 const struct in6_addr *peer,
				 const struct ilnp_nonce *rx)
{
	struct ilnp_net *in = net_generic(net, ilnp_net_id);
	struct ilnp_session *s, *found = NULL;
	struct ilnp_path path;

	if (rx && !valid_nonce(rx))
		return NULL;
	spin_lock_bh(&in->lock);
	list_for_each_entry(s, &in->sessions, node) {
		if (!s->rx.len)
			continue;
		ilnp_read_path(s, &path);
		if (!ipv6_addr_equal(local, &path.local) ||
		    !same_node(peer, &path.peer))
			continue;
		if (rx) {
			if (s->rx.len != rx->len ||
			    memcmp(s->rx.value, rx->value, rx->len))
				continue;
		} else if (!ipv6_addr_equal(peer, &path.peer)) {
			continue;
		}
		/* A nonce match identifies a session, not a valid new path. */
		refcount_inc(&s->refs);
		found = s;
		break;
	}
	spin_unlock_bh(&in->lock);
	return found;
}

static void ilnp_reap(struct ilnp_net *in)
{
	struct ilnp_session *s, *next;

	lockdep_assert_held(&in->lock);
	list_for_each_entry_safe(s, next, &in->sessions, node) {
		if (!in->stopping && refcount_read(&s->refs) > 1 &&
		    (s->rx.len || time_before(jiffies, s->expires)))
			continue;
		list_del_init(&s->node);
		in->count--;
		if (!s->rx.len)
			in->pending--;
		ilnp_put(s);
	}
}

static void ilnp_gc(struct work_struct *work)
{
	struct ilnp_net *in = container_of(to_delayed_work(work),
					   struct ilnp_net, gc);

	spin_lock_bh(&in->lock);
	ilnp_reap(in);
	if (!in->stopping && in->count)
		schedule_delayed_work(&in->gc, HZ);
	spin_unlock_bh(&in->lock);
}

static int __net_init ilnp_net_init(struct net *net)
{
	struct ilnp_net *in = net_generic(net, ilnp_net_id);

	spin_lock_init(&in->lock);
	INIT_LIST_HEAD(&in->sessions);
	INIT_DELAYED_WORK(&in->gc, ilnp_gc);
	return 0;
}

static void __net_exit ilnp_net_exit(struct net *net)
{
	struct ilnp_net *in = net_generic(net, ilnp_net_id);

	spin_lock_bh(&in->lock);
	in->stopping = true;
	ilnp_reap(in);
	spin_unlock_bh(&in->lock);
	cancel_delayed_work_sync(&in->gc);
}

static struct pernet_operations ilnp_net_ops = {
	.init = ilnp_net_init,
	.exit = ilnp_net_exit,
	.id = &ilnp_net_id,
	.size = sizeof(struct ilnp_net),
};

static int __init ilnp_init(void)
{
	return register_pernet_subsys(&ilnp_net_ops);
}
subsys_initcall(ilnp_init);

#ifdef CONFIG_IPV6_ILNP_KUNIT_TEST
#include "ilnp_test.c"
#endif
