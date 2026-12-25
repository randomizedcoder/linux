// SPDX-License-Identifier: GPL-2.0-only
/* Per-network namespace ILNPv6 communication cache. */
#include <linux/init.h>
#include <linux/list.h>
#include <linux/spinlock.h>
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
};

static int __net_init ilnp_net_init(struct net *net)
{
	struct ilnp_net *in = net_generic(net, ilnp_net_id);

	spin_lock_init(&in->lock);
	INIT_LIST_HEAD(&in->sessions);
	return 0;
}

static void __net_exit ilnp_net_exit(struct net *net)
{
	struct ilnp_net *in = net_generic(net, ilnp_net_id);

	spin_lock_bh(&in->lock);
	in->stopping = true;
	spin_unlock_bh(&in->lock);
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
