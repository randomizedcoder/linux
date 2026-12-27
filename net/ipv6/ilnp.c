// SPDX-License-Identifier: GPL-2.0-only
/* Per-network namespace ILNPv6 communication cache. */
#include <linux/init.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <net/ilnp.h>
#include <net/addrconf.h>
#include <net/ip6_route.h>
#include <net/ipv6.h>
#include <net/netns/generic.h>
#include <net/inet6_hashtables.h>
#include <net/tcp.h>

#define ILNP_MAX_SESSIONS 256
#define ILNP_MAX_PENDING 32

static unsigned int ilnp_net_id __read_mostly;

struct ilnp_net {
	struct net *net;
	atomic64_t address_generation;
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
	struct list_head flows;
	refcount_t refs; /* cache plus one per caller */
	unsigned long expires;
	struct ilnp_nonce tx;
	struct ilnp_nonce rx; /* zero length until confirmed */
	spinlock_t lock; /* path writers, flows and updates */
	bool mobile;
	struct ilnp_update advertised, pending;
	struct ilnp_path candidate;
	unsigned long candidate_until;
	struct in6_addr previous_local;
	int previous_ifindex;
	unsigned long previous_until;
	u64 pending_generation;
	unsigned long retry_at;
	unsigned int attempts;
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

static int ilnp_publish_locked(struct ilnp_session *s, const struct ilnp_path *path)
{
	struct ilnp_snapshot *next, *old;
	int err = 0;

	next = kmalloc_obj(*next, GFP_ATOMIC);
	if (!next)
		return -ENOMEM;
	next->path = *path;
	next->path.generation++;
	lockdep_assert_held(&s->lock);
	old = rcu_dereference_protected(s->snapshot, lockdep_is_held(&s->lock));
	if (old->path.generation != path->generation)
		err = -EAGAIN;
	else if (!same_node(&old->path.local, &path->local) ||
		 !same_node(&old->path.peer, &path->peer))
		err = -EINVAL;
	else {
		/* A packet sent before the ACK can arrive on the previous
		 * locator after this publication. Never use it for replies.
		 */
		if (!ipv6_addr_equal(&old->path.local, &path->local)) {
			int previous_ifindex = old->path.ifindex;

			if (!previous_ifindex) {
				struct net_device *dev;

				rcu_read_lock();
				dev = ipv6_dev_find(s->owner->net, &old->path.local, NULL);
				if (dev)
					previous_ifindex = dev->ifindex;
				rcu_read_unlock();
			}
			s->previous_local = old->path.local;
			s->previous_ifindex = previous_ifindex;
			s->previous_until = jiffies + 60 * HZ;
		}
		rcu_assign_pointer(s->snapshot, next);
	}
	if (err)
		kfree(next);
	else
		kfree_rcu(old, rcu);
	return err;
}

int ilnp_replace_path(struct ilnp_session *s, const struct ilnp_path *path)
{
	int err;

	spin_lock_bh(&s->lock);
	err = ilnp_publish_locked(s, path);
	spin_unlock_bh(&s->lock);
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
	INIT_LIST_HEAD(&s->flows);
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

static int ilnp_confirm_locked(struct ilnp_session *s, const struct ilnp_nonce *rx,
			       unsigned long now)
{
	struct ilnp_net *in = s->owner;

	lockdep_assert_held(&in->lock);
	if (s->rx.len)
		return -EALREADY;
	if (in->stopping || list_empty(&s->node) || time_after_eq(now, s->expires))
		return -ETIMEDOUT;
	s->rx = *rx;
	in->pending--;
	return 0;
}

int ilnp_confirm(struct ilnp_session *s, const struct ilnp_nonce *rx)
{
	int err;

	if (!valid_nonce(rx))
		return -EINVAL;
	spin_lock_bh(&s->owner->lock);
	err = ilnp_confirm_locked(s, rx, jiffies);
	spin_unlock_bh(&s->owner->lock);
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
		if (!same_node(local, &path.local) ||
		    !same_node(peer, &path.peer))
			continue;
		if (rx) {
			if (s->rx.len != rx->len ||
			    memcmp(s->rx.value, rx->value, rx->len))
				continue;
		} else if (!ipv6_addr_equal(local, &path.local) ||
			   !ipv6_addr_equal(peer, &path.peer)) {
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

/* A flow holds a session reference. The index stores tuples, not socket
 * pointers. Lookup still passes through TCP's namespace and device checks.
 */
struct ilnp_flow {
	struct list_head node;
	struct in6_addr local, peer;
	__be16 sport, dport;
};

int ilnp_attach(struct sock *sk, struct ilnp_session *s)
{
	struct ipv6_pinfo *np = inet6_sk(sk);
	struct ilnp_flow *flow, *other;

	flow = kmalloc_obj(*flow, GFP_ATOMIC);
	if (!flow)
		return -ENOMEM;
	flow->local = sk->sk_v6_rcv_saddr;
	flow->peer = sk->sk_v6_daddr;
	flow->sport = inet_sk(sk)->inet_sport;
	flow->dport = inet_sk(sk)->inet_dport;
	spin_lock_bh(&s->lock);
	list_for_each_entry(other, &s->flows, node) {
		if (other->sport == flow->sport && other->dport == flow->dport) {
			spin_unlock_bh(&s->lock);
			kfree(flow);
			return -EEXIST;
		}
	}
	if (list_empty(&s->flows) && sk->sk_state == TCP_SYN_SENT) {
		s->advertised.count = 1;
		s->advertised.locators[0].preference = 10;
		s->advertised.locators[0].lifetime = 60;
		memcpy(&s->advertised.locators[0].prefix, &flow->local, 8);
		WRITE_ONCE(s->mobile, true);
	}
	list_add(&flow->node, &s->flows);
	np->ilnp_flow = flow;
	WRITE_ONCE(np->ilnp_session, s);
	spin_unlock_bh(&s->lock);
	return 0;
}

void ilnp_detach(struct sock *sk)
{
	struct ipv6_pinfo *np = inet6_sk(sk);
	struct ilnp_session *s = np->ilnp_session;

	if (s) {
		spin_lock_bh(&s->lock);
		list_del(&np->ilnp_flow->node);
		WRITE_ONCE(np->ilnp_session, NULL);
		spin_unlock_bh(&s->lock);
		kfree(np->ilnp_flow);
		np->ilnp_flow = NULL;
		ilnp_put(s);
	}
}

void ilnp_reuse_nonce(struct net *net, const struct in6_addr *local,
		      const struct in6_addr *peer, struct ilnp_nonce *tx)
{
	struct ilnp_session *s = ilnp_lookup(net, local, peer, NULL);

	if (s) {
		if (tx->len == s->tx.len)
			*tx = s->tx;
		ilnp_put(s);
	}
}

bool ilnp_match_tx(struct ilnp_session *s, const struct ilnp_nonce *tx)
{
	return tx->len == s->tx.len && !memcmp(tx->value, s->tx.value, tx->len);
}

enum ilnp_rx_action {
	ILNP_RX_DROP,
	ILNP_RX_DELIVER,
	ILNP_RX_MOVE,
};

/* ilnp_lookup() already checked the NIDs and any supplied nonce. Recheck
 * path-dependent fields under the writer lock. RFC 6744 allows data to
 * precede an LU. Deliver it through normal TCP checksum and sequence
 * validation, but keep replies on the current path until the LU arrives.
 */
static enum ilnp_rx_action ilnp_rx_path(struct ilnp_session *s,
					const struct ipv6hdr *hdr, int dif,
					bool has_nonce, unsigned long now)
{
	struct ilnp_path path;

	lockdep_assert_held(&s->lock);
	ilnp_read_path(s, &path);
	if (!ipv6_addr_equal(&path.local, &hdr->daddr) ||
	    (path.ifindex && path.ifindex != dif)) {
		if (!has_nonce || !s->previous_ifindex ||
		    s->previous_ifindex != dif ||
		    !time_before(now, s->previous_until) ||
		    !ipv6_addr_equal(&s->previous_local, &hdr->daddr) ||
		    !ipv6_addr_equal(&path.peer, &hdr->saddr))
			return ILNP_RX_DROP;
		return ILNP_RX_DELIVER;
	}
	if (ipv6_addr_equal(&path.peer, &hdr->saddr))
		return ILNP_RX_DELIVER;
	if (!has_nonce || s->mobile)
		return ILNP_RX_DROP;
	if (s->advertised.count && time_before(now, s->candidate_until) &&
	    ipv6_addr_equal(&s->candidate.peer, &hdr->saddr))
		return ILNP_RX_MOVE;
	return ILNP_RX_DELIVER;
}

struct sock *ilnp_flow_lookup(struct net *net, struct sk_buff *skb, int dif, int sdif)
{
	const struct ipv6hdr *hdr = ipv6_hdr(skb);
	const struct tcphdr *th = tcp_hdr(skb);
	struct ilnp_nonce nonce, *rx = NULL;
	u16 off = IP6CB(skb)->ilnp_nonce;
	struct ilnp_session *s;
	enum ilnp_rx_action action;
	struct ilnp_flow *f;
	struct sock *sk = NULL, *drop = NULL;

	if (th->syn)
		return NULL;
	if (off) {
		const u8 *tlv = skb_network_header(skb) + off;

		if (ilnp_parse_nonce(tlv, tlv[1] + 2, &nonce))
			return NULL;
		rx = &nonce;
	}
	s = ilnp_lookup(net, &hdr->daddr, &hdr->saddr, rx);
	if (!s)
		return NULL;
	spin_lock_bh(&s->lock);
	action = ilnp_rx_path(s, hdr, dif, !!rx, jiffies);
	if (action == ILNP_RX_DROP)
		goto out;
	list_for_each_entry(f, &s->flows, node) {
		if (f->sport != th->dest || f->dport != th->source)
			continue;
		sk = __inet6_lookup_established(net, &f->peer, th->source,
						&f->local, ntohs(th->dest), dif, sdif);
		if (!sk)
			break;
		/* An LU may have been received but its ACK lost. Only move
		 * the reply path on confirmed traffic from the offered peer.
		 */
		if (!sk_fullsock(sk) || sk->sk_family != AF_INET6 ||
		    READ_ONCE(inet6_sk(sk)->ilnp_session) != s ||
		    (action == ILNP_RX_MOVE &&
		     (ilnp_tcp_sum(&hdr->saddr, &hdr->daddr, skb->len,
				   skb_checksum(skb, 0, skb->len, 0)) ||
		      ilnp_publish_locked(s, &s->candidate)))) {
			drop = sk;
			sk = NULL;
		}
		break;
	}
out:
	spin_unlock_bh(&s->lock);
	if (drop)
		sock_gen_put(drop);
	ilnp_put(s);
	return sk;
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

/* Make-before-break profile. The client advertises eligible /64s with the
 * newest address first. The fixed endpoint never initiates an update.
 */
static __be64 ilnp_prefix(const struct in6_addr *address)
{
	__be64 prefix;

	memcpy(&prefix, address, sizeof(prefix));
	return prefix;
}

static bool ilnp_collect(struct net *net, const struct ilnp_path *active,
			 struct ilnp_update *lu, struct ilnp_path *next)
{
	struct net_device *dev;
	unsigned long newest = 0;
	bool found = false;
	int i;

	*lu = (struct ilnp_update){ .operation = 1 };
	*next = *active;
	rcu_read_lock();
	for_each_netdev_rcu(net, dev) {
		struct inet6_dev *idev = __in6_dev_get(dev);
		struct inet6_ifaddr *ifa;

		if (!idev || !netif_running(dev) || !netif_carrier_ok(dev))
			continue;
		read_lock_bh(&idev->lock);
		list_for_each_entry(ifa, &idev->addr_list, if_list) {
			__be64 prefix;

			if (ifa->prefix_len != 64 ||
			    READ_ONCE(ifa->flags) & (IFA_F_TENTATIVE | IFA_F_DADFAILED |
						     IFA_F_DEPRECATED | IFA_F_TEMPORARY) ||
			    ipv6_addr_type(&ifa->addr) & IPV6_ADDR_LINKLOCAL ||
			    !same_node(&ifa->addr, &active->local))
				continue;
			prefix = ilnp_prefix(&ifa->addr);
			for (i = 0; i < lu->count; i++)
				if (lu->locators[i].prefix == prefix)
					break;
			if (i != lu->count)
				continue;
			if (lu->count == ILNP_MAX_LOCATORS) {
				read_unlock_bh(&idev->lock);
				rcu_read_unlock();
				return false;
			}
			lu->locators[i].prefix = prefix;
			lu->count++;
			if (!found || time_after(ifa->cstamp, newest)) {
				newest = ifa->cstamp;
				found = true;
				next->local = ifa->addr;
				next->ifindex = dev->ifindex;
				swap(lu->locators[0], lu->locators[i]);
			}
		}
		read_unlock_bh(&idev->lock);
	}
	rcu_read_unlock();
	for (i = 0; i < lu->count; i++) {
		lu->locators[i].preference = 10 + i;
		lu->locators[i].lifetime = 60;
	}
	return found;
}

static bool ilnp_sets_equal(const struct ilnp_update *a,
			    const struct ilnp_update *b)
{
	int i;

	if (a->count != b->count)
		return false;
	for (i = 0; i < a->count; i++)
		if (a->locators[i].prefix != b->locators[i].prefix ||
		    a->locators[i].lifetime != b->locators[i].lifetime ||
		    a->locators[i].preference != b->locators[i].preference)
			return false;
	return true;
}

static bool ilnp_prepare_update(struct ilnp_session *s, const struct ilnp_update *lu,
				const struct ilnp_path *next, u64 generation,
				unsigned long now)
{
	lockdep_assert_held(&s->lock);
	if (ilnp_sets_equal(lu, &s->advertised)) {
		s->pending.count = 0;
		return false;
	}
	if (!ilnp_sets_equal(lu, &s->pending) ||
	    s->candidate.ifindex != next->ifindex ||
	    s->candidate.generation != next->generation ||
	    s->pending_generation != generation) {
		s->pending_generation = generation;
		s->pending = *lu;
		s->candidate = *next;
		s->attempts = 0;
	} else if (time_before(now, s->retry_at)) {
		return false;
	}
	if (s->attempts >= 5) {
		if (s->attempts == 5)
			pr_info_ratelimited("ILNP locator update timed out\n");
		s->attempts = 6;
		return false;
	}
	s->attempts++;
	s->retry_at = now + HZ;
	return true;
}

static void ilnp_poll(struct net *net, struct ilnp_session *s)
{
	u64 generation = atomic64_read(&s->owner->address_generation);
	struct ilnp_update lu;
	struct ilnp_path active, next;
	struct dst_entry *dst;
	bool send;
	struct flowi6 fl = {
		.flowi6_proto = IPPROTO_TCP,
	};

	ilnp_read_path(s, &active);
	if (!ilnp_collect(net, &active, &lu, &next))
		return;
	fl.saddr = next.local;
	fl.daddr = next.peer;
	fl.flowi6_oif = next.ifindex;
	dst = ip6_dst_lookup_flow(net, NULL, &fl, NULL);
	if (IS_ERR(dst))
		return;
	dst_release(dst);

	spin_lock_bh(&s->lock);
	send = generation == atomic64_read(&s->owner->address_generation) &&
	       !list_empty(&s->flows) &&
	       ilnp_prepare_update(s, &lu, &next, generation, jiffies);
	spin_unlock_bh(&s->lock);
	if (send)
		ilnp_send_lu(net, &active, &s->tx, &lu);
}

static bool ilnp_ack_matches(struct ilnp_session *s, const struct ilnp_update *lu)
{
	lockdep_assert_held(&s->lock);
	return s->mobile && lu->operation == 2 && s->pending.count &&
	       s->attempts && s->attempts <= 5 &&
	       s->pending_generation == atomic64_read(&s->owner->address_generation) &&
	       ilnp_sets_equal(&s->pending, lu);
}

static bool ilnp_address_ready(struct net *net, const struct ilnp_path *path)
{
	const struct net_device *dev;
	bool ready;

	rcu_read_lock();
	dev = dev_get_by_index_rcu(net, path->ifindex);
	ready = dev && netif_running(dev) && netif_carrier_ok(dev) &&
		ipv6_chk_addr_and_flags(net, &path->local, dev, false, 1,
					IFA_F_TENTATIVE | IFA_F_DADFAILED |
					IFA_F_DEPRECATED | IFA_F_TEMPORARY);
	rcu_read_unlock();
	return ready;
}

static bool ilnp_commit_ack(struct ilnp_session *s, const struct ilnp_update *lu)
{
	lockdep_assert_held(&s->lock);
	if (!ilnp_ack_matches(s, lu) ||
	    !ilnp_address_ready(s->owner->net, &s->candidate) ||
	    ilnp_publish_locked(s, &s->candidate))
		return false;
	s->advertised = *lu;
	s->pending.count = 0;
	return true;
}

/* Accepting an offer authorizes a future move, without changing the reply path. */
static bool ilnp_accept_offer(struct ilnp_session *s, const struct ilnp_update *lu,
			      const struct in6_addr *source, unsigned long now)
{
	struct ilnp_path path;
	int i, best = 0;

	lockdep_assert_held(&s->lock);
	ilnp_read_path(s, &path);
	if (s->mobile || !ipv6_addr_equal(&path.peer, source))
		return false;
	for (i = 0; i < lu->count; i++) {
		struct in6_addr address = path.peer;
		int j;

		memcpy(address.s6_addr, &lu->locators[i].prefix, 8);
		if (!lu->locators[i].lifetime || ipv6_addr_is_multicast(&address) ||
		    ipv6_addr_type(&address) & IPV6_ADDR_LINKLOCAL)
			return false;
		for (j = 0; j < i; j++)
			if (lu->locators[j].prefix == lu->locators[i].prefix)
				return false;
		if (lu->locators[i].preference < lu->locators[best].preference)
			best = i;
	}
	s->advertised = *lu;
	s->candidate = path;
	memcpy(s->candidate.peer.s6_addr, &lu->locators[best].prefix, 8);
	s->candidate_until = now + lu->locators[best].lifetime * HZ;
	return true;
}

/* Sample the two lists separately so the test adds no lock ordering. */
static void ilnp_log_membership(struct ilnp_session *s, u8 operation)
{
	struct ilnp_net *in = s->owner;
	unsigned int count, pending;
	size_t flows;

	spin_lock_bh(&in->lock);
	count = in->count;
	pending = in->pending;
	spin_unlock_bh(&in->lock);
	spin_lock_bh(&s->lock);
	flows = list_count_nodes(&s->flows);
	spin_unlock_bh(&s->lock);
	pr_info("ILNP membership op=%u sessions=%u pending=%u flows=%zu\n",
		operation, count, pending, flows);
}

void ilnp_receive_lu(struct net *net, struct sk_buff *skb)
{
	u8 data[8 + ILNP_MAX_LOCATORS * 12];
	const struct ipv6hdr *hdr = ipv6_hdr(skb);
	struct ilnp_path path;
	u16 off = IP6CB(skb)->ilnp_nonce;
	const u8 *tlv = skb_network_header(skb) + off;
	struct ilnp_session *s;
	struct ilnp_update lu;
	struct ilnp_nonce rx;
	bool reply = false;

	if (!off || skb->len > sizeof(data) - 8 ||
	    ilnp_parse_nonce(tlv, tlv[1] + 2, &rx) ||
	    skb_copy_bits(skb, -8, data, skb->len + 8) ||
	    ilnp_parse_update(data, skb->len + 8, &lu, &hdr->saddr, &hdr->daddr))
		return;
	s = ilnp_lookup(net, &hdr->daddr, &hdr->saddr, &rx);
	if (!s)
		return;
	ilnp_read_path(s, &path);
	if (!ipv6_addr_equal(&path.peer, &hdr->saddr))
		goto out;
	if (IS_ENABLED(CONFIG_IPV6_ILNP_KUNIT_TEST))
		ilnp_log_membership(s, lu.operation);
	spin_lock_bh(&s->lock);
	if (lu.operation == 2) {
		if (ilnp_commit_ack(s, &lu) && IS_ENABLED(CONFIG_IPV6_ILNP_KUNIT_TEST))
			pr_info("ILNP committed local=%pI6c advertised=%u pending=%u\n",
				&s->candidate.local, s->advertised.count, s->pending.count);
	} else {
		reply = ilnp_accept_offer(s, &lu, &hdr->saddr, jiffies);
	}
	spin_unlock_bh(&s->lock);
	if (reply) {
		lu.operation = 2;
		ilnp_send_lu(net, &path, &s->tx, &lu);
	}
out:
	ilnp_put(s);
}

static void ilnp_gc(struct work_struct *work)
{
	struct ilnp_net *in = container_of(to_delayed_work(work),
					   struct ilnp_net, gc);
	struct ilnp_session **jobs, *s;
	unsigned int count = 0;

	jobs = kcalloc(ILNP_MAX_SESSIONS, sizeof(*jobs), GFP_KERNEL);
	spin_lock_bh(&in->lock);
	ilnp_reap(in);
	if (!in->stopping && in->count) {
		if (jobs) {
			list_for_each_entry(s, &in->sessions, node) {
				if (s->rx.len && READ_ONCE(s->mobile)) {
					refcount_inc(&s->refs);
					jobs[count++] = s;
				}
			}
		}
		schedule_delayed_work(&in->gc, HZ);
	}
	spin_unlock_bh(&in->lock);
	while (count) {
		s = jobs[--count];
		ilnp_poll(in->net, s);
		ilnp_put(s);
	}
	kfree(jobs);
}

static int __net_init ilnp_net_init(struct net *net)
{
	struct ilnp_net *in = net_generic(net, ilnp_net_id);

	in->net = net;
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

/* The notifier may run before DAD completes. Invalidate pending work,
 * without retaining ifa or dev. The worker rescans the owning namespace
 * and rechecks both the interface and generation before committing.
 */
static int ilnp_address_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct inet6_ifaddr *ifa = ptr;
	struct net *net = dev_net(ifa->idev->dev);
	struct ilnp_net *in = net_generic(net, ilnp_net_id);

	if (ipv6_addr_type(&ifa->addr) & IPV6_ADDR_LINKLOCAL)
		return NOTIFY_DONE;
	spin_lock_bh(&in->lock);
	if (!in->stopping && in->count) {
		atomic64_inc(&in->address_generation);
		mod_delayed_work(system_percpu_wq, &in->gc, 0);
	}
	spin_unlock_bh(&in->lock);
	return NOTIFY_DONE;
}

static struct notifier_block ilnp_address_nb = {
	.notifier_call = ilnp_address_event,
};

static int __init ilnp_init(void)
{
	int err = register_pernet_subsys(&ilnp_net_ops);

	if (err)
		return err;
	err = register_inet6addr_notifier(&ilnp_address_nb);
	if (err)
		unregister_pernet_subsys(&ilnp_net_ops);
	return err;
}
subsys_initcall(ilnp_init);

#ifdef CONFIG_IPV6_ILNP_KUNIT_TEST
#include "ilnp_test.c"
#endif
