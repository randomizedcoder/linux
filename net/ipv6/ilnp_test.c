// SPDX-License-Identifier: GPL-2.0-only
#include <kunit/test.h>
#include <net/checksum.h>
#include <linux/user_namespace.h>

KUNIT_DEFINE_ACTION_WRAPPER(ilnp_test_net_put, put_net, struct net *);
KUNIT_DEFINE_ACTION_WRAPPER(ilnp_test_put, ilnp_put, struct ilnp_session *);

static struct net *ilnp_test_net(struct kunit *test)
{
	struct net *net = copy_net_ns(CLONE_NEWNET, &init_user_ns, &init_net);

	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, net);
	KUNIT_ASSERT_EQ(test, kunit_add_action_or_reset(test, ilnp_test_net_put,
						       net), 0);
	return net;
}

static const struct ilnp_nonce test_tx = { .len = 4, .value = { 1 } };
static const struct ilnp_nonce test_rx = { .len = 12, .value = { 2 } };

static struct ilnp_session *test_begin(struct kunit *test, struct net *net,
				       struct ilnp_path *path)
{
	struct ilnp_session *s = ilnp_begin(net, path, &test_tx);

	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, s);
	KUNIT_ASSERT_EQ(test, kunit_add_action_or_reset(test, ilnp_test_put, s), 0);
	return s;
}

static void ilnp_test_isolation(struct kunit *test)
{
	struct net *a = ilnp_test_net(test), *b = ilnp_test_net(test);
	struct ilnp_path path = { .ifindex = 1 };
	struct ilnp_session *s, *other, *found;

	path.peer.s6_addr[15] = 1;
	s = test_begin(test, a, &path);
	KUNIT_EXPECT_EQ(test, PTR_ERR(ilnp_begin(a, &path, &test_tx)), -EEXIST);
	KUNIT_EXPECT_PTR_EQ(test, ilnp_lookup(a, &path.local, &path.peer, NULL), NULL);
	KUNIT_ASSERT_EQ(test, ilnp_confirm(s, &test_rx), 0);
	KUNIT_EXPECT_PTR_EQ(test, ilnp_lookup(b, &path.local, &path.peer, &test_rx), NULL);
	other = test_begin(test, b, &path);
	KUNIT_ASSERT_EQ(test, ilnp_confirm(other, &test_rx), 0);
	found = ilnp_lookup(b, &path.local, &path.peer, &test_rx);
	KUNIT_ASSERT_PTR_EQ(test, found, other);
	ilnp_put(found);
	found = ilnp_lookup(a, &path.local, &path.peer, NULL);
	KUNIT_ASSERT_PTR_EQ(test, found, s);
	ilnp_put(found);
	KUNIT_EXPECT_PTR_EQ(test, ilnp_lookup(a, &path.local, &path.peer, &test_tx), NULL);
	ilnp_read_path(s, &path);
	path.peer.s6_addr[0] = 0x20;
	KUNIT_EXPECT_PTR_EQ(test, ilnp_lookup(a, &path.local, &path.peer, NULL), NULL);
	KUNIT_EXPECT_EQ(test, ilnp_replace_path(s, &path), 0);
	KUNIT_EXPECT_EQ(test, ilnp_replace_path(s, &path), -EAGAIN);
	ilnp_read_path(s, &path);
	KUNIT_EXPECT_EQ(test, path.generation, 2);
	KUNIT_EXPECT_EQ(test, path.peer.s6_addr[0], 0x20);
}

static void ilnp_test_limit(struct kunit *test)
{
	struct net *net = ilnp_test_net(test);
	struct ilnp_net *in = net_generic(net, ilnp_net_id);
	struct ilnp_path path = {};
	struct ilnp_session *s = NULL;
	unsigned int count;
	int i;

	for (i = 0; i < ILNP_MAX_PENDING; i++) {
		path.peer.s6_addr[15] = i;
		s = test_begin(test, net, &path);
	}
	path.peer.s6_addr[15]++;
	KUNIT_EXPECT_EQ(test, PTR_ERR(ilnp_begin(net, &path, &test_tx)), -ENOSPC);
	spin_lock_bh(&in->lock);
	s->expires = jiffies;
	ilnp_reap(in);
	count = in->pending;
	spin_unlock_bh(&in->lock);
	KUNIT_EXPECT_EQ(test, count, ILNP_MAX_PENDING - 1);
	KUNIT_EXPECT_EQ(test, ilnp_confirm(s, &test_rx), -ETIMEDOUT);
	KUNIT_EXPECT_EQ(test, refcount_read(&s->refs), 1);
	s = ilnp_begin(net, &path, &test_tx);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, s);
	ilnp_put(s);
	spin_lock_bh(&in->lock);
	ilnp_reap(in);
	count = in->count;
	spin_unlock_bh(&in->lock);
	KUNIT_EXPECT_EQ(test, count, ILNP_MAX_PENDING - 1);
}

static void ilnp_test_wire(struct kunit *test)
{
	const struct in6_addr src = { .s6_addr32 = {
		cpu_to_be32(0x20010db8), cpu_to_be32(0x00100001),
		cpu_to_be32(0x00144fff), cpu_to_be32(0xff20ee65) } };
	const struct in6_addr dst = { .s6_addr32 = {
		cpu_to_be32(0x20010db8), cpu_to_be32(0x11401000),
		cpu_to_be32(0x00144fff), cpu_to_be32(0xff20ee64) } };
	const u8 update[] = {
		156, 0, 0x3c, 0xa9, 1, 1, 0, 0,
		0x20, 1, 0x0d, 0xb8, 0, 0x10, 0, 1, 0, 10, 0, 60 };
	const u8 ack[] = {
		156, 0, 0x0d, 0xa1, 2, 2, 0, 0,
		0x20, 1, 0x0d, 0xb8, 0, 0x10, 0, 1, 0, 10, 0, 60,
		0x20, 1, 0x0d, 0xb8, 0, 0x10, 0, 0, 0, 20, 0, 30 };
	const u8 syn[] = {
		0x23, 0x28, 0x23, 0x29, 0, 0, 0, 1, 0, 0, 0, 0,
		0x50, 2, 0x10, 0, 0xde, 0x5d, 0, 0 };
	struct ilnp_update lu;
	struct ilnp_nonce nonce;
	u8 buf[32];

	KUNIT_ASSERT_EQ(test, ilnp_parse_update(update, 20, &lu, &src, &dst), 0);
	KUNIT_EXPECT_EQ(test, lu.locators[0].preference, 10);
	KUNIT_EXPECT_EQ(test, ilnp_write_update(buf, 32, &lu, &src, &dst), 20);
	KUNIT_EXPECT_MEMEQ(test, buf, update, 20);
	KUNIT_ASSERT_EQ(test, ilnp_parse_update(ack, 32, &lu, &src, &dst), 0);
	KUNIT_EXPECT_EQ(test, lu.locators[1].lifetime, 30);
	KUNIT_EXPECT_EQ(test, ilnp_write_update(buf, 32, &lu, &src, &dst), 32);
	KUNIT_EXPECT_MEMEQ(test, buf, ack, 32);
	KUNIT_EXPECT_EQ(test, ilnp_parse_update(buf, 31, &lu, &src, &dst), -EINVAL);
	buf[2] ^= 1;
	KUNIT_EXPECT_EQ(test, ilnp_parse_update(buf, 32, &lu, &src, &dst), -EBADMSG);
	buf[4] = 0;
	KUNIT_EXPECT_EQ(test, ilnp_parse_update(buf, 8, &lu, &src, &dst), -EINVAL);
	KUNIT_EXPECT_EQ(test, ilnp_write_nonce(buf, 32, 6, &test_tx), 8);
	KUNIT_EXPECT_EQ(test, ilnp_parse_nonce(buf + 2, 6, &nonce), 0);
	KUNIT_EXPECT_EQ(test, nonce.len, 4);
	KUNIT_EXPECT_EQ(test, ilnp_write_nonce(buf, 32, 58, &test_rx), 16);
	KUNIT_EXPECT_EQ(test, ilnp_parse_nonce(buf + 2, 14, &nonce), 0);
	KUNIT_EXPECT_EQ(test, nonce.len, 12);
	KUNIT_EXPECT_EQ(test, ilnp_parse_nonce(buf + 2, 13, &nonce), -EINVAL);
	KUNIT_EXPECT_EQ(test, ilnp_tcp_sum(&src, &dst, sizeof(syn),
					  csum_partial(syn, sizeof(syn), 0)), 0);
}

static void ilnp_test_ack(struct kunit *test)
{
	struct net *net = ilnp_test_net(test);
	struct ilnp_path path = {};
	struct ilnp_session *s = test_begin(test, net, &path);
	struct ilnp_update lu = {
		.count = 1,
		.operation = 1,
		.locators = { { cpu_to_be64(1), 10, 60 } },
	};
	bool valid, late, mismatch, duplicate, recycled;

	spin_lock_bh(&s->lock);
	s->pending = lu;
	s->mobile = true;
	s->attempts = 1;
	lu.operation = 2;
	valid = ilnp_ack_matches(s, &lu);
	lu.locators[0].preference++;
	mismatch = ilnp_ack_matches(s, &lu);
	lu.locators[0].preference--;
	s->attempts = 6;
	late = ilnp_ack_matches(s, &lu);
	s->attempts = 1;
	atomic64_inc(&s->owner->address_generation);
	recycled = ilnp_ack_matches(s, &lu);
	s->pending_generation++;
	s->pending.count = 0;
	duplicate = ilnp_ack_matches(s, &lu);
	spin_unlock_bh(&s->lock);
	KUNIT_EXPECT_TRUE(test, valid);
	KUNIT_EXPECT_FALSE(test, mismatch);
	KUNIT_EXPECT_FALSE(test, late);
	KUNIT_EXPECT_FALSE(test, recycled);
	KUNIT_EXPECT_FALSE(test, duplicate);
}

static enum ilnp_rx_action test_rx_path(struct net *net, struct ipv6hdr *hdr,
					const struct ilnp_nonce *nonce, int dif)
{
	struct ilnp_session *s = ilnp_lookup(net, &hdr->daddr, &hdr->saddr, nonce);
	enum ilnp_rx_action action;

	if (!s)
		return ILNP_RX_DROP;
	spin_lock_bh(&s->lock);
	action = ilnp_rx_path(s, hdr, dif, !!nonce);
	spin_unlock_bh(&s->lock);
	ilnp_put(s);
	return action;
}

static void ilnp_test_reordering(struct kunit *test)
{
	struct net *net = ilnp_test_net(test);
	struct ilnp_path path = { .ifindex = 1 };
	struct ilnp_session *s;
	struct ipv6hdr hdr = {};

	path.local.s6_addr[15] = 1;
	path.peer.s6_addr[15] = 2;
	hdr.daddr = path.local;
	hdr.saddr = path.peer;
	s = test_begin(test, net, &path);
	KUNIT_ASSERT_EQ(test, ilnp_confirm(s, &test_rx), 0);
	KUNIT_EXPECT_EQ(test, test_rx_path(net, &hdr, NULL, 1), ILNP_RX_DELIVER);
	KUNIT_EXPECT_EQ(test, test_rx_path(net, &hdr, NULL, 2), ILNP_RX_DROP);

	hdr.saddr.s6_addr[0] = 0x20;
	KUNIT_EXPECT_EQ(test, test_rx_path(net, &hdr, NULL, 1), ILNP_RX_DROP);
	KUNIT_EXPECT_EQ(test, test_rx_path(net, &hdr, &test_tx, 1), ILNP_RX_DROP);
	KUNIT_EXPECT_EQ(test, test_rx_path(net, &hdr, &test_rx, 1), ILNP_RX_DELIVER);
	ilnp_read_path(s, &path);
	KUNIT_EXPECT_EQ(test, path.peer.s6_addr[0], 0);
	KUNIT_EXPECT_EQ(test, path.generation, 1);

	spin_lock_bh(&s->lock);
	s->advertised.count = 1;
	s->candidate = path;
	s->candidate.peer = hdr.saddr;
	s->candidate_until = jiffies + 60 * HZ;
	spin_unlock_bh(&s->lock);
	KUNIT_EXPECT_EQ(test, test_rx_path(net, &hdr, &test_rx, 1), ILNP_RX_MOVE);
	spin_lock_bh(&s->lock);
	s->candidate_until = jiffies;
	spin_unlock_bh(&s->lock);
	KUNIT_EXPECT_EQ(test, test_rx_path(net, &hdr, &test_rx, 1), ILNP_RX_DELIVER);
	KUNIT_EXPECT_EQ(test, test_rx_path(net, &hdr, NULL, 1), ILNP_RX_DROP);
}

static struct kunit_case ilnp_cases[] = {
	KUNIT_CASE(ilnp_test_reordering),
	KUNIT_CASE(ilnp_test_ack),
	KUNIT_CASE(ilnp_test_wire),
	KUNIT_CASE(ilnp_test_isolation),
	KUNIT_CASE(ilnp_test_limit),
	{}
};

static struct kunit_suite ilnp_suite = {
	.name = "ilnp-cache",
	.test_cases = ilnp_cases,
};
kunit_test_suite(ilnp_suite);
