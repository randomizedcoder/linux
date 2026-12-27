// SPDX-License-Identifier: GPL-2.0-only
#include <kunit/test.h>
#include <net/checksum.h>
#include <linux/etherdevice.h>
#include <linux/kthread.h>
#include <linux/unaligned.h>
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
	action = ilnp_rx_path(s, hdr, dif, !!nonce, jiffies);
	spin_unlock_bh(&s->lock);
	ilnp_put(s);
	return action;
}

static const struct late_local_case {
	const char *description;
	bool nonce, expired;
	int interface;
	enum ilnp_rx_action expected;
} late_local_cases[] = {
	{ "Previous local with nonce", true, false, 1, ILNP_RX_DELIVER },
	{ "Previous local without nonce", false, false, 1, ILNP_RX_DROP },
	{ "Previous local on wrong interface", true, false, 2, ILNP_RX_DROP },
	{ "Expired previous local", true, true, 1, ILNP_RX_DROP },
};

static void ilnp_test_reordering(struct kunit *test)
{
	struct net *net = ilnp_test_net(test);
	struct ilnp_path path = { .ifindex = 1 };
	struct ilnp_session *s;
	struct ipv6hdr hdr = {};
	int i;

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

	/* An echo in flight before the ACK can reach the old local locator. */
	hdr.saddr = path.peer;
	hdr.daddr = path.local;
	path.local.s6_addr[0] = 0x20;
	path.ifindex = 2;
	KUNIT_ASSERT_EQ(test, ilnp_replace_path(s, &path), 0);
	for (i = 0; i < ARRAY_SIZE(late_local_cases); i++) {
		const struct late_local_case *tc = &late_local_cases[i];

		kunit_info(test, "%s", tc->description);
		if (tc->expired)
			s->previous_until = jiffies;
		KUNIT_EXPECT_EQ(test, test_rx_path(net, &hdr,
				tc->nonce ? &test_rx : NULL, tc->interface), tc->expected);
	}
	hdr.daddr = path.local;
	KUNIT_EXPECT_EQ(test, test_rx_path(net, &hdr, &test_rx, 2), ILNP_RX_DELIVER);
}

static const struct in6_addr wire_src = { .s6_addr32 = {
	cpu_to_be32(0x20010db8), cpu_to_be32(0x00100001), 0, cpu_to_be32(12) } };
static const struct in6_addr wire_dst = { .s6_addr32 = {
	cpu_to_be32(0x20010db8), cpu_to_be32(0x11401000),
	cpu_to_be32(0x00144fff), cpu_to_be32(0xff20ee64) } };

static const struct nonce_case {
	const char *id, *description;
	u8 size, tlv, header;
} nonce_cases[] = {
	{ "WIRE-001/4", "Short TCP nonce", 4, 6, 8 },
	{ "WIRE-001/12", "Long TCP nonce", 12, 14, 16 },
};

KUNIT_ARRAY_PARAM_DESC(nonce, nonce_cases, id);

static void ilnp_test_nonce(struct kunit *test)
{
	const struct nonce_case *tc = test->param_value;
	struct ilnp_nonce input = { .len = tc->size }, parsed;
	u8 expected[] = { 6, tc->header / 8 - 1, 0x8b, tc->size,
			  1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
	u8 buf[16];
	int n;

	kunit_info(test, "%s %s", tc->id, tc->description);
	memcpy(input.value, expected + 4, tc->size);
	n = ilnp_write_nonce(buf, sizeof(buf), IPPROTO_TCP, &input);
	KUNIT_ASSERT_EQ(test, n, tc->header);
	KUNIT_EXPECT_MEMEQ(test, buf, expected, n);
	KUNIT_EXPECT_EQ(test, buf[3] + 2, tc->tlv);
	KUNIT_ASSERT_EQ(test, ilnp_parse_nonce(buf + 2, tc->tlv, &parsed), 0);
	KUNIT_EXPECT_EQ(test, parsed.len, tc->size);
	KUNIT_EXPECT_MEMEQ(test, parsed.value, expected + 4, tc->size);
	KUNIT_EXPECT_MEMEQ(test, input.value, expected + 4, tc->size);
}

/* Checksums from the independent Scapy fixtures in ilnp-go. The first
 * locator is 2001:db8:10:1::/64, followed by consecutive prefixes.
 */
static const struct update_case {
	const char *id, *description;
	u8 count, op;
	u16 preference, lifetime, checksum;
	int write_result, parse_result;
	u8 capacity;
	u16 reserved;
	bool short_input, bad_sum;
} update_cases[] = {
	{ "WIRE-003/0", "Empty list", 0, 1, 10, 60, 0xa953, -EINVAL, -EINVAL },
	{ "WIRE-003/1", "Minimum list", 1, 1, 10, 60, 0x7a37, 20 },
	{ "WIRE-003/2", "Two locators", 2, 1, 10, 60, 0x4b1a, 32 },
	{ "WIRE-004/3", "One below limit", 3, 1, 10, 60, 0x1bfc, 44 },
	{ "WIRE-004/4", "Full list", 4, 1, 10, 60, 0xecdc, 56 },
	{ "WIRE-004/5", "Over limit", 5, 1, 10, 60, 0xbdbc, -EINVAL, -EINVAL },
	{ "WIRE-006/55", "One byte short", 4, 1, 10, 60, 0xecdc, -EMSGSIZE, 0, 55 },
	{ "WIRE-006/56", "Exact fit", 4, 1, 10, 60, 0xecdc, 56, 0, 56 },
	{ "WIRE-006/57", "One spare byte", 4, 1, 10, 60, 0xecdc, 56, 0, 57 },
	{ "WIRE-007/preference-0", "Minimum preference", 1, 1, 0, 60, 0x7a41, 20 },
	{ "WIRE-007/preference-1", "Low preference", 1, 1, 1, 60, 0x7a40, 20 },
	{ "WIRE-007/preference-65534", "High preference", 1, 1, 65534, 60, 0x7a42, 20 },
	{ "WIRE-007/preference-65535", "Maximum preference", 1, 1, 65535, 60, 0x7a41, 20 },
	{ "WIRE-007/lifetime-0", "Withdrawal", 1, 1, 10, 0, 0x7a73, 20 },
	{ "WIRE-007/lifetime-1", "One second", 1, 1, 10, 1, 0x7a72, 20 },
	{ "WIRE-007/lifetime-65534", "High lifetime", 1, 1, 10, 65534, 0x7a74, 20 },
	{ "WIRE-007/lifetime-65535", "Maximum lifetime", 1, 1, 10, 65535, 0x7a73, 20 },
	{ "WIRE-008/0", "Missing operation", 1, 0, 10, 60, 0x7a38, -EINVAL, -EINVAL },
	{ "WIRE-008/1", "Advertisement", 1, 1, 10, 60, 0x7a37, 20 },
	{ "WIRE-008/2", "Acknowledgment", 1, 2, 10, 60, 0x7a36, 20 },
	{ "WIRE-008/3", "Unknown operation", 1, 3, 10, 60, 0x7a35, -EINVAL, -EINVAL },
	{ "WIRE-008/255", "Last operation", 1, 255, 10, 60, 0x7939, -EINVAL, -EINVAL },
	{ "WIRE-009/valid", "Valid body", 1, 1, 10, 60, 0x7a37, 20 },
	{ "WIRE-009/short", "Truncated body", 1, 1, 10, 60, 0x7a37, 20, -EINVAL,
	  .short_input = true },
	{ "WIRE-009/sum", "Incorrect sum", 1, 1, 10, 60, 0x7a37, 20, -EBADMSG,
	  .bad_sum = true },
	{ "WIRE-010/write", "Clear reserved bits", 1, 1, 10, 60, 0x7a37, 20 },
	{ "WIRE-010/read", "Ignore reserved bits", 1, 1, 10, 60, 0x6803, 20,
	  .reserved = 0x1234 },
};

KUNIT_ARRAY_PARAM_DESC(update, update_cases, id);

static void ilnp_test_update(struct kunit *test)
{
	const struct update_case *tc = test->param_value;
	struct ilnp_update lu = { .count = tc->count, .operation = tc->op };
	struct ilnp_update parsed = {};
	u8 wire[68] = { 156, 0, 0, 0, tc->count, tc->op };
	u8 buf[57];
	int i, n;

	kunit_info(test, "%s %s", tc->id, tc->description);
	put_unaligned_be16(tc->checksum, wire + 2);
	put_unaligned_be16(tc->reserved, wire + 6);
	for (i = 0; i < tc->count; i++) {
		u8 *entry = wire + 8 + 12 * i;

		put_unaligned_be64(0x20010db800100001ULL + i, entry);
		put_unaligned_be16(tc->preference, entry + 8);
		put_unaligned_be16(tc->lifetime, entry + 10);
		if (i < ARRAY_SIZE(lu.locators)) {
			lu.locators[i].prefix = cpu_to_be64(0x20010db800100001ULL + i);
			lu.locators[i].preference = tc->preference;
			lu.locators[i].lifetime = tc->lifetime;
		}
	}

	memset(buf, 0xa5, sizeof(buf));
	n = ilnp_write_update(buf, tc->capacity ?: sizeof(buf), &lu, &wire_src, &wire_dst);
	KUNIT_ASSERT_EQ(test, n, tc->write_result);
	if (n > 0 && !tc->reserved)
		KUNIT_EXPECT_MEMEQ(test, buf, wire, n);
	for (i = n > 0 ? n : 0; i < sizeof(buf); i++)
		KUNIT_EXPECT_EQ(test, buf[i], 0xa5);

	/* Decode the independent body even if the writer rejected the input. */
	if (tc->bad_sum)
		wire[2] ^= 1;
	n = ilnp_parse_update(wire, 8 + 12 * tc->count - tc->short_input,
			      &parsed, &wire_src, &wire_dst);
	KUNIT_ASSERT_EQ(test, n, tc->parse_result);
	if (n) {
		KUNIT_EXPECT_EQ(test, parsed.count, 0);
		KUNIT_EXPECT_EQ(test, parsed.operation, 0);
		return;
	}
	KUNIT_ASSERT_EQ(test, parsed.count, tc->count);
	KUNIT_EXPECT_EQ(test, parsed.operation, tc->op);
	for (i = 0; i < parsed.count; i++) {
		KUNIT_EXPECT_EQ(test, parsed.locators[i].prefix, lu.locators[i].prefix);
		KUNIT_EXPECT_EQ(test, parsed.locators[i].preference, tc->preference);
		KUNIT_EXPECT_EQ(test, parsed.locators[i].lifetime, tc->lifetime);
	}
}

static const struct sum_case {
	const char *id, *description;
	bool local;
	u16 checksum;
} sum_cases[] = {
	{ "NID-001/local", "Change source locator", true, 0x7a38 },
	{ "NID-001/peer", "Change destination locator", false, 0x7a36 },
};

KUNIT_ARRAY_PARAM_DESC(locator_sum, sum_cases, id);

static void ilnp_test_locator_sum(struct kunit *test)
{
	const struct sum_case *tc = test->param_value;
	const u8 syn[] = { 0x9c, 0x40, 0, 7, 1, 2, 3, 4, 0, 0, 0, 0,
			   0x50, 2, 0xff, 0xff, 0xd1, 0xf0, 0, 0 };
	struct ilnp_update lu = {
		.count = 1, .operation = 1,
		.locators = { { cpu_to_be64(0x20010db800100001ULL), 10, 60 } },
	};
	struct in6_addr src = wire_src, dst = wire_dst;
	__wsum partial = csum_partial(syn, sizeof(syn), 0);
	u8 buf[20];

	kunit_info(test, "%s %s", tc->id, tc->description);
	KUNIT_EXPECT_EQ(test, ilnp_tcp_sum(&src, &dst, sizeof(syn), partial), 0);
	KUNIT_ASSERT_EQ(test, ilnp_write_update(buf, sizeof(buf), &lu, &src, &dst), 20);
	KUNIT_EXPECT_EQ(test, get_unaligned_be16(buf + 2), 0x7a37);
	if (tc->local)
		src.s6_addr[7] = 0;
	else
		dst.s6_addr[7] = 1;
	KUNIT_EXPECT_EQ(test, ilnp_tcp_sum(&src, &dst, sizeof(syn), partial), 0);
	KUNIT_ASSERT_EQ(test, ilnp_write_update(buf, sizeof(buf), &lu, &src, &dst), 20);
	KUNIT_EXPECT_EQ(test, get_unaligned_be16(buf + 2), tc->checksum);
}

static const struct path_case {
	const char *id, *description;
	bool local;
	int expected;
} path_cases[] = {
	{ "NID-002/local", "Reject local identifier change", true, -EINVAL },
	{ "NID-002/peer", "Reject peer identifier change", false, -EINVAL },
	{ "NID-003", "Publish peer locator", false, 0 },
};

KUNIT_ARRAY_PARAM_DESC(path_change, path_cases, id);
KUNIT_DEFINE_ACTION_WRAPPER(test_sock_release, sock_release, struct socket *);

static void expect_lookup(struct kunit *test, struct net *net, const struct ilnp_path *p,
			  struct ilnp_session *expected)
{
	struct ilnp_session *found = ilnp_lookup(net, &p->local, &p->peer, NULL);

	KUNIT_EXPECT_PTR_EQ(test, found, expected);
	if (found)
		ilnp_put(found);
}

static struct sock *test_attach(struct kunit *test, struct ilnp_session *s, u16 port)
{
	struct socket *sock;
	struct sock *sk;
	int err;

	err = sock_create_kern(s->owner->net, AF_INET6, SOCK_STREAM, IPPROTO_TCP, &sock);
	KUNIT_ASSERT_EQ(test, err, 0);
	KUNIT_ASSERT_EQ(test, kunit_add_action_or_reset(test, test_sock_release, sock), 0);
	sk = sock->sk;
	sk->sk_v6_rcv_saddr = wire_src;
	sk->sk_v6_daddr = wire_dst;
	inet_sk(sk)->inet_sport = htons(port);
	inet_sk(sk)->inet_dport = htons(9002);
	refcount_inc(&s->refs);
	err = ilnp_attach(sk, s);
	if (err)
		ilnp_put(s);
	KUNIT_ASSERT_EQ(test, err, 0);
	return sk;
}

static void ilnp_test_path_change(struct kunit *test)
{
	const struct path_case *tc = test->param_value;
	struct net *net = ilnp_test_net(test);
	struct ilnp_path initial = { .local = wire_src, .peer = wire_dst, .ifindex = 1 };
	struct ilnp_session *s = test_begin(test, net, &initial);
	struct ilnp_path next, active;
	struct ilnp_flow *flow;
	struct sock *sk;

	kunit_info(test, "%s %s", tc->id, tc->description);
	KUNIT_ASSERT_EQ(test, ilnp_confirm(s, &test_rx), 0);
	sk = test_attach(test, s, 40000);
	flow = inet6_sk(sk)->ilnp_flow;
	ilnp_read_path(s, &initial);
	KUNIT_ASSERT_EQ(test, initial.generation, 1);
	next = initial;
	if (tc->local)
		next.local.s6_addr[15]++;
	else if (tc->expected)
		next.peer.s6_addr[15]++;
	else
		next.peer.s6_addr[7]++;
	expect_lookup(test, net, &initial, s);
	expect_lookup(test, net, &next, NULL);
	KUNIT_ASSERT_EQ(test, ilnp_replace_path(s, &next), tc->expected);
	ilnp_read_path(s, &active);
	KUNIT_EXPECT_EQ(test, active.generation, tc->expected ? 1 : 2);
	KUNIT_EXPECT_EQ(test, active.ifindex, initial.ifindex);
	KUNIT_EXPECT_MEMEQ(test, &active.local, &initial.local, sizeof(active.local));
	KUNIT_EXPECT_MEMEQ(test, &active.peer, tc->expected ? &initial.peer : &next.peer,
			   sizeof(active.peer));
	expect_lookup(test, net, &initial, tc->expected ? s : NULL);
	expect_lookup(test, net, &next, tc->expected ? NULL : s);
	KUNIT_EXPECT_EQ(test, refcount_read(&s->refs), 3);
	KUNIT_EXPECT_MEMEQ(test, &flow->local, &wire_src, sizeof(wire_src));
	KUNIT_EXPECT_MEMEQ(test, &flow->peer, &wire_dst, sizeof(wire_dst));
	KUNIT_EXPECT_EQ(test, flow->sport, htons(40000));
	KUNIT_EXPECT_EQ(test, flow->dport, htons(9002));
}

/* Each address belongs to a real interface in the case's namespace. */
static netdev_tx_t ilnp_test_xmit(struct sk_buff *skb, struct net_device *dev)
{
	dev_kfree_skb(skb);
	return NETDEV_TX_OK;
}

static const struct net_device_ops ilnp_test_ops = {
	.ndo_start_xmit = ilnp_test_xmit,
};

KUNIT_DEFINE_ACTION_WRAPPER(test_unregister, unregister_netdev, struct net_device *);

static struct net_device *test_device(struct kunit *test, struct net *net,
				      struct in6_addr addr, u8 plen, unsigned long tick)
{
	struct prefix_info info = { .prefix_len = plen };
	struct inet6_ifaddr *ifa;
	struct net_device *dev;
	struct inet6_dev *idev;
	int err;

	dev = alloc_netdev(0, "ilnp%d", NET_NAME_ENUM, ether_setup);
	KUNIT_ASSERT_NOT_NULL(test, dev);
	dev_net_set(dev, net);
	dev->netdev_ops = &ilnp_test_ops;
	dev->needs_free_netdev = true;
	dev->flags |= IFF_NOARP;
	eth_hw_addr_random(dev);
	err = register_netdev(dev);
	if (err)
		free_netdev(dev);
	KUNIT_ASSERT_EQ(test, err, 0);
	KUNIT_ASSERT_EQ(test, kunit_add_action_or_reset(test, test_unregister, dev), 0);

	rtnl_net_lock(net);
	err = dev_open(dev, NULL);
	idev = __in6_dev_get(dev);
	if (!err && idev)
		err = addrconf_prefix_rcv_add_addr(net, dev, &info, idev, &addr,
						   ipv6_addr_type(&addr), IFA_F_NODAD,
						   false, false, 3600, 3600);
	rtnl_net_unlock(net);
	KUNIT_ASSERT_EQ(test, err, 0);
	ifa = ipv6_get_ifaddr(net, &addr, dev, 1);
	KUNIT_ASSERT_NOT_NULL(test, ifa);
	flush_delayed_work(&ifa->dad_work);
	spin_lock_bh(&ifa->lock);
	ifa->cstamp = tick;
	spin_unlock_bh(&ifa->lock);
	in6_ifa_put(ifa);
	return dev;
}

static struct in6_addr test_address(u8 link)
{
	struct in6_addr addr = wire_src;

	addr.s6_addr[7] = link;
	return addr;
}

static const struct collect_case {
	const char *id, *description;
	u8 devices, expected;
	u32 flags;
	u8 plen;
	bool link_local, other_nid, duplicate, recover;
} collect_cases[] = {
	{ "LOC-001/0", "No addresses", 0, 0 },
	{ "LOC-001/1", "Only A", 1, 1 },
	{ "LOC-002/3", "Three prefixes", 3, 3 },
	{ "LOC-002/4", "Full set", 4, 4 },
	{ "LOC-002/5", "Over capacity", 5, 0 },
	{ "LOC-002/recover", "Remove fifth interface", 5, 4, .recover = true },
	{ "LOC-003/tentative", "Tentative B", 2, 1, IFA_F_TENTATIVE },
	{ "LOC-003/DAD-failed", "Failed DAD on B", 2, 1, IFA_F_DADFAILED },
	{ "LOC-003/deprecated", "Deprecated B", 2, 1, IFA_F_DEPRECATED },
	{ "LOC-003/temporary", "Temporary B", 2, 1, IFA_F_TEMPORARY },
	{ "LOC-003/link-local", "Link-local B", 2, 1, .link_local = true },
	{ "LOC-003/prefix-63", "Short prefix", 2, 1, .plen = 63 },
	{ "LOC-003/prefix-65", "Long prefix", 2, 1, .plen = 65 },
	{ "LOC-003/different-NID", "Other node", 2, 1, .other_nid = true },
	{ "LOC-004", "Two copies of A and a newer B", 3, 2, .duplicate = true },
};

KUNIT_ARRAY_PARAM_DESC(collect, collect_cases, id);

static void ilnp_test_collect(struct kunit *test)
{
	const struct collect_case *tc = test->param_value;
	struct ilnp_path a = { .local = test_address(0), .peer = wire_dst };
	struct net *net = ilnp_test_net(test);
	struct net_device *dev[5] = {};
	struct inet6_ifaddr *ifa = NULL;
	struct ilnp_path next, active;
	struct ilnp_session *s;
	struct ilnp_update lu;
	unsigned int seen = 0;
	bool found;
	int i;

	kunit_info(test, "%s %s", tc->id, tc->description);
	for (i = 0; i < tc->devices; i++) {
		struct in6_addr addr = test_address(tc->duplicate && i ? i - 1 : i);

		if (i && tc->other_nid)
			addr.s6_addr[15]++;
		if (i && tc->link_local) {
			addr.s6_addr32[0] = cpu_to_be32(0xfe800000);
			addr.s6_addr32[1] = 0;
		}
		dev[i] = test_device(test, net, addr, i && tc->plen ? tc->plen : 64, i + 1);
	}
	if (dev[0])
		a.ifindex = dev[0]->ifindex;
	s = test_begin(test, net, &a);
	KUNIT_ASSERT_EQ(test, ilnp_confirm(s, &test_rx), 0);
	WRITE_ONCE(s->mobile, true);
	ilnp_read_path(s, &a);
	if (tc->recover) {
		KUNIT_ASSERT_FALSE(test, ilnp_collect(net, &a, &lu, &next));
		kunit_release_action(test, test_unregister, dev[4]);
	}
	if (tc->flags) {
		ifa = ipv6_get_ifaddr(net, &wire_src, dev[1], 1);
		KUNIT_ASSERT_NOT_NULL(test, ifa);
		spin_lock_bh(&ifa->lock);
		ifa->flags |= tc->flags;
		spin_unlock_bh(&ifa->lock);
	}
	found = ilnp_collect(net, &a, &lu, &next);
	if (ifa) {
		spin_lock_bh(&ifa->lock);
		ifa->flags &= ~tc->flags;
		spin_unlock_bh(&ifa->lock);
		in6_ifa_put(ifa);
	}
	ilnp_read_path(s, &active);
	KUNIT_EXPECT_EQ(test, active.generation, 1);
	KUNIT_EXPECT_TRUE(test, ipv6_addr_equal(&active.local, &a.local));
	KUNIT_EXPECT_EQ(test, s->pending.count, 0);
	KUNIT_ASSERT_EQ(test, found, !!tc->expected);
	if (!found)
		return;
	KUNIT_ASSERT_EQ(test, lu.count, tc->expected);
	KUNIT_EXPECT_EQ(test, lu.operation, 1);
	KUNIT_EXPECT_EQ(test, next.ifindex, dev[tc->expected - 1 + tc->duplicate]->ifindex);
	KUNIT_EXPECT_EQ(test, next.local.s6_addr[7], tc->expected - 1);
	KUNIT_EXPECT_EQ(test, lu.locators[0].prefix, ilnp_prefix(&next.local));
	for (i = 0; i < lu.count; i++) {
		struct in6_addr addr;
		int j;

		for (j = 0; j < tc->expected; j++) {
			addr = test_address(j);
			if (lu.locators[i].prefix == ilnp_prefix(&addr))
				seen |= BIT(j);
		}
		KUNIT_EXPECT_EQ(test, lu.locators[i].preference, 10 + i);
		KUNIT_EXPECT_EQ(test, lu.locators[i].lifetime, 60);
	}
	KUNIT_EXPECT_EQ(test, seen, BIT(tc->expected) - 1);
}

static const struct ilnp_update offer = {
	.count = 2, .operation = 1,
	.locators = { { cpu_to_be64(0x20010db800100001ULL), 10, 60 },
		      { cpu_to_be64(0x20010db800100000ULL), 11, 60 } },
};

static struct ilnp_session *test_fixed(struct kunit *test, struct net *net)
{
	struct ilnp_path a = { .local = wire_dst, .peer = test_address(0), .ifindex = 1 };
	struct ilnp_session *s = test_begin(test, net, &a);

	KUNIT_ASSERT_EQ(test, ilnp_confirm(s, &test_rx), 0);
	return s;
}

static bool test_offer(struct ilnp_session *s, struct ilnp_update *lu, unsigned long now)
{
	struct in6_addr source = test_address(0);
	bool accepted;

	spin_lock_bh(&s->lock);
	accepted = ilnp_accept_offer(s, lu, &source, now);
	spin_unlock_bh(&s->lock);
	return accepted;
}

static const struct offer_case {
	const char *id, *description;
	u16 lifetime, first, second;
	u8 selected;
	u16 prefix;
	bool duplicate;
} offer_cases[] = {
	{ "LOC-005/zero-lifetime", "Zero lifetime", 0, 10, 11, 0 },
	{ "LOC-005/duplicate-prefix", "Repeated B", 60, 10, 11, 0, .duplicate = true },
	{ "LOC-005/link-local", "Link-local B", 60, 10, 11, 0, 0xfe80 },
	{ "LOC-005/multicast", "Multicast B", 60, 10, 11, 0, 0xff02 },
	{ "LOC-006/0-65535", "Prefer B", 60, 0, 65535, 1 },
	{ "LOC-006/65535-0", "Prefer C", 60, 65535, 0, 2 },
	{ "LOC-006/10-10", "Prefer first on tie", 60, 10, 10, 1 },
};

KUNIT_ARRAY_PARAM_DESC(offer, offer_cases, id);

static void ilnp_test_offer(struct kunit *test)
{
	const struct offer_case *tc = test->param_value;
	struct ilnp_session *s = test_fixed(test, ilnp_test_net(test));
	struct in6_addr selected = test_address(tc->selected);
	struct in6_addr c = test_address(2);
	struct ilnp_update lu = offer;
	struct ilnp_path path;

	kunit_info(test, "%s %s", tc->id, tc->description);
	ilnp_read_path(s, &path);
	s->candidate = path;
	s->candidate_until = 5;
	lu.locators[0].lifetime = tc->lifetime;
	lu.locators[0].preference = tc->first;
	lu.locators[1].preference = tc->second;
	lu.locators[1].prefix = tc->duplicate ? lu.locators[0].prefix : ilnp_prefix(&c);
	if (tc->prefix)
		lu.locators[0].prefix = cpu_to_be64((u64)tc->prefix << 48);
	KUNIT_EXPECT_EQ(test, test_offer(s, &lu, 100), !!tc->selected);
	KUNIT_EXPECT_TRUE(test, ipv6_addr_equal(&s->candidate.peer, &selected));
	KUNIT_EXPECT_EQ(test, s->candidate_until, tc->selected ? 100 + 60 * HZ : 5);
	KUNIT_EXPECT_EQ(test, s->advertised.count, tc->selected ? 2 : 0);
	ilnp_read_path(s, &path);
	KUNIT_EXPECT_EQ(test, path.generation, 1);
	KUNIT_EXPECT_EQ(test, path.peer.s6_addr[7], 0);
}

enum ack_input {
	MATCH, REVERSE, SHORT_SET, PREFIX, PREFERENCE, LIFETIME, REPEAT, RECYCLE,
};

static const struct reply_case {
	const char *id, *description;
	enum ack_input input;
	u8 attempt;
	bool accept;
} reply_cases[] = {
	{ "LU-002/order", "Reversed list", REVERSE, 1, false },
	{ "LU-002/count", "Only B", SHORT_SET, 1, false },
	{ "LU-002/prefix", "Replace B with C", PREFIX, 1, false },
	{ "LU-002/preference", "Preference changed", PREFERENCE, 1, false },
	{ "LU-002/lifetime", "Lifetime changed", LIFETIME, 1, false },
	{ "LU-003", "Repeat offer and reply", REPEAT, 1, true },
	{ "LU-004", "Stale generation", RECYCLE, 1, false },
	{ "LU-006/1", "First attempt", MATCH, 1, true },
	{ "LU-006/2", "First retry", MATCH, 2, true },
	{ "LU-006/3", "Second retry", MATCH, 3, true },
	{ "LU-006/4", "Third retry", MATCH, 4, true },
	{ "LU-006/5", "Last attempt", MATCH, 5, true },
	{ "LU-006/6", "After timeout", MATCH, 6, false },
};

KUNIT_ARRAY_PARAM_DESC(reply, reply_cases, id);

static bool test_prepare(struct ilnp_session *s, struct ilnp_path *next, unsigned long now)
{
	bool send;

	spin_lock_bh(&s->lock);
	send = ilnp_prepare_update(s, &offer, next,
				   atomic64_read(&s->owner->address_generation), now);
	spin_unlock_bh(&s->lock);
	return send;
}

static void expect_ack(struct kunit *test, struct ilnp_session *s,
		       const struct ilnp_update *ack, bool accept, bool moved)
{
	struct ilnp_path path;
	bool matches, committed;

	spin_lock_bh(&s->lock);
	matches = ilnp_ack_matches(s, ack);
	committed = ilnp_commit_ack(s, ack);
	spin_unlock_bh(&s->lock);
	KUNIT_EXPECT_EQ(test, matches, accept);
	KUNIT_EXPECT_EQ(test, committed, accept);
	ilnp_read_path(s, &path);
	KUNIT_EXPECT_EQ(test, path.generation, moved ? 2 : 1);
	KUNIT_EXPECT_EQ(test, path.local.s6_addr[7], moved ? 1 : 0);
	KUNIT_EXPECT_TRUE(test, ipv6_addr_equal(&path.peer, &wire_dst));
	KUNIT_EXPECT_EQ(test, s->pending.count, moved ? 0 : 2);
	KUNIT_EXPECT_TRUE(test, ilnp_sets_equal(moved ? &s->advertised : &s->pending, &offer));
	if (!moved)
		KUNIT_EXPECT_EQ(test, s->advertised.count, 1);
	expect_lookup(test, s->owner->net, &path, s);
}

static void ilnp_test_reply(struct kunit *test)
{
	const struct reply_case *tc = test->param_value;
	struct ilnp_path a = { .local = test_address(0), .peer = wire_dst };
	struct net *net = ilnp_test_net(test);
	struct ilnp_update ack = offer;
	struct ilnp_session *s;
	struct ilnp_path next;
	int i;

	kunit_info(test, "%s %s", tc->id, tc->description);
	a.ifindex = test_device(test, net, a.local, 64, 1)->ifindex;
	next.ifindex = test_device(test, net, wire_src, 64, 2)->ifindex;
	next.local = wire_src;
	next.peer = wire_dst;
	next.generation = 1;
	s = test_begin(test, net, &a);
	KUNIT_ASSERT_EQ(test, ilnp_confirm(s, &test_rx), 0);
	cancel_delayed_work_sync(&s->owner->gc);
	s->mobile = true;
	s->advertised.count = 1;
	s->advertised.locators[0] = offer.locators[1];
	s->advertised.locators[0].preference = 10;
	KUNIT_ASSERT_TRUE(test, ilnp_address_ready(net, &next));
	for (i = 0; i < tc->attempt && i < 5; i++)
		KUNIT_ASSERT_TRUE(test, test_prepare(s, &next, i * HZ));
	if (tc->attempt == 6)
		s->attempts = 6;
	KUNIT_ASSERT_EQ(test, s->attempts, tc->attempt);
	switch (tc->input) {
	case REVERSE:
		swap(ack.locators[0], ack.locators[1]);
		break;
	case SHORT_SET:
		ack.count--;
		break;
	case PREFIX:
		ack.locators[0].prefix = cpu_to_be64(0x20010db800100002ULL);
		break;
	case PREFERENCE:
		ack.locators[0].preference++;
		break;
	case LIFETIME:
		ack.locators[0].lifetime--;
		break;
	case REPEAT: {
		struct ilnp_session *fixed = test_fixed(test, ilnp_test_net(test));

		KUNIT_ASSERT_TRUE(test, test_offer(fixed, &ack, 0));
		KUNIT_ASSERT_TRUE(test, test_offer(fixed, &ack, HZ));
		break;
	}
	case RECYCLE:
		atomic64_inc(&s->owner->address_generation);
		break;
	case MATCH:
		break;
	}
	ack.operation = 2;
	expect_ack(test, s, &ack, tc->accept, tc->accept);
	if (tc->attempt == 6)
		return;
	if (!tc->accept) {
		if (tc->input == RECYCLE)
			KUNIT_ASSERT_TRUE(test, test_prepare(s, &next, 1));
		ack = offer;
		ack.operation = 2;
		expect_ack(test, s, &ack, true, true);
	}
	expect_ack(test, s, &ack, false, true);
}

static const struct delivery_case {
	const char *id, *description;
	bool nonce, offered, expired, other_interface, from_b;
	enum ilnp_rx_action expected;
} delivery_cases[] = {
	{ "LU-007/before", "B before offer", true, false, false, false, true, ILNP_RX_DELIVER },
	{ "LU-007/live", "B before expiry", true, true, false, false, true, ILNP_RX_MOVE },
	{ "LU-007/expired", "B after expiry", true, true, true, false, true, ILNP_RX_DELIVER },
	{ "LU-008/exact", "A without nonce", false, false, false, false, false, ILNP_RX_DELIVER },
	{ "LU-008/other-interface", "Other link", false, false, false, true, false, ILNP_RX_DROP },
	{ "LU-008/changed-prefix", "No nonce B", false, false, false, false, true, ILNP_RX_DROP },
};

KUNIT_ARRAY_PARAM_DESC(delivery, delivery_cases, id);

static void ilnp_test_delivery(struct kunit *test)
{
	const struct delivery_case *tc = test->param_value;
	struct net *net = ilnp_test_net(test);
	struct ilnp_session *s = test_fixed(test, net);
	struct ipv6hdr hdr = { .saddr = test_address(tc->from_b), .daddr = wire_dst };
	struct ilnp_update lu = offer;
	struct ilnp_path path;
	enum ilnp_rx_action action;

	kunit_info(test, "%s %s", tc->id, tc->description);
	if (tc->offered)
		KUNIT_ASSERT_TRUE(test, test_offer(s, &lu, jiffies - (tc->expired ? 61 * HZ : 0)));
	action = test_rx_path(net, &hdr, tc->nonce ? &test_rx : NULL, 1 + tc->other_interface);
	KUNIT_EXPECT_EQ(test, action, tc->expected);
	ilnp_read_path(s, &path);
	KUNIT_EXPECT_EQ(test, path.generation, 1);
	KUNIT_EXPECT_EQ(test, path.peer.s6_addr[7], 0);
}

enum deadline_kind { CONFIRM, CANDIDATE, RETRY };

static const struct deadline_case {
	const char *id, *description;
	enum deadline_kind kind;
	u16 seconds;
	bool wrap;
	int offset;
} deadline_cases[] = {
	{ "TIME-001/before", "Confirm", CONFIRM, 30, false, -1 },
	{ "TIME-001/exact", "Confirm", CONFIRM, 30, false, 0 },
	{ "TIME-001/after", "Confirm", CONFIRM, 30, false, 1 },
	{ "TIME-002/1s-before", "Minimum lifetime", CANDIDATE, 1, false, -1 },
	{ "TIME-002/1s-exact", "Minimum lifetime", CANDIDATE, 1, false, 0 },
	{ "TIME-002/1s-after", "Minimum lifetime", CANDIDATE, 1, false, 1 },
	{ "TIME-002/60s-before", "Default lifetime", CANDIDATE, 60, false, -1 },
	{ "TIME-002/60s-exact", "Default lifetime", CANDIDATE, 60, false, 0 },
	{ "TIME-002/60s-after", "Default lifetime", CANDIDATE, 60, false, 1 },
	{ "TIME-002/65535s-before", "Maximum lifetime", CANDIDATE, 65535, false, -1 },
	{ "TIME-002/65535s-exact", "Maximum lifetime", CANDIDATE, 65535, false, 0 },
	{ "TIME-002/65535s-after", "Maximum lifetime", CANDIDATE, 65535, false, 1 },
	{ "TIME-003/before", "Retry", RETRY, 1, false, -1 },
	{ "TIME-003/exact", "Retry", RETRY, 1, false, 0 },
	{ "TIME-003/after", "Retry", RETRY, 1, false, 1 },
	{ "TIME-004/confirm-before", "Wrapped confirm", CONFIRM, 30, true, -1 },
	{ "TIME-004/confirm-exact", "Wrapped confirm", CONFIRM, 30, true, 0 },
	{ "TIME-004/confirm-after", "Wrapped confirm", CONFIRM, 30, true, 1 },
	{ "TIME-004/candidate-1s-before", "Wrapped minimum", CANDIDATE, 1, true, -1 },
	{ "TIME-004/candidate-1s-exact", "Wrapped minimum", CANDIDATE, 1, true, 0 },
	{ "TIME-004/candidate-1s-after", "Wrapped minimum", CANDIDATE, 1, true, 1 },
	{ "TIME-004/candidate-60s-before", "Wrapped default", CANDIDATE, 60, true, -1 },
	{ "TIME-004/candidate-60s-exact", "Wrapped default", CANDIDATE, 60, true, 0 },
	{ "TIME-004/candidate-60s-after", "Wrapped default", CANDIDATE, 60, true, 1 },
	{ "TIME-004/candidate-65535s-before", "Wrapped maximum", CANDIDATE, 65535, true, -1 },
	{ "TIME-004/candidate-65535s-exact", "Wrapped maximum", CANDIDATE, 65535, true, 0 },
	{ "TIME-004/candidate-65535s-after", "Wrapped maximum", CANDIDATE, 65535, true, 1 },
	{ "TIME-004/retry-before", "Wrapped retry", RETRY, 1, true, -1 },
	{ "TIME-004/retry-exact", "Wrapped retry", RETRY, 1, true, 0 },
	{ "TIME-004/retry-after", "Wrapped retry", RETRY, 1, true, 1 },
};

KUNIT_ARRAY_PARAM_DESC(deadline, deadline_cases, id);

static void ilnp_test_deadline(struct kunit *test)
{
	const struct deadline_case *tc = test->param_value;
	unsigned long duration = tc->seconds * HZ;
	unsigned long start = tc->wrap ? 0UL - duration / 2 : 100;
	unsigned long deadline = start + duration;
	unsigned long now = deadline + tc->offset;
	struct net *net = ilnp_test_net(test);
	struct ilnp_path path = { .local = test_address(0), .peer = wire_dst };
	struct ipv6hdr hdr = { .saddr = wire_src, .daddr = wire_dst };
	struct ilnp_update lu = offer;
	enum ilnp_rx_action action;
	struct ilnp_session *s;
	int ret;

	kunit_info(test, "%s %s tick=%d HZ=%d", tc->id, tc->description, tc->offset, HZ);
	KUNIT_ASSERT_EQ(test, deadline < start, tc->wrap);
	switch (tc->kind) {
	case CONFIRM:
		s = test_begin(test, net, &path);
		cancel_delayed_work_sync(&s->owner->gc);
		spin_lock_bh(&s->owner->lock);
		s->expires = start + ILNP_PENDING_LIFE;
		ret = ilnp_confirm_locked(s, &test_rx, now);
		spin_unlock_bh(&s->owner->lock);
		KUNIT_EXPECT_EQ(test, ret, tc->offset < 0 ? 0 : -ETIMEDOUT);
		KUNIT_EXPECT_EQ(test, s->owner->pending, tc->offset < 0 ? 0 : 1);
		KUNIT_EXPECT_EQ(test, s->rx.len, tc->offset < 0 ? test_rx.len : 0);
		expect_lookup(test, net, &path, tc->offset < 0 ? s : NULL);
		break;
	case CANDIDATE:
		s = test_fixed(test, net);
		lu.locators[0].lifetime = tc->seconds;
		KUNIT_ASSERT_TRUE(test, test_offer(s, &lu, start));
		KUNIT_EXPECT_EQ(test, s->candidate_until, deadline);
		spin_lock_bh(&s->lock);
		action = ilnp_rx_path(s, &hdr, 1, true, now);
		spin_unlock_bh(&s->lock);
		KUNIT_EXPECT_EQ(test, action, tc->offset < 0 ? ILNP_RX_MOVE : ILNP_RX_DELIVER);
		ilnp_read_path(s, &path);
		KUNIT_EXPECT_EQ(test, path.generation, 1);
		KUNIT_EXPECT_EQ(test, path.peer.s6_addr[7], 0);
		break;
	case RETRY:
		s = test_begin(test, net, &path);
		KUNIT_ASSERT_EQ(test, ilnp_confirm(s, &test_rx), 0);
		cancel_delayed_work_sync(&s->owner->gc);
		s->mobile = true;
		ilnp_read_path(s, &path);
		path.local = wire_src;
		KUNIT_ASSERT_TRUE(test, test_prepare(s, &path, start));
		KUNIT_EXPECT_EQ(test, s->retry_at, deadline);
		if (tc->offset > 0)
			KUNIT_ASSERT_TRUE(test, test_prepare(s, &path, deadline));
		KUNIT_EXPECT_EQ(test, test_prepare(s, &path, now), tc->offset == 0);
		KUNIT_EXPECT_EQ(test, s->attempts, tc->offset < 0 ? 1 : 2);
		KUNIT_EXPECT_EQ(test, s->retry_at, tc->offset < 0 ? deadline : deadline + HZ);
		break;
	}
}

static void expect_cache(struct kunit *test, struct ilnp_net *in,
			 unsigned int total, unsigned int pending)
{
	unsigned int count, unconfirmed, members = 0, waiting = 0;
	struct ilnp_session *s;

	spin_lock_bh(&in->lock);
	count = in->count;
	unconfirmed = in->pending;
	list_for_each_entry(s, &in->sessions, node) {
		members++;
		if (!s->rx.len)
			waiting++;
	}
	spin_unlock_bh(&in->lock);
	KUNIT_EXPECT_EQ(test, count, total);
	KUNIT_EXPECT_EQ(test, members, total);
	KUNIT_EXPECT_EQ(test, unconfirmed, pending);
	KUNIT_EXPECT_EQ(test, waiting, pending);
}

/* Registered before the caller refs so cleanup checks the cache last. */
static void test_drain(void *data)
{
	struct kunit *test = data;
	struct ilnp_net *in = test->priv;

	cancel_delayed_work_sync(&in->gc);
	spin_lock_bh(&in->lock);
	ilnp_reap(in);
	spin_unlock_bh(&in->lock);
	expect_cache(test, in, 0, 0);
}

static struct ilnp_net *test_cache(struct kunit *test)
{
	struct net *net = ilnp_test_net(test);

	test->priv = net_generic(net, ilnp_net_id);
	KUNIT_ASSERT_EQ(test, kunit_add_action_or_reset(test, test_drain, test), 0);
	return test->priv;
}

static void test_shared(struct kunit *test, struct ilnp_session *s, struct ilnp_path *path)
{
	struct sock *a = test_attach(test, s, 40000);
	struct sock *b = test_attach(test, s, 40001);
	struct ilnp_flow *second = inet6_sk(b)->ilnp_flow;

	KUNIT_EXPECT_EQ(test, refcount_read(&s->refs), 4);
	ilnp_detach(a);
	KUNIT_EXPECT_PTR_EQ(test, inet6_sk(a)->ilnp_session, NULL);
	KUNIT_EXPECT_PTR_EQ(test, inet6_sk(a)->ilnp_flow, NULL);
	KUNIT_EXPECT_EQ(test, refcount_read(&s->refs), 3);
	KUNIT_ASSERT_TRUE(test, list_is_singular(&s->flows));
	KUNIT_EXPECT_PTR_EQ(test, inet6_sk(b)->ilnp_session, s);
	KUNIT_EXPECT_PTR_EQ(test, s->flows.next, &second->node);
	KUNIT_EXPECT_EQ(test, second->sport, htons(40001));
	expect_lookup(test, s->owner->net, path, s);
	ilnp_detach(b);
	KUNIT_EXPECT_TRUE(test, list_empty(&s->flows));
	KUNIT_EXPECT_EQ(test, refcount_read(&s->refs), 2);
}

static const struct session_case {
	const char *id, *description;
	enum { MISS, FIRST, BEGIN_AGAIN, CONFIRM_AGAIN, FILL, RECOVER, SHARED } op;
	unsigned int initial, total, pending;
	int expected;
} session_cases[] = {
	{ "SESSION-001/empty", "Unknown pair", MISS, 0, 0, 0, 0 },
	{ "SESSION-001/first", "Lookup after confirm", FIRST, 0, 1, 0, 0 },
	{ "SESSION-002/begin", "Duplicate begin", BEGIN_AGAIN, 0, 1, 1, -EEXIST },
	{ "SESSION-002/confirm", "Duplicate confirm", CONFIRM_AGAIN, 0, 1, 0, -EALREADY },
	{ "SESSION-003/31", "Below pending limit", FILL, 30, 31, 31, 0 },
	{ "SESSION-003/32", "At pending limit", FILL, 31, 32, 32, 0 },
	{ "SESSION-003/33", "Above pending limit", FILL, 32, 32, 32, -ENOSPC },
	{ "SESSION-003/recovery", "Expire and replace", RECOVER, 32, 32, 32, 0 },
	{ "SESSION-004/255", "Below total limit", FILL, 254, 255, 0, 0 },
	{ "SESSION-004/256", "At total limit", FILL, 255, 256, 0, 0 },
	{ "SESSION-004/257", "Above total limit", FILL, 256, 256, 0, -ENOSPC },
	{ "SESSION-004/recovery", "Release and replace", RECOVER, 256, 256, 0, 0 },
	{ "SESSION-005", "Detach shared flows", SHARED, 0, 1, 0, 0 },
};

KUNIT_ARRAY_PARAM_DESC(session, session_cases, id);

static void expect_begin_error(struct kunit *test, struct net *net,
			       struct ilnp_path *path, int expected)
{
	struct ilnp_session *s = ilnp_begin(net, path, &test_tx);

	KUNIT_EXPECT_EQ(test, PTR_ERR_OR_ZERO(s), expected);
	if (!IS_ERR_OR_NULL(s))
		ilnp_put(s);
}

static void test_capacity(struct kunit *test, const struct session_case *tc,
			  struct ilnp_net *in, struct ilnp_path *path)
{
	struct ilnp_session *s = NULL;
	unsigned int i;

	for (i = 0; i < tc->initial; i++) {
		path->peer.s6_addr32[3] = cpu_to_be32(i + 1);
		s = test_begin(test, in->net, path);
		if (!tc->pending)
			KUNIT_ASSERT_EQ(test, ilnp_confirm(s, &test_rx), 0);
	}
	cancel_delayed_work_sync(&in->gc);
	expect_cache(test, in, i, tc->pending ? i : 0);
	if (tc->op == RECOVER) {
		if (!tc->pending)
			kunit_release_action(test, ilnp_test_put, s);
		spin_lock_bh(&in->lock);
		if (tc->pending)
			s->expires = jiffies;
		ilnp_reap(in);
		spin_unlock_bh(&in->lock);
		if (tc->pending) {
			KUNIT_EXPECT_EQ(test, refcount_read(&s->refs), 1);
			KUNIT_EXPECT_EQ(test, ilnp_confirm(s, &test_rx), -ETIMEDOUT);
		}
		expect_lookup(test, in->net, path, NULL);
		expect_cache(test, in, i - 1, tc->pending ? i - 1 : 0);
	}
	path->peer.s6_addr32[3] = cpu_to_be32(i + 1);
	if (tc->expected) {
		expect_begin_error(test, in->net, path, tc->expected);
		expect_lookup(test, in->net, path, NULL);
		return;
	}
	s = test_begin(test, in->net, path);
	if (!tc->pending)
		KUNIT_ASSERT_EQ(test, ilnp_confirm(s, &test_rx), 0);
	expect_lookup(test, in->net, path, tc->pending ? NULL : s);
	KUNIT_EXPECT_EQ(test, refcount_read(&s->refs), 2);
}

static void ilnp_test_session(struct kunit *test)
{
	const struct session_case *tc = test->param_value;
	struct ilnp_path path = { .local = wire_src, .peer = wire_dst, .ifindex = 1 };
	struct ilnp_net *in = test_cache(test);
	struct ilnp_session *s;

	kunit_info(test, "%s %s", tc->id, tc->description);
	expect_cache(test, in, 0, 0);
	expect_lookup(test, in->net, &path, NULL);
	if (tc->op == FILL || tc->op == RECOVER) {
		test_capacity(test, tc, in, &path);
	} else if (tc->op != MISS) {
		s = test_begin(test, in->net, &path);
		expect_cache(test, in, 1, 1);
		expect_lookup(test, in->net, &path, NULL);
		if (tc->op == BEGIN_AGAIN) {
			expect_begin_error(test, in->net, &path, tc->expected);
		} else {
			KUNIT_ASSERT_EQ(test, ilnp_confirm(s, &test_rx), 0);
			expect_cache(test, in, 1, 0);
			if (tc->op == CONFIRM_AGAIN)
				KUNIT_EXPECT_EQ(test, ilnp_confirm(s, &test_tx), tc->expected);
			KUNIT_EXPECT_MEMEQ(test, &s->rx, &test_rx, sizeof(test_rx));
			expect_lookup(test, in->net, &path, s);
			if (tc->op == SHARED)
				test_shared(test, s, &path);
		}
		KUNIT_EXPECT_EQ(test, refcount_read(&s->refs), 2);
	}
	expect_cache(test, in, tc->total, tc->pending);
}

struct path_reader {
	struct ilnp_session *session;
	struct completion observed;
	wait_queue_head_t wait;
	unsigned int target;
	bool invalid;
};

static struct ilnp_path test_generation(unsigned int gen)
{
	u8 link = (gen - 1) % 2;

	return (struct ilnp_path) {
		.local = test_address(link), .peer = wire_dst,
		.ifindex = link + 1, .generation = gen,
	};
}

static bool path_matches(const struct ilnp_path *path, unsigned int gen)
{
	struct ilnp_path want = test_generation(gen);

	return path->generation == gen && path->ifindex == want.ifindex &&
	       ipv6_addr_equal(&path->local, &want.local) &&
	       ipv6_addr_equal(&path->peer, &want.peer);
}

static int test_read_paths(void *data)
{
	struct path_reader *r = data;
	unsigned int last = 0;
	struct ilnp_path p;

	while (!kthread_should_stop()) {
		wait_event(r->wait, kthread_should_stop() || READ_ONCE(r->target) > last);
		if (kthread_should_stop())
			break;
		ilnp_read_path(r->session, &p);
		if (path_matches(&p, last + 1)) {
			last++;
			complete(&r->observed);
		} else if (!last || !path_matches(&p, last)) {
			r->invalid = true;
			complete(&r->observed);
			break;
		}
		cond_resched();
	}
	/* Keep the task alive until the cleanup action joins it. */
	wait_event(r->wait, kthread_should_stop());
	return 0;
}

KUNIT_DEFINE_ACTION_WRAPPER(stop_reader, kthread_stop, struct task_struct *);

static const struct snapshot_case {
	const char *id, *description;
	unsigned int changes;
	int stale_result;
} snapshot_cases[] = {
	{ "SESSION-006", "Two concurrent path readers", 100, 0 },
	{ "ROUTE-001", "Reject stale publication", 1, -EAGAIN },
};

KUNIT_ARRAY_PARAM_DESC(snapshot, snapshot_cases, id);

static void ilnp_test_snapshot(struct kunit *test)
{
	const struct snapshot_case *tc = test->param_value;
	struct ilnp_path path = test_generation(1), active;
	struct ilnp_net *in = test_cache(test);
	struct ilnp_session *s = test_begin(test, in->net, &path);
	struct path_reader *readers;
	struct task_struct *task;
	unsigned int gen, i;
	int err;

	kunit_info(test, "%s %s", tc->id, tc->description);
	KUNIT_ASSERT_EQ(test, ilnp_confirm(s, &test_rx), 0);
	if (tc->stale_result) {
		path = test_generation(2);
		path.generation = 1;
		KUNIT_ASSERT_EQ(test, ilnp_replace_path(s, &path), 0);
		ilnp_read_path(s, &active);
		KUNIT_EXPECT_TRUE(test, path_matches(&active, 2));
		path = test_generation(1);
		KUNIT_EXPECT_EQ(test, ilnp_replace_path(s, &path), tc->stale_result);
		ilnp_read_path(s, &active);
		KUNIT_EXPECT_TRUE(test, path_matches(&active, 2));
		return;
	}

	readers = kunit_kcalloc(test, 2, sizeof(*readers), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, readers);
	for (i = 0; i < 2; i++) {
		readers[i].session = s;
		init_completion(&readers[i].observed);
		init_waitqueue_head(&readers[i].wait);
		task = kthread_run(test_read_paths, &readers[i], "ilnp-reader-%u", i);
		KUNIT_ASSERT_NOT_ERR_OR_NULL(test, task);
		err = kunit_add_action_or_reset(test, stop_reader, task);
		KUNIT_ASSERT_EQ(test, err, 0);
	}

	/* Wake before publication, then require both readers to catch up. */
	for (gen = 1; gen <= tc->changes + 1; gen++) {
		for (i = 0; i < 2; i++) {
			WRITE_ONCE(readers[i].target, gen);
			wake_up(&readers[i].wait);
		}
		if (gen > 1) {
			path = test_generation(gen);
			path.generation--;
			KUNIT_ASSERT_EQ(test, ilnp_replace_path(s, &path), 0);
		}
		for (i = 0; i < 2; i++) {
			struct path_reader *r = &readers[i];

			KUNIT_ASSERT_NE(test, wait_for_completion_timeout(&r->observed, HZ), 0);
			KUNIT_ASSERT_FALSE(test, r->invalid);
		}
	}
	expect_cache(test, in, 1, 0);
}

static struct kunit_case ilnp_cases[] = {
	KUNIT_CASE(ilnp_test_reordering),
	KUNIT_CASE(ilnp_test_ack),
	KUNIT_CASE(ilnp_test_wire),
	KUNIT_CASE(ilnp_test_isolation),
	KUNIT_CASE(ilnp_test_limit),
	KUNIT_CASE_PARAM(ilnp_test_nonce, nonce_gen_params),
	KUNIT_CASE_PARAM(ilnp_test_update, update_gen_params),
	KUNIT_CASE_PARAM(ilnp_test_locator_sum, locator_sum_gen_params),
	KUNIT_CASE_PARAM(ilnp_test_path_change, path_change_gen_params),
	KUNIT_CASE_PARAM(ilnp_test_collect, collect_gen_params),
	KUNIT_CASE_PARAM(ilnp_test_offer, offer_gen_params),
	KUNIT_CASE_PARAM(ilnp_test_reply, reply_gen_params),
	KUNIT_CASE_PARAM(ilnp_test_delivery, delivery_gen_params),
	KUNIT_CASE_PARAM(ilnp_test_deadline, deadline_gen_params),
	KUNIT_CASE_PARAM(ilnp_test_session, session_gen_params),
	KUNIT_CASE_PARAM(ilnp_test_snapshot, snapshot_gen_params),
	{}
};

static struct kunit_suite ilnp_suite = {
	.name = "ilnp-cache",
	.test_cases = ilnp_cases,
};
kunit_test_suite(ilnp_suite);
