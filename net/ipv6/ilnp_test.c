// SPDX-License-Identifier: GPL-2.0-only
#include <kunit/test.h>
#include <net/checksum.h>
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

static void ilnp_test_path_change(struct kunit *test)
{
	const struct path_case *tc = test->param_value;
	struct net *net = ilnp_test_net(test);
	struct ilnp_path initial = { .local = wire_src, .peer = wire_dst, .ifindex = 1 };
	struct ilnp_session *s = test_begin(test, net, &initial);
	struct ilnp_path next, active;
	struct ilnp_flow *flow;
	struct socket *sock;
	struct sock *sk;
	int err;

	kunit_info(test, "%s %s", tc->id, tc->description);
	KUNIT_ASSERT_EQ(test, ilnp_confirm(s, &test_rx), 0);
	KUNIT_ASSERT_EQ(test, sock_create_kern(net, AF_INET6, SOCK_STREAM, IPPROTO_TCP, &sock), 0);
	KUNIT_ASSERT_EQ(test, kunit_add_action_or_reset(test, test_sock_release, sock), 0);
	sk = sock->sk;
	sk->sk_v6_rcv_saddr = initial.local;
	sk->sk_v6_daddr = initial.peer;
	inet_sk(sk)->inet_sport = htons(40000);
	inet_sk(sk)->inet_dport = htons(9002);
	refcount_inc(&s->refs);
	err = ilnp_attach(sk, s);
	if (err)
		ilnp_put(s);
	KUNIT_ASSERT_EQ(test, err, 0);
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
	{}
};

static struct kunit_suite ilnp_suite = {
	.name = "ilnp-cache",
	.test_cases = ilnp_cases,
};
kunit_test_suite(ilnp_suite);
