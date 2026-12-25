// SPDX-License-Identifier: GPL-2.0-only
#include <kunit/test.h>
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

static struct kunit_case ilnp_cases[] = {
	KUNIT_CASE(ilnp_test_isolation),
	KUNIT_CASE(ilnp_test_limit),
	{}
};

static struct kunit_suite ilnp_suite = {
	.name = "ilnp-cache",
	.test_cases = ilnp_cases,
};
kunit_test_suite(ilnp_suite);
