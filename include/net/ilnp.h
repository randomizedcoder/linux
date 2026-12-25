/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _NET_ILNP_H
#define _NET_ILNP_H

#include <linux/in6.h>
#include <linux/types.h>

struct net;
struct ilnp_session;

struct ilnp_nonce {
	u8 len;
	u8 value[12];
};

struct ilnp_path {
	struct in6_addr local;
	struct in6_addr peer;
	int ifindex;
	u64 generation;
};

struct ilnp_session *ilnp_begin(struct net *net, const struct ilnp_path *path,
				const struct ilnp_nonce *tx);
int ilnp_confirm(struct ilnp_session *session, const struct ilnp_nonce *rx);
struct ilnp_session *ilnp_lookup(struct net *net, const struct in6_addr *local,
				 const struct in6_addr *peer,
				 const struct ilnp_nonce *rx);
void ilnp_put(struct ilnp_session *session);
void ilnp_read_path(struct ilnp_session *session, struct ilnp_path *path);
int ilnp_replace_path(struct ilnp_session *session, const struct ilnp_path *path);

#endif
