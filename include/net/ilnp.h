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

#define ILNP_NONCE_OPT 0x8b
#define ILNP_LU_TYPE 156
#define ILNP_MAX_LOCATORS 4

struct ilnp_locator {
	__be64 prefix;
	u16 preference;
	u16 lifetime;
};

struct ilnp_update {
	u8 count;
	u8 operation;
	struct ilnp_locator locators[ILNP_MAX_LOCATORS];
};

int ilnp_write_nonce(u8 *dst, size_t len, u8 proto, const struct ilnp_nonce *nonce);
int ilnp_parse_nonce(const u8 *tlv, size_t len, struct ilnp_nonce *nonce);
int ilnp_write_update(u8 *dst, size_t len, const struct ilnp_update *update,
		      const struct in6_addr *src, const struct in6_addr *dest);
int ilnp_parse_update(const u8 *data, size_t len, struct ilnp_update *update,
		      const struct in6_addr *src, const struct in6_addr *dest);
__sum16 ilnp_tcp_sum(const struct in6_addr *src, const struct in6_addr *dest,
		     unsigned int len, __wsum sum);
struct sock;
struct sk_buff;
struct flowi6;

void ilnp_receive_lu(struct net *net, struct sk_buff *skb);
int ilnp_send_lu(struct net *net, const struct ilnp_path *path,
		 const struct ilnp_nonce *tx, const struct ilnp_update *lu);

void ilnp_reuse_nonce(struct net *net, const struct in6_addr *local,
		      const struct in6_addr *peer, struct ilnp_nonce *tx);
bool ilnp_match_tx(struct ilnp_session *s, const struct ilnp_nonce *tx);
int ilnp_attach(struct sock *sk, struct ilnp_session *s);
void ilnp_detach(struct sock *sk);
struct sock *ilnp_flow_lookup(struct net *net, struct sk_buff *skb, int dif, int sdif);
int ilnp_tcp_establish(struct sock *sk, const struct sk_buff *skb);
int ilnp_tcp_xmit(const struct sock *sk, struct sk_buff *skb,
		  struct flowi6 *fl6, u32 mark, int tclass, u32 priority,
		  const struct ilnp_nonce *nonce);
#endif
