// SPDX-License-Identifier: GPL-2.0-only
/* RFC 6743 and 6744. All input buffers are complete TLVs or ICMP bodies. */
#include <linux/unaligned.h>
#include <net/ilnp.h>
#include <net/ip6_checksum.h>
#include <net/tcp.h>

/* tcp_v6_fill_cb relocates the entire IPv6 control block, including
 * the offset. Do not keep a pointer into a potentially moved skb head.
 */
static_assert(sizeof(struct tcp_skb_cb) <= sizeof_field(struct sk_buff, cb));

int ilnp_parse_nonce(const u8 *tlv, size_t len, struct ilnp_nonce *nonce)
{
	if ((len != 6 && len != 14) || tlv[0] != ILNP_NONCE_OPT ||
	    tlv[1] != len - 2)
		return -EINVAL;
	if (nonce) {
		*nonce = (struct ilnp_nonce){ .len = tlv[1] };
		memcpy(nonce->value, tlv + 2, nonce->len);
	}
	return 0;
}

int ilnp_write_nonce(u8 *dst, size_t len, u8 proto, const struct ilnp_nonce *nonce)
{
	if (nonce->len != 4 && nonce->len != 12)
		return -EINVAL;
	if (len < nonce->len + 4)
		return -EMSGSIZE;
	dst[0] = proto;
	dst[1] = nonce->len == 12;
	dst[2] = ILNP_NONCE_OPT;
	dst[3] = nonce->len;
	memcpy(dst + 4, nonce->value, nonce->len);
	return nonce->len + 4;
}

__sum16 ilnp_tcp_sum(const struct in6_addr *src, const struct in6_addr *dest,
		     unsigned int len, __wsum sum)
{
	struct in6_addr s = *src, d = *dest;

	memset(s.s6_addr, 0, 8);
	memset(d.s6_addr, 0, 8);
	return csum_ipv6_magic(&s, &d, len, IPPROTO_TCP, sum);
}

static __sum16 lu_sum(const struct in6_addr *src, const struct in6_addr *dest,
		       const u8 *data, size_t len)
{
	return csum_ipv6_magic(src, dest, len, IPPROTO_ICMPV6,
			       csum_partial(data, len, 0));
}

static bool valid_lu(u8 count, u8 operation)
{
	return count && count <= ILNP_MAX_LOCATORS &&
	       (operation == 1 || operation == 2);
}

int ilnp_write_update(u8 *dst, size_t len, const struct ilnp_update *update,
		      const struct in6_addr *src, const struct in6_addr *dest)
{
	size_t size = 8 + 12 * update->count;
	int i;

	if (!valid_lu(update->count, update->operation))
		return -EINVAL;
	if (len < size)
		return -EMSGSIZE;
	memset(dst, 0, 8);
	dst[0] = ILNP_LU_TYPE;
	dst[4] = update->count;
	dst[5] = update->operation;
	for (i = 0; i < update->count; i++) {
		const struct ilnp_locator *loc = &update->locators[i];
		u8 *p = dst + 8 + 12 * i;

		memcpy(p, &loc->prefix, 8);
		put_unaligned_be16(loc->preference, p + 8);
		put_unaligned_be16(loc->lifetime, p + 10);
	}
	put_unaligned(lu_sum(src, dest, dst, size), (__sum16 *)(dst + 2));
	return size;
}

int ilnp_parse_update(const u8 *data, size_t len, struct ilnp_update *update,
		      const struct in6_addr *src, const struct in6_addr *dest)
{
	int i;

	if (len < 8 || data[0] != ILNP_LU_TYPE || data[1] ||
	    !valid_lu(data[4], data[5]) || len != 8 + 12 * data[4])
		return -EINVAL;
	if (lu_sum(src, dest, data, len))
		return -EBADMSG;
	*update = (struct ilnp_update){ .count = data[4], .operation = data[5] };
	for (i = 0; i < update->count; i++) {
		struct ilnp_locator *loc = &update->locators[i];
		const u8 *p = data + 8 + 12 * i;

		memcpy(&loc->prefix, p, 8);
		loc->preference = get_unaligned_be16(p + 8);
		loc->lifetime = get_unaligned_be16(p + 10);
	}
	return 0;
}
