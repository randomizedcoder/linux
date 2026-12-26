// SPDX-License-Identifier: GPL-2.0-only
/* Run once per guest: ilnp_tcp server|client <server IPv6 address> SIZE [9002|9003].
 * SIZE is 4 or 12, or LOCAL/PEER such as 4/12 when the peer sends the other
 * length. Client stdin carries one marker per line. Query both sockets on
 * every echo. "close MARKER" marks the last echo and checks both EOFs.
 * IPV6_ILNP_STRICT takes an int nonce length, IPV6_ILNP_INFO
 * returns a native-endian status pair, the two current network-order
 * addresses and the peer's nonce length.
 */
/* ilnp_tcp abi lists cases. Run one per process with
 * ilnp_tcp abi ID LEFT_NETNS_PATH RIGHT_NETNS_PATH on a fresh veth pair.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <endian.h>
#include <fcntl.h>
#include <sched.h>
#include <errno.h>
#include <error.h>
#include <linux/in6.h>
#include <stdint.h>
#include <poll.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void check(int rc, const char *label)
{
	if (rc < 0)
		error(1, errno, "%s", label);
}

static int peer_size;

/* The first eight bytes number every record, including unmarked ticks. */
struct record {
	uint64_t seq;
	char payload[56];
};

_Static_assert(sizeof(struct record) == 64, "unexpected record layout");

static uint64_t records;
static uint64_t digest = UINT64_C(14695981039346656037);

static void account(const struct record *frame)
{
	const unsigned char *bytes = (const unsigned char *)frame;
	size_t i;

	if (be64toh(frame->seq) != records + 1)
		error(1, 0, "unexpected record sequence");
	records++;
	/* FNV-1a over all received bytes, including sequence and padding. */
	for (i = 0; i < sizeof(*frame); i++) {
		digest ^= bytes[i];
		digest *= UINT64_C(1099511628211);
	}
}

static void query(int fd, int size)
{
	static uint64_t initial;
	static struct sockaddr_in6 local, peer;
	struct sockaddr_in6 here = {}, there = {};
	socklen_t slen = sizeof(here);
	static int64_t last;
	struct timespec now;
	int64_t stamp;
	struct ipv6_ilnp_info info;
	socklen_t len = sizeof(info);
	char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
	uint64_t cookie;

	check(getsockopt(fd, IPPROTO_IPV6, IPV6_ILNP_INFO, &info, &len), "info");
	if (len != sizeof(info) || info.negotiated != 1 || info.nonce_size != size ||
	    info.peer_nonce_size != peer_size)
		error(1, 0, "strict negotiation failed");
	len = sizeof(cookie);
	check(getsockopt(fd, SOL_SOCKET, SO_COOKIE, &cookie, &len), "cookie");
	if (!cookie || (initial && initial != cookie))
		error(1, 0, "socket identity changed");
	check(getsockname(fd, (void *)&here, &slen), "getsockname");
	slen = sizeof(there);
	check(getpeername(fd, (void *)&there, &slen), "getpeername");
	if (initial && (memcmp(&local, &here, sizeof(local)) ||
			memcmp(&peer, &there, sizeof(peer))))
		error(1, 0, "application tuple changed");
	local = here;
	peer = there;
	initial = cookie;
	check(clock_gettime(CLOCK_MONOTONIC, &now), "clock_gettime");
	stamp = now.tv_sec * 1000000LL + now.tv_nsec / 1000;
	if (last && stamp - last > 5000000)
		error(1, 0, "echo gap exceeded five seconds");
	if (!inet_ntop(AF_INET6, &info.local, src, sizeof(src)) ||
	    !inet_ntop(AF_INET6, &info.peer, dst, sizeof(dst)))
		error(1, errno, "inet_ntop");
	fprintf(stderr, "cookie=%llu nonce_size=%d local=%s peer=%s peer_nonce_size=%d gap_us=%lld ports=%u,%u\n",
		(unsigned long long)cookie, size, src, dst, peer_size,
		(long long)(last ? stamp - last : 0),
		ntohs(local.sin6_port), ntohs(peer.sin6_port));
	if (records)
		fprintf(stderr, "stream cookie=%llu records=%llu fnv64=%016llx\n",
			(unsigned long long)cookie, (unsigned long long)records,
			(unsigned long long)digest);
	last = stamp;
}

static void expect_error(int fd, int size, int expected)
{
	if (!setsockopt(fd, IPPROTO_IPV6, IPV6_ILNP_STRICT, &size, sizeof(size)) ||
	    errno != expected)
		error(1, errno, "expected strict mode errno %d", expected);
}

static int nonce_size(const char *arg)
{
	return strcmp(arg, "4") ? strcmp(arg, "12") ? 0 : 12 : 4;
}

static void transfer(int fd, struct record *frame, int send_data)
{
	size_t len = sizeof(*frame);
	char *buf = (char *)frame;

	while (len) {
		ssize_t n = send_data ? send(fd, buf, len, MSG_NOSIGNAL) :
					recv(fd, buf, len, 0);

		if (n <= 0)
			error(1, n ? errno : 0, "stream ended");
		buf += n;
		len -= n;
	}
}

/* Match the Go probe's final record flag. The client sends FIN first. */
#define CLOSE_RECORD 2

static void finish(int fd, int client)
{
	char byte;
	int n;

	if (client)
		check(shutdown(fd, SHUT_WR), "client shutdown");
	n = recv(fd, &byte, 1, 0);
	check(n, "read EOF");
	if (n)
		error(1, 0, "data after final record");
	if (!client)
		check(shutdown(fd, SHUT_WR), "server shutdown");
	check(close(fd), "close");
}

enum abi_operation {
	NEGOTIATE, RETRY_SIZE, UDP, DUAL_STACK, DEVICE, REUSE_PORT,
	REPEAT, REPEAT_CONNECTED, REPEAT_LISTEN, INFO_LENGTH,
	FRESH, OPTED_IN, LISTENING, STRICT_LENGTH,
};

struct abi_case {
	const char *id, *description;
	enum abi_operation op;
	int input, expected_errno;
};

static const struct abi_case abi_cases[] = {
	{ "ABI-001/4", "Negotiate short nonces", NEGOTIATE, 4, 0 },
	{ "ABI-002/12", "Negotiate long nonces", NEGOTIATE, 12, 0 },
	{ "ABI-003/0", "Retry after zero", RETRY_SIZE, 0, EINVAL },
	{ "ABI-003/3", "Retry below four", RETRY_SIZE, 3, EINVAL },
	{ "ABI-003/5", "Retry above four", RETRY_SIZE, 5, EINVAL },
	{ "ABI-003/8", "Retry between sizes", RETRY_SIZE, 8, EINVAL },
	{ "ABI-003/11", "Retry below twelve", RETRY_SIZE, 11, EINVAL },
	{ "ABI-003/13", "Retry above twelve", RETRY_SIZE, 13, EINVAL },
	{ "ABI-004/UDP", "Reject datagram", UDP, 4, EOPNOTSUPP },
	{ "ABI-004/dual-stack", "Require IPv6 only", DUAL_STACK, 4, EOPNOTSUPP },
	{ "ABI-004/device-bound", "Reject bound device", DEVICE, 4, EOPNOTSUPP },
	{ "ABI-004/reuseport", "Reject port sharing", REUSE_PORT, 4, EOPNOTSUPP },
	{ "ABI-005/unconnected", "Repeat before connect", REPEAT, 4, EALREADY },
	{ "ABI-005/connected", "Repeat after connect", REPEAT_CONNECTED, 4, EALREADY },
	{ "ABI-005/listening", "Repeat after listen", REPEAT_LISTEN, 4, EALREADY },
	{ "ABI-008/0", "Zero capacity", INFO_LENGTH, 0, EINVAL },
	{ "ABI-008/39", "Below old ABI size", INFO_LENGTH, 39, EINVAL },
	{ "ABI-008/40", "Old ABI size", INFO_LENGTH, 40, EINVAL },
	{ "ABI-008/41", "Above old ABI size", INFO_LENGTH, 41, EINVAL },
	{ "ABI-008/43", "One byte short", INFO_LENGTH, 43, EINVAL },
	{ "ABI-008/44", "Exact capacity", INFO_LENGTH, 44, 0 },
	{ "ABI-008/45", "One spare byte", INFO_LENGTH, 45, 0 },
	{ "ABI-009/fresh", "Query plain TCP", FRESH, 0, 0 },
	{ "ABI-009/opted-in", "Query before connect", OPTED_IN, 4, 0 },
	{ "ABI-009/listening", "Query listener", LISTENING, 4, 0 },
	{ "ABI-011/3", "Short opt-in", STRICT_LENGTH, 3, EINVAL },
	{ "ABI-011/4", "Exact opt-in", STRICT_LENGTH, 4, 0 },
	{ "ABI-011/5", "Long opt-in", STRICT_LENGTH, 5, EINVAL },
};

_Static_assert(sizeof(int) == 4, "strict ABI");
_Static_assert(sizeof(struct ipv6_ilnp_info) == 44, "info ABI");

static int abi_socket(const char *path, int type, int only)
{
	int ns = open(path, O_RDONLY);
	int fd;

	check(ns, "open namespace");
	check(setns(ns, CLONE_NEWNET), "setns");
	close(ns);
	fd = socket(AF_INET6, type, 0);
	check(fd, "socket");
	check(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof(only)), "v6only");
	return fd;
}

static void abi_strict(int fd, int size, socklen_t len, int expected)
{
	unsigned char buf[5] = { [4] = 0xa5 };
	int rc, got;

	memcpy(buf, &size, sizeof(size));
	rc = setsockopt(fd, IPPROTO_IPV6, IPV6_ILNP_STRICT, buf, len);
	got = rc < 0 ? errno : 0;
	printf("strict %d %u %d\n", size, len, got);
	if (got != expected)
		error(1, got, "strict size %d length %u got errno %d expected %d",
		      size, len, got, expected);
}

static void abi_info(int fd, socklen_t capacity, int expected,
		     const struct ipv6_ilnp_info *want)
{
	char local[INET6_ADDRSTRLEN], peer[INET6_ADDRSTRLEN];
	struct ipv6_ilnp_info info;
	unsigned char buf[45];
	socklen_t len = capacity;
	int rc, got;

	memset(buf, 0xa5, sizeof(buf));
	rc = getsockopt(fd, IPPROTO_IPV6, IPV6_ILNP_INFO, buf, &len);
	got = rc < 0 ? errno : 0;
	printf("info %u %d", capacity, got);
	if (got != expected || buf[44] != 0xa5)
		error(1, got, "info capacity %u got errno %d expected %d spare %#x",
		      capacity, got, expected, buf[44]);
	if (got) {
		putchar('\n');
		return;
	}
	memcpy(&info, buf, sizeof(info));
	if (!inet_ntop(AF_INET6, &info.local, local, sizeof(local)) ||
	    !inet_ntop(AF_INET6, &info.peer, peer, sizeof(peer)))
		error(1, errno, "inet_ntop");
	printf(" %u %u %u %u %s %s %u\n", len, info.negotiated, info.nonce_size,
	       info.peer_nonce_size, local, peer, buf[44]);
	if (len != sizeof(info) || memcmp(&info, want, sizeof(info)))
		error(1, 0, "unexpected info, expected %zu bytes negotiated %u sizes %u/%u",
		      sizeof(info), want->negotiated, want->nonce_size, want->peer_nonce_size);
}

static void abi_listen(int fd, const struct sockaddr_in6 *addr)
{
	check(bind(fd, (const void *)addr, sizeof(*addr)), "bind listener");
	check(listen(fd, 1), "listen");
}

static void abi_connected(const struct abi_case *tc, int client, const char *right,
			  const struct sockaddr_in6 *addr)
{
	struct sockaddr_in6 src = { .sin6_family = AF_INET6 };
	int size = tc->op == NEGOTIATE ? tc->input : 4;
	int other = tc->op == INFO_LENGTH ? 12 : size;
	struct ipv6_ilnp_info want = {
		.negotiated = 1, .nonce_size = size, .peer_nonce_size = other,
		.peer = addr->sin6_addr,
	};
	int listener, child;

	if (inet_pton(AF_INET6, "2001:db8:1::1", &src.sin6_addr) != 1)
		error(1, 0, "client address");
	want.local = src.sin6_addr;
	abi_strict(client, size, 4, 0);
	check(bind(client, (void *)&src, sizeof(src)), "bind client");
	listener = abi_socket(right, SOCK_STREAM, 1);
	abi_strict(listener, other, 4, 0);
	abi_listen(listener, addr);
	if (tc->op == REPEAT_LISTEN)
		abi_strict(listener, tc->input, 4, tc->expected_errno);
	check(connect(client, (const void *)addr, sizeof(*addr)), "connect");
	child = accept(listener, NULL, NULL);
	check(child, "accept");
	if (tc->op == REPEAT_CONNECTED)
		abi_strict(client, tc->input, 4, tc->expected_errno);

	/* Recheck both directions with a full buffer after each length test. */
	if (tc->op == INFO_LENGTH)
		abi_info(client, tc->input, tc->expected_errno, &want);
	abi_info(client, 44, 0, &want);
	want.local = addr->sin6_addr;
	want.peer = src.sin6_addr;
	want.nonce_size = other;
	want.peer_nonce_size = size;
	if (tc->op == INFO_LENGTH)
		abi_info(child, tc->input, tc->expected_errno, &want);
	abi_info(child, 44, 0, &want);
	close(child);
	close(listener);
}

static void abi_run(const struct abi_case *tc, const char *left, const char *right)
{
	struct sockaddr_in6 addr = { .sin6_family = AF_INET6, .sin6_port = htons(9002) };
	struct ipv6_ilnp_info want = {};
	int fd, one = 1;

	fprintf(stderr, "%s %s\n", tc->id, tc->description);
	if (inet_pton(AF_INET6, "2001:db8:1::2", &addr.sin6_addr) != 1)
		error(1, 0, "listener address");
	fd = abi_socket(tc->op == LISTENING ? right : left,
			tc->op == UDP ? SOCK_DGRAM : SOCK_STREAM, tc->op != DUAL_STACK);
	switch (tc->op) {
	case NEGOTIATE:
	case REPEAT_CONNECTED:
	case REPEAT_LISTEN:
	case INFO_LENGTH:
		abi_connected(tc, fd, right, &addr);
		break;
	case UDP:
	case DUAL_STACK:
	case DEVICE:
	case REUSE_PORT:
		if (tc->op == DEVICE)
			check(setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "vleft", 6), "device");
		if (tc->op == REUSE_PORT)
			check(setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)),
			      "reuseport");
		abi_strict(fd, tc->input, 4, tc->expected_errno);
		abi_info(fd, 44, tc->op == UDP ? EOPNOTSUPP : 0, &want);
		break;
	case RETRY_SIZE:
		abi_strict(fd, tc->input, 4, tc->expected_errno);
		abi_info(fd, 44, 0, &want);
		abi_strict(fd, 4, 4, 0);
		want.nonce_size = 4;
		abi_info(fd, 44, 0, &want);
		break;
	case STRICT_LENGTH:
		abi_strict(fd, 4, tc->input, tc->expected_errno);
		want.nonce_size = tc->expected_errno ? 0 : 4;
		abi_info(fd, 44, 0, &want);
		break;
	case REPEAT:
	case FRESH:
	case OPTED_IN:
	case LISTENING:
		if (tc->op != FRESH)
			abi_strict(fd, tc->input, 4, 0);
		if (tc->op == LISTENING)
			abi_listen(fd, &addr);
		if (tc->op == REPEAT)
			abi_strict(fd, tc->input, 4, tc->expected_errno);
		want.nonce_size = tc->input;
		abi_info(fd, 44, 0, &want);
		break;
	}
	close(fd);
	printf("pass %s\n", tc->id);
}

int main(int argc, char **argv)
{
	struct sockaddr_in6 addr = { .sin6_family = AF_INET6,
				    .sin6_port = htons(9002) };
	struct record frame, echo;
	char *slash;
	int size, fd, udp, one = 1;

	if ((argc == 2 || argc == 5) && !strcmp(argv[1], "abi")) {
		size_t i;

		for (i = 0; i < sizeof(abi_cases) / sizeof(*abi_cases); i++) {
			if (argc == 2) {
				puts(abi_cases[i].id);
			} else if (!strcmp(argv[2], abi_cases[i].id)) {
				abi_run(&abi_cases[i], argv[3], argv[4]);
				return 0;
			}
		}
		return argc == 2 ? 0 : 2;
	}
	if ((argc != 4 && argc != 5) || inet_pton(AF_INET6, argv[2], &addr.sin6_addr) != 1)
		return 2;
	slash = strchr(argv[3], '/');
	if (slash)
		*slash++ = '\0';
	size = nonce_size(argv[3]);
	peer_size = slash ? nonce_size(slash) : size;
	if (!size || !peer_size)
		return 2;
	if (argc == 5) {
		if (strcmp(argv[4], "9002") && strcmp(argv[4], "9003"))
			return 2;
		addr.sin6_port = htons(atoi(argv[4]));
	}
	setbuf(stdout, NULL);
	udp = socket(AF_INET6, SOCK_DGRAM, 0);
	check(udp, "udp");
	expect_error(udp, size, EOPNOTSUPP);
	close(udp);
	fd = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
	check(fd, "tcp");
	check(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)), "v6only");
	expect_error(fd, 8, EINVAL);
	check(setsockopt(fd, IPPROTO_IPV6, IPV6_ILNP_STRICT, &size, sizeof(size)), "strict");
	if (!strcmp(argv[1], "server")) {
		int child;

		check(bind(fd, (void *)&addr, sizeof(addr)), "bind");
		check(listen(fd, 1), "listen");
		expect_error(fd, size, EALREADY);
		puts("listening");
		child = accept(fd, NULL, NULL);
		check(child, "accept");
		close(fd);
		for (;;) {
			transfer(child, &frame, 0);
			account(&frame);
			query(child, size);
			transfer(child, &frame, 1);
			if (frame.payload[55] == CLOSE_RECORD) {
				finish(child, 0);
				return 0;
			}
		}
	}
	if (strcmp(argv[1], "client"))
		return 2;
	check(connect(fd, (void *)&addr, sizeof(addr)), "connect");
	expect_error(fd, size, EALREADY);
	query(fd, size);
	puts("connected");
	for (;;) {
		struct pollfd input = { .fd = STDIN_FILENO, .events = POLLIN };
		int ready = poll(&input, 1, 100);

		check(ready, "poll");
		memset(&frame, 0, sizeof(frame));
		frame.seq = htobe64(records + 1);
		if (ready && !fgets(frame.payload, sizeof(frame.payload), stdin))
			break;
		if (!strcmp(frame.payload, "pause\n")) {
			puts("paused");
			pause();
		}
		if (!strncmp(frame.payload, "close ", 6)) {
			if (strlen(frame.payload) != 39 || frame.payload[38] != '\n')
				error(1, 0, "invalid final marker");
			memmove(frame.payload, frame.payload + 6, 32);
			memset(frame.payload + 32, 0, sizeof(frame.payload) - 32);
			frame.payload[55] = CLOSE_RECORD;
		}
		transfer(fd, &frame, 1);
		transfer(fd, &echo, 0);
		if (memcmp(&frame, &echo, sizeof(frame)))
			error(1, 0, "echo mismatch");
		account(&echo);
		query(fd, size);
		if (frame.payload[55] == CLOSE_RECORD) {
			finish(fd, 1);
			printf("closed %llu\n", (unsigned long long)records);
			return 0;
		}
		if (ready)
			fputs(frame.payload, stdout);
	}
	close(fd);
	return 0;
}
