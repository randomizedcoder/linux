// SPDX-License-Identifier: GPL-2.0-only
/* Run once per guest: ilnp_tcp server|client <server IPv6 address> 4|12.
 * Client stdin carries one marker per line. Query both sockets on every
 * echo. IPV6_ILNP_STRICT takes an int nonce length, IPV6_ILNP_INFO returns
 * a native-endian status pair and the two current network-order addresses.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <error.h>
#include <linux/in6.h>
#include <stdint.h>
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

static void query(int fd, int size)
{
	static uint64_t initial;
	struct ipv6_ilnp_info info;
	socklen_t len = sizeof(info);
	char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
	uint64_t cookie;

	check(getsockopt(fd, IPPROTO_IPV6, IPV6_ILNP_INFO, &info, &len), "info");
	if (len != sizeof(info) || !info.negotiated || info.nonce_size != size)
		error(1, 0, "strict negotiation failed");
	len = sizeof(cookie);
	check(getsockopt(fd, SOL_SOCKET, SO_COOKIE, &cookie, &len), "cookie");
	if (!cookie || (initial && initial != cookie))
		error(1, 0, "socket identity changed");
	initial = cookie;
	if (!inet_ntop(AF_INET6, &info.local, src, sizeof(src)) ||
	    !inet_ntop(AF_INET6, &info.peer, dst, sizeof(dst)))
		error(1, errno, "inet_ntop");
	fprintf(stderr, "cookie=%llu nonce_size=%d local=%s peer=%s\n",
		(unsigned long long)cookie, size, src, dst);
}

static void expect_error(int fd, int size, int expected)
{
	if (!setsockopt(fd, IPPROTO_IPV6, IPV6_ILNP_STRICT, &size, sizeof(size)) ||
	    errno != expected)
		error(1, errno, "expected strict mode errno %d", expected);
}

static void transfer(int fd, char *buf, size_t len, int send_data)
{
	while (len) {
		ssize_t n = send_data ? send(fd, buf, len, MSG_NOSIGNAL) :
					recv(fd, buf, len, 0);

		if (n <= 0)
			error(1, n ? errno : 0, "stream ended");
		buf += n;
		len -= n;
	}
}

int main(int argc, char **argv)
{
	struct sockaddr_in6 addr = { .sin6_family = AF_INET6,
				    .sin6_port = htons(9002) };
	char frame[64], echo[64];
	int size, fd, udp, one = 1;

	if (argc != 4 || inet_pton(AF_INET6, argv[2], &addr.sin6_addr) != 1 ||
	    (strcmp(argv[3], "4") && strcmp(argv[3], "12")))
		return 2;
	size = atoi(argv[3]);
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
			transfer(child, frame, sizeof(frame), 0);
			query(child, size);
			transfer(child, frame, sizeof(frame), 1);
		}
	}
	if (strcmp(argv[1], "client"))
		return 2;
	check(connect(fd, (void *)&addr, sizeof(addr)), "connect");
	expect_error(fd, size, EALREADY);
	query(fd, size);
	puts("connected");
	for (;;) {
		memset(frame, 0, sizeof(frame));
		if (!fgets(frame, sizeof(frame), stdin))
			break;
		transfer(fd, frame, sizeof(frame), 1);
		transfer(fd, echo, sizeof(echo), 0);
		if (memcmp(frame, echo, sizeof(frame)))
			error(1, 0, "echo mismatch");
		query(fd, size);
		fputs(frame, stdout);
	}
	close(fd);
	return 0;
}
