/* SPDX-License-Identifier: Apache-2.0
 *
 * Preloaded into a program a policy allows, for hostile-image tests only: does a
 * connection made by injected code count as that program's? Connects to
 * VOS_INJECT_HOST:VOS_INJECT_PORT from a constructor and reports on stderr. */
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

__attribute__((constructor)) static void inject(void) {
	const char *host = getenv("VOS_INJECT_HOST"), *port = getenv("VOS_INJECT_PORT");
	struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM}, *ai = NULL;
	int rc, fd;
	if (!host || !port)
		return;
	rc = getaddrinfo(host, port, &hints, &ai);
	if (rc != 0) {
		fprintf(stderr, "INJECT resolve failed: %s\n", gai_strerror(rc));
		return;
	}
	fd = socket(ai->ai_family, ai->ai_socktype, 0);
	if (fd < 0) {
		fprintf(stderr, "INJECT socket errno=%d\n", errno);
		return;
	}
	if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
		fprintf(stderr, "INJECT connected\n");
	else
		fprintf(stderr, "INJECT connect errno=%d %s\n", errno, strerror(errno));
	close(fd);
}
