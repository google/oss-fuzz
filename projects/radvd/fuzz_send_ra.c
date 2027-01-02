// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

// Parses a radvd config, calls send_ra() for every interface in it, and feeds
// each generated RA back into process().
//
// send.c is included directly, like radvd's test/send.c does, so that
// sendmsg() and the lookups that depend on the host can be replaced.
//
// Input: byte 0 is a set of control flags, the rest is radvd.conf text.

#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>

ssize_t fuzz_sendmsg(int fd, const struct msghdr *m, int flags);
#define sendmsg fuzz_sendmsg
#define check_ip6_forwarding fuzz_check_ip6_forwarding
#define netlink_get_address_lifetimes fuzz_get_address_lifetimes
#include "send.c"
#undef sendmsg
#undef check_ip6_forwarding
#undef netlink_get_address_lifetimes

// Normally provided by radvd.o and log.o.
int sock = -1;
int LL_DEBUG_LOG = 0;
int log_method = L_STDERR;
char *conf_file = NULL;
char *pname = "fuzz_send_ra";
void dlog(int level, int flevel, char const *fmt, ...) {}
void flog(int level, char const *fmt, ...) {}
void set_debuglevel(int level) {}
int get_debuglevel(void) { return 0; }

struct Interface *readin_config(char const *path);
void process(int sock, struct Interface *interfaces, unsigned char *msg, int len, struct sockaddr_in6 *addr,
	     struct in6_pktinfo *pkt_info, int hoplimit);

static int g_forwarding_off;
static int g_kernel_lifetimes;
static struct Interface *g_ifaces;

int fuzz_check_ip6_forwarding(void) { return g_forwarding_off; }

int fuzz_get_address_lifetimes(struct AdvPrefix const *prefix, unsigned int *preferred_lft, unsigned int *valid_lft)
{
	(void)prefix;
	if (!g_kernel_lifetimes)
		return 0;
	*preferred_lft = 600;
	*valid_lft = 1200;
	return 1;
}

ssize_t fuzz_sendmsg(int fd, const struct msghdr *m, int flags)
{
	(void)fd;
	(void)flags;
	if (!m || m->msg_iovlen != 1 || !m->msg_iov)
		abort();
	size_t len = m->msg_iov[0].iov_len;
	if (len < sizeof(struct nd_router_advert))
		abort();

	struct in6_pktinfo *pi = (struct in6_pktinfo *)CMSG_DATA((struct cmsghdr *)m->msg_control);
	struct sockaddr_in6 src;
	memset(&src, 0, sizeof(src));
	src.sin6_family = AF_INET6;
	src.sin6_addr.s6_addr[0] = 0xfe;
	src.sin6_addr.s6_addr[1] = 0x80;
	src.sin6_addr.s6_addr[15] = 0x02;

	unsigned char *copy = malloc(len); // exact size, so ASan catches over-reads
	memcpy(copy, m->msg_iov[0].iov_base, len);
	process(-1, g_ifaces, copy, (int)len, &src, pi, 255);
	free(copy);

	return (ssize_t)len;
}

static void prep_iface(struct Interface *iface, int idx, uint8_t ctl)
{
	iface->props.if_index = idx;
	iface->props.if_addr.s6_addr[0] = 0xfe;
	iface->props.if_addr.s6_addr[1] = 0x80;
	iface->props.if_addr.s6_addr[15] = 0x01;
	iface->props.if_addr_rasrc = &iface->props.if_addr;
	iface->AdvSendAdvert = 1;
	iface->state_info.ready = 1;
	iface->state_info.changed = 0;
	iface->state_info.cease_adv = (ctl >> 1) & 1;

	// Small sizes make send_ra() split the options over several RAs.
	static const unsigned sizes[4] = {1280 - 40, 1500 - 40, 96, 9000 - 40};
	iface->props.max_ra_option_size = sizes[(ctl >> 2) & 3];

	iface->sllao.if_hwaddr_len = (ctl & 0x10) ? 64 : 48;
	for (int i = 0; i < (int)sizeof(iface->sllao.if_hwaddr); i++)
		iface->sllao.if_hwaddr[i] = (uint8_t)(0x10 + i);
	iface->sllao.if_prefix_len = 64;
	iface->sllao.if_maxmtu = 1500;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 2 || size > 16384)
		return 0;
	uint8_t ctl = data[0];
	g_forwarding_off = ctl & 1;
	g_kernel_lifetimes = (ctl & 0x80) != 0;

	char path[] = "/tmp/fuzz-send-ra-XXXXXX";
	int fd = mkstemp(path);
	if (fd < 0)
		return 0;
	if (write(fd, data + 1, size - 1) != (ssize_t)(size - 1)) {
		close(fd);
		unlink(path);
		return 0;
	}
	close(fd);

	struct Interface *ifaces = readin_config(path);
	unlink(path);
	if (!ifaces)
		return 0;

	int idx = 1;
	for (struct Interface *it = ifaces; it; it = it->next)
		prep_iface(it, idx++, ctl);
	g_ifaces = ifaces;

	struct in6_addr unicast;
	memset(&unicast, 0, sizeof(unicast));
	unicast.s6_addr[0] = 0xfe;
	unicast.s6_addr[1] = 0x80;
	unicast.s6_addr[15] = 0x99;

	for (struct Interface *it = ifaces; it; it = it->next) {
		send_ra(-1, it, NULL);
		send_ra(-1, it, (ctl & 0x20) ? &unicast : NULL);
		if (it->ClientList && (ctl & 0x40))
			send_ra_forall(-1, it, &unicast);
	}

	free_ifaces(ifaces);
	g_ifaces = NULL;
	return 0;
}
