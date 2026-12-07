/* Admission-only observer for the pinned libbpf route-netlink send path. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <linux/bpf.h>
#include <linux/if_link.h>
#include <linux/pkt_cls.h>
#include <linux/rtnetlink.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static const struct nlattr *find_attr(const void *bytes, size_t length, int type)
{
    while (length >= sizeof(struct nlattr)) {
        const struct nlattr *attr = bytes;
        size_t step = NLA_ALIGN(attr->nla_len);

        if (attr->nla_len < sizeof(*attr) || step > length)
            break;
        if ((attr->nla_type & NLA_TYPE_MASK) == type)
            return attr;
        bytes = (const char *)bytes + step;
        length -= step;
    }
    return NULL;
}

static int attach_fd(const struct nlmsghdr *header)
{
    size_t payload_offset;
    int outer_type, fd_type;

    switch (header->nlmsg_type) {
    case RTM_SETLINK:
        payload_offset = NLMSG_LENGTH(sizeof(struct ifinfomsg));
        outer_type = IFLA_XDP;
        fd_type = IFLA_XDP_FD;
        break;
    case RTM_NEWTFILTER:
        payload_offset = NLMSG_LENGTH(sizeof(struct tcmsg));
        outer_type = TCA_OPTIONS;
        fd_type = TCA_BPF_FD;
        break;
    default:
        return -1;
    }

    if (header->nlmsg_len < payload_offset)
        return -1;
    const struct nlattr *outer = find_attr((const char *)header + payload_offset,
                                         header->nlmsg_len - payload_offset, outer_type);
    if (!outer)
        return -1;
    const struct nlattr *inner = find_attr((const char *)outer + NLA_HDRLEN,
                                         outer->nla_len - NLA_HDRLEN, fd_type);
    int fd;
    if (!inner || inner->nla_len != NLA_HDRLEN + sizeof(fd))
        return -1;
    memcpy(&fd, (const char *)inner + NLA_HDRLEN, sizeof(fd));
    return fd;
}

static void report_program_id(int socket_fd, const void *bytes, size_t length)
{
    const struct nlmsghdr *header = bytes;
    int protocol;
    socklen_t protocol_len = sizeof(protocol);

    if (!bytes || (uintptr_t)bytes % _Alignof(struct nlmsghdr) ||
        length < sizeof(*header) || header->nlmsg_len != length ||
        (header->nlmsg_type != RTM_SETLINK && header->nlmsg_type != RTM_NEWTFILTER) ||
        getsockopt(socket_fd, SOL_SOCKET, SO_PROTOCOL, &protocol, &protocol_len) ||
        protocol != NETLINK_ROUTE)
        return;
    int fd = attach_fd(header);
    if (fd < 0)
        return;

    struct bpf_prog_info info = {0};
    union bpf_attr attr = {0};
    attr.info.bpf_fd = fd;
    attr.info.info_len = sizeof(info);
    attr.info.info = (uintptr_t)&info;
    if (syscall(SYS_bpf, BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) || !info.id)
        return;

    /* strace records the complete marker on the sending thread before send. */
    char line[96];
    int n = snprintf(line, sizeof(line), "QLB_ATTACH_ID %d %u %d %u\n",
                     socket_fd, header->nlmsg_seq, fd, info.id);
    if (n > 0 && (size_t)n < sizeof(line))
        (void)write(STDERR_FILENO, line, (size_t)n);
}

ssize_t send(int socket_fd, const void *bytes, size_t length, int flags)
{
    int saved_errno = errno;
    ssize_t (*real_send)(int, const void *, size_t, int) = dlsym(RTLD_NEXT, "send");
    if (!real_send) {
        errno = ENOSYS;
        return -1;
    }

    report_program_id(socket_fd, bytes, length);
    errno = saved_errno;
    return real_send(socket_fd, bytes, length, flags);
}
