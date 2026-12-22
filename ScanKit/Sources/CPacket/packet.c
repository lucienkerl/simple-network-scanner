#include "packet.h"
#include <errno.h>
#include <fcntl.h>
#include <net/bpf.h>
#include <net/if.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>

int cp_receive_fd(int s) {
    char byte[64];
    union { struct cmsghdr header; char space[CMSG_SPACE(sizeof(int))]; } control;
    struct iovec io = { byte, sizeof byte };
    struct msghdr message = { 0 };
    message.msg_iov = &io; message.msg_iovlen = 1;
    message.msg_control = &control; message.msg_controllen = sizeof control;
    ssize_t n;
    do { n = recvmsg(s, &message, 0); } while (n < 0 && errno == EINTR);
    struct cmsghdr *c = n > 0 ? CMSG_FIRSTHDR(&message) : NULL;
    if (!c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS || c->cmsg_len < CMSG_LEN(sizeof(int))) return -1;
    int fd;
    memcpy(&fd, CMSG_DATA(c), sizeof fd);
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
}

int cp_bpf_attach(int fd, const char *interface) {
    u_int size = 1 << 18, on = 1, off = 0, type = 0;
    ioctl(fd, BIOCSBLEN, &size); // schlägt beim zweiten Mal fehl, dann gilt die vorhandene Größe
    struct ifreq request = { 0 };
    strlcpy(request.ifr_name, interface, sizeof request.ifr_name);
    if (ioctl(fd, BIOCSETIF, &request) < 0) return -errno;
    if (ioctl(fd, BIOCGDLT, &type) < 0) return -errno;
    if (type != DLT_EN10MB) return -EOPNOTSUPP;
    if (ioctl(fd, BIOCIMMEDIATE, &on) < 0 || ioctl(fd, BIOCSHDRCMPLT, &on) < 0 || ioctl(fd, BIOCSSEESENT, &off) < 0 || ioctl(fd, BIOCGBLEN, &size) < 0) return -errno;
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    return (int)size;
}

int cp_bpf_listen(int fd, int enabled) {
    struct bpf_insn all[] = {
        BPF_STMT(BPF_LD + BPF_H + BPF_ABS, 12),
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 0x0806, 2, 0),
        BPF_STMT(BPF_LD + BPF_B + BPF_ABS, 0),
        BPF_JUMP(BPF_JMP + BPF_JSET + BPF_K, 1, 0, 1),
        BPF_STMT(BPF_RET + BPF_K, 640),
        BPF_STMT(BPF_RET + BPF_K, 0)
    };
    struct bpf_insn none[] = { BPF_STMT(BPF_RET + BPF_K, 0) };
    struct bpf_program program = { enabled ? 6 : 1, enabled ? all : none };
    return ioctl(fd, BIOCSETF, &program) < 0 ? -errno : 0;
}
