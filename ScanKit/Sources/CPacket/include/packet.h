#pragma once
/// Receives the file descriptor that authopen sends over the socket. -1 on error.
int cp_receive_fd(int socket);
/// Binds the BPF device to an adapter. Returns the buffer size, otherwise -errno.
int cp_bpf_attach(int fd, const char *interface);
/// Lets ARP and broadcasts through, nothing at all when switched off.
int cp_bpf_listen(int fd, int enabled);
