#pragma once
/// Nimmt den Dateideskriptor entgegen, den authopen über den Socket schickt. -1 bei Fehler.
int cp_receive_fd(int socket);
/// Bindet das BPF-Gerät an einen Adapter. Gibt die Puffergröße zurück, sonst -errno.
int cp_bpf_attach(int fd, const char *interface);
/// Lässt ARP und Rundsendungen durch, ausgeschaltet gar nichts.
int cp_bpf_listen(int fd, int enabled);
