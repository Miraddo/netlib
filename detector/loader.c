#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <bpf/libbpf.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <unistd.h>

int main() {
  const char *ifaces[] = { "eth0", "wlp1s0" };
  int num_ifaces = 2;
  struct bpf_object *obj;
  int err, attached = 0;

  obj = bpf_object__open_file("detector.bpf.o", NULL);
  if (!obj) {
    fprintf(stderr, "Error opening BPF object file\n");
    return 1;
  }

  if (bpf_object__load(obj)) {
    fprintf(stderr, "Error loading BPF object\n");
    return 1;
  }

  // Iterate over the programs to get the first one
  struct bpf_program *prog = NULL;
  bpf_object__for_each_program(prog, obj) {
    break;
  }
  if (!prog) {
    fprintf(stderr, "No BPF program found in object\n");
    return 1;
  }

  // Attach the XDP program to each interface. The links belong to this process,
  // so the kernel detaches the program when the loader ends, in whatever way.
  for (int i = 0; i < num_ifaces; i++) {
    int ifindex = if_nametoindex(ifaces[i]);
    if (ifindex == 0) {
      fprintf(stderr, "Interface %s not found\n", ifaces[i]);
      continue;
    }
    struct bpf_link *link = bpf_program__attach_xdp(prog, ifindex);
    if (!link) {
      err = errno;
      fprintf(stderr, "Error attaching to %s: %s\n", ifaces[i], strerror(err));
      if (err == EBUSY)
        fprintf(stderr, "It already has an XDP program. One that was left behind "
                "is removed by \"ip link set dev %s xdp off\".\n", ifaces[i]);
      continue;
    }
    printf("Successfully attached to %s\n", ifaces[i]);
    attached++;
  }

  if (attached == 0) {
    fprintf(stderr, "Not attached to any interface\n");
    return 1;
  }

  printf("Running... Press Ctrl+C to exit.\n");
  while (1)
    sleep(1);

  return 0;
}
