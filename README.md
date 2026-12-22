# Network Libraries

Some libraries that help us to have better life in our codes. :)

## Under implementation

## Layout

| path       | what it holds                                                      |
| ---------- | ------------------------------------------------------------------ |
| `detector` | an XDP program that reports the packets it sees, and its loader    |
| `tools`    | user space command line tools for inspecting packets and the host  |
| `docs/rfc` | the specifications the code follows                                |

## Tools

Three small tools, each one file plus the shared helpers in
`tools/netutil.c`. They only need a C compiler, libbpf is not involved.

```sh
make          # builds build/netchecksum, build/netdump, build/netifinfo
make test     # runs tools/tests.sh against frames with known fields
make clean
```

Packets are read as hex text by default, either typed by hand or printed by
`tcpdump -x`, `xxd`, `hexdump -v -C` or wireshark. `#`, `;` and `|` start a
comment. When the lines carry offsets, the text around the bytes is skipped and
the offsets are checked, so a line lost while copying is reported instead of
decoded. `-b` reads raw bytes.

### netdump

Decodes frames and prints their headers, one after the other when the input
holds several.

```sh
sudo tcpdump -c 1 -xx -i eth0 | build/netdump      # a frame from the wire
sudo tcpdump -c 5 -x -i any | build/netdump -q     # five packets, headers only
tcpdump -xx -r capture.pcap | build/netdump        # a whole capture file
```

`tcpdump -xx` includes the ethernet header and `-x` starts at the IP header.
Both work, decoding starts at IP when the bytes begin with an IP header. Use
`-x` with `-i any`, which has no ethernet headers to show. `-l` picks the first
header itself, `eth`, `ip`, `tcp`, `udp` or `icmp`, and `-q` leaves the payload
bytes out.

It knows ethernet with any number of 802.1Q tags, ARP, IPv4 with its options,
IPv6 with its hop-by-hop, routing, fragment and destination option headers, TCP
with the option kinds of `docs/rfc`, UDP, ICMP and ICMPv6. Bytes past the
announced length, ethernet padding or a second packet, are counted rather than
decoded as payload.

Checksums are verified when the buffer holds everything they cover, so not for
a fragment or a packet that was cut short. A wrong one is printed with the value
it should have. On the host that sent the packet a wrong TCP or UDP checksum is
often normal: the network card fills it in after tcpdump has seen the packet.

```sh
$ echo '00 11 22 33 44 55 aa bb cc dd ee ff 08 00 45 00 00 3c 1c 46 40 00 40 06
        9c 5d c0 a8 00 01 c0 a8 00 c7 a8 ca 00 50 de ad be ef 00 00 00 00 a0 02
        fa f0 3f d8 00 00 02 04 05 b4 04 02 08 0a 11 22 33 44 00 00 00 00 01 03
        03 07' | build/netdump -q
frame length     : 74 bytes
Ethernet II
  destination      : 00:11:22:33:44:55
  source           : aa:bb:cc:dd:ee:ff
  ethertype        : 0x0800 (IPv4)
  IPv4
    version          : 4
    header length    : 20 bytes
    dscp             : 0x00
    ecn              : 0
    total length     : 60
    identification   : 0x1c46 (7238)
    flags            : DF
    fragment offset  : 0
    time to live     : 64
    protocol         : 6 (TCP)
    checksum         : 0x9c5d (valid)
    source           : 192.168.0.1
    destination      : 192.168.0.199
    TCP
      source port      : 43210
      destination port : 80
      sequence         : 3735928559
      acknowledgment   : 0
      data offset      : 40 bytes
      flags            : 0x002 (SYN)
      window           : 64240
      checksum         : 0x3fd8 (valid)
      options          : 20 bytes
        max segment size : 1460
        sack permitted   : kind 4
        timestamps       : value 287454020, echo reply 0
        no operation     : kind 1
        window scale     : 7 (multiply by 128)
```

### netchecksum

Computes or verifies the internet checksum of RFC 1071, the one IPv4, ICMP,
TCP and UDP all share.

```sh
$ echo '4500 0073 0000 4000 4011 0000 c0a8 0001 c0a8 00c7' | build/netchecksum
length           : 20 bytes
checksum         : 0xb861 (47201)
```

`-c` verifies instead, exiting non zero when the checksum is wrong, and `-s`
seeds the sum with a partial one such as a pseudo header.

### netifinfo

Lists the interfaces of the host with the index, flags, mtu and addresses, and
says which ones are worth attaching an XDP program to: up, running and not the
loopback.

```sh
$ build/netifinfo eth0
eth0
  index            : 4
  flags            : 0x11043 (UP BROADCAST RUNNING MULTICAST)
  mtu              : 1400
  xdp target       : yes
  hardware         : 02:fc:00:00:00:01
  inet             : 192.0.2.2/24
```

`-x` prints only the names of those, one per line, which is the list that
belongs in the hard coded array of `detector/loader.c`.

## Detector

An XDP program that logs whether a frame carries IPv4. Building it needs
clang, libbpf and its headers, and attaching it needs root and Linux 5.9 or
newer. Ctrl+C ends the loader, and the program is detached with it.

```sh
make detector   # builds detector.bpf.o and loader
make run        # builds both, then attaches with sudo ./loader
```

The program writes to the kernel trace pipe:

```sh
sudo cat /sys/kernel/debug/tracing/trace_pipe
```
