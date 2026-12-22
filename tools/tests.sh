#!/bin/sh
#
# Checks the netlib tools against frames whose every field is known, so a
# change in the decoders or in the checksum helpers shows up as a failure
# instead of as a wrong field in a report. Run it with "make test", or point
# it at a build directory: tools/tests.sh build
#
set -u

build=${1:-build}
checksum=$build/netchecksum
dump=$build/netdump
ifinfo=$build/netifinfo

failures=0
checks=0

# A tcp syn to port 80 with mss, sack permitted, timestamps and window scale.
syn='00 11 22 33 44 55 aa bb cc dd ee ff 08 00 45 00 00 3c 1c 46 40 00 40 06
     9c 5d c0 a8 00 01 c0 a8 00 c7 a8 ca 00 50 de ad be ef 00 00 00 00 a0 02
     fa f0 3f d8 00 00 02 04 05 b4 04 02 08 0a 11 22 33 44 00 00 00 00 01 03
     03 07'

# An arp request for 192.168.0.199, rfc0826.
arp='ff ff ff ff ff ff aa bb cc dd ee ff 08 06 00 01 08 00 06 04 00 01 aa bb
     cc dd ee ff c0 a8 00 01 00 00 00 00 00 00 c0 a8 00 c7'

# A vlan tagged icmpv6 echo request, so the vlan, ipv6 and pseudo header
# paths are all covered by one frame.
echo6='00 11 22 33 44 55 aa bb cc dd ee ff 81 00 20 64 86 dd 60 00 00 00 00 14
       3a 40 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01 20 01 0d b8 00 00
       00 00 00 00 00 00 00 00 00 02 80 00 e3 78 12 34 00 01 70 69 6e 67 20 70
       61 79 6c 6f 61 64'

# A tcp syn whose sack permitted option carries a value it must not have.
badsack='00 11 22 33 44 55 aa bb cc dd ee ff 08 00 45 00 00 2c 1c 46 40 00 40 06 9c
         6d c0 a8 00 01 c0 a8 00 c7 04 d2 00 50 00 00 00 01 00 00 00 00 60 02 04 00
         10 a0 00 00 04 03 00 00'

# Udp over ipv6 with a zero checksum, which rfc2460 section 8.1 forbids.
v6nocsum='00 11 22 33 44 55 aa bb cc dd ee ff 86 dd 60 00 00 00 00 0c 11 40 20 01 0d
         b8 00 00 00 00 00 00 00 00 00 00 00 01 20 01 0d b8 00 00 00 00 00 00 00 00
         00 00 00 02 13 88 00 35 00 0c 00 00 7a 65 72 6f'

# The first fragment of a tcp datagram, MF set and the offset still zero.
frag1='00 11 22 33 44 55 aa bb cc dd ee ff 08 00 45 00 00 40 1c 46 20 00 40 06 bc
         59 c0 a8 00 01 c0 a8 00 c7 04 d2 00 50 00 00 00 01 00 00 00 00 50 10 04 00
         00 00 00 00 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14
         15 16 17'

# A short udp packet in an ethernet frame padded to the 60 byte minimum.
padded4='00 11 22 33 44 55 aa bb cc dd ee ff 08 00 45 00 00 20 1c 46 40 00 40 11 9c
         6e c0 a8 00 01 c0 a8 00 c7 13 88 00 35 00 0c a5 39 61 62 63 64 00 00 00 00
         00 00 00 00 00 00 00 00 00 00'

# The same trailing bytes after an ipv6 packet.
padded6='00 11 22 33 44 55 aa bb cc dd ee ff 86 dd 60 00 00 00 00 0c 11 40 20 01 0d
         b8 00 00 00 00 00 00 00 00 00 00 00 01 20 01 0d b8 00 00 00 00 00 00 00 00
         00 00 00 02 13 88 00 35 00 0c cb dd 61 62 63 64 00 00 00 00 00 00'

# Packets that announce no payload, with padding behind them.
empty4='45 00 00 14 00 01 00 00 40 06 f8 ca c0 a8 00 01 c0 a8 00 c7 00 00 00 00
        00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00'
empty6='60 00 00 00 00 00 11 40 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01
        20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 02 00 00 00 00 00 00 00 00'

# Udp lengths that end before the packet does, after it, and inside the header.
udpshort='45 00 00 26 00 01 00 00 40 11 f8 ad c0 a8 00 01 c0 a8 00 c7 13 88 00
          35 00 0c 6a 27 61 62 63 64 65 78 74 72 61 21'
udplong='45 00 00 20 00 01 00 00 40 11 f8 b3 c0 a8 00 01 c0 a8 00 c7 13 88 00 35
         00 63 12 34 61 62 63 64'
udptiny='45 00 00 20 00 01 00 00 40 11 f8 b3 c0 a8 00 01 c0 a8 00 c7 13 88 00 35
         00 03 12 34 61 62 63 64'

# A udp payload that sums up to zero, which goes out as ffff, with a wrong
# checksum in place of that.
udpzero='45 00 00 1e 00 01 00 00 40 11 f8 b5 c0 a8 00 01 c0 a8 00 c7 13 88 00 35
         00 0a 12 34 6a 04'

# An ip header whose checksum the network card was left to fill in.
offload='45 00 00 20 00 01 00 00 40 11 00 00 c0 a8 00 01 c0 a8 00 c7 13 88 00 35
         00 0c a5 39 61 62 63 64'

# A spanning tree frame, which has a length of 38 where the ethertype would be.
stp='01 80 c2 00 00 00 aa bb cc dd ee ff 00 26 42 42 03 00 00 00 00 00 00 00 00
     00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 01 00 14 00 02 00
     0f 00 00 00 00 00 00 00 00 00'

# Udp still on its way to 192.168.0.199 along a loose source route, and to
# 2001:db8::2 through a source route and through segment routing. The checksums
# are right for the final destination, not for the one in the ip header.
enroute4='47 00 00 28 00 01 00 00 40 11 b7 49 c0 a8 00 01 0a 00 00 09 83 07 04
          c0 a8 00 c7 00 13 88 00 35 00 0c a5 39 61 62 63 64'
enroute6='60 00 00 00 00 24 2b 40 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00
          01 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 aa aa 11 02 00 01 00 00
          00 00 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 02 13 88 00 35 00
          0c cb dd 61 62 63 64'
segments6='60 00 00 00 00 34 2b 40 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00
           01 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 aa aa 11 04 04 01 01 00
           00 00 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 02 20 01 0d b8 00
           00 00 00 00 00 00 00 00 00 aa aa 13 88 00 35 00 0c cb dd 61 62 63 64'

# The source route again, used up, so the ip header has the real destination,
# and with a routing type that does not exist.
arrived6='60 00 00 00 00 24 2b 40 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00
          01 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 02 11 02 00 00 00 00
          00 00 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 aa aa 13 88 00 35 00
          0c cb dd 61 62 63 64'
unknown6='60 00 00 00 00 24 2b 40 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00
          01 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 aa aa 11 02 09 01 00 00
          00 00 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 02 13 88 00 35 00
          0c cb dd 61 62 63 64'

# The first and the last fragment of a udp datagram over ipv6.
frag6='60 00 00 00 00 18 2c 40 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01
       20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 02 11 00 00 01 00 00 00 07
       13 88 00 35 00 14 12 34 61 62 63 64 65 66 67 68'
rest6='60 00 00 00 00 0c 2c 40 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01
       20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 02 11 00 00 10 00 00 00 07
       72 65 73 74'

# Two packets the way "tcpdump -X" prints them, one with an option that "-vv"
# dumps by itself, and the first packet again the way hexdump -C and wireshark
# do. The ascii columns hold hex digits on purpose.
tcpdump='IP 192.168.0.1.5000 > 192.168.0.199.53: domain [length 10 < 12] (invalid)
	0x0000:  4500 0026 0001 0000 4011 f8ad c0a8 0001  E..&....@.......
	0x0010:  c0a8 00c7 1388 0035 0012 4867 6669 7273  .......5..Hgfirs
	0x0020:  7420 6f6e 6521                           t.one!
IP 192.168.0.1.5000 > 192.168.0.199.53: domain [length 6 < 12] (invalid)
	0x0000:  4500 0022 0002 0000 4011 f8b0 c0a8 0001  E.."....@.......
	0x0010:  c0a8 00c7 1388 0035 000e 24c3 7365 636f  .......5..$.seco
	0x0020:  6e64                                     nd'
verbose='IP6 (hlim 255, next-header ICMPv6 (58) payload length: 32) fe80::1 > ff02::1: [icmp6 sum ok] ICMP6, neighbor solicitation, length 32, who has fe80::2
	  source link-address option (1), length 8 (1): aa:bb:cc:dd:ee:ff
	    0x0000:  aabb ccdd eeff
	0x0000:  6000 0000 0020 3aff fe80 0000 0000 0000
	0x0010:  0000 0000 0000 0001 ff02 0000 0000 0000
	0x0020:  0000 0000 0000 0001 8700 1502 0000 0000
	0x0030:  fe80 0000 0000 0000 0000 0000 0000 0002
	0x0040:  0101 aabb ccdd eeff'
hexdump='00000000  45 00 00 26 00 01 00 00  40 11 f8 ad c0 a8 00 01  |E..&....@.......|
00000010  c0 a8 00 c7 13 88 00 35  00 12 48 67 66 69 72 73  |.......5..Hgfirs|
00000020  74 20 6f 6e 65 21                                 |t one!|
00000026'
wireshark='0000   45 00 00 26 00 01 00 00 40 11 f8 ad c0 a8 00 01   E..&....@.......
0010   c0 a8 00 c7 13 88 00 35 00 12 48 67 66 69 72 73   .......5..Hgfirs
0020   74 20 6f 6e 65 21                                 t one!'

# The ipv4 header of rfc1071 section 3, with and without its checksum.
rfc1071_zeroed='4500 0073 0000 4000 4011 0000 c0a8 0001 c0a8 00c7'
rfc1071_full='4500 0073 0000 4000 4011 b861 c0a8 0001 c0a8 00c7'

# has <name> <input> <expected text> <command...>
has() {
  name=$1
  input=$2
  expected=$3
  shift 3

  checks=$((checks + 1))
  output=$(printf '%s\n' "$input" | "$@" 2>&1)
  case $output in
  *"$expected"*)
    printf 'ok    %s\n' "$name"
    ;;
  *)
    printf 'FAIL  %s\n      wanted: %s\n' "$name" "$expected"
    printf '%s\n' "$output" | sed 's/^/      /'
    failures=$((failures + 1))
    ;;
  esac
}

# lacks <name> <input> <unwanted text> <command...>
# The command has to succeed, an error message would lack the text as well.
lacks() {
  name=$1
  input=$2
  unwanted=$3
  shift 3

  checks=$((checks + 1))
  output=$(printf '%s\n' "$input" | "$@" 2>&1)
  status=$?
  case $status:$output in
  *"$unwanted"* | [!0]*)
    printf 'FAIL  %s\n      not wanted: %s, exit status %s\n' "$name" "$unwanted" "$status"
    printf '%s\n' "$output" | sed 's/^/      /'
    failures=$((failures + 1))
    ;;
  *)
    printf 'ok    %s\n' "$name"
    ;;
  esac
}

# exits <name> <expected status> <input> <command...>
exits() {
  name=$1
  expected=$2
  input=$3
  shift 3

  checks=$((checks + 1))
  printf '%s\n' "$input" | "$@" >/dev/null 2>&1
  status=$?
  if [ "$status" -eq "$expected" ]; then
    printf 'ok    %s\n' "$name"
  else
    printf 'FAIL  %s\n      wanted exit %s, got %s\n' "$name" "$expected" "$status"
    failures=$((failures + 1))
  fi
}

for tool in "$checksum" "$dump" "$ifinfo"; do
  if [ ! -x "$tool" ]; then
    printf 'missing %s, build the tools first\n' "$tool" >&2
    exit 2
  fi
done

printf 'checksum\n'
has 'rfc1071 example'        "$rfc1071_zeroed" 'checksum         : 0xb861' "$checksum"
has 'rfc1071 verify'         "$rfc1071_full"   'verify           : valid'  "$checksum" -c
has 'corrupt header'         "$rfc1071_zeroed" 'verify           : invalid' "$checksum" -c
exits 'verify exit status'  1 "$rfc1071_zeroed" "$checksum" -c
exits 'valid exit status'   0 "$rfc1071_full"   "$checksum" -c
has 'seeded sum'             '01 02 03'        'seed             : 0x00000001' "$checksum" -s 1
has 'large seed folds'       '01 02 03'        'checksum         : 0xfbfd' "$checksum" -s 0xffffffff
has 'one frame at a time'    "$tcpdump"        'more than one frame'       "$checksum"
has 'comments ignored'       '4500 0073 # total length 115
0000 4000 4011 0000 ; identification and flags
c0a8 0001 c0a8 00c7'                           'checksum         : 0xb861' "$checksum"
has 'odd digit run refused'  'abc'             'not valid hex'    "$checksum"
# 65520 bytes in "tcpdump -x" shape is over 200 thousand characters, more than
# the three characters a byte the reader used to allow for.
checks=$((checks + 1))
big=$(awk 'BEGIN {
  for (i = 0; i < 65520; i += 16) {
    printf "0x%04x: ", i
    for (j = 0; j < 8; j++) printf " 4500"
    printf "\n"
  }
}')
if printf '%s\n' "$big" | "$checksum" 2>&1 | grep -q 'length           : 65520 bytes'; then
  printf 'ok    large hex input\n'
else
  printf 'FAIL  large hex input was not read whole\n'
  failures=$((failures + 1))
fi
exits 'bad input exit status' 2 'zz'            "$checksum"

printf 'dump formats\n'
has 'tcpdump summary skipped' "$tcpdump"        'payload          : 10 bytes' "$dump" -q
has 'tcpdump second packet'  "$tcpdump"        'payload          : 6 bytes'  "$dump" -q
lacks 'ascii is not data'    "$tcpdump"        'trailing bytes'   "$dump" -q
has 'ip header recognised'   "$tcpdump"        'checksum         : 0x4867 (valid)' "$dump" -q
lacks 'no ethernet assumed'  "$tcpdump"        'Ethernet'         "$dump" -q
has 'layer can be forced'    "$tcpdump"        'Ethernet II'      "$dump" -q -l eth
has 'ip checksum offload'    "$offload"        '0x0000 (invalid, expected 0xf8b3)' "$dump" -q
has 'tcpdump -vv'            "$verbose"        'length           : 72 bytes' "$checksum"
has 'hexdump -C'             "$hexdump"        'length           : 38 bytes' "$checksum"
has 'wireshark'              "$wireshark"      'length           : 38 bytes' "$checksum"
has 'own dump reads back'    "$(printf '%s' "$syn" | "$checksum" -v)" \
                                               'length           : 74 bytes' "$checksum"
has 'colons without blanks'  '0011:2233:4455'  'length           : 6 bytes' "$checksum"
has 'lost line noticed'      '0x0000:  4500 0073 0000 4000
0x0010:  c0a8 00c7'                            'input:2: offset 0x0010 where 0x0008' "$checksum"
has 'label missing'          '0x0000:  4500 0073
0000 4000'                                     'input:2: bytes without an offset' "$checksum"
has 'error names the line'   '4500 0073 # fine
0000 4g00'                                     'input:2: not valid hex' "$checksum"

printf 'ethernet and ipv4\n'
has 'ethernet source'        "$syn" 'source           : aa:bb:cc:dd:ee:ff' "$dump" -q
has 'ethertype'              "$syn" 'ethertype        : 0x0800 (IPv4)'     "$dump" -q
has 'ipv4 header checksum'   "$syn" 'checksum         : 0x9c5d (valid)'    "$dump" -q
has 'ipv4 flags'             "$syn" 'flags            : DF'                "$dump" -q
has 'ipv4 addresses'         "$syn" 'destination      : 192.168.0.199'     "$dump" -q
has 'padding is not payload' "$padded4" 'trailing bytes   : 14'              "$dump" -q
has 'payload stops at length' "$padded4" 'payload          : 4 bytes'        "$dump" -q
has 'first fragment noted'   "$frag1" 'first of several'                     "$dump" -q
has 'fragment not verified'  "$frag1" 'checksum         : 0x0000 (not verified)' "$dump" -q
lacks 'ipv4 without payload' "$empty4" 'source port'                         "$dump" -q -l ip
has 'source route checksum'  "$enroute4" 'checksum         : 0xa539 (valid)' "$dump" -q -l ip
has 'wrong ip version'       "5${empty4#4}" 'version          : 5 (invalid'  "$dump" -q -l ip
has 'expected checksum'      "$rfc1071_zeroed" '0x0000 (invalid, expected 0xb861)' "$dump" -q -l ip

printf 'tcp\n'
has 'tcp ports'              "$syn" 'destination port : 80'                "$dump" -q
has 'tcp flag names'         "$syn" 'flags            : 0x002 (SYN)'       "$dump" -q
has 'tcp checksum'           "$syn" 'checksum         : 0x3fd8 (valid)'    "$dump" -q
has 'option mss'             "$syn" 'max segment size : 1460'              "$dump" -q
has 'option sack permitted'  "$syn" 'sack permitted   : kind 4'            "$dump" -q
has 'option timestamps'      "$syn" 'timestamps       : value 287454020'   "$dump" -q
has 'option window scale'    "$syn" 'window scale     : 7 (multiply by 128)' "$dump" -q
has 'tcp without a carrier'  "$syn" 'not verified' "$dump" -q -l tcp
has 'fixed option length'    "$badsack" 'sack permitted   : malformed' "$dump" -q
has 'window scale limit'     '04d2 0050 0000 0001 0000 0000 6002 0400 0000 0000 0303 2100' \
                             'window scale     : 33 (over the limit, 14 is used)' "$dump" -q -l tcp

printf 'udp\n'
has 'udp shorter than ip'    "$udpshort" 'trailing bytes   : 6, past the UDP length' "$dump" -q -l ip
has 'udp payload clamped'    "$udpshort" 'payload          : 4 bytes'        "$dump" -q -l ip
has 'udp longer than ip'     "$udplong" 'length           : 99 (invalid'     "$dump" -q -l ip
has 'udp shorter than udp'   "$udptiny" 'length           : 3 (invalid'      "$dump" -q -l ip
has 'udp zero sent as ffff'  "$udpzero" '0x1234 (invalid, expected 0xffff)'  "$dump" -q -l ip

printf 'arp\n'
has 'arp operation'          "$arp" 'operation        : 1 (request)'       "$dump" -q
has 'arp sender'             "$arp" 'sender           : aa:bb:cc:dd:ee:ff, 192.168.0.1' "$dump" -q
has 'broadcast destination'  "$arp" '(broadcast)'                         "$dump" -q
has 'arp padding'            "$arp 00 00 00 00" 'trailing bytes   : 4, padding' "$dump" -q

printf '802.3\n'
has '802.3 length'           "$stp" 'this is an 802.3 frame'              "$dump" -q
has '802.3 padding'          "$stp" 'trailing bytes   : 8, padding'       "$dump" -q

printf 'vlan, ipv6 and icmpv6\n'
has 'vlan tag'               "$echo6" 'vlan tag         : id 100, priority 1' "$dump" -q
has 'ipv6 source'            "$echo6" 'source           : 2001:db8::1'     "$dump" -q
has 'icmpv6 type'            "$echo6" 'type             : 128 (echo request)' "$dump" -q
has 'icmpv6 checksum'        "$echo6" 'checksum         : 0xe378 (valid)'  "$dump" -q
has 'ipv6 needs a checksum'  "$v6nocsum" 'invalid, IPv6 requires a checksum' "$dump" -q
has 'ipv6 trailing bytes'    "$padded6" 'trailing bytes   : 6'               "$dump" -q
lacks 'ipv6 without payload' "$empty6" 'source port'                         "$dump" -q -l ip
has 'routing header checksum' "$enroute6" 'checksum         : 0xcbdd (valid)' "$dump" -q -l ip
has 'segment routing checksum' "$segments6" 'checksum         : 0xcbdd (valid)' "$dump" -q -l ip
has 'finished route checksum' "$arrived6" 'checksum         : 0xcbdd (valid)' "$dump" -q -l ip
has 'unknown routing type'   "$unknown6" 'checksum         : 0xcbdd (not verified)' "$dump" -q -l ip
has 'ipv6 first fragment'    "$frag6" 'checksum         : 0x1234 (not verified)' "$dump" -q -l ip
has 'ipv6 later fragment'    "$rest6" 'offset 16, upper layer header is elsewhere' "$dump" -q -l ip

printf 'malformed input\n'
has 'short ipv4 header'      '00 11 22 33 44 55 aa bb cc dd ee ff 08 00 45 00 00' \
                             'truncated' "$dump" -q
has 'short tcp options'      '50 00 00 50 00 00 00 00 00 00 00 00 a0 02 00 00 00 00 00 00 02' \
                             'truncated' "$dump" -q -l tcp
has 'bad tcp option length'  '50 00 00 50 00 00 00 00 00 00 00 00 60 02 00 00 00 00 00 00 02 09 00 00' \
                             'malformed' "$dump" -q -l tcp
exits 'empty input'        2 ''                "$dump"
exits 'unknown layer'      2 "$syn"            "$dump" -l ppp

printf 'interfaces\n'
checks=$((checks + 1))
if "$ifinfo" >/dev/null 2>&1; then
  printf 'ok    interface report\n'
else
  printf 'FAIL  interface report exited %s\n' "$?"
  failures=$((failures + 1))
fi
exits 'unknown interface'  1 '' "$ifinfo" definitely-not-an-interface
exits 'one of two unknown' 1 '' "$ifinfo" lo definitely-not-an-interface

printf '\n%s check%s, %s failure%s\n' "$checks" "$([ "$checks" -eq 1 ] || echo s)" \
  "$failures" "$([ "$failures" -eq 1 ] || echo s)"

[ "$failures" -eq 0 ]
