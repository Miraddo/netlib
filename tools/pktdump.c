/*
 * netdump - decodes frames or packets given as hex text or raw bytes.
 *
 * The decoder reads every field by offset instead of casting kernel structs
 * over the buffer, which keeps it independent of the host byte order and of
 * the headers a given system happens to ship. Header checksums are verified
 * whenever the buffer holds the whole packet the length fields announce.
 *
 * Layout and field names follow the specifications kept in docs/rfc:
 * IPv4 and TCP in rfc0793 and rfc1122, the TCP options in rfc1323 (window
 * scale, timestamps), rfc2018 (selective acknowledgment), rfc1146
 * (alternate checksum), rfc1644 (transaction extensions) and rfc2385 (md5),
 * ARP in rfc0826, IPv6 in rfc2460.
 */
#include "netutil.h"

#include <string.h>
#include <unistd.h>

static int quiet; /* -q, leave the payload dump out */

static void usage(FILE *out, const char *name) {
  fprintf(out,
          "usage: %s [-b] [-q] [-l layer] [-h] [file]\n"
          "\n"
          "Decodes frames or packets and prints their headers.\n"
          "Without a file the bytes are read from standard input as hex text,\n"
          "either written by hand or the output of \"tcpdump -x\" or \"-xx\".\n"
          "\n"
          "  -b         read one raw binary frame instead of hex text\n"
          "  -l layer   first header in the buffer: eth, ip, tcp, udp, icmp\n"
          "             (default eth, or ip when a valid IP header comes first)\n"
          "  -q         do not dump the payload bytes\n"
          "  -h         print this help\n",
          name);
}

/* Reports a header that the buffer cannot hold. */
static void truncated(unsigned indent, const char *what, size_t have, size_t need) {
  nu_field(indent, "truncated", "%s needs %zu byte%s, only %zu left", what, need,
           need == 1 ? "" : "s", have);
}

static void dump_payload(const uint8_t *data, size_t len, size_t claimed, unsigned indent) {
  if (len == 0 && claimed == 0)
    return;

  if (claimed > len)
    nu_field(indent, "payload", "%zu byte%s, %zu captured", claimed,
             claimed == 1 ? "" : "s", len);
  else
    nu_field(indent, "payload", "%zu byte%s", len, len == 1 ? "" : "s");

  if (!quiet && len > 0)
    nu_hexdump(stdout, data, len, indent + 1);
}

static uint16_t be16(const uint8_t *p) {
  return (uint16_t)(p[0] << 8 | p[1]);
}

static uint32_t be32(const uint8_t *p) {
  return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

/* Pseudo headers of rfc0793 section 3.1 and rfc2460 section 8.1. */
static uint32_t pseudo_ipv4(const uint8_t src[4], const uint8_t dst[4], uint8_t proto,
                            uint16_t upper_len) {
  uint8_t buf[12];

  memcpy(buf, src, 4);
  memcpy(buf + 4, dst, 4);
  buf[8] = 0;
  buf[9] = proto;
  buf[10] = (uint8_t)(upper_len >> 8);
  buf[11] = (uint8_t)upper_len;

  return nu_sum(buf, sizeof(buf), 0);
}

static uint32_t pseudo_ipv6(const uint8_t src[16], const uint8_t dst[16], uint8_t proto,
                            uint32_t upper_len) {
  uint8_t buf[40];

  memcpy(buf, src, 16);
  memcpy(buf + 16, dst, 16);
  buf[32] = (uint8_t)(upper_len >> 24);
  buf[33] = (uint8_t)(upper_len >> 16);
  buf[34] = (uint8_t)(upper_len >> 8);
  buf[35] = (uint8_t)upper_len;
  buf[36] = 0;
  buf[37] = 0;
  buf[38] = 0;
  buf[39] = proto;

  return nu_sum(buf, sizeof(buf), 0);
}

/* Prints a checksum field and what it is worth. sum covers all the checksum
 * does, the field itself included, so a correct one folds to zero. */
static void checksum_field(uint16_t field, uint32_t sum, int udp, unsigned indent) {
  if (nu_fold(sum) == 0) {
    nu_field(indent, "checksum", "0x%04x (valid)", field);
    return;
  }

  /* Adding the complement takes the field back out of the sum. */
  uint16_t expected = nu_fold(sum + (uint16_t)~field);

  /* rfc0768 sends a zero as all ones, a zero there means no checksum at all. */
  if (udp && expected == 0)
    expected = 0xffff;

  nu_field(indent, "checksum", "0x%04x (invalid, expected 0x%04x)", field, expected);
}

/* What an upper layer decoder needs to know about the packet carrying it. The
 * bytes it is handed are already cut to the length that packet announces. */
typedef struct {
  int ipv6;          /* the packet is IPv6, which has stricter rules */
  int complete;      /* nothing is missing, neither cut off nor in a fragment */
  int has_pseudo;    /* the pseudo header sum below is usable */
  uint32_t pseudo;   /* sum of the pseudo header without the length */
} carrier;

/* The tool started at the upper layer, so the buffer is all there is. */
static const carrier no_carrier = { .complete = 1 };

static void dump_tcp_options(const uint8_t *opt, size_t len, unsigned indent);
static void dump_upper(uint8_t proto, const uint8_t *data, size_t len, const carrier *from,
                       unsigned indent);

static void dump_tcp(const uint8_t *data, size_t len, const carrier *from, unsigned indent) {
  nu_section(indent, "TCP");
  if (len < 20) {
    truncated(indent + 1, "the TCP header", len, 20);
    return;
  }

  unsigned data_offset = (data[12] >> 4) * 4u;
  uint16_t flags = (uint16_t)((data[12] & 0x01) << 8 | data[13]);
  static const struct {
    uint16_t bit;
    const char *name;
  } flag_names[] = {
    { 0x100, "NS" }, { 0x080, "CWR" }, { 0x040, "ECE" }, { 0x020, "URG" },
    { 0x010, "ACK" }, { 0x008, "PSH" }, { 0x004, "RST" }, { 0x002, "SYN" },
    { 0x001, "FIN" },
  };
  char flag_text[64];
  size_t used = 0;
  for (size_t i = 0; i < sizeof(flag_names) / sizeof(flag_names[0]); i++) {
    if (!(flags & flag_names[i].bit))
      continue;
    used += (size_t)snprintf(flag_text + used, sizeof(flag_text) - used, "%s%s",
                             used ? " " : "", flag_names[i].name);
  }
  if (used == 0)
    snprintf(flag_text, sizeof(flag_text), "none");

  nu_field(indent + 1, "source port", "%u", be16(data));
  nu_field(indent + 1, "destination port", "%u", be16(data + 2));
  nu_field(indent + 1, "sequence", "%u", be32(data + 4));
  nu_field(indent + 1, "acknowledgment", "%u", be32(data + 8));
  nu_field(indent + 1, "data offset", "%u byte%s", data_offset, data_offset == 1 ? "" : "s");
  nu_field(indent + 1, "flags", "0x%03x (%s)", flags, flag_text);
  nu_field(indent + 1, "window", "%u", be16(data + 14));

  /* The pseudo header sum still needs the segment length added to it. */
  if (from->has_pseudo && from->complete)
    checksum_field(be16(data + 16), nu_sum(data, len, from->pseudo + (uint32_t)len), 0,
                   indent + 1);
  else
    nu_field(indent + 1, "checksum", "0x%04x (not verified)", be16(data + 16));

  if (flags & 0x020)
    nu_field(indent + 1, "urgent pointer", "%u", be16(data + 18));

  if (data_offset < 20) {
    nu_field(indent + 1, "options", "invalid data offset");
    return;
  }

  if (data_offset > 20) {
    size_t option_len = data_offset - 20;
    if (option_len > len - 20) {
      truncated(indent + 1, "the TCP options", len - 20, option_len);
      return;
    }
    nu_field(indent + 1, "options", "%zu byte%s", option_len, option_len == 1 ? "" : "s");
    dump_tcp_options(data + 20, option_len, indent + 2);
  }

  if (len > data_offset)
    dump_payload(data + data_offset, len - data_offset, len - data_offset, indent + 1);
}

static void dump_tcp_options(const uint8_t *opt, size_t len, unsigned indent) {
  size_t i = 0;

  while (i < len) {
    uint8_t kind = opt[i];

    if (kind == 0) {
      nu_field(indent, "end of list", "kind 0");
      return;
    }
    if (kind == 1) {
      nu_field(indent, "no operation", "kind 1");
      i++;
      continue;
    }

    if (i + 1 >= len) {
      nu_field(indent, "malformed", "kind %u has no length byte", kind);
      return;
    }

    uint8_t option_len = opt[i + 1];
    if (option_len < 2 || i + option_len > len) {
      nu_field(indent, "malformed", "kind %u claims %u byte%s", kind, option_len,
               option_len == 1 ? "" : "s");
      return;
    }

    const uint8_t *value = opt + i + 2;
    size_t value_len = option_len - 2u;

    switch (kind) {
    case 2:
      if (value_len == 2)
        nu_field(indent, "max segment size", "%u", be16(value));
      else
        nu_field(indent, "max segment size", "malformed, %zu byte value", value_len);
      break;
    case 3:
      if (value_len == 1 && value[0] <= 14)
        nu_field(indent, "window scale", "%u (multiply by %u)", value[0], 1u << value[0]);
      else if (value_len == 1)
        /* rfc1323 section 2.3 caps the shift instead of refusing the option. */
        nu_field(indent, "window scale", "%u (over the limit, 14 is used)", value[0]);
      else
        nu_field(indent, "window scale", "malformed, %zu byte value", value_len);
      break;
    case 4:
      if (value_len == 0)
        nu_field(indent, "sack permitted", "kind 4");
      else
        nu_field(indent, "sack permitted", "malformed, %zu byte value", value_len);
      break;
    case 5:
      if (value_len % 8 == 0 && value_len > 0) {
        for (size_t b = 0; b < value_len; b += 8)
          nu_field(indent, "sack block", "%u - %u", be32(value + b), be32(value + b + 4));
      } else {
        nu_field(indent, "sack", "malformed, %zu byte value", value_len);
      }
      break;
    case 6:
      if (value_len == 4)
        nu_field(indent, "echo", "%u", be32(value));
      else
        nu_field(indent, "echo", "malformed, %zu byte value", value_len);
      break;
    case 7:
      if (value_len == 4)
        nu_field(indent, "echo reply", "%u", be32(value));
      else
        nu_field(indent, "echo reply", "malformed, %zu byte value", value_len);
      break;
    case 8:
      if (value_len == 8)
        nu_field(indent, "timestamps", "value %u, echo reply %u", be32(value),
                 be32(value + 4));
      else
        nu_field(indent, "timestamps", "malformed, %zu byte value", value_len);
      break;
    case 9:
      if (value_len == 0)
        nu_field(indent, "partial order permitted", "kind 9");
      else
        nu_field(indent, "partial order permitted", "malformed, %zu byte value", value_len);
      break;
    case 10:
      if (value_len == 1)
        nu_field(indent, "partial order profile", "start 0x%02x", value[0]);
      else
        nu_field(indent, "partial order profile", "malformed, %zu byte value", value_len);
      break;
    case 11:
      if (value_len == 4)
        nu_field(indent, "connection count", "%u", be32(value));
      else
        nu_field(indent, "connection count", "malformed, %zu byte value", value_len);
      break;
    case 12:
      if (value_len == 4)
        nu_field(indent, "connection count new", "%u", be32(value));
      else
        nu_field(indent, "connection count new", "malformed, %zu byte value", value_len);
      break;
    case 13:
      if (value_len == 4)
        nu_field(indent, "connection count echo", "%u", be32(value));
      else
        nu_field(indent, "connection count echo", "malformed, %zu byte value", value_len);
      break;
    case 14:
      if (value_len == 1)
        nu_field(indent, "alternate checksum", "algorithm %u", value[0]);
      else
        nu_field(indent, "alternate checksum", "malformed, %zu byte value", value_len);
      break;
    case 15:
      nu_field(indent, "alternate checksum data", "%zu byte%s", value_len,
               value_len == 1 ? "" : "s");
      break;
    case 19:
      nu_field(indent, "md5 signature", "%zu byte%s", value_len, value_len == 1 ? "" : "s");
      break;
    case 29:
      nu_field(indent, "authentication", "%zu byte%s", value_len, value_len == 1 ? "" : "s");
      break;
    case 34:
      nu_field(indent, "fast open cookie", "%zu byte%s", value_len,
               value_len == 1 ? "" : "s");
      break;
    default:
      nu_field(indent, "unknown option", "kind %u, %zu byte value", kind, value_len);
      break;
    }

    if (!quiet && value_len > 0 && (kind == 15 || kind == 19 || kind == 29 || kind == 34))
      nu_hexdump(stdout, value, value_len, indent + 1);

    i += option_len;
  }
}

static void dump_udp(const uint8_t *data, size_t len, const carrier *from, unsigned indent) {
  nu_section(indent, "UDP");
  if (len < 8) {
    truncated(indent + 1, "the UDP header", len, 8);
    return;
  }

  uint16_t total = be16(data + 4);
  uint16_t checksum = be16(data + 6);
  int sound = total >= 8 && total <= len;   /* the length fits what is there */
  size_t claimed = total >= 8 ? total : len;
  const char *remark = "";

  if (total < 8) {
    remark = " (invalid, the header alone takes 8)";
  } else if (total > len && from->has_pseudo && from->complete) {
    remark = " (invalid, the packet ends before that)";
    claimed = len;
  }

  nu_field(indent + 1, "source port", "%u", be16(data));
  nu_field(indent + 1, "destination port", "%u", be16(data + 2));
  nu_field(indent + 1, "length", "%u%s", total, remark);

  if (checksum == 0 && !from->ipv6) {
    /* rfc0768 lets an IPv4 sender skip the checksum. */
    nu_field(indent + 1, "checksum", "0x0000 (not used)");
  } else if (checksum == 0) {
    /* rfc2460 section 8.1 requires one over IPv6, zero is not a value. */
    nu_field(indent + 1, "checksum", "0x0000 (invalid, IPv6 requires a checksum)");
  } else if (from->has_pseudo && from->complete && sound) {
    checksum_field(checksum, nu_sum(data, total, from->pseudo + total), 1, indent + 1);
  } else {
    nu_field(indent + 1, "checksum", "0x%04x (not verified)", checksum);
  }

  /* The packet may carry more than the datagram, that part is not payload. */
  size_t end = sound ? total : len;
  if (end < len)
    nu_field(indent + 1, "trailing bytes", "%zu, past the UDP length", len - end);
  dump_payload(data + 8, end - 8, claimed - 8, indent + 1);
}

static const char *icmp4_type_name(uint8_t type) {
  switch (type) {
  case 0: return "echo reply";
  case 3: return "destination unreachable";
  case 4: return "source quench";
  case 5: return "redirect";
  case 8: return "echo request";
  case 9: return "router advertisement";
  case 10: return "router solicitation";
  case 11: return "time exceeded";
  case 12: return "parameter problem";
  case 13: return "timestamp request";
  case 14: return "timestamp reply";
  case 17: return "address mask request";
  case 18: return "address mask reply";
  default: return "unknown";
  }
}

static void dump_icmp4(const uint8_t *data, size_t len, const carrier *from, unsigned indent) {
  nu_section(indent, "ICMP");
  if (len < 8) {
    truncated(indent + 1, "the ICMP header", len, 8);
    return;
  }

  uint8_t type = data[0];

  nu_field(indent + 1, "type", "%u (%s)", type, icmp4_type_name(type));
  nu_field(indent + 1, "code", "%u", data[1]);

  /* ICMP checksums cover the message only, there is no pseudo header. */
  if (from->complete)
    checksum_field(be16(data + 2), nu_sum(data, len, 0), 0, indent + 1);
  else
    nu_field(indent + 1, "checksum", "0x%04x (not verified)", be16(data + 2));

  if (type == 0 || type == 8) {
    nu_field(indent + 1, "identifier", "%u", be16(data + 4));
    nu_field(indent + 1, "sequence", "%u", be16(data + 6));
  }

  dump_payload(data + 8, len - 8, len - 8, indent + 1);
}

static void dump_arp(const uint8_t *data, size_t len, unsigned indent) {
  nu_section(indent, "ARP");
  if (len < 8) {
    truncated(indent + 1, "the ARP header", len, 8);
    return;
  }

  uint16_t hw_type = be16(data);
  uint16_t proto_type = be16(data + 2);
  uint8_t hw_len = data[4];
  uint8_t proto_len = data[5];
  uint16_t operation = be16(data + 6);
  static const char *operations[] = { NULL, "request", "reply", "reverse request",
                                      "reverse reply" };

  nu_field(indent + 1, "hardware type", "%u%s", hw_type,
           hw_type == 1 ? " (ethernet)" : "");
  nu_field(indent + 1, "protocol type", "0x%04x (%s)", proto_type,
           nu_ether_type_name(proto_type));
  nu_field(indent + 1, "address lengths", "hardware %u, protocol %u", hw_len, proto_len);
  nu_field(indent + 1, "operation", "%u (%s)", operation,
           operation < sizeof(operations) / sizeof(operations[0]) && operations[operation]
               ? operations[operation]
               : "unknown");

  size_t need = 8u + 2u * hw_len + 2u * proto_len;
  if (len < need) {
    truncated(indent + 1, "the ARP addresses", len, need);
    return;
  }

  if (hw_type == 1 && hw_len == 6 && proto_type == 0x0800 && proto_len == 4) {
    nu_field(indent + 1, "sender", "%s, %s", nu_mac(data + 8), nu_ipv4(data + 14));
    nu_field(indent + 1, "target", "%s, %s", nu_mac(data + 18), nu_ipv4(data + 24));
  } else if (!quiet) {
    nu_hexdump(stdout, data + 8, need - 8, indent + 1);
  }

  if (len > need)
    nu_field(indent + 1, "trailing bytes", "%zu, padding or another packet", len - need);
}

/* Cuts what follows a header down to the length that header announces and
 * returns how much is left. The rest of the buffer is ethernet padding, or
 * another packet, and must not reach the upper layer. */
static size_t clamp_payload(size_t captured, size_t announced, unsigned indent) {
  if (captured > announced)
    nu_field(indent, "trailing bytes", "%zu, padding or another packet", captured - announced);
  if (captured < announced)
    nu_field(indent, "captured", "%zu of %zu payload bytes", captured, announced);

  return captured < announced ? captured : announced;
}

/* The destination a transport checksum covers. A packet still on its way along
 * a source route has the next hop in its destination field, the address it is
 * really for comes last in the loose (131) or strict (137) route option. */
static const uint8_t *ipv4_final_destination(const uint8_t *header, size_t header_len) {
  size_t i = 20;

  while (i + 2 < header_len && header[i] != 0) {
    if (header[i] == 1) {
      i++;
      continue;
    }

    size_t option_len = header[i + 1];
    if (option_len < 2 || i + option_len > header_len)
      break;

    /* The pointer moves past the option once the route is used up. */
    if ((header[i] == 131 || header[i] == 137) && option_len >= 7 &&
        header[i + 2] <= option_len)
      return header + i + option_len - 4;

    i += option_len;
  }

  return header + 16;
}

/* The same for an IPv6 routing header with segments left, rfc2460 section 8.1.
 * Returns NULL for a routing type whose layout is not known here. */
static const uint8_t *ipv6_final_destination(const uint8_t *header, size_t header_len) {
  if (header_len < 24)
    return NULL;

  switch (header[2]) {
  case 0:  /* source route, in travel order */
  case 2:  /* mobile IPv6, a single home address */
    return header + header_len - 16;
  case 4:  /* segment routing, the last segment comes first */
    return header + 8;
  default:
    return NULL;
  }
}

static void dump_ipv4(const uint8_t *data, size_t len, unsigned indent) {
  nu_section(indent, "IPv4");
  if (len < 20) {
    truncated(indent + 1, "the IPv4 header", len, 20);
    return;
  }

  unsigned header_len = (data[0] & 0x0f) * 4u;
  uint16_t total = be16(data + 2);
  uint16_t fragment = be16(data + 6);
  unsigned offset = (fragment & 0x1fff) * 8u;
  uint8_t proto = data[9];

  nu_field(indent + 1, "version", "%u%s", data[0] >> 4,
           data[0] >> 4 == 4 ? "" : " (invalid, expected 4)");
  nu_field(indent + 1, "header length", "%u bytes%s", header_len,
           header_len < 20 ? " (invalid, at least 20)" : "");
  nu_field(indent + 1, "dscp", "0x%02x", data[1] >> 2);
  nu_field(indent + 1, "ecn", "%u", data[1] & 0x03);
  nu_field(indent + 1, "total length", "%u", total);
  nu_field(indent + 1, "identification", "0x%04x (%u)", be16(data + 4), be16(data + 4));
  char ip_flags[32];
  size_t ip_flags_used = 0;
  static const struct {
    uint16_t bit;
    const char *name;
  } ip_flag_names[] = { { 0x8000, "reserved" }, { 0x4000, "DF" }, { 0x2000, "MF" } };
  for (size_t i = 0; i < sizeof(ip_flag_names) / sizeof(ip_flag_names[0]); i++) {
    if (!(fragment & ip_flag_names[i].bit))
      continue;
    ip_flags_used += (size_t)snprintf(ip_flags + ip_flags_used,
                                      sizeof(ip_flags) - ip_flags_used, "%s%s",
                                      ip_flags_used ? " " : "", ip_flag_names[i].name);
  }
  nu_field(indent + 1, "flags", "%s", ip_flags_used ? ip_flags : "none");
  nu_field(indent + 1, "fragment offset", "%u", offset);
  nu_field(indent + 1, "time to live", "%u", data[8]);
  nu_field(indent + 1, "protocol", "%u (%s)", proto, nu_ip_proto_name(proto));

  if (header_len >= 20 && header_len <= len)
    checksum_field(be16(data + 10), nu_sum(data, header_len, 0), 0, indent + 1);
  else
    nu_field(indent + 1, "checksum", "0x%04x (not verified)", be16(data + 10));
  nu_field(indent + 1, "source", "%s", nu_ipv4(data + 12));
  nu_field(indent + 1, "destination", "%s", nu_ipv4(data + 16));

  if (header_len < 20)
    return;
  if (header_len > len) {
    truncated(indent + 1, "the IPv4 header", len, header_len);
    return;
  }

  const uint8_t *destination = ipv4_final_destination(data, header_len);
  if (header_len > 20) {
    nu_field(indent + 1, "options", "%u bytes", header_len - 20);
    if (!quiet)
      nu_hexdump(stdout, data + 20, header_len - 20, indent + 2);
  }
  if (destination != data + 16)
    nu_field(indent + 1, "final destination", "%s", nu_ipv4(destination));

  if (total > 0 && total < header_len) {
    nu_field(indent + 1, "malformed", "the total length ends inside the header");
    return;
  }

  /* Segmentation offload leaves a total length of zero in captures taken on
   * the sending host, which announces nothing to go by. */
  size_t captured = len - header_len;
  size_t announced = total > 0 ? total - header_len : captured;
  size_t usable = clamp_payload(captured, announced, indent + 1);

  /* Only the first fragment carries a readable upper layer header. */
  if (offset > 0) {
    nu_field(indent + 1, "fragment", "offset %u, upper layer header is elsewhere", offset);
    dump_payload(data + header_len, usable, usable, indent + 1);
    return;
  }

  /* A first fragment holds a whole header but only part of the datagram the
   * transport checksum covers, so it can be read and not verified. */
  int more = (fragment & 0x2000) != 0;
  if (more)
    nu_field(indent + 1, "fragment", "first of several, the checksum covers them all");

  carrier from = {
    .complete = total > 0 && usable == announced && !more,
    .has_pseudo = 1,
    .pseudo = pseudo_ipv4(data + 12, destination, proto, 0),
  };

  dump_upper(proto, data + header_len, usable, &from, indent + 1);
}

static void dump_ipv6(const uint8_t *data, size_t len, unsigned indent) {
  nu_section(indent, "IPv6");
  if (len < 40) {
    truncated(indent + 1, "the IPv6 header", len, 40);
    return;
  }

  uint32_t head = be32(data);
  uint16_t payload_len = be16(data + 4);
  uint8_t next = data[6];

  nu_field(indent + 1, "version", "%u%s", head >> 28,
           head >> 28 == 6 ? "" : " (invalid, expected 6)");
  nu_field(indent + 1, "traffic class", "0x%02x", (head >> 20) & 0xff);
  nu_field(indent + 1, "flow label", "0x%05x", head & 0xfffff);
  nu_field(indent + 1, "payload length", "%u", payload_len);
  nu_field(indent + 1, "next header", "%u (%s)", next, nu_ip_proto_name(next));
  nu_field(indent + 1, "hop limit", "%u", data[7]);
  nu_field(indent + 1, "source", "%s", nu_ipv6(data + 8));
  nu_field(indent + 1, "destination", "%s", nu_ipv6(data + 24));

  /* A jumbogram keeps its length in a hop-by-hop option, rfc2675, and leaves
   * zero here. Without that header zero means there is no payload. */
  int jumbo = payload_len == 0 && next == 0;
  size_t captured = len - 40;
  size_t announced = jumbo ? captured : payload_len;
  size_t usable = clamp_payload(captured, announced, indent + 1);

  const uint8_t *at = data + 40;
  const uint8_t *destination = data + 24;
  int complete = !jumbo && usable == announced;

  /* Extension headers that share the "next header, length in eight octet
   * units" shape of rfc2460 section 4, and the fragment header, which always
   * takes eight bytes. */
  while (next == 0 || next == 43 || next == 44 || next == 60) {
    size_t ext_len = next == 44 || usable < 2 ? 8 : (at[1] + 1u) * 8u;
    if (usable < ext_len) {
      truncated(indent + 1, "an IPv6 extension header", usable, ext_len);
      return;
    }
    nu_field(indent + 1, "extension header", "%u (%s), %zu bytes", next,
             nu_ip_proto_name(next), ext_len);

    if (next == 43 && at[3] > 0) {
      destination = ipv6_final_destination(at, ext_len);
      nu_field(indent + 1, "final destination", "%s, %u segment%s left",
               destination ? nu_ipv6(destination) : "unknown", at[3], at[3] == 1 ? "" : "s");
    }

    if (next == 44) {
      unsigned offset = be16(at + 2) & 0xfff8u;
      int more = at[3] & 0x01;

      nu_field(indent + 1, "identification", "0x%08x", be32(at + 4));
      if (offset > 0) {
        nu_field(indent + 1, "fragment", "offset %u, upper layer header is elsewhere",
                 offset);
        dump_payload(at + 8, usable - 8, usable - 8, indent + 1);
        return;
      }
      if (more) {
        nu_field(indent + 1, "fragment", "first of several, the checksum covers them all");
        complete = 0;
      }
    }

    next = at[0];
    at += ext_len;
    usable -= ext_len;
  }

  carrier from = {
    .ipv6 = 1,
    .complete = complete,
    .has_pseudo = destination != NULL,
    .pseudo = destination ? pseudo_ipv6(data + 8, destination, next, 0) : 0,
  };

  dump_upper(next, at, usable, &from, indent + 1);
}

static void dump_icmp6(const uint8_t *data, size_t len, const carrier *from, unsigned indent) {
  nu_section(indent, "ICMPv6");
  if (len < 4) {
    truncated(indent + 1, "the ICMPv6 header", len, 4);
    return;
  }

  static const struct {
    uint8_t type;
    const char *name;
  } types[] = {
    { 1, "destination unreachable" }, { 2, "packet too big" }, { 3, "time exceeded" },
    { 4, "parameter problem" },       { 128, "echo request" }, { 129, "echo reply" },
    { 133, "router solicitation" },   { 134, "router advertisement" },
    { 135, "neighbor solicitation" }, { 136, "neighbor advertisement" },
  };
  const char *name = "unknown";
  for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
    if (types[i].type == data[0])
      name = types[i].name;
  }

  nu_field(indent + 1, "type", "%u (%s)", data[0], name);
  nu_field(indent + 1, "code", "%u", data[1]);

  /* Unlike ICMP for IPv4 this checksum does cover a pseudo header. */
  if (from->has_pseudo && from->complete)
    checksum_field(be16(data + 2), nu_sum(data, len, from->pseudo + (uint32_t)len), 0,
                   indent + 1);
  else
    nu_field(indent + 1, "checksum", "0x%04x (not verified)", be16(data + 2));

  dump_payload(data + 4, len - 4, len - 4, indent + 1);
}

static void dump_upper(uint8_t proto, const uint8_t *data, size_t len, const carrier *from,
                       unsigned indent) {
  switch (proto) {
  case 1:
    dump_icmp4(data, len, from, indent);
    break;
  case 6:
    dump_tcp(data, len, from, indent);
    break;
  case 17:
    dump_udp(data, len, from, indent);
    break;
  case 58:
    dump_icmp6(data, len, from, indent);
    break;
  default:
    nu_section(indent, "%s", nu_ip_proto_name(proto));
    dump_payload(data, len, len, indent + 1);
    break;
  }
}

static void dump_ethernet(const uint8_t *data, size_t len, unsigned indent) {
  nu_section(indent, "Ethernet II");
  if (len < 14) {
    truncated(indent + 1, "the ethernet header", len, 14);
    return;
  }

  int broadcast = 1;
  for (int i = 0; i < 6; i++)
    broadcast = broadcast && data[i] == 0xff;
  nu_field(indent + 1, "destination", "%s%s", nu_mac(data),
           broadcast ? " (broadcast)" : data[0] & 0x01 ? " (multicast)" : "");
  nu_field(indent + 1, "source", "%s", nu_mac(data + 6));

  size_t at = 12;
  uint16_t ether_type = be16(data + at);
  at += 2;

  /* 802.1Q and 802.1ad insert four bytes per tag before the real type. */
  while (ether_type == 0x8100 || ether_type == 0x88a8) {
    if (len < at + 4) {
      nu_field(indent + 1, "ethertype", "0x%04x (%s)", ether_type,
               nu_ether_type_name(ether_type));
      truncated(indent + 1, "a vlan tag", len - at, 4);
      return;
    }
    uint16_t tag = be16(data + at);
    nu_field(indent + 1, ether_type == 0x8100 ? "vlan tag" : "service tag",
             "id %u, priority %u%s", tag & 0x0fff, tag >> 13,
             tag & 0x1000 ? ", drop eligible" : "");
    at += 2;
    ether_type = be16(data + at);
    at += 2;
  }

  nu_field(indent + 1, "ethertype", "0x%04x (%s)", ether_type,
           nu_ether_type_name(ether_type));

  const uint8_t *payload = data + at;
  size_t payload_len = len - at;

  switch (ether_type) {
  case 0x0800:
    dump_ipv4(payload, payload_len, indent + 1);
    break;
  case 0x0806:
  case 0x8035:
    dump_arp(payload, payload_len, indent + 1);
    break;
  case 0x86dd:
    dump_ipv6(payload, payload_len, indent + 1);
    break;
  default:
    if (ether_type <= 1500) {
      nu_field(indent + 1, "note", "the field is a length, this is an 802.3 frame");
      payload_len = clamp_payload(payload_len, ether_type, indent + 1);
    }
    dump_payload(payload, payload_len, payload_len, indent + 1);
    break;
  }
}

/* Whether the bytes start with an IP header rather than an ethernet one, which
 * is what "tcpdump -x" prints. An IPv4 header proves itself by its checksum.
 * IPv6 has none, and a sending host may leave the IPv4 one to the network card.
 * The length has to match then, and there must not be a known ethertype where
 * an ethernet header would have it. */
static int starts_at_ip(const uint8_t *data, size_t len) {
  unsigned version = data[0] >> 4;
  size_t header_len = version == 4 ? (data[0] & 0x0f) * 4u : 40;

  if ((version != 4 && version != 6) || header_len < 20 || header_len > len)
    return 0;
  if (version == 4 && nu_checksum(data, header_len) == 0)
    return 1;

  size_t total = version == 4 ? be16(data + 2) : 40u + be16(data + 4);
  return total == len && strcmp(nu_ether_type_name(be16(data + 12)), "unknown") == 0;
}

static void dump_frame(const uint8_t *data, size_t len, const char *layer) {
  nu_field(0, "frame length", "%zu byte%s", len, len == 1 ? "" : "s");

  if (!layer)
    layer = starts_at_ip(data, len) ? "ip" : "eth";

  if (strcmp(layer, "eth") == 0)
    dump_ethernet(data, len, 0);
  else if (strcmp(layer, "ip") == 0 && data[0] >> 4 == 6)
    dump_ipv6(data, len, 0);
  else if (strcmp(layer, "ip") == 0)
    dump_ipv4(data, len, 0);
  else if (strcmp(layer, "tcp") == 0)
    dump_tcp(data, len, &no_carrier, 0);
  else if (strcmp(layer, "udp") == 0)
    dump_udp(data, len, &no_carrier, 0);
  else
    dump_icmp4(data, len, &no_carrier, 0);
}

int main(int argc, char **argv) {
  const char *layer = NULL;
  int binary = 0, opt;

  while ((opt = getopt(argc, argv, "bql:h")) != -1) {
    switch (opt) {
    case 'b':
      binary = 1;
      break;
    case 'q':
      quiet = 1;
      break;
    case 'l':
      layer = optarg;
      break;
    case 'h':
      usage(stdout, argv[0]);
      return 0;
    default:
      usage(stderr, argv[0]);
      return 2;
    }
  }

  if (argc - optind > 1) {
    usage(stderr, argv[0]);
    return 2;
  }

  if (layer && strcmp(layer, "eth") != 0 && strcmp(layer, "ip") != 0 &&
      strcmp(layer, "tcp") != 0 && strcmp(layer, "udp") != 0 && strcmp(layer, "icmp") != 0) {
    fprintf(stderr, "%s: unknown layer '%s'\n", argv[0], layer);
    return 2;
  }

  nu_input in;
  if (nu_open(&in, optind < argc ? argv[optind] : NULL, binary) < 0) {
    nu_complain(&in, argv[0]);
    return 2;
  }

  static uint8_t buf[NU_MAX_FRAME];
  size_t frames = 0;
  ssize_t len;
  while ((len = nu_next_frame(&in, buf, sizeof(buf))) > 0) {
    if (frames++ > 0)
      putchar('\n');
    dump_frame(buf, (size_t)len, layer);
  }

  if (len < 0)
    nu_complain(&in, argv[0]);
  else if (frames == 0)
    fprintf(stderr, "%s: empty input\n", argv[0]);
  nu_close(&in);

  return len < 0 || frames == 0 ? 2 : 0;
}
