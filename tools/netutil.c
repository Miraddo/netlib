#include "netutil.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint32_t nu_sum(const void *data, size_t len, uint32_t seed) {
  const uint8_t *bytes = data;
  /* Wide enough that neither the length nor the seed can carry out of it. */
  uint64_t sum = seed;
  size_t i;

  for (i = 0; i + 1 < len; i += 2)
    sum += (uint32_t)bytes[i] << 8 | bytes[i + 1];

  /* A trailing odd byte is padded on the right with a zero byte. */
  if (i < len)
    sum += (uint32_t)bytes[i] << 8;

  while (sum >> 16)
    sum = (sum & 0xffff) + (sum >> 16);

  return (uint32_t)sum;
}

uint16_t nu_fold(uint32_t sum) {
  while (sum >> 16)
    sum = (sum & 0xffff) + (sum >> 16);

  return (uint16_t)~sum;
}

uint16_t nu_checksum(const void *data, size_t len) {
  return nu_fold(nu_sum(data, len, 0));
}

static int hex_value(unsigned char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;

  return -1;
}

/* Notes what went wrong and where. Always returns -1. */
static int fail(nu_input *in, size_t line_number, const char *fmt, ...) {
  va_list args;

  va_start(args, fmt);
  vsnprintf(in->problem, sizeof(in->problem), fmt, args);
  va_end(args);
  in->line_number = line_number;

  return -1;
}

int nu_open(nu_input *in, const char *path, int binary) {
  int standard = !path || strcmp(path, "-") == 0;

  memset(in, 0, sizeof(*in));
  in->name = standard ? "standard input" : path;
  in->binary = binary;

  in->fp = standard ? stdin : fopen(path, binary ? "rb" : "r");
  if (!in->fp)
    return fail(in, 0, "%s", strerror(errno));

  in->line = malloc(NU_MAX_LINE);
  if (!in->line) {
    fail(in, 0, "%s", strerror(errno));
    nu_close(in);
    return -1;
  }

  return 0;
}

void nu_close(nu_input *in) {
  if (in->fp && in->fp != stdin)
    fclose(in->fp);
  free(in->line);
  in->fp = NULL;
  in->line = NULL;
}

void nu_complain(const nu_input *in, const char *tool) {
  /* Whatever was decoded before the problem belongs in front of it. */
  fflush(stdout);

  if (in->line_number > 0)
    fprintf(stderr, "%s: %s:%zu: %s\n", tool, in->name, in->line_number, in->problem);
  else
    fprintf(stderr, "%s: %s: %s\n", tool, in->name, in->problem);
}

/* Reads one line, without its newline. Returns 1, 0 at the end of the input,
 * or -1 with the problem set. */
static int read_line(nu_input *in) {
  int c = EOF;

  in->line_len = 0;
  while (!feof(in->fp) && (c = getc(in->fp)) != EOF && c != '\n') {
    if (in->line_len == NU_MAX_LINE)
      return fail(in, in->line_number + 1, "line is too long to be hex text");
    in->line[in->line_len++] = (char)c;
  }

  if (ferror(in->fp))
    return fail(in, 0, "%s", strerror(errno));
  if (c == EOF && in->line_len == 0)
    return 0;

  in->line_number++;
  return 1;
}

/* Length of the offset label a line starts with, 0 when there is none. Without
 * the ':' a label looks just like data, so it takes two blanks behind it, and
 * the first one of a text has to be zero. */
static size_t offset_label(const char *text, size_t len, int labelled, int first,
                           size_t *offset) {
  int prefixed = len > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X');
  size_t start = prefixed ? 2 : 0;
  size_t i = start;

  *offset = 0;
  while (i < len && i - start < 8 && hex_value((unsigned char)text[i]) >= 0)
    *offset = *offset << 4 | (size_t)hex_value((unsigned char)text[i++]);
  if (i - start < 4)
    return 0;

  if (i < len && text[i] == ':')
    return i + 1 == len || isspace((unsigned char)text[i + 1]) ? i + 1 : 0;

  if (prefixed || !(labelled || (first && *offset == 0)))
    return 0;

  /* hexdump -C closes with the total length on a line of its own. */
  if (i == len)
    return labelled ? i : 0;

  return i + 1 < len && isspace((unsigned char)text[i]) && isspace((unsigned char)text[i + 1])
             ? i
             : 0;
}

enum { NOT_HEX = -1, NO_ROOM = -2 };

/* Parses the bytes on one line. Returns how many there were, or one of the
 * values above. */
static ssize_t parse_bytes(const char *text, size_t len, int labelled, uint8_t *out,
                           size_t out_len) {
  size_t i = 0, written = 0;

  while (i < len) {
    size_t gap = i;
    while (i < len && isspace((unsigned char)text[i]))
      i++;
    gap = i - gap;

    /* The ascii column of a dump. It follows two blanks behind a full line of
     * sixteen bytes, and a shorter line is padded to the same width. */
    if (labelled && written > 0 && (gap > 2 || (gap == 2 && written >= 16)))
      break;

    if (i == len || text[i] == '#' || text[i] == ';' || text[i] == '|')
      break;

    if (text[i] == ':' || text[i] == '-' || text[i] == ',' || text[i] == '.') {
      i++;
      continue;
    }

    if (text[i] == '0' && i + 1 < len && (text[i + 1] == 'x' || text[i + 1] == 'X'))
      i += 2;

    size_t start = i;
    while (i < len && hex_value((unsigned char)text[i]) >= 0)
      i++;
    if (i == start || (i - start) % 2 != 0)
      return NOT_HEX;

    for (; start < i; start += 2) {
      if (written == out_len)
        return NO_ROOM;
      out[written++] = (uint8_t)(hex_value((unsigned char)text[start]) << 4 |
                                 hex_value((unsigned char)text[start + 1]));
    }
  }

  return (ssize_t)written;
}

static ssize_t next_binary(nu_input *in, uint8_t *out, size_t out_len) {
  size_t got = fread(out, 1, out_len, in->fp);

  /* Anything left in the stream would be silently dropped. */
  if (got == out_len && getc(in->fp) != EOF)
    return fail(in, 0, "frame is larger than %zu bytes", out_len);
  if (ferror(in->fp))
    return fail(in, 0, "%s", strerror(errno));

  return (ssize_t)got;
}

ssize_t nu_next_frame(nu_input *in, uint8_t *out, size_t out_len) {
  size_t got = 0;    /* bytes of this frame so far */
  size_t base = 0;   /* offset its first line starts at */
  size_t stray = 0;  /* first line that is not hex, fine only in a dump */
  int status;

  if (in->binary)
    return next_binary(in, out, out_len);

  while ((status = in->held ? 1 : read_line(in)) > 0) {
    const char *text = in->line;
    size_t len = in->line_len;

    in->held = 0;
    while (len > 0 && isspace((unsigned char)*text)) {
      text++;
      len--;
    }

    size_t offset;
    size_t label = offset_label(text, len, in->labelled, got == 0, &offset);

    /* With -vv tcpdump dumps some options by themselves in the middle of its
     * summary. They sit deeper than the packet, which gets a single tab. */
    if (label > 0 && text[1] == 'x' && in->line[0] == '\t' && in->line[1] == ' ')
      continue;

    if (label > 0) {
      if (got > 0 && !in->labelled)
        return fail(in, in->line_number, "offset label after bytes that have none");
      if (got > 0 && offset == 0) {
        in->held = 1;
        break;
      }
      if (got == 0)
        base = offset;
      if (offset != base + got)
        return fail(in, in->line_number, "offset 0x%04zx where 0x%04zx should follow, "
                    "a line is missing or damaged", offset, base + got);
      in->labelled = 1;
    }

    ssize_t n = parse_bytes(text + label, len - label, label > 0, out + got, out_len - got);
    if (n == NO_ROOM)
      return fail(in, in->line_number, "frame is larger than %zu bytes", out_len);

    if (n == NOT_HEX) {
      if (label > 0 || (got > 0 && !in->labelled))
        return fail(in, in->line_number, "not valid hex");
      if (stray == 0)
        stray = in->line_number;
      continue;
    }

    if (n > 0 && label == 0) {
      if (in->labelled)
        return fail(in, in->line_number, "bytes without an offset label");
      if (stray > 0)
        return fail(in, stray, "not valid hex");
    }

    got += (size_t)n;
  }

  if (status < 0)
    return -1;
  if (stray > 0 && !in->labelled)
    return fail(in, stray, "not valid hex");

  return (ssize_t)got;
}

void nu_hexdump(FILE *out, const uint8_t *data, size_t len, unsigned indent) {
  for (size_t offset = 0; offset < len; offset += 16) {
    size_t line = len - offset < 16 ? len - offset : 16;

    fprintf(out, "%*s%04zx  ", (int)(indent * 2), "", offset);
    for (size_t i = 0; i < 16; i++) {
      if (i < line)
        fprintf(out, "%02x ", data[offset + i]);
      else
        fputs("   ", out);
      if (i == 7)
        fputc(' ', out);
    }

    fputs(" |", out);
    for (size_t i = 0; i < line; i++) {
      unsigned char c = data[offset + i];
      fputc(isprint(c) ? c : '.', out);
    }
    fputs("|\n", out);
  }
}

/* Small rings of buffers so that a source and a destination address can be
 * formatted in the same printf() call. */
#define NU_RING 4

const char *nu_mac(const uint8_t mac[6]) {
  static char buf[NU_RING][18];
  static unsigned next;
  char *slot = buf[next++ % NU_RING];

  snprintf(slot, sizeof(buf[0]), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2],
           mac[3], mac[4], mac[5]);

  return slot;
}

const char *nu_ipv4(const uint8_t addr[4]) {
  static char buf[NU_RING][16];
  static unsigned next;
  char *slot = buf[next++ % NU_RING];

  snprintf(slot, sizeof(buf[0]), "%u.%u.%u.%u", addr[0], addr[1], addr[2], addr[3]);

  return slot;
}

const char *nu_ipv6(const uint8_t addr[16]) {
  static char buf[NU_RING][40];
  static unsigned next;
  char *slot = buf[next++ % NU_RING];

  /* RFC 5952 shortens the longest run of zero groups to "::". */
  uint16_t group[8];
  for (int i = 0; i < 8; i++)
    group[i] = (uint16_t)(addr[i * 2] << 8 | addr[i * 2 + 1]);

  int best = -1, best_len = 0;
  for (int i = 0; i < 8; i++) {
    if (group[i] != 0)
      continue;
    int run = 0;
    while (i + run < 8 && group[i + run] == 0)
      run++;
    if (run > best_len) {
      best = i;
      best_len = run;
    }
    i += run - 1;
  }
  if (best_len < 2)
    best = -1;

  size_t used = 0;
  int i = 0;
  while (i < 8) {
    if (i == best) {
      /* The "::" carries the separator on both of its sides. */
      used += (size_t)snprintf(slot + used, sizeof(buf[0]) - used, "::");
      i += best_len;
      continue;
    }
    used += (size_t)snprintf(slot + used, sizeof(buf[0]) - used, "%x", group[i]);
    i++;
    if (i < 8 && i != best)
      used += (size_t)snprintf(slot + used, sizeof(buf[0]) - used, ":");
  }

  return slot;
}

const char *nu_ether_type_name(uint16_t ether_type) {
  switch (ether_type) {
  case 0x0800: return "IPv4";
  case 0x0806: return "ARP";
  case 0x8035: return "RARP";
  case 0x8100: return "802.1Q VLAN";
  case 0x86dd: return "IPv6";
  case 0x8808: return "Ethernet flow control";
  case 0x8847: return "MPLS unicast";
  case 0x8863: return "PPPoE discovery";
  case 0x8864: return "PPPoE session";
  case 0x88a8: return "802.1ad QinQ";
  case 0x88cc: return "LLDP";
  case 0x88f7: return "PTP";
  default: return "unknown";
  }
}

const char *nu_ip_proto_name(uint8_t proto) {
  switch (proto) {
  case 0: return "HOPOPT";
  case 1: return "ICMP";
  case 2: return "IGMP";
  case 4: return "IPv4";
  case 6: return "TCP";
  case 17: return "UDP";
  case 41: return "IPv6";
  case 43: return "IPv6 route";
  case 44: return "IPv6 fragment";
  case 47: return "GRE";
  case 50: return "ESP";
  case 51: return "AH";
  case 58: return "ICMPv6";
  case 59: return "IPv6 no next header";
  case 60: return "IPv6 destination options";
  case 89: return "OSPF";
  case 103: return "PIM";
  case 112: return "VRRP";
  case 132: return "SCTP";
  case 136: return "UDPLite";
  default: return "unknown";
  }
}

void nu_section(unsigned indent, const char *fmt, ...) {
  va_list args;

  printf("%*s", (int)(indent * 2), "");
  va_start(args, fmt);
  vprintf(fmt, args);
  va_end(args);
  putchar('\n');
}

void nu_field(unsigned indent, const char *name, const char *fmt, ...) {
  va_list args;

  printf("%*s%-16s : ", (int)(indent * 2), "", name);
  va_start(args, fmt);
  vprintf(fmt, args);
  va_end(args);
  putchar('\n');
}
