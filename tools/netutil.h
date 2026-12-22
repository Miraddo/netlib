/*
 * netutil.h - small helpers shared by the netlib command line tools.
 *
 * The helpers deliberately stay free of any protocol state so every tool can
 * use them without pulling in the rest of the library.
 */
#ifndef NETLIB_NETUTIL_H
#define NETLIB_NETUTIL_H

#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>

/* Largest frame the tools accept, big enough for a 9000 byte jumbo frame. */
#define NU_MAX_FRAME 65536

/* Longest line of hex text, room for a whole frame written as "0x45, 0x00". */
#define NU_MAX_LINE (8 * NU_MAX_FRAME)

/*
 * Internet checksum, RFC 1071.
 *
 * nu_sum() returns a folded partial sum so several buffers can be chained,
 * for example a pseudo header followed by a segment. Only the last buffer of
 * a chain may have an odd length, an odd length in the middle would shift the
 * alignment of every following byte.
 *
 * nu_fold() turns a partial sum into the value that belongs on the wire, read
 * as a big endian 16 bit field. Running it over data that already carries a
 * correct checksum yields 0.
 */
uint32_t nu_sum(const void *data, size_t len, uint32_t seed);
uint16_t nu_fold(uint32_t sum);
uint16_t nu_checksum(const void *data, size_t len);

/*
 * Input of a tool: raw bytes, or hex text the way people and capture tools
 * write it.
 *
 * Bytes come in runs of an even number of hex digits, set apart by blanks or
 * by ':' '-' ',' '.', with or without a "0x" in front. '#', ';' and '|' start
 * a comment.
 *
 * A line may start with its offset, either with a ':' behind it as tcpdump and
 * xxd print it, or followed by two blanks as hexdump -C, wireshark and
 * nu_hexdump() do. One such line makes the text a dump, and then
 *
 *   - every line of bytes needs an offset, and it has to match the bytes before
 *     it, so a line lost while copying does not go unnoticed,
 *   - an offset of zero starts the next frame, one text can hold several,
 *   - the ascii column is skipped, and so is a line that is not hex, such as
 *     the summary tcpdump prints above each packet.
 */
typedef struct {
  const char *name;      /* the path, or "standard input" */
  char problem[96];      /* why the last call failed */
  size_t line_number;    /* the line it failed on, 0 when it is not about one */
  FILE *fp;
  int binary;
  int labelled;          /* the text turned out to be a dump */
  int held;              /* line belongs to the next frame, still unread */
  char *line;
  size_t line_len;
} nu_input;

/* Opens path, or standard input when path is NULL or "-". Returns 0, or -1
 * with the problem set. There is nothing to close after a failure. */
int nu_open(nu_input *in, const char *path, int binary);
void nu_close(nu_input *in);

/* Reads the next frame, raw input is always a single one. Returns its length,
 * 0 when there are no more, or -1 with the problem set. */
ssize_t nu_next_frame(nu_input *in, uint8_t *out, size_t out_len);

/* Prints the problem to standard error as "tool: input:line: problem". */
void nu_complain(const nu_input *in, const char *tool);

/* Classic 16 bytes per line dump with an ascii column. */
void nu_hexdump(FILE *out, const uint8_t *data, size_t len, unsigned indent);

/* Formatting helpers. Each returns a pointer into a small ring of static
 * buffers, so a handful of calls may be mixed in one printf(), but the result
 * must not be stored for later. */
const char *nu_mac(const uint8_t mac[6]);
const char *nu_ipv4(const uint8_t addr[4]);
const char *nu_ipv6(const uint8_t addr[16]);

/* Names for well known numbers, never NULL. */
const char *nu_ether_type_name(uint16_t ether_type);
const char *nu_ip_proto_name(uint8_t proto);

/* Report layout used by the tools: a section title and its "name : value"
 * fields, both indented by indent levels of two spaces. */
void nu_section(unsigned indent, const char *fmt, ...);
void nu_field(unsigned indent, const char *name, const char *fmt, ...);

#endif /* NETLIB_NETUTIL_H */
