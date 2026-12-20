/*
 * ftp_data.c
 *
 * Copyright (C) 2011-26 - ntop.org
 *
 * nDPI is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * nDPI is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with nDPI.  If not, see <http://www.gnu.org/licenses/>.
 *
 */

#include "ndpi_protocol_ids.h"

#define NDPI_CURRENT_PROTO NDPI_PROTOCOL_FTP_DATA

#include "ndpi_api.h"
#include "ndpi_private.h"

/* *************************************************************** */

static void ftp_data_set_detected(struct ndpi_detection_module_struct *ndpi_struct,
                                  struct ndpi_flow_struct *flow,
                                  ndpi_confidence_t confidence) {
  ndpi_set_detected_protocol(ndpi_struct, &flow->core,
                             NDPI_PROTOCOL_FTP_DATA, NDPI_PROTOCOL_UNKNOWN,
                             confidence);
}

/* *************************************************************** */

/*
 * Unix-style ("ls -l") listing line:
 *   <type><rwx><rwx><rwx><sep>...
 * type: one of "-dlcbps"
 * permission triplets: [r-][w-][x-], with setuid/setgid (s, S) on the owner/
 * group triplets and sticky bit (t, T) on the other one
 * sep: ' ', or the ACL ('+'), SELinux ('.') or extended attributes ('@') marker
 */
static int ftp_data_is_unix_listing_line(const u_int8_t *p, u_int32_t len) {
  int i;

  if(len <= 10 || p[0] == '\0' || strchr("-dlcbps", p[0]) == NULL)
    return 0;

  for(i = 0; i < 3; i++) {
    u_int8_t r = p[1 + i * 3], w = p[2 + i * 3], x = p[3 + i * 3];

    if((r != 'r' && r != '-') || (w != 'w' && w != '-'))
      return 0;
    if(x != 'x' && x != '-' &&
       !(i < 2 && (x == 's' || x == 'S')) &&
       !(i == 2 && (x == 't' || x == 'T')))
      return 0;
  }

  return (p[10] == ' ' || p[10] == '+' || p[10] == '.' || p[10] == '@');
}

/*
 * Unix-style listing, optionally preceded by a "total <blocks>" line
 */
static int ftp_data_is_unix_listing(const u_int8_t *p, u_int32_t len) {
  u_int32_t i;

  if(len > 6 && memcmp(p, "total ", 6) == 0) {
    for(i = 6; i < len && isdigit(p[i]); i++)
      ;
    if(i == 6 || i + 2 > len || p[i] != '\r' || p[i + 1] != '\n')
      return 0;
    p += i + 2, len -= i + 2;
  }

  return ftp_data_is_unix_listing_line(p, len);
}

/*
 * MLSD listing (RFC 3659): "fact=value;fact=value; name\r\n" with at least
 * the "type" fact
 */
static int ftp_data_is_mlsd_listing(const u_int8_t *p, u_int32_t len) {
  u_int32_t i, facts_len;
  int type_found = 0;

  /* Facts end at the first space, that must follow a ';' */
  for(facts_len = 0; facts_len < len && p[facts_len] != ' '; facts_len++)
    if(p[facts_len] == '\r' || p[facts_len] == '\n')
      return 0;
  if(facts_len < 7 /* "type=x;" */ || facts_len == len || p[facts_len - 1] != ';')
    return 0;

  for(i = 0; i < facts_len; ) {
    u_int32_t name_start = i;

    while(i < facts_len && (isalnum(p[i]) || p[i] == '.' || p[i] == '-'))
      i++;
    if(i == name_start || i >= facts_len || p[i] != '=')
      return 0;
    if(i - name_start == 4 && ndpi_memcasecmp(&p[name_start], "type", 4) == 0)
      type_found = 1;
    while(i < facts_len && p[i] != ';')
      i++;
    i++; /* Skip ';' */
  }

  return type_found;
}

/*
 * DOS/IIS-style listing line:
 *   "MM-DD-YY[YY]  HH:MM(AM|PM)  (<DIR>|size) name"
 */
static int ftp_data_is_dos_listing(const u_int8_t *p, u_int32_t len) {
  u_int32_t i;

  if(len < 24 ||
     !isdigit(p[0]) || !isdigit(p[1]) || p[2] != '-' ||
     !isdigit(p[3]) || !isdigit(p[4]) || p[5] != '-' ||
     !isdigit(p[6]) || !isdigit(p[7]))
    return 0;

  i = 8;
  if(isdigit(p[i]) && isdigit(p[i + 1]))
    i += 2;
  if(p[i] != ' ')
    return 0;
  while(i < len && p[i] == ' ')
    i++;

  if(i + 7 > len ||
     !isdigit(p[i]) || !isdigit(p[i + 1]) || p[i + 2] != ':' ||
     !isdigit(p[i + 3]) || !isdigit(p[i + 4]) ||
     (p[i + 5] != 'A' && p[i + 5] != 'P') || p[i + 6] != 'M')
    return 0;
  i += 7;
  if(i >= len || p[i] != ' ')
    return 0;
  while(i < len && p[i] == ' ')
    i++;

  if(i + 5 <= len && memcmp(&p[i], "<DIR>", 5) == 0)
    return 1;
  return (i < len && isdigit(p[i]));
}

static int ftp_data_is_directory_listing(struct ndpi_detection_module_struct *ndpi_struct) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  const u_int8_t *p = packet->payload;
  u_int32_t len = packet->payload_packet_len;

  return ftp_data_is_unix_listing(p, len) ||
         ftp_data_is_mlsd_listing(p, len) ||
         ftp_data_is_dos_listing(p, len);
}

/* *************************************************************** */

/*
 * Matches well-known file-format magic bytes, usually at the beginning of the
 * payload. Requires at least 256 bytes to reduce false positives.
 */
static int ftp_data_matches_file_magic(struct ndpi_detection_module_struct *ndpi_struct) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  u_int32_t payload_len = packet->payload_packet_len;
  const u_int8_t *p = packet->payload;

  if(payload_len < 256)
    return 0;

  /* 4-byte magic checks */
  if(ndpi_match_strprefix(p, payload_len, "RIFF")) return 1; /* AVI / WAV    */
  if(ndpi_match_strprefix(p, payload_len, "OggS")) return 1; /* Ogg          */
  if(ndpi_match_strprefix(p, payload_len, "Rar!")) return 1; /* RAR          */
  if(ndpi_match_strprefix(p, payload_len, "GIF8")) return 1; /* GIF          */
  if(ndpi_match_strprefix(p, payload_len, "%PDF")) return 1; /* PDF          */
  if(ndpi_match_strprefix(p, payload_len, "<htm")) return 1; /* HTML         */
  if(ndpi_match_strprefix(p, payload_len, "<!DO")) return 1; /* XML doctype  */
  if(ndpi_match_strprefix(p, payload_len, "fLaC")) return 1; /* FLAC         */
  if(ndpi_match_strprefix(p, payload_len, "WzPa")) return 1; /* Wz Patch     */
  if(ndpi_match_strprefix(p, payload_len, "TAPE")) return 1; /* BKF          */
  if(ndpi_match_strprefix(p, payload_len, "!<ar")) return 1; /* ar / .deb    */
  if(ndpi_match_strprefix(p, payload_len, "SPFI")) return 1; /* SPF          */
  if(ndpi_match_strprefix(p, payload_len, "ABIF")) return 1; /* Applied Bio  */

  /* ZIP: PK\x03\x04 */
  if(p[0] == 'P' && p[1] == 'K' && p[2] == 0x03 && p[3] == 0x04) return 1;

  /* MPEG: \x00\x00\x01\xBA */
  if(p[0] == 0x00 && p[1] == 0x00 && p[2] == 0x01 && p[3] == 0xBA) return 1;

  /* EBML (MKV/WebM): \x1A\x45\xDF\xA3 */
  if(p[0] == 0x1A && p[1] == 0x45 && p[2] == 0xDF && p[3] == 0xA3) return 1;

  /* JPEG: \xFF\xD8\xFF */
  if(p[0] == 0xFF && p[1] == 0xD8 && p[2] == 0xFF) return 1;

  /* PNG: \x89PNG */
  if(p[0] == 0x89 && p[1] == 'P' && p[2] == 'N' && p[3] == 'G') return 1;

  /* HTML starting with \x0A<!D */
  if(p[0] == 0x0A && p[1] == '<' && p[2] == '!' && p[3] == 'D') return 1;

  /* 7-Zip: 7z\xBC\xAF */
  if(p[0] == 0x37 && p[1] == 0x7A && p[2] == 0xBC && p[3] == 0xAF) return 1;

  /* gzip: \x1F\x8B\x08 */
  if(p[0] == 0x1F && p[1] == 0x8B && p[2] == 0x08) return 1;

  /* PHP: <?ph */
  if(p[0] == 0x3C && p[1] == 0x3F && p[2] == 0x70 && p[3] == 0x68) return 1;

  /* MP3 ID3v2.2/2.3/2.4 tag (major version, revision 0) */
  if(p[0] == 'I' && p[1] == 'D' && p[2] == '3' &&
     p[3] >= 0x02 && p[3] <= 0x04 && p[4] == 0x00) return 1;
  if(ndpi_match_strprefix(p, payload_len, "\xff\xfb\x90\xc0")) return 1;

  /* RPM: \xED\xAB\xEE\xDB */
  if(p[0] == 0xED && p[1] == 0xAB && p[2] == 0xEE && p[3] == 0xDB) return 1;

  /* Flash Video: FLV\x01 */
  if(p[0] == 'F' && p[1] == 'L' && p[2] == 'V' && p[3] == 0x01) return 1;

  /* MS Office compound document: \xD0\xCF\x11\xE0 */
  if(p[0] == 0xD0 && p[1] == 0xCF && p[2] == 0x11 && p[3] == 0xE0) return 1;

  /* ASP: <%@ */
  if(p[0] == 0x3C && p[1] == 0x25 && p[2] == 0x40 && p[3] == 0x20) return 1;

  /* WMS/HTML comment: <!-- */
  if(p[0] == 0x3C && p[1] == 0x21 && p[2] == 0x2D && p[3] == 0x2D) return 1;

  /* bzip2: BZh[1-9] followed by the block header magic (pi) */
  if(p[0] == 'B' && p[1] == 'Z' && p[2] == 'h' && p[3] >= '1' && p[3] <= '9' &&
     memcmp(&p[4], "\x31\x41\x59\x26\x53\x59", 6) == 0) return 1;

  /* ELF: \x7FELF */
  if(p[0] == 0x7F && p[1] == 'E' && p[2] == 'L' && p[3] == 'F') return 1;

  /* xz: \xFD7zXZ\x00 */
  if(memcmp(p, "\xFD\x37\x7A\x58\x5A\x00", 6) == 0) return 1;

  /* zstd: \x28\xB5\x2F\xFD */
  if(p[0] == 0x28 && p[1] == 0xB5 && p[2] == 0x2F && p[3] == 0xFD) return 1;

  /* ISO base media (MP4/MOV/3GP/HEIF): box size + "ftyp" */
  if(memcmp(&p[4], "ftyp", 4) == 0) return 1;

  /* tar (POSIX/GNU): "ustar" at offset 257 */
  if(payload_len >= 262 && memcmp(&p[257], "ustar", 5) == 0) return 1;

  return 0;
}

/* *************************************************************** */

static void ndpi_check_ftp_data(struct ndpi_detection_module_struct *ndpi_struct,
                                struct ndpi_flow_struct *flow) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;

  if((ndpi_struct->cfg.ftp_aggressiveness & NDPI_AGGRESSIVENESS_FTP_DATA_CONTENT) /* Feature enabled */
     && ndpi_seen_flow_beginning(flow)
     && (packet->payload_packet_len > 0)
     /* Data connection server is the FTP server (passive mode) or the FTP
        client (active mode): in both cases, it listens on a high port */
     && (ntohs(flow->core.s_port) >= 1024)) {
    if(ftp_data_matches_file_magic(ndpi_struct) ||
       ftp_data_is_directory_listing(ndpi_struct)) {
      NDPI_LOG_INFO(ndpi_struct, "found FTP_DATA (via content heuristics)\n");
      /* Content-based guess: any (non-FTP) raw file transfer would match too */
      ftp_data_set_detected(ndpi_struct, flow, NDPI_CONFIDENCE_DPI_AGGRESSIVE);
      return;
    }
  }

  NDPI_EXCLUDE_DISSECTOR(ndpi_struct, flow);
}

/* *************************************************************** */

static void ndpi_search_ftp_data(struct ndpi_detection_module_struct *ndpi_struct,
                                 struct ndpi_flow_struct *flow) {
  NDPI_LOG_DBG(ndpi_struct, "search FTP_DATA\n");
  ndpi_check_ftp_data(ndpi_struct, flow);
}

/* *************************************************************** */

void init_ftp_data_dissector(struct ndpi_detection_module_struct *ndpi_struct) {
  ndpi_register_dissector("FTP_DATA", ndpi_struct,
                          ndpi_search_ftp_data,
                          NDPI_SELECTION_BITMASK_PROTOCOL_V4_V6_TCP_WITH_PAYLOAD_WITHOUT_RETRANSMISSION,
                          DISSECTOR_LICENSE_LGPL,
                          1, NDPI_PROTOCOL_FTP_DATA);
}
