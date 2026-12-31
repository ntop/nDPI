/*
 * http.c
 *
 * Copyright (C) 2011-26 - ntop.org
 *
 * This file is part of nDPI, an open source deep packet inspection
 * library based on the OpenDPI and PACE technology by ipoque GmbH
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

#include <assert.h>
#include <errno.h>

#include "ndpi_protocol_ids.h"

#define NDPI_CURRENT_PROTO NDPI_PROTOCOL_HTTP

#include "ndpi_api.h"
#include "ndpi_private.h"

extern void ndpi_search_json(struct ndpi_detection_module_struct *ndpi_struct,
                             struct ndpi_flow_struct *flow);
extern void ndpi_search_msgpack(struct ndpi_detection_module_struct *ndpi_struct,
                                struct ndpi_flow_struct *flow);

static const char* binary_exec_file_mimes_e[] = { "exe", NULL };

/*
 * Censys ARC observed fake MP4 carriers dominated by a private ISO-BMFF
 * `uuid` box and explicitly recommends structural carrier validation:
 * https://censys.com/blog/fake-mp4-file-carries-malicious-payload/
 *
 * This detector intentionally does not use filenames, domains, User-Agent,
 * NetSupport strings, or campaign-specific UUID selectors. It only reports
 * suspicious HTTP content when the wire bytes show an MP4 `ftyp` box and an
 * oversized private box whose declared payload dominates the observed boxes.
 * Payloads are never decrypted or executed.
 */
/*
 * These limits are format-independent parser safeguards, not campaign IOCs.
 * A UUID payload must be large enough to be meaningful as a carrier, while the
 * total declaration budget prevents attacker-controlled box sizes from making
 * the per-flow parser consume unbounded state or wrap its counters.
 */
#define NDPI_MP4_UUID_MIN_PAYLOAD (1024ULL * 1024ULL)
#define NDPI_MP4_MAX_DECLARED_BYTES (64ULL * 1024ULL * 1024ULL)
#define NDPI_HTTP_MP4_EXTRA_PACKETS 32
#define NDPI_HTTP_MP4_MAX_PACKETS (20 + NDPI_HTTP_MP4_EXTRA_PACKETS)

/* ISO-BMFF stores box lengths in network byte order. */
static u_int32_t ndpi_mp4_be32(const u_int8_t *p) {
  return ((u_int32_t)p[0] << 24) | ((u_int32_t)p[1] << 16) |
         ((u_int32_t)p[2] << 8) | p[3];
}

static u_int64_t ndpi_mp4_be64(const u_int8_t *p) {
  return ((u_int64_t)ndpi_mp4_be32(p) << 32) | ndpi_mp4_be32(p + 4);
}

/*
 * Add attacker-controlled declared sizes only after checking for wraparound.
 * Returning failure lets the caller stop parsing without changing state into
 * an unsafe value.
 */
static int ndpi_mp4_add_u64(u_int64_t *value, u_int64_t increment) {
  if(increment > UINT64_MAX - *value)
    return 0;
  *value += increment;
  return 1;
}

/*
 * Feed only response-body bytes into a bounded ISO-BMFF box walker. The
 * parser keeps at most one incomplete box header in the flow and skips box
 * payloads by declared length; it never buffers the embedded payload. This
 * makes the logic usable with TCP segmentation without copying megabytes into
 * nDPI flow state.
 */
static bool ndpi_http_mp4_enabled(struct ndpi_detection_module_struct *ndpi_struct)
{
  return ndpi_struct->cfg.http_mp4_structural_detection != 0;
}

static bool ndpi_http_mp4_candidate(struct ndpi_flow_struct *flow)
{
  const char *content_type = flow->metadata.http.content_type;

  /* Candidate selection uses the MIME type only; filenames are not indicators. */
  return content_type != NULL &&
         ndpi_strncasestr(content_type, "video/mp4", strlen(content_type)) != NULL;
}

static bool ndpi_http_mp4_pending(struct ndpi_flow_struct *flow)
{
  struct ndpi_http_mp4_state *mp4 = flow->metadata.http.mp4;

  return mp4 != NULL && mp4->response_body_started && !mp4->parse_stopped &&
         !mp4->content_length_invalid && mp4->content_length_valid_count == 1 &&
         mp4->expected_body_bytes > mp4->body_bytes;
}

/* Continue beyond the normal HTTP packet budget only for a likely carrier. */
static bool ndpi_http_mp4_likely_carrier(struct ndpi_flow_struct *flow)
{
  struct ndpi_http_mp4_state *mp4 = flow->metadata.http.mp4;

  return ndpi_http_mp4_pending(flow) && mp4->ftyp_seen && mp4->uuid_box_seen &&
         !mp4->moov_seen && !mp4->mdat_seen &&
         mp4->uuid_payload_declared >= NDPI_MP4_UUID_MIN_PAYLOAD &&
         mp4->uuid_payload_declared <= mp4->expected_body_bytes &&
         mp4->uuid_payload_declared >=
           mp4->expected_body_bytes - mp4->expected_body_bytes / 10;
}

static bool ndpi_http_mp4_ensure_state(struct ndpi_detection_module_struct *ndpi_struct,
                                       struct ndpi_flow_struct *flow)
{
  if(!ndpi_http_mp4_enabled(ndpi_struct) || !ndpi_http_mp4_candidate(flow))
    return false;
  if(flow->metadata.http.mp4 != NULL)
    return true;
  flow->metadata.http.mp4 = ndpi_calloc(1, sizeof(*flow->metadata.http.mp4));
  return flow->metadata.http.mp4 != NULL;
}

static void ndpi_http_mp4_feed(struct ndpi_flow_struct *flow,
                               const u_int8_t *data, u_int32_t data_len) {
  while(data_len > 0 && !flow->metadata.http.mp4->parse_stopped) {
    u_int32_t copy_len, header_needed = 8;

    /*
     * The current box header has already been validated. Consume only its
     * declared payload, including across packet boundaries, before looking for
     * the next top-level box header.
     */
    if(flow->metadata.http.mp4->box_remaining > 0) {
      u_int64_t skip = ndpi_min((u_int64_t)data_len,
                                flow->metadata.http.mp4->box_remaining);
      flow->metadata.http.mp4->box_remaining -= (u_int32_t)skip;
      if(!ndpi_mp4_add_u64(&flow->metadata.http.mp4->body_bytes, skip)) {
        flow->metadata.http.mp4->parse_stopped = 1;
        continue;
      }
      if(flow->metadata.http.mp4->box_type == 0x75756964 /* uuid */)
        flow->metadata.http.mp4->uuid_bytes += (u_int32_t)skip;
      data += skip;
      data_len -= (u_int32_t)skip;
      continue;
    }

    /* Preserve incomplete standard, extended-size, and uuid headers. */
    if(flow->metadata.http.mp4->header_len >= 8) {
      u_int32_t box_type = ndpi_mp4_be32(&flow->metadata.http.mp4->header[4]);
      header_needed = ndpi_mp4_be32(flow->metadata.http.mp4->header) == 1 ? 16 : 8;
      if(box_type == 0x75756964 /* uuid */)
        header_needed += 16; /* user type is part of the uuid box header */
    }
    copy_len = ndpi_min(header_needed - flow->metadata.http.mp4->header_len, data_len);
    memcpy(&flow->metadata.http.mp4->header[flow->metadata.http.mp4->header_len], data, copy_len);
    if(!ndpi_mp4_add_u64(&flow->metadata.http.mp4->body_bytes, copy_len)) {
      flow->metadata.http.mp4->parse_stopped = 1;
      continue;
    }
    flow->metadata.http.mp4->header_len += copy_len;
    data += copy_len;
    data_len -= copy_len;

    if(flow->metadata.http.mp4->header_len < 8)
      continue;

    /* Re-evaluate after the initial 8 bytes reveal size form and box type. */
    header_needed = ndpi_mp4_be32(flow->metadata.http.mp4->header) == 1 ? 16 : 8;
    if(ndpi_mp4_be32(&flow->metadata.http.mp4->header[4]) == 0x75756964 /* uuid */)
      header_needed += 16;
    if(flow->metadata.http.mp4->header_len < header_needed)
      continue;

    {
      u_int64_t box_size = ndpi_mp4_be32(flow->metadata.http.mp4->header);
      u_int32_t base_header_len = 8;
      u_int32_t header_len, box_type = ndpi_mp4_be32(&flow->metadata.http.mp4->header[4]);

      /*
       * Size 1 uses a 64-bit extended size. A uuid box also carries a
       * mandatory 16-byte user type after the ordinary box header.
       */
      if(box_size == 1) {
        box_size = ndpi_mp4_be64(&flow->metadata.http.mp4->header[8]);
        base_header_len = 16;
      } else if(box_size == 0) {
        flow->metadata.http.mp4->parse_stopped = 1;
        continue;
      }
      header_len = base_header_len + (box_type == 0x75756964 /* uuid */ ? 16 : 0);

      if(box_size < header_len ||
         box_size > NDPI_MP4_MAX_DECLARED_BYTES - flow->metadata.http.mp4->declared_bytes) {
        flow->metadata.http.mp4->parse_stopped = 1;
        continue;
      }

      /* Keep the cumulative declared-byte budget bounded. */
      flow->metadata.http.mp4->declared_bytes += (u_int32_t)box_size;
      if(box_type == 0x75756964 /* uuid */) {
        /* Count the 16-byte user type as uuid-box content for thresholding. */
        flow->metadata.http.mp4->uuid_payload_declared += (u_int32_t)(box_size - base_header_len);
        flow->metadata.http.mp4->uuid_bytes += 16;
      }

      /*
       * Require ftyp to be the first top-level box. Track media boxes as
       * negative evidence: a normal playable file should expose moov or mdat.
       */
      if(!flow->metadata.http.mp4->first_box_seen) {
        flow->metadata.http.mp4->first_box_seen = 1;
        if(box_type == 0x66747970 /* ftyp */)
          flow->metadata.http.mp4->ftyp_seen = 1;
      }
      if(box_type == 0x75756964 /* uuid */)
        flow->metadata.http.mp4->uuid_box_seen = 1;
      if(box_type == 0x6d6f6f76 /* moov */)
        flow->metadata.http.mp4->moov_seen = 1;
      if(box_type == 0x6d646174 /* mdat */)
        flow->metadata.http.mp4->mdat_seen = 1;

      flow->metadata.http.mp4->box_type = box_type;
      flow->metadata.http.mp4->box_remaining = (u_int32_t)(box_size - header_len);
      flow->metadata.http.mp4->header_len = 0;
    }
  }
}

/*
 * A file-level ratio is meaningful only when the HTTP response declares a
 * bounded body. Parse Content-Length conservatively; malformed, duplicated,
 * or oversized values are ignored rather than guessed.
 */
static void ndpi_http_parse_content_length(struct ndpi_flow_struct *flow,
                                           struct ndpi_packet_struct *packet) {
  u_int16_t i;

  if(flow->metadata.http.mp4->content_length_parsed)
    return;

  flow->metadata.http.mp4->content_length_parsed = 1;
  for(i = 0; i < packet->parsed_lines; i++) {
    const u_int8_t *line = packet->line[i].ptr;
    u_int16_t len = packet->line[i].len;
    u_int16_t pos = sizeof("Content-Length:") - 1;
    u_int64_t value = 0;
    u_int8_t digits = 0;

    if(line == NULL || len < pos ||
       strncasecmp((const char *)line, "Content-Length:", pos) != 0)
      continue;
    while(pos < len && (line[pos] == ' ' || line[pos] == '\t'))
      pos++;
    while(pos < len && line[pos] >= '0' && line[pos] <= '9') {
      if(value > (NDPI_MP4_MAX_DECLARED_BYTES - (line[pos] - '0')) / 10) {
        flow->metadata.http.mp4->content_length_invalid = 1;
        break;
      }
      value = value * 10 + (line[pos] - '0');
      pos++;
      digits = 1;
    }
    while(pos < len && (line[pos] == ' ' || line[pos] == '\t'))
      pos++;
    if(!digits || pos != len || value == 0) {
      flow->metadata.http.mp4->content_length_invalid = 1;
    } else {
      if(flow->metadata.http.mp4->content_length_valid_count == 0)
        flow->metadata.http.mp4->expected_body_bytes = value;
      if(flow->metadata.http.mp4->content_length_valid_count < 2)
        flow->metadata.http.mp4->content_length_valid_count++;
    }
  }
}

static void ndpi_http_check_suspicious_mp4(struct ndpi_detection_module_struct *ndpi_struct,
                                            struct ndpi_flow_struct *flow) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  struct ndpi_http_mp4_state *mp4;
  const u_int8_t *body = NULL;
  u_int32_t body_len = 0;

  if(!ndpi_http_mp4_ensure_state(ndpi_struct, flow))
    return;
  mp4 = flow->metadata.http.mp4;

  if(mp4->parse_stopped || ndpi_isset_risk(&flow->core, NDPI_HTTP_SUSPICIOUS_CONTENT))
    return;

  /* Use the HTTP delimiter once; later payload is binary media, not headers. */
  if(!mp4->response_body_started && packet->empty_line_position_set) {
    ndpi_http_parse_content_length(flow, packet);
    mp4->response_body_started = 1;
    if(packet->empty_line_position + 2 < packet->payload_packet_len) {
      body = packet->payload + packet->empty_line_position + 2;
      body_len = packet->payload_packet_len - packet->empty_line_position - 2;
    }
  } else if(mp4->response_body_started) {
    body = packet->payload;
    body_len = packet->payload_packet_len;
  }

  /* Never parse bytes beyond Content-Length (e.g. a pipelined next response). */
  if(body != NULL && body_len > 0 && !mp4->content_length_invalid &&
     mp4->content_length_valid_count == 1 && mp4->body_bytes < mp4->expected_body_bytes) {
    u_int64_t remaining = mp4->expected_body_bytes - mp4->body_bytes;
    body_len = (u_int32_t)ndpi_min((u_int64_t)body_len, remaining);
    if(body_len > 0)
      ndpi_http_mp4_feed(flow, body, body_len);
  }

  if(ndpi_http_mp4_likely_carrier(flow))
    flow->core.max_extra_packets_to_check = NDPI_HTTP_MP4_EXTRA_PACKETS;

  /* Report only after the complete bounded response and all structure checks. */
  if(!mp4->content_length_invalid && mp4->content_length_valid_count == 1 &&
     mp4->expected_body_bytes > 0 && mp4->body_bytes == mp4->expected_body_bytes &&
     mp4->ftyp_seen && mp4->uuid_box_seen && !mp4->moov_seen && !mp4->mdat_seen &&
     mp4->uuid_bytes >= NDPI_MP4_UUID_MIN_PAYLOAD && mp4->body_bytes > 0 &&
     mp4->uuid_bytes >= mp4->body_bytes - mp4->body_bytes / 10) {
    char risk_info[160];
    u_int64_t uuid_ratio = (mp4->uuid_bytes * 100ULL) / mp4->body_bytes;

    snprintf(risk_info, sizeof(risk_info),
             "MP4 carrier dominated by private uuid box without media boxes (body=%llu, uuid=%u, uuid_ratio=%llu%%)",
             (unsigned long long)mp4->body_bytes, mp4->uuid_bytes,
             (unsigned long long)uuid_ratio);
    ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_CONTENT, risk_info);
  }
}

static const char* binary_exec_file_mimes_j[] = { "java-vm", NULL };
static const char* binary_exec_file_mimes_v[] = { "vnd.ms-cab-compressed", "vnd.microsoft.portable-executable", NULL };
static const char* binary_exec_file_mimes_x[] = { "x-msdownload", "x-dosexec", NULL };

static const char* download_file_mimes_b[] = { "bz", "bz2", NULL };
static const char* download_file_mimes_o[] = { "octet-stream", NULL };
static const char* download_file_mimes_x[] = { "x-tar", "x-zip", "x-bzip", NULL };

const char* binary_exec_file_ext[] = { ".exe", ".msi",".cab", NULL };

void ndpi_search_http_tcp(struct ndpi_detection_module_struct *ndpi_struct,
			  struct ndpi_flow_struct *flow);

/* *********************************************** */

static bool http_ok_reply(struct ndpi_flow_struct *flow) {
  if(flow->metadata.http.response_status_code >= 400
     && (flow->metadata.http.response_status_code <= 599))
    return(false);
  else
    return(true);
}

/* *********************************************** */

static char* forge_attempt_msg(struct ndpi_flow_struct *flow, char *msg, char *buf, u_int buf_len) {
  if((flow->metadata.http.response_status_code >= 200) && (flow->metadata.http.response_status_code < 300))
    return(msg);
  else {
    snprintf(buf, buf_len, "%s (attempt)", msg);
    return(buf);
  }
}

/* *********************************************** */

static void ndpi_set_binary_data_transfer(struct ndpi_detection_module_struct *ndpi_struct, struct ndpi_flow_struct *flow,
					  char *msg) {
  char buf[256];

  ndpi_set_risk(ndpi_struct, &flow->core, NDPI_BINARY_DATA_TRANSFER,
		forge_attempt_msg(flow, msg, buf, sizeof(buf)));
}

/* *********************************************** */

static void ndpi_set_binary_application_transfer(struct ndpi_detection_module_struct *ndpi_struct,
							 struct ndpi_flow_struct *flow,
							 char *msg) {
  if(flow->core.host_server_name == NULL) return;

  /*
    Check known exceptions
    https://learn.microsoft.com/en-us/windows/privacy/windows-endpoints-1909-non-enterprise-editions
  */
  if(ndpi_ends_with(ndpi_struct, (char*)flow->core.host_server_name, ".windowsupdate.com")
     || ndpi_ends_with(ndpi_struct, (char*)flow->core.host_server_name, ".microsoft.com")
     || ndpi_ends_with(ndpi_struct, (char*)flow->core.host_server_name, ".office365.com")
     || ndpi_ends_with(ndpi_struct, (char*)flow->core.host_server_name, ".windows.com")
     )
    ;
  else {
    char buf[256];

    ndpi_set_risk(ndpi_struct, &flow->core, NDPI_BINARY_APPLICATION_TRANSFER, forge_attempt_msg(flow, msg, buf, sizeof(buf)));
  }
 }

/* *********************************************** */

static void ndpi_analyze_content_signature(struct ndpi_detection_module_struct *ndpi_struct,
					   struct ndpi_flow_struct *flow) {
  u_int8_t set_risk = 0;
  const char *msg = NULL;

  /*
    NOTE: see also (ndpi_main.c)
    - ndpi_search_elf
    - ndpi_search_portable_executable
    - ndpi_search_shellscript
  */

  if((flow->core.initial_binary_bytes_len >= 2) && (flow->core.initial_binary_bytes[0] == 0x4D) && (flow->core.initial_binary_bytes[1] == 0x5A))
    set_risk = 1, msg = "Found DOS/Windows Exe"; /* Win executable */
  else if((flow->core.initial_binary_bytes_len >= 4) && (flow->core.initial_binary_bytes[0] == 0x7F) && (flow->core.initial_binary_bytes[1] == 'E')
	  && (flow->core.initial_binary_bytes[2] == 'L') && (flow->core.initial_binary_bytes[3] == 'F'))
    set_risk = 1, msg = "Found Linux Exe"; /* Linux ELF executable */
  else if((flow->core.initial_binary_bytes_len >= 4) && (flow->core.initial_binary_bytes[0] == 0xCF) && (flow->core.initial_binary_bytes[1] == 0xFA)
	  && (flow->core.initial_binary_bytes[2] == 0xED) && (flow->core.initial_binary_bytes[3] == 0xFE))
    set_risk = 1, msg = "Found Linux Exe"; /* Linux executable */
  else if((flow->core.initial_binary_bytes_len >= 3)
	  && (flow->core.initial_binary_bytes[0] == '#')
	  && (flow->core.initial_binary_bytes[1] == '!')
	  && (flow->core.initial_binary_bytes[2] == '/'))
    set_risk = 1, msg = "Found Unix Script"; /* Unix script (e.g. #!/bin/sh) */
  else if(flow->core.initial_binary_bytes_len >= 8) {
    u_int8_t exec_pattern[] = { 0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00 };

    if(memcmp(flow->core.initial_binary_bytes, exec_pattern, 8) == 0)
      set_risk = 1, msg = "Found Android Exe"; /* Dalvik Executable (Android) */
  }

  if(set_risk)
    ndpi_set_binary_application_transfer(ndpi_struct, flow, (char*)msg);
}

/* *********************************************** */

static int ndpi_search_http_tcp_again(struct ndpi_detection_module_struct *ndpi_struct,
				      struct ndpi_flow_struct *flow) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;

  if(packet->payload_packet_len == 0 || packet->tcp_retransmission) {
    NDPI_LOG_DBG(ndpi_struct, "Skip %d/%d\n", packet->payload_packet_len, packet->tcp_retransmission);
    return 1;
  }

  ndpi_search_http_tcp(ndpi_struct, flow);

#ifdef HTTP_DEBUG
  printf("=> %s()\n", __FUNCTION__);
#endif

  if(flow->core.extra_packets_func == NULL) {
    /* HTTP stuff completed */

    /* Loook for TLS over websocket */
    if((ndpi_struct->cfg.tls_heuristics & NDPI_HEURISTICS_TLS_OBFUSCATED_HTTP) && /* Feature enabled */
       (flow->core.host_server_name != NULL &&
        flow->core.host_server_name[0] != '\0' &&
        flow->metadata.http.response_status_code != 0) && /* Bidirectional HTTP traffic */
       flow->metadata.http.websocket) {

      switch_extra_dissection_to_tls_obfuscated_heur(ndpi_struct, flow);
      return(1);
    }

    return(0); /* We are good now */
  }

  if (flow->core.detected_protocol_stack[1] == NDPI_PROTOCOL_UNKNOWN) {
    ndpi_search_json(ndpi_struct, flow);
  }
  if (flow->core.detected_protocol_stack[1] == NDPI_PROTOCOL_UNKNOWN) {
    ndpi_search_msgpack(ndpi_struct, flow);
  }

  /* Possibly more processing */
  return(1);
}

/* *********************************************** */

static int ndpi_http_is_print(char c) {
  if(ndpi_isprint(c) || (c == '\t') || (c == '\r') || (c == '\n'))
    return(1);
  else
    return(0);
}

/* *********************************************** */

static void ndpi_http_check_human_redeable_content(struct ndpi_detection_module_struct *ndpi_struct,
						   struct ndpi_flow_struct *flow,
						   const u_int8_t *content, u_int16_t content_len) {
  /* Byte Order Marks */
  if(content_len >= 3 &&
     content[0] == 0xEF && content[1] == 0xBB && content[2] == 0xBF) {
    /* UTF-8 BOM: skip it and check the actual text */
    content += 3;
    content_len -= 3;
  } else if(content_len >= 2 &&
            ((content[0] == 0xFF && content[1] == 0xFE) ||
             (content[0] == 0xFE && content[1] == 0xFF))) {
    /* UTF-16 (LE/BE) BOM: text is not ASCII and can't be validated with the check below */
    return;
  }

  if(content_len >= 4) {
    NDPI_LOG_DBG(ndpi_struct, " [len: %u] [%02X %02X %02X %02X][%c%c%c%c]", content_len,
	   content[0], content[1], content[2], content[3],
	   content[0], content[1], content[2], content[3]
	   );

    if(ndpi_http_is_print(content[0]) && ndpi_http_is_print(content[1])
       && ndpi_http_is_print(content[2]) && ndpi_http_is_print(content[3])) {
      /* OK */
    } else {
      /* Looks bad: last resort check if it's gzipped [1F 8B 08 00] */

      if((content[0] == 0x1F)
	 && (content[1] == 0x8B)
	 && (content[2] == 0x08)
	 && (content[3] == 0x00)) {
	/* Looks like compressed data */
      } else {
        if(is_flowrisk_info_enabled(ndpi_struct, NDPI_HTTP_SUSPICIOUS_CONTENT)) {
	  char str[32];

	  snprintf(str, sizeof(str), "Susp content %02X%02X%02X%02X",
		   content[0], content[1], content[2], content[3]);
	  ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_CONTENT, str);
        } else {
          ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_CONTENT, NULL);
        }
      }
    }
  }
}

/* *********************************************** */

/* Check if the current packet has a "Transfer-Encoding: chunked" header */
static int ndpi_http_is_chunked(struct ndpi_packet_struct *packet) {
  const char *value = (const char *)packet->transfer_encoding_line.ptr;
  u_int16_t value_len = packet->transfer_encoding_line.len, i;

  for(i = 0; value && i + 7 <= value_len; i++) {
    if(strncasecmp(&value[i], "chunked", 7) == 0)
      return(1);
  }

  return(0);
}

/* *********************************************** */

/*
  Skip the chunk-size line ("<hex>[;ext]\r\n") at the beginning of a chunked body.
  On success, content and content_len are updated to point to the first chunk data,
  limited to the chunk size, and 1 is returned. 0 is returned otherwise
*/
static int ndpi_http_skip_chunk_header(const u_int8_t **content, u_int *content_len) {
  const u_int8_t *p = *content;
  u_int len = *content_len, i = 0, num_digits = 0;
  u_int32_t chunk_size = 0;

  while(i < len) {
    u_int8_t c = p[i], v;

    if(ndpi_isdigit(c))
      v = c - '0';
    else if(c >= 'a' && c <= 'f')
      v = c - 'a' + 10;
    else if(c >= 'A' && c <= 'F')
      v = c - 'A' + 10;
    else
      break;

    if(++num_digits > 8) /* Way too big */
      return(0);
    chunk_size = (chunk_size << 4) | v;
    i++;
  }

  if(num_digits == 0)
    return(0);

  /* Skip optional chunk extensions and look for the CRLF */
  while(i + 1 < len && !(p[i] == '\r' && p[i + 1] == '\n'))
    i++;

  if(i + 1 >= len)
    return(0);

  i += 2;

  if(chunk_size == 0) /* Last chunk: no data */
    return(0);

  *content = &p[i];
  *content_len = ((len - i) < chunk_size) ? (len - i) : chunk_size;

  return(1);
}

/* *********************************************** */

static void ndpi_validate_http_content(struct ndpi_detection_module_struct *ndpi_struct,
				       struct ndpi_flow_struct *flow) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  const u_int8_t *double_ret = (const u_int8_t *)ndpi_strnstr((const char *)packet->payload, "\r\n\r\n", packet->payload_packet_len);

  NDPI_LOG_DBG(ndpi_struct, "==>>> [len: %u] ", packet->payload_packet_len);
  NDPI_LOG_DBG(ndpi_struct, "->> %.*s\n", packet->content_line.len, (const char *)packet->content_line.ptr);

  if(double_ret) {
    u_int len;

    len = packet->payload_packet_len - (double_ret - packet->payload);

    if(flow->metadata.http.is_form
       || ndpi_strnstr((const char *)packet->content_line.ptr, "text/", packet->content_line.len)
       || ndpi_strnstr((const char *)packet->content_line.ptr, "/json", packet->content_line.len)
       ) {
      /* This is supposed to be a human-readeable text file */
      packet->http_check_content = 1;

      if(len >= 8 /* 4 chars for \r\n\r\n and at least 4 charts for content guess */) {
	int content_ok = 1;

	double_ret += 4;
	len -= 4;

	/* With chunked encoding, the body starts with the chunk-size line: skip it */
	if(ndpi_http_is_chunked(packet))
	  content_ok = ndpi_http_skip_chunk_header(&double_ret, &len);

	if(content_ok) {
	  ndpi_http_check_human_redeable_content(ndpi_struct, flow, double_ret, len);
	  if(ndpi_struct->cfg.compute_entropy &&
	     flow->core.skip_entropy_check == 0) {
	    flow->metadata.entropy = ndpi_entropy(double_ret, len);
	  }
	}
      }
    }

    /* Final checks */

    if(ndpi_isset_risk(&flow->core, NDPI_BINARY_APPLICATION_TRANSFER)
       && flow->metadata.http.user_agent && flow->metadata.http.content_type) {
      if(((strncmp((const char *)flow->metadata.http.user_agent, "Java/", 5) == 0))
	 &&
	 ((strcmp((const char *)flow->metadata.http.content_type, "application/java-vm") == 0))
	 ) {
	/*
	  Java downloads Java: Log4J:
	  https://corelight.com/blog/detecting-log4j-exploits-via-zeek-when-java-downloads-java
	*/

	ndpi_set_risk(ndpi_struct, &flow->core, NDPI_POSSIBLE_EXPLOIT, "Suspicious Log4J");
      }
    }

    NDPI_LOG_DBG(ndpi_struct, "\n");
  }

  if(flow->core.category != NDPI_PROTOCOL_CATEGORY_CONNECTIVITY_CHECK && /* It is common to have ConnChecks without useragent */
     ((flow->metadata.http.user_agent == NULL) || (flow->metadata.http.user_agent[0] == '\0')))
    ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_USER_AGENT, "Empty or missing User-Agent");
}

/* *********************************************** */

static void update_category_and_breed(struct ndpi_detection_module_struct *ndpi_struct,
                                      struct ndpi_flow_struct *flow) {
  ndpi_master_app_protocol proto;
  proto.master_protocol = flow->core.detected_protocol_stack[1];
  proto.app_protocol = flow->core.detected_protocol_stack[0];
  flow->core.category = get_proto_category(ndpi_struct, proto);
  flow->core.breed = get_proto_breed(ndpi_struct, proto);
}

/* *********************************************** */

static int is_powershell_user_agent(struct ndpi_flow_struct *flow) {
  return flow->metadata.http.user_agent &&
    (strstr(flow->metadata.http.user_agent, "Microsoft WinRM Client") ||
     strstr(flow->metadata.http.user_agent, "Python PSRP Client"));
}

/* *********************************************** */

/* WS-Management is not used only by PowerShell: skip the
   clients/services known to be something else */
static int is_generic_wsman(struct ndpi_flow_struct *flow) {
  /* Generic WS-Management client */
  if(flow->metadata.http.user_agent &&
     strstr(flow->metadata.http.user_agent, "Openwsman"))
    return 1;

  /* Intel AMT */
  if(strstr(flow->metadata.http.url, ":16992/") ||
     strstr(flow->metadata.http.url, ":16993/"))
    return 1;

  return 0;
}

/* *********************************************** */

/* https://www.freeformatter.com/mime-types-list.html */
static ndpi_protocol_category_t ndpi_http_check_content(struct ndpi_detection_module_struct *ndpi_struct,
							struct ndpi_flow_struct *flow) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;

  if(packet->content_line.len > 0) {
    u_int app_len = sizeof("application");

    if(packet->content_line.len > app_len) {
      const char *app     = (const char *)&packet->content_line.ptr[app_len];
      u_int app_len_avail = packet->content_line.len-app_len;

      if(strncasecmp(app, "mpeg", app_len_avail) == 0) {
	flow->core.category = NDPI_PROTOCOL_CATEGORY_STREAMING;
	return(flow->core.category);
      } else if(flow->core.detected_protocol_stack[0] != NDPI_PROTOCOL_WINDOWS_UPDATE) {
	if(app_len_avail > 3) {
	  const char** cmp_mimes = NULL;
	  bool found = false;

	  switch(app[0]) {
	  case 'b': cmp_mimes = download_file_mimes_b; break;
	  case 'o': cmp_mimes = download_file_mimes_o; break;
	  case 'x': cmp_mimes = download_file_mimes_x; break;
	  }

	  if(cmp_mimes != NULL) {
	    u_int8_t i;

	    for(i = 0; cmp_mimes[i] != NULL; i++) {
	      if(strncasecmp(app, cmp_mimes[i], app_len_avail) == 0) {
		char str[64];

		flow->core.category = NDPI_PROTOCOL_CATEGORY_DOWNLOAD_FT;
		NDPI_LOG_INFO(ndpi_struct, "found HTTP file transfer\n");

		snprintf(str, sizeof(str), "Found binary mime %s", cmp_mimes[i]);
		ndpi_set_binary_data_transfer(ndpi_struct, flow, str);
		found = true;
		break;
	      }
	    }
	  }

	  /* ***************************************** */

	  if(!found) {
	    switch(app[0]) {
	    case 'e': cmp_mimes = binary_exec_file_mimes_e; break;
	    case 'j': cmp_mimes = binary_exec_file_mimes_j; break;
	    case 'v': cmp_mimes = binary_exec_file_mimes_v; break;
	    case 'x': cmp_mimes = binary_exec_file_mimes_x; break;
	    }

	    if(cmp_mimes != NULL) {
	      u_int8_t i;

	      for(i = 0; cmp_mimes[i] != NULL; i++) {
		if(strncasecmp(app, cmp_mimes[i], app_len_avail) == 0) {
		  char str[64];

		  snprintf(str, sizeof(str), "Found mime exe %s", cmp_mimes[i]);
		  flow->core.category = NDPI_PROTOCOL_CATEGORY_DOWNLOAD_FT;
		  ndpi_set_binary_application_transfer(ndpi_struct, flow, str);
		  NDPI_LOG_INFO(ndpi_struct, "Found executable HTTP transfer");
		}
	      }
	    }
	  }
	}
      }
    }

    /* check for attachment */
    if(packet->content_disposition_line.len > 0 &&
       flow->metadata.http.filename == NULL) {
      u_int8_t attachment_len = sizeof("attachment; filename");

      if(packet->content_disposition_line.len > attachment_len &&
         strncmp((char *)packet->content_disposition_line.ptr, "attachment; filename", 20) == 0) {
	u_int8_t filename_len = packet->content_disposition_line.len - attachment_len;
	int i;

	if(packet->content_disposition_line.ptr[attachment_len] == '\"') {
	  if(packet->content_disposition_line.ptr[packet->content_disposition_line.len-1] != '\"') {
	    //case: filename="file_name
	    if(filename_len >= 2) {
	      flow->metadata.http.filename = ndpi_malloc(filename_len);
	      if(flow->metadata.http.filename != NULL) {
	        strncpy(flow->metadata.http.filename, (char*)packet->content_disposition_line.ptr+attachment_len+1, filename_len-1);
	        flow->metadata.http.filename[filename_len-1] = '\0';
	      }
	    }
	  }
	  else if(filename_len >= 2) {
	    //case: filename="file_name"
	    flow->metadata.http.filename = ndpi_malloc(filename_len-1);

	    if(flow->metadata.http.filename != NULL) {
	      strncpy(flow->metadata.http.filename, (char*)packet->content_disposition_line.ptr+attachment_len+1,
		      filename_len-2);
	      flow->metadata.http.filename[filename_len-2] = '\0';
	    }
	  }
	} else {
	  //case: filename=file_name
	  flow->metadata.http.filename = ndpi_malloc(filename_len+1);

	  if(flow->metadata.http.filename != NULL) {
	    strncpy(flow->metadata.http.filename, (char*)packet->content_disposition_line.ptr+attachment_len, filename_len);
	    flow->metadata.http.filename[filename_len] = '\0';
	  }
	}

	if(filename_len > FILE_EXTENSION_LEN) {
	  attachment_len += filename_len-FILE_EXTENSION_LEN-1;

	  if((attachment_len+FILE_EXTENSION_LEN) <= packet->content_disposition_line.len) {
	    char str[64];

	    for(i = 0; binary_exec_file_ext[i] != NULL; i++) {
	      /* Use memcmp in case content-disposition contains binary data */
	      if(memcmp(&packet->content_disposition_line.ptr[attachment_len],
			binary_exec_file_ext[i], FILE_EXTENSION_LEN) == 0) {

		snprintf(str, sizeof(str), "Found file extn %s", binary_exec_file_ext[i]);
		flow->core.category = NDPI_PROTOCOL_CATEGORY_DOWNLOAD_FT;
		ndpi_set_binary_application_transfer(ndpi_struct, flow, str);
		NDPI_LOG_INFO(ndpi_struct, "found executable HTTP transfer");
		return(flow->core.category);
	      }
	    }

	    /* No executable but just data transfer */
	    snprintf(str, sizeof(str), "File download %s",
		     flow->metadata.http.filename ? flow->metadata.http.filename : "");
	    ndpi_set_binary_data_transfer(ndpi_struct, flow, str);
	  }
	}
      }
    }

    switch(packet->content_line.ptr[0]) {
    case 'a':
      if(strncasecmp((const char *)packet->content_line.ptr, "audio",
		     ndpi_min(packet->content_line.len, 5)) == 0)
	flow->core.category = NDPI_PROTOCOL_CATEGORY_MEDIA;
      break;

    case 'v':
      if(strncasecmp((const char *)packet->content_line.ptr, "video",
		     ndpi_min(packet->content_line.len, 5)) == 0)
	flow->core.category = NDPI_PROTOCOL_CATEGORY_MEDIA;
      break;
    }
  }

  return(flow->core.category);
}

/* *********************************************** */

static void ndpi_int_http_add_connection(struct ndpi_detection_module_struct *ndpi_struct,
					 struct ndpi_flow_struct *flow,
					 u_int16_t master_protocol) {
#ifdef HTTP_DEBUG
  printf("=> %s()\n", __FUNCTION__);
#endif

  /* Update the classification only if we don't already have master + app;
     for example don't change the protocols if we have already detected a
     sub-protocol via the (content-matched) subprotocols logic (i.e.
     MPEGDASH, SOAP, ....) */
  if(flow->core.detected_protocol_stack[1] == NDPI_PROTOCOL_UNKNOWN) {
    NDPI_LOG_DBG2(ndpi_struct, "Master: %d\n", master_protocol);
    if(flow->core.detected_protocol_stack[0] != master_protocol) {
      NDPI_LOG_DBG2(ndpi_struct, "Previous master was different\n");
      proto_stack_reset(&flow->core.protocol_stack);
    }
    ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_UNKNOWN,
			       master_protocol, NDPI_CONFIDENCE_DPI);
  }

  flow->core.max_extra_packets_to_check = 8;
  flow->core.extra_packets_func = ndpi_search_http_tcp_again;
}

/* ************************************************************* */

static void setHttpUserAgent(struct ndpi_flow_struct *flow, char *ua) {
  if(    !strcmp(ua, "Windows NT 5.0"))  ua = "Windows 2000";
  else if(!strcmp(ua, "Windows NT 5.1"))  ua = "Windows XP";
  else if(!strcmp(ua, "Windows NT 5.2"))  ua = "Windows Server 2003";
  else if(!strcmp(ua, "Windows NT 6.0"))  ua = "Windows Vista";
  else if(!strcmp(ua, "Windows NT 6.1"))  ua = "Windows 7";
  else if(!strcmp(ua, "Windows NT 6.2"))  ua = "Windows 8";
  else if(!strcmp(ua, "Windows NT 6.3"))  ua = "Windows 8.1";
  else if(!strcmp(ua, "Windows NT 10.0")) ua = "Windows 10";
  else if(!strcmp(ua, "Windows NT 11.0")) ua = "Windows 11";

  /* Good reference for future implementations:
   * https://github.com/ua-parser/uap-core/blob/master/regexes.yaml */

  if(flow->metadata.http.detected_os == NULL)
    flow->metadata.http.detected_os = ndpi_strdup(ua);
}

/* ************************************************************* */

static void ndpi_http_parse_subprotocol(struct ndpi_detection_module_struct *ndpi_struct,
					struct ndpi_flow_struct *flow,
					int hostname_just_set) {
  u_int16_t master_protocol;
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;

  if(!ndpi_struct->cfg.http_subclassification_enabled) {
    NDPI_LOG_DBG2(ndpi_struct, "Skip sub-protocol check because subclassification is disabled\n");
    return;
  }

  master_protocol = NDPI_PROTOCOL_HTTP;
  if(flow->core.detected_protocol_stack[1] != NDPI_PROTOCOL_UNKNOWN)
    master_protocol = flow->core.detected_protocol_stack[1];
  else if(flow->core.detected_protocol_stack[0] == NDPI_PROTOCOL_HTTP_CONNECT ||
          flow->core.detected_protocol_stack[0] == NDPI_PROTOCOL_HTTP_PROXY)
    master_protocol = flow->core.detected_protocol_stack[0];

  if(packet->server_line.len > 7 &&
     strncmp((const char *)packet->server_line.ptr, "ntopng ", 7) == 0) {
    ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_NTOP, master_protocol, NDPI_CONFIDENCE_DPI);
    update_category_and_breed(ndpi_struct, flow);
  }

  if(packet->server_line.len > 7 &&
     strncmp((const char *)packet->server_line.ptr, "Icecast", 7) == 0) {
    ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_ICECAST, master_protocol, NDPI_CONFIDENCE_DPI);
    update_category_and_breed(ndpi_struct, flow);
    ndpi_unset_risk(ndpi_struct, &flow->core, NDPI_KNOWN_PROTOCOL_ON_NON_STANDARD_PORT);
  }

  /* Matching on Content-Type.
      OCSP:  application/ocsp-request, application/ocsp-response
  */
  /* We overwrite any previous sub-classification (example: via hostname) */
  if(packet->content_line.len > 17 &&
     strncmp((const char *)packet->content_line.ptr, "application/ocsp-", 17) == 0) {
    NDPI_LOG_DBG2(ndpi_struct, "Found OCSP\n");
    ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_OCSP, master_protocol, NDPI_CONFIDENCE_DPI);
    update_category_and_breed(ndpi_struct, flow);
  }

  /* HTTP Live Streaming */
  if (packet->content_line.len > 28 &&
      (strncmp((const char *)packet->content_line.ptr, "application/vnd.apple.mpegurl", 29) == 0 ||
      strncmp((const char *)packet->content_line.ptr, "application/x-mpegURL", 21) == 0 ||
      strncmp((const char *)packet->content_line.ptr, "application/x-mpegurl", 21) == 0)) {
    NDPI_LOG_DBG2(ndpi_struct, "Found HLS\n");
    ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_HLS, master_protocol, NDPI_CONFIDENCE_DPI);
    update_category_and_breed(ndpi_struct, flow);
  }

  if((flow->metadata.http.method == NDPI_HTTP_METHOD_RPC_CONNECT) ||
     (flow->metadata.http.method == NDPI_HTTP_METHOD_RPC_IN_DATA) ||
     (flow->metadata.http.method == NDPI_HTTP_METHOD_RPC_OUT_DATA)) {
    ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_MS_RPCH, master_protocol, NDPI_CONFIDENCE_DPI);
    update_category_and_breed(ndpi_struct, flow);
  }

  switch (flow->metadata.http.method) {
    case NDPI_HTTP_METHOD_MKCOL:
    case NDPI_HTTP_METHOD_MOVE:
    case NDPI_HTTP_METHOD_COPY:
    case NDPI_HTTP_METHOD_LOCK:
    case NDPI_HTTP_METHOD_UNLOCK:
    case NDPI_HTTP_METHOD_PROPFIND:
    case NDPI_HTTP_METHOD_PROPPATCH:
      ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_WEBDAV, master_protocol, NDPI_CONFIDENCE_DPI);
      update_category_and_breed(ndpi_struct, flow);
      break;
    default:
      break;
  }

  if(flow->core.detected_protocol_stack[1] == NDPI_PROTOCOL_UNKNOWN &&
     hostname_just_set && flow->core.host_server_name != NULL &&
     flow->core.host_server_name[0] != '\0') {
    ndpi_match_hostname_protocol(ndpi_struct, flow,
				 master_protocol,
				 flow->core.host_server_name,
				 strlen(flow->core.host_server_name));
  }

  if(flow->core.detected_protocol_stack[1] == NDPI_PROTOCOL_UNKNOWN &&
     packet->http_origin.len > 0) {
    ndpi_protocol_match_result ret_match;
    char *ptr, *origin_hostname;
    size_t origin_hostname_len;

    /* Origin syntax:
        Origin: null
        Origin: <scheme>://<hostname>
        Origin: <scheme>://<hostname>:<port>
    Try extracting hostname */

    ptr = ndpi_strnstr((const char *)packet->http_origin.ptr, "://", packet->http_origin.len);
    if(ptr) {
      origin_hostname = ptr + 3;
      origin_hostname_len = packet->http_origin.len - (ptr - (char *)packet->http_origin.ptr) - 3;
      ptr = ndpi_strnstr(origin_hostname, ":", origin_hostname_len);
      if(ptr) {
        origin_hostname_len = ptr - origin_hostname;
      }
      NDPI_LOG_DBG2(ndpi_struct, "Origin: [%.*s] -> [%.*s]\n", packet->http_origin.len, packet->http_origin.ptr,
		    (int)origin_hostname_len, origin_hostname);
      /* We already checked hostname...*/
      if(flow->core.host_server_name
	 && (strncmp(origin_hostname, flow->core.host_server_name, origin_hostname_len) != 0)) {
        ndpi_match_host_subprotocol(ndpi_struct, &flow->core,
				    origin_hostname,
				    origin_hostname_len,
				    &ret_match,
				    master_protocol, 1);
      }
    }
  }

  if(flow->core.detected_protocol_stack[1] == NDPI_PROTOCOL_UNKNOWN &&
     flow->metadata.http.url &&
     ((strstr(flow->metadata.http.url, ":8080/downloading?n=0.") != NULL) ||
      (strstr(flow->metadata.http.url, ":8080/upload?n=0.") != NULL))) {
    /* This looks like Ookla speedtest */
    ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_OOKLA, master_protocol, NDPI_CONFIDENCE_DPI);
    update_category_and_breed(ndpi_struct, flow);
    ookla_add_to_cache(ndpi_struct, &flow->core);
  }

  if(flow->core.detected_protocol_stack[1] == NDPI_PROTOCOL_UNKNOWN &&
     (is_powershell_user_agent(flow) ||
      (flow->metadata.http.url && strstr(flow->metadata.http.url, "/wsman") &&
       !is_generic_wsman(flow)))) {
    ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_POWERSHELL, master_protocol, NDPI_CONFIDENCE_DPI);
    update_category_and_breed(ndpi_struct, flow);
  }

  /* Samsung MagicInfo (digital signage server, HTTP on TCP/7001):
     displays poll the server on /MagicInfo/ URLs, the Remote Management
     server is under /RMServer/ and the server replies with
     "Server: MagicInfo Premium Server" */
  if(flow->core.detected_protocol_stack[1] == NDPI_PROTOCOL_UNKNOWN &&
     ((flow->metadata.http.url != NULL &&
       (strstr(flow->metadata.http.url, "/MagicInfo/") != NULL ||
        strstr(flow->metadata.http.url, "/RMServer/") != NULL)) ||
      (packet->server_line.len >= 9 && strncmp((const char *)packet->server_line.ptr, "MagicInfo", 9) == 0))) {
    ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_SAMSUNG_MAGICINFO, master_protocol, NDPI_CONFIDENCE_DPI);
    update_category_and_breed(ndpi_struct, flow);
  }

  if(flow->core.detected_protocol_stack[1] == NDPI_PROTOCOL_UNKNOWN &&
     flow->metadata.http.url != NULL &&
     strstr(flow->metadata.http.url, "micloud.xiaomi.net") != NULL) {
    ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_XIAOMI, master_protocol, NDPI_CONFIDENCE_DPI);
    update_category_and_breed(ndpi_struct, flow);
  }

  if(flow->core.detected_protocol_stack[1] == NDPI_PROTOCOL_UNKNOWN &&
     packet->referer_line.len > 0 &&
     ndpi_strnstr((const char *)packet->referer_line.ptr, "www.speedtest.net", packet->referer_line.len)) {
    ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_OOKLA, master_protocol, NDPI_CONFIDENCE_DPI);
    update_category_and_breed(ndpi_struct, flow);
    ookla_add_to_cache(ndpi_struct, &flow->core);
  }

  /* WindowsUpdate over some kind of CDN */
  if(flow->core.detected_protocol_stack[1] == NDPI_PROTOCOL_UNKNOWN &&
     flow->metadata.http.user_agent && flow->metadata.http.url &&
     (strstr(flow->metadata.http.url, "delivery.mp.microsoft.com/") ||
      strstr(flow->metadata.http.url, "download.windowsupdate.com/")) &&
     strstr(flow->metadata.http.user_agent, "Microsoft-Delivery-Optimization/") &&
     ndpi_isset_risk(&flow->core, NDPI_NUMERIC_IP_HOST)) {
    ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_WINDOWS_UPDATE, master_protocol, NDPI_CONFIDENCE_DPI);
    update_category_and_breed(ndpi_struct, flow);
  }

  if(flow->core.detected_protocol_stack[1] == NDPI_PROTOCOL_UNKNOWN &&
     packet->payload_packet_len >= 23 &&
     memcmp(packet->payload, "<policy-file-request/>", 23) == 0) {
    /*
      <policy-file-request/>
      <cross-domain-policy>
      <allow-access-from domain="*.ookla.com" to-ports="8080"/>
      <allow-access-from domain="*.speedtest.net" to-ports="8080"/>
      </cross-domain-policy>
     */
    ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_OOKLA, master_protocol, NDPI_CONFIDENCE_DPI);
    update_category_and_breed(ndpi_struct, flow);
    ookla_add_to_cache(ndpi_struct, &flow->core);
  }

  if ((flow->core.detected_protocol_stack[1] == NDPI_PROTOCOL_UNKNOWN) &&
      flow->metadata.http.user_agent && strstr(flow->metadata.http.user_agent, "MSRPC")) {
    ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_MS_RPCH, master_protocol, NDPI_CONFIDENCE_DPI);
    update_category_and_breed(ndpi_struct, flow);
  }

  if ((flow->core.detected_protocol_stack[1] == NDPI_PROTOCOL_UNKNOWN) &&
      flow->metadata.http.user_agent && strstr(flow->metadata.http.user_agent, "Valve/Steam HTTP Client")) {
    ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_STEAM, master_protocol, NDPI_CONFIDENCE_DPI);
    update_category_and_breed(ndpi_struct, flow);
  }

  if ((flow->core.detected_protocol_stack[1] == NDPI_PROTOCOL_UNKNOWN) &&
      flow->metadata.http.user_agent && strstr(flow->metadata.http.user_agent, "AirControl Agent v1.0")) {
    ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_UBNTAC2, master_protocol, NDPI_CONFIDENCE_DPI);
    update_category_and_breed(ndpi_struct, flow);
  }

  if ((flow->core.detected_protocol_stack[1] == NDPI_PROTOCOL_UNKNOWN) &&
      flow->metadata.http.user_agent && strstr(flow->metadata.http.user_agent, "gtk-gnutella")) {
    ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_GNUTELLA, master_protocol, NDPI_CONFIDENCE_DPI);
    update_category_and_breed(ndpi_struct, flow);
  }

  if(flow->metadata.http.request_header_observed) {
    if(flow->metadata.http.first_payload_after_header_observed == 0) {
      /* Skip the last part of the HTTP request */
      flow->metadata.http.first_payload_after_header_observed = 1;
    } else if(flow->metadata.http.is_form && (packet->payload_packet_len > 0) &&
              (ndpi_struct->cfg.http_username_enabled || ndpi_struct->cfg.http_password_enabled)) {
      /* Response payload */
      char *dup = ndpi_strndup((const char *)packet->payload, packet->payload_packet_len);

      if(dup) {
	char *key, *value, *tmp;

	key = strtok_r(dup, "=", &tmp);

	while((key != NULL)
	      && ((flow->metadata.http.username == NULL) || (flow->metadata.http.password == NULL))) {
	  value = strtok_r(NULL, "&", &tmp);

	  if(!value)
	    break;

	  if((strcmp(key, "user") == 0) || (strcmp(key, "username") == 0)) {
	    if(!flow->metadata.http.username && ndpi_struct->cfg.http_username_enabled) flow->metadata.http.username = ndpi_strdup(value);
	  } else if((strcmp(key, "pwd") == 0) || (strcmp(key, "password") == 0)) {
	    if(!flow->metadata.http.password && ndpi_struct->cfg.http_password_enabled) flow->metadata.http.password = ndpi_strdup(value);
	    ndpi_set_risk(ndpi_struct, &flow->core, NDPI_CLEAR_TEXT_CREDENTIALS, "Found password");
	  }

	  key = strtok_r(NULL, "=", &tmp);
	}

	ndpi_free(dup);
      }
    }
  }
}

/* ************************************************************* */

static void ndpi_check_user_agent(struct ndpi_detection_module_struct *ndpi_struct,
                                  struct ndpi_flow_struct *flow,
				  char const *ua, size_t ua_len) {
  const char *double_slash;

  if((!ua) || (ua[0] == '\0'))
    return;

  if (ua_len > 12)
  {
    size_t i, upper_case_count = 0;

    for (i = 0; i < ua_len; ++i)
    {
      /*
       * We assume at least one non alpha char.
       * e.g. ' ', '-' or ';' ...
       */
      if (ndpi_isalpha(ua[i]) == 0)
      {
        break;
      }
      if (isupper((unsigned char)ua[i]) != 0)
      {
        upper_case_count++;
      }
    }

    if (i == ua_len) {
      float upper_case_ratio = (float)upper_case_count / (float)ua_len;

      if (upper_case_ratio >= 0.2f) {
        if(is_flowrisk_info_enabled(ndpi_struct, NDPI_HTTP_SUSPICIOUS_USER_AGENT)) {
          char str[64];

	  snprintf(str, sizeof(str), "UA %s", ua);
          ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_USER_AGENT, str);
        } else {
          ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_USER_AGENT, NULL);
        }
      }
    }
  }

  if((!strncmp(ua, "<?", 2))
     || strchr(ua, '$')
     ) {
    if(is_flowrisk_info_enabled(ndpi_struct, NDPI_HTTP_SUSPICIOUS_USER_AGENT)) {
      char str[64];

      snprintf(str, sizeof(str), "UA %s", ua);
      ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_USER_AGENT, str);
    } else {
      ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_USER_AGENT, NULL);
    }
  }

  if((double_slash = strstr(ua, "://")) != NULL) {
    if(double_slash != ua) /* We're not at the beginning of the user agent */{
      if((double_slash[-1] != 'p') /* http:// */
	 && (double_slash[-1] != 's') /* https:// */) {
        if(is_flowrisk_info_enabled(ndpi_struct, NDPI_HTTP_SUSPICIOUS_USER_AGENT)) {
          char str[64];

	  snprintf(str, sizeof(str), "UA %s", ua);
	  ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_USER_AGENT, str);
        } else {
          ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_USER_AGENT, NULL);
        }
      }
    }
  }

  /* no else */
  if(!strncmp(ua, "jndi:ldap://", 12)) /* Log4J */ {
    ndpi_set_risk(ndpi_struct, &flow->core, NDPI_POSSIBLE_EXPLOIT, "Suspicious Log4J");
  } else if(
	  (ua_len < 4)      /* Too short */
	  || (ua_len > 256) /* Too long  */
	  || (!strncmp(ua, "test", 4))
	  || strchr(ua, '{')
	  || strchr(ua, '}')
	  ) {
    ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_USER_AGENT, "Suspicious Log4J");
  }

  /*
    Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)
    Amazon-Route53-Health-Check-Service (ref 68784dad-be98-49e4-a63c-9fbbe2816d7c; report http://amzn.to/1vsZADi)
    Anonymous Crawler/1.0 (Webcrawler developed with StormCrawler; http://example.com/; webcrawler@example.com)
   */
  if((strstr(ua, "+http:") != NULL)
     || (strstr(ua, " http:") != NULL)
     || ndpi_strncasestr(ua, "Crawler", ua_len)
     || ndpi_strncasestr(ua, "Bot", ua_len) /* bot/robot */
     ) {
    if(is_flowrisk_info_enabled(ndpi_struct, NDPI_HTTP_CRAWLER_BOT)) {
      char str[64];

      snprintf(str, sizeof(str), "UA %s", ua);

      ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_CRAWLER_BOT, str);
    } else {
      ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_CRAWLER_BOT, NULL);
    }
  }
}

/* ************************************************************* */

static void http_process_user_agent(struct ndpi_detection_module_struct *ndpi_struct,
                                    struct ndpi_flow_struct *flow,
                                    const u_int8_t *ua_ptr, u_int16_t ua_ptr_len) {
  /**
      Format examples:
      Mozilla/5.0 (iPad; U; CPU OS 3_2 like Mac OS X; en-us) AppleWebKit/531.21.10 (KHTML, like Gecko) ....
      Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:54.0) Gecko/20100101 Firefox/54.0
   */
  if(ua_ptr_len > 7) {
    char ua[256];
    u_int mlen = ndpi_min(ua_ptr_len, sizeof(ua)-1);

    strncpy(ua, (const char *)ua_ptr, mlen);
    ua[mlen] = '\0';

    if(strncmp(ua, "Mozilla", 7) == 0) {
      char *parent = strchr(ua, '(');

      if(parent) {
	char *token, *end;

	parent++;
	end = strchr(parent, ')');
	if(end) end[0] = '\0';

	token = strsep(&parent, ";");
	if(token) {
	  if((strcmp(token, "X11") == 0)
	     || (strcmp(token, "compatible") == 0)
	     || (strcmp(token, "Linux") == 0)
	     || (strcmp(token, "Macintosh") == 0)
	     ) {
	    token = strsep(&parent, ";");
	    if(token && (token[0] == ' ')) token++; /* Skip space */

	    if(token
	       && ((strcmp(token, "U") == 0)
		   || (strncmp(token, "MSIE", 4) == 0))) {
	      token = strsep(&parent, ";");
	      if(token && (token[0] == ' ')) token++; /* Skip space */

              if(token && (strncmp(token, "Update", 6)  == 0)) {
                token = strsep(&parent, ";");

                if(token && (token[0] == ' ')) token++; /* Skip space */

                if(token && (strncmp(token, "AOL", 3)  == 0)) {

                  token = strsep(&parent, ";");
                  if(token && (token[0] == ' ')) token++; /* Skip space */
                }
              }
            }
          }

          if(token)
            setHttpUserAgent(flow, token);
	}
      }
    }
  }

  if(ndpi_user_agent_set(flow, ua_ptr, ua_ptr_len) != NULL) {
    ndpi_unset_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_USER_AGENT);
    ndpi_check_user_agent(ndpi_struct, flow, flow->metadata.http.user_agent, ua_ptr_len);
  } else {
    NDPI_LOG_DBG2(ndpi_struct, "Could not set HTTP user agent (already set?)\n");
  }

  NDPI_LOG_DBG2(ndpi_struct, "User Agent Type line found %.*s\n",
		ua_ptr_len, ua_ptr);
}

/* ************************************************************* */

static void ndpi_check_numeric_ip(struct ndpi_detection_module_struct *ndpi_struct,
                                  struct ndpi_flow_struct *flow,
				  char *ip, u_int ip_len) {
  char buf[22], *double_dot;
  struct in_addr ip_addr;

  strncpy(buf, ip, ip_len);
  buf[ip_len] = '\0';

  if((double_dot = strchr(buf, ':')) != NULL)
    double_dot[0] = '\0';

  ip_addr.s_addr = inet_addr(buf);
  if(strcmp(inet_ntoa(ip_addr), buf) == 0) {
    if(is_flowrisk_info_enabled(ndpi_struct, NDPI_NUMERIC_IP_HOST)) {
      char str[64];

      snprintf(str, sizeof(str), "Found host %s", buf);
      ndpi_set_risk(ndpi_struct, &flow->core, NDPI_NUMERIC_IP_HOST, str);
    } else {
      ndpi_set_risk(ndpi_struct, &flow->core, NDPI_NUMERIC_IP_HOST, NULL);
    }
  }
}

/* ************************************************************* */

static void ndpi_check_http_url(struct ndpi_detection_module_struct *ndpi_struct,
                                struct ndpi_flow_struct *flow,
				char *url) {
  char msg[512];
  ndpi_risk_enum r;

  if(strstr(url, "<php>") != NULL /* PHP code in the URL */) {
    r = NDPI_URL_POSSIBLE_RCE_INJECTION;
    snprintf(msg, sizeof(msg), "PHP code in URL [%s]", url);
  } else if(strncmp(url, "/shell?", 7) == 0) {
    r = NDPI_URL_POSSIBLE_RCE_INJECTION;
    snprintf(msg, sizeof(msg), "Possible WebShell detected [%s]", url);
  } else if(strncmp(url, "/.", 2) == 0) {
    r = NDPI_POSSIBLE_EXPLOIT;
    snprintf(msg, sizeof(msg), "URL starting with dot [%s]", url);
  } else {
    if(ndpi_struct->cfg.http_dga_url_enabled &&
       ndpi_check_dga_url_path(ndpi_struct, flow, url))
      return;
    r = ndpi_validate_url(ndpi_struct, flow, url);
    return;
  }

  ndpi_set_risk(ndpi_struct, &flow->core, r, msg);
}

/* ************************************************************* */

/* Check custom protocol */
static void ndpi_check_http_url_subprotocol(struct ndpi_detection_module_struct *ndpi_struct,
					    struct ndpi_flow_struct *flow) {
  if(flow->metadata.http.url) {
    if(ndpi_struct->http_url_hashmap) {
      u_int64_t id;
      u_int16_t proto, category, breed;

      /* This protocol has been defined in protos.txt-like files */
      if(ndpi_hash_find_entry(ndpi_struct->http_url_hashmap,
			      flow->metadata.http.url, strlen(flow->metadata.http.url),
			      &id) == 0) {
        proto = id & 0xFFFF;
        category = (id & 0xFFFF0000) >> 16;
        breed = (id & 0xFFFF00000000) >> 32;
	ndpi_set_detected_protocol(ndpi_struct, &flow->core, proto,
				   ndpi_get_master_proto(ndpi_struct, flow),
				   NDPI_CONFIDENCE_CUSTOM_RULE);
	flow->core.category = category;
	flow->core.breed = breed;
      }
    }
  }
}

/* ************************************************************* */

#define MIN_APACHE_VERSION 2004000 /* 2.4.X  [https://endoflife.date/apache] */
#define MIN_NGINX_VERSION  1022000 /* 1.22.0 [https://endoflife.date/nginx]  */

static void ndpi_check_http_server(struct ndpi_detection_module_struct *ndpi_struct,
                                   struct ndpi_flow_struct *flow,
				   const char *server, u_int server_len) {
  if(server[0] != '\0') {
    if(server_len > 7) {
      u_int off, i;

      if((strncasecmp(server, "Apache/", off = 7) == 0) /* X.X.X */
	 || (strncasecmp(server, "nginx/", off = 6) == 0) /* X.X.X */) {
	u_int j, a, b, c;
	char buf[16] = { '\0' };

	for(i=off, j=0; (i<server_len) && (j<sizeof(buf)-1)
	      && (ndpi_isdigit(server[i]) || (server[i] == '.')); i++)
	  buf[j++] = server[i];

	if(sscanf(buf, "%u.%u.%u", &a, &b, &c) == 3) {
	  u_int32_t version = (a * 1000000) + (b * 1000) + c;
	  char msg[64];

	  if((off == 7) && (version < MIN_APACHE_VERSION)) {
	    if(is_flowrisk_info_enabled(ndpi_struct, NDPI_HTTP_OBSOLETE_SERVER)) {
	      snprintf(msg, sizeof(msg), "Obsolete Apache server %s", buf);
	      ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_OBSOLETE_SERVER, msg);
	    } else {
	      ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_OBSOLETE_SERVER, NULL);
	    }
	  } else if((off == 6) && (version < MIN_NGINX_VERSION)) {
	    if(is_flowrisk_info_enabled(ndpi_struct, NDPI_HTTP_OBSOLETE_SERVER)) {
	      snprintf(msg, sizeof(msg), "Obsolete nginx server %s", buf);
	      ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_OBSOLETE_SERVER, msg);
	    } else {
	      ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_OBSOLETE_SERVER, NULL);
	    }
	  }
	}
      }

      /* Check server content */
      for(i=0; i<server_len; i++) {
	if(!ndpi_isprint(server[i])) {
	  char msg[64];

	  snprintf(msg, sizeof(msg), "Suspicious Agent [%.*s]", server_len, server);

	  ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_HEADER, msg);
	  break;
	}
      }
    }
  }
}

/* ************************************************************* */

/**
   NOTE
   ndpi_parse_packet_line_info is in ndpi_main.c
*/
static void check_content_type_and_change_protocol(struct ndpi_detection_module_struct *ndpi_struct,
						   struct ndpi_flow_struct *flow) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  u_int len;
  int hostname_just_set = 0;

  if((flow->metadata.http.url == NULL)
     && (packet->http_url_name.len > 0)
     && (packet->host_line.len > 0)) {
    int len = packet->http_url_name.len + packet->host_line.len + 1;

    if(ndpi_isdigit(packet->host_line.ptr[0])
       && (packet->host_line.len < 21))
      ndpi_check_numeric_ip(ndpi_struct, flow, (char*)packet->host_line.ptr, packet->host_line.len);

    flow->metadata.http.url = ndpi_malloc(len);

    if(flow->metadata.http.url) {
      u_int offset = 0, host_end = 0;

      if(flow->core.detected_protocol_stack[0] == NDPI_PROTOCOL_HTTP_CONNECT) {
	strncpy(flow->metadata.http.url, (char*)packet->http_url_name.ptr,
		packet->http_url_name.len);

	flow->metadata.http.url[packet->http_url_name.len] = '\0';
      } else {
	/* Check if we pass through a proxy (usually there is also the Via: ... header) */
	if(strncmp((char*)packet->http_url_name.ptr, "http://", 7) != 0) {
	  strncpy(flow->metadata.http.url, (char*)packet->host_line.ptr, offset = packet->host_line.len);
	  host_end = packet->host_line.len;
	}

	if((packet->host_line.len == packet->http_url_name.len)
	   && (strncmp((char*)packet->host_line.ptr,
		       (char*)packet->http_url_name.ptr, packet->http_url_name.len) == 0))
	  ;
	else {
	  strncpy(&flow->metadata.http.url[offset], (char*)packet->http_url_name.ptr,
		  packet->http_url_name.len);
	  offset += packet->http_url_name.len;
	}

	flow->metadata.http.url[offset] = '\0';
      }

      ndpi_check_http_url(ndpi_struct, flow, &flow->metadata.http.url[host_end]);
      ndpi_check_http_url_subprotocol(ndpi_struct, flow);
    }
  }

  if(packet->http_method.ptr != NULL)
    flow->metadata.http.method = ndpi_http_str2method((const char*)packet->http_method.ptr,
					     (u_int16_t)packet->http_method.len);

  if(packet->server_line.ptr != NULL)
    ndpi_check_http_server(ndpi_struct, flow, (const char *)packet->server_line.ptr, packet->server_line.len);

  if(packet->user_agent_line.ptr != NULL) {
    http_process_user_agent(ndpi_struct, flow, packet->user_agent_line.ptr, packet->user_agent_line.len);
  }

  if(packet->forwarded_line.ptr != NULL) {
    if(flow->metadata.http.nat_ip == NULL) {
      len = packet->forwarded_line.len;
      flow->metadata.http.nat_ip = ndpi_malloc(len + 1);
      if(flow->metadata.http.nat_ip != NULL) {
        strncpy(flow->metadata.http.nat_ip, (char*)packet->forwarded_line.ptr, len);
        flow->metadata.http.nat_ip[len] = '\0';
      }
    }
  }

  if(packet->upgrade_line.ptr != NULL) {
    if((flow->metadata.http.response_status_code == 101)
       && (packet->upgrade_line.len >= 9)
       && memcmp((char *)packet->upgrade_line.ptr, "websocket", 9) == 0)
      flow->metadata.http.websocket = 1;
  }

  if(packet->server_line.ptr != NULL) {
    if(flow->metadata.http.server == NULL && ndpi_struct->cfg.http_resp_server_enabled) {
      len = packet->server_line.len + 1;
      flow->metadata.http.server = ndpi_malloc(len);
      if(flow->metadata.http.server) {
        strncpy(flow->metadata.http.server, (char*)packet->server_line.ptr,
                packet->server_line.len);
	flow->metadata.http.server[packet->server_line.len] = '\0';
      }
    }
  }

  if(packet->authorization_line.ptr != NULL &&
     (ndpi_struct->cfg.http_username_enabled || ndpi_struct->cfg.http_password_enabled)) {
    const char *a = NULL, *b = NULL;

    NDPI_LOG_DBG2(ndpi_struct, "Authorization line found %.*s\n",
		  packet->authorization_line.len, packet->authorization_line.ptr);

    if(flow->metadata.http.username == NULL && flow->metadata.http.password == NULL) {
      if((a = ndpi_strncasestr((const char*)packet->authorization_line.ptr,
                               "Basic", packet->authorization_line.len))
         || (b = ndpi_strncasestr((const char*)packet->authorization_line.ptr,
                                  "Digest", packet->authorization_line.len))) {
        size_t content_len;
        u_int len = b ? 7 : 6;

	if(packet->authorization_line.len > len) {
	  u_char *content = ndpi_base64_decode((const u_char*)&packet->authorization_line.ptr[len],
					       packet->authorization_line.len - len, &content_len);

	  if(content != NULL) {
	    char *double_dot = strchr((char*)content, ':');

	    if(double_dot) {
	      double_dot[0] = '\0';
	      if(ndpi_struct->cfg.http_username_enabled)
	        flow->metadata.http.username = ndpi_strdup((char*)content);
	      if(ndpi_struct->cfg.http_password_enabled)
	        flow->metadata.http.password = ndpi_strdup(&double_dot[1]);
	    }

	    ndpi_free(content);
	  }

	  ndpi_set_risk(ndpi_struct, &flow->core, NDPI_CLEAR_TEXT_CREDENTIALS,
			"Found credentials in HTTP Auth Line");
	}
      }
    }
  }

  if((packet->referer_line.ptr != NULL) && (flow->metadata.http.referer == NULL))
    if(ndpi_struct->cfg.http_referer_enabled)
      flow->metadata.http.referer = ndpi_strndup((const char *)packet->referer_line.ptr, packet->referer_line.len);

  if((packet->host_line.ptr != NULL) && (flow->metadata.http.host == NULL)) {
    if(ndpi_struct->cfg.http_host_enabled) {
      flow->metadata.http.host = ndpi_strndup((const char *)packet->host_line.ptr, packet->host_line.len);

      if(flow->metadata.http.host != NULL) {
	char *double_column = strchr(flow->metadata.http.host, ':');

	if(double_column != NULL)
	  double_column[0] = '\0';

	if(ndpi_struct->cfg.hostname_dns_check_enabled
	   && (ndpi_check_is_numeric_ip(flow->metadata.http.host) == false)) {
	  ndpi_ip_addr_t ip_addr;

	  memset(&ip_addr, 0, sizeof(ip_addr));

	  if(packet->iph)
	    ip_addr.ipv4 = packet->iph->daddr;
	  else
	    memcpy(&ip_addr.ipv6, &packet->iphv6->ip6_dst, sizeof(struct ndpi_in6_addr));

	  if(!ndpi_cache_find_hostname_ip(ndpi_struct, &ip_addr, flow->metadata.http.host)) {
#ifdef DEBUG_HTTP
	    printf("[HTTP] Not found host %s\n", flow->metadata.http.host);
#endif
	    ndpi_set_risk(ndpi_struct, &flow->core, NDPI_UNRESOLVED_HOSTNAME, flow->metadata.http.host);

	  } else {
#ifdef DEBUG_HTTP
	    printf("[HTTP] Found host %s\n", flow->metadata.http.host);
#endif
	  }

	}
      }
    }
  }

  if(packet->content_line.ptr != NULL) {
    NDPI_LOG_DBG2(ndpi_struct, "Content Type line found %.*s\n",
		  packet->content_line.len, packet->content_line.ptr);

    if(flow->metadata.http.response_status_code == 0) {
      /* Request */
      if((flow->metadata.http.request_content_type == NULL) && (packet->content_line.len > 0)) {
	if(ndpi_struct->cfg.http_request_content_type_enabled) {
	  int len = packet->content_line.len + 1;

          flow->metadata.http.request_content_type = ndpi_malloc(len);
          if(flow->metadata.http.request_content_type) {
            strncpy(flow->metadata.http.request_content_type, (char*)packet->content_line.ptr,
                    packet->content_line.len);
            flow->metadata.http.request_content_type[packet->content_line.len] = '\0';
          }
	}

	if(ndpi_strnstr((char*)packet->content_line.ptr, "x-www-form-urlencoded", packet->content_line.len))
	   flow->metadata.http.is_form = 1;
      }
    } else {
      /* Response */
      if((flow->metadata.http.content_type == NULL) && (packet->content_line.len > 0)) {
        if(ndpi_struct->cfg.http_resp_content_type_enabled) {

          int len = packet->content_line.len + 1;

	  flow->metadata.http.content_type = ndpi_malloc(len);
	  if(flow->metadata.http.content_type) {
	    strncpy(flow->metadata.http.content_type, (char*)packet->content_line.ptr,
		    packet->content_line.len);
	    flow->metadata.http.content_type[packet->content_line.len] = '\0';
	  }
        }

	flow->core.category = ndpi_http_check_content(ndpi_struct, flow);
      }
    }
  }

  /* check for host line (only if we don't already have an hostname) */
  if(packet->host_line.ptr != NULL &&
     (flow->core.host_server_name == NULL || flow->core.host_server_name[0] == '\0')) {

    NDPI_LOG_DBG2(ndpi_struct, "HOST line found %.*s\n",
		  packet->host_line.len, packet->host_line.ptr);

    /* Copy result for nDPI apps */
    ndpi_hostname_sni_set(flow, packet->host_line.ptr, packet->host_line.len,
			  NDPI_HOSTNAME_NORM_ALL | NDPI_HOSTNAME_NORM_STRIP_PORT);

    if(flow->core.host_server_name != NULL && strlen(flow->core.host_server_name) > 0) {
      char *double_col;
      int a, b, c, d;
      u_int16_t host_line_length;

      hostname_just_set = 1;
      host_line_length = packet->host_line.len;

      /* If hostname is $hostame:$port, ignore the trailing port. Check
         that it is a valid port */
      double_col = ndpi_memrchr(packet->host_line.ptr, ':', packet->host_line.len);
      if(double_col) {
        char *endptr, port_str[6]; /* 65535 + \0 */
        int port_str_len;
        long port;

        port_str_len = (char *)packet->host_line.ptr +  packet->host_line.len - double_col - 1;

        if(port_str_len > 0 && port_str_len < 6) {
          memcpy(port_str, double_col + 1, port_str_len);
          port_str[port_str_len] = '\0';

          /* We can't easily use ndpi_strtonum because we want to be sure that there are no
             others characters after the number */
          errno = 0;    /* To distinguish success/failure after call */
          port = strtol(port_str, &endptr, 10);
          if(errno == 0 && *endptr == '\0' &&
             (port >= 0 && port <= 65535)) {
            host_line_length = double_col - (char *)packet->host_line.ptr;
          }
        }
      }

      if(ndpi_is_valid_hostname((char *)packet->host_line.ptr,
                                host_line_length) == 0) {
	char str[128];

        if(is_flowrisk_info_enabled(ndpi_struct, NDPI_INVALID_CHARACTERS)) {
          if(flow->core.host_server_name != NULL) {
            snprintf(str, sizeof(str), "Invalid host %s", flow->core.host_server_name);
            ndpi_set_risk(ndpi_struct, &flow->core, NDPI_INVALID_CHARACTERS, str);
          }
        } else {
          ndpi_set_risk(ndpi_struct, &flow->core, NDPI_INVALID_CHARACTERS, NULL);
        }

	/* This looks like an attack */

	snprintf(str, sizeof(str), "Suspicious hostname [%.*s]: attack ?", packet->host_line.len, (char *)packet->host_line.ptr);
	ndpi_set_risk(ndpi_struct, &flow->core, NDPI_POSSIBLE_EXPLOIT, str);
      }

      if(ndpi_struct->packet.iph
	 && flow->core.host_server_name
	 && (sscanf(flow->core.host_server_name, "%d.%d.%d.%d", &a, &b, &c, &d) == 4)) {
        /* IPv4 */

        if(ndpi_struct->packet.iph->daddr != inet_addr(flow->core.host_server_name)) {
          if(is_flowrisk_info_enabled(ndpi_struct, NDPI_HTTP_SUSPICIOUS_HEADER)) {
            char buf[64], msg[128];

		    snprintf(msg, sizeof(msg), "HTTP Host header IP %s does not match server IP %s",
			     flow->core.host_server_name,
			     ndpi_intoav4(ntohl(ndpi_struct->packet.iph->daddr), buf, sizeof(buf)));
		    ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_HEADER, msg);
          } else {
            ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_HEADER, NULL);
          }
        }
      }
    }

  }

  ndpi_http_parse_subprotocol(ndpi_struct, flow, hostname_just_set);

  if(hostname_just_set && flow->core.host_server_name != NULL &&
     strlen(flow->core.host_server_name) > 0) {
    ndpi_check_dga_name(ndpi_struct, &flow->core, flow->core.host_server_name, 1, 0, 0);
  }

  /* At the very end: we want to override any previous category match
     (exception: custom rule via url matching) */
  if(flow->core.confidence != NDPI_CONFIDENCE_CUSTOM_RULE) {
    if(flow->metadata.http.url) {
      if(ndpi_ends_with(ndpi_struct, (char *)flow->metadata.http.url, "/generate_204") ||
         ndpi_ends_with(ndpi_struct, (char *)flow->metadata.http.url, "/generate204")) {
        flow->core.category = NDPI_PROTOCOL_CATEGORY_CONNECTIVITY_CHECK;
        /* It is common to have ConnChecks without any user agent */
        if(flow->metadata.http.user_agent == NULL)
          ndpi_unset_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_USER_AGENT);
      }
    }
  }
}

/* ************************************************************* */

#ifdef NDPI_ENABLE_DEBUG_MESSAGES
static uint8_t non_ctrl(uint8_t c) {
  return c < 32 ? '.':c;
}
#endif

/* ************************************************************* */

/**
 * Functions to check whether the packet begins with a valid http request
 * @param ndpi_struct
 * @returnvalue 0 if no valid request has been found
 * @returnvalue >0 indicates start of filename but not necessarily in packet limit
 */

#define STATIC_STRING_L(a) {.str=a, .len=sizeof(a)-1 }

static struct l_string {
  const char *str;
  size_t     len;
} http_methods[] = {
		    STATIC_STRING_L("GET "),
		    STATIC_STRING_L("POST "),
		    STATIC_STRING_L("OPTIONS "),
		    STATIC_STRING_L("HEAD "),
		    STATIC_STRING_L("PUT "),
		    STATIC_STRING_L("PATCH "),
		    STATIC_STRING_L("DELETE "),
		    STATIC_STRING_L("CONNECT "),
		    STATIC_STRING_L("PROPFIND "),
		    STATIC_STRING_L("PROPPATCH "),
		    STATIC_STRING_L("MKCOL "),
		    STATIC_STRING_L("MOVE "),
		    STATIC_STRING_L("COPY "),
		    STATIC_STRING_L("LOCK "),
		    STATIC_STRING_L("UNLOCK "),
		    STATIC_STRING_L("REPORT "),
		    STATIC_STRING_L("RPC_CONNECT "),
		    STATIC_STRING_L("RPC_IN_DATA "),
		    STATIC_STRING_L("RPC_OUT_DATA ")
};
static const char *http_fs = "CDGHLMOPRU";

static u_int16_t http_request_url_offset(struct ndpi_detection_module_struct *ndpi_struct)
{
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  unsigned int i;

  NDPI_LOG_DBG2(ndpi_struct, "====>>>> HTTP: %c%c%c%c [len: %u]\n",
		packet->payload_packet_len > 0 ? non_ctrl(packet->payload[0]) : '.',
		packet->payload_packet_len > 1 ? non_ctrl(packet->payload[1]) : '.',
		packet->payload_packet_len > 2 ? non_ctrl(packet->payload[2]) : '.',
		packet->payload_packet_len > 3 ? non_ctrl(packet->payload[3]) : '.',
		packet->payload_packet_len);

  /* Check first char */
  if(!packet->payload_packet_len || !strchr(http_fs,packet->payload[0]))
    return 0;

  /**
     FIRST PAYLOAD PACKET FROM CLIENT
  **/
  for(i=0; i < sizeof(http_methods)/sizeof(http_methods[0]); i++) {
    if(packet->payload_packet_len >= http_methods[i].len &&
       strncasecmp((const char*)packet->payload,http_methods[i].str,http_methods[i].len) == 0) {
      size_t url_start = http_methods[i].len;
      while (url_start < packet->payload_packet_len &&
             url_start < http_methods[i].len + 2048 && /* We assume 2048 chars as maximum for URLs. */
             packet->payload[url_start] == ' ') { url_start++; }
      NDPI_LOG_DBG2(ndpi_struct, "HTTP: %sFOUND\n",http_methods[i].str);
      return url_start;
    }
  }
  return 0;
}

/* *********************************************************************************************** */

static void parse_response_code(struct ndpi_detection_module_struct *ndpi_struct,
				struct ndpi_flow_struct *flow)
{
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  char buf[4];
  char ec[48];

  if(packet->payload_packet_len >= 12) {
    /* Set server HTTP response code */
    strncpy(buf, (char*)&packet->payload[9], 3);
    buf[3] = '\0';

    flow->metadata.http.response_status_code = atoi(buf);
    NDPI_LOG_DBG2(ndpi_struct, "Response code %d\n", flow->metadata.http.response_status_code);

    /* https://en.wikipedia.org/wiki/List_of_HTTP_status_codes */
    if((flow->metadata.http.response_status_code < 100) || (flow->metadata.http.response_status_code > 509))
      flow->metadata.http.response_status_code = 0; /* Out of range */

    if(flow->metadata.http.response_status_code >= 400) {
      snprintf(ec, sizeof(ec), "HTTP Error Code %u", flow->metadata.http.response_status_code);
      ndpi_set_risk(ndpi_struct, &flow->core, NDPI_ERROR_CODE_DETECTED, ec);

      if(flow->metadata.http.url != NULL) {
        /* Let's check for Wordpress */
        char *slash = strchr(flow->metadata.http.url, '/');

	if(slash != NULL &&
           (((flow->metadata.http.method == NDPI_HTTP_METHOD_POST) && (strncmp(slash, "/wp-admin/", 10) == 0))
	    || ((flow->metadata.http.method == NDPI_HTTP_METHOD_GET) && (strncmp(slash, "/wp-content/uploads/", 20) == 0))
	   )) {
          /* Example of popular exploits https://www.wordfence.com/blog/2022/05/millions-of-attacks-target-tatsu-builder-plugin/ */
	  char str[128];

	  snprintf(str, sizeof(str), "Possible Wordpress Exploit [%s]", slash);
          ndpi_set_risk(ndpi_struct, &flow->core, NDPI_POSSIBLE_EXPLOIT, str);
	}
      }
    }

    if(http_ok_reply(flow) == false) {
      NDPI_LOG_DBG2(ndpi_struct, "Skip sub-protocol classification due to non positive HTTP reply");

      if(flow->core.detected_protocol_stack[1] != NDPI_PROTOCOL_UNKNOWN) {
	ndpi_set_detected_protocol_internal(ndpi_struct, &flow->core, NDPI_PROTOCOL_UNKNOWN,
					    flow->core.detected_protocol_stack[1],
					    NDPI_CONFIDENCE_DPI, false);
	update_category_and_breed(ndpi_struct, flow);
      }
    }
  }
}

static int is_request(struct ndpi_detection_module_struct *ndpi_struct) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  u_int16_t filename_start;

  filename_start = http_request_url_offset(ndpi_struct);
  /* This check is required as RTSP is pretty similiar to HTTP */
  if(filename_start > 0 &&
     strncasecmp((const char *)packet->payload + filename_start,
                 "rtsp://", ndpi_min(7, packet->payload_packet_len - filename_start)) == 0)
    return 0;
  return filename_start;
}

static int is_response(struct ndpi_detection_module_struct *ndpi_struct) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  if(packet->payload_packet_len >= 7 &&
     strncasecmp((const char *)packet->payload, "HTTP/1.", 7) == 0)
    return 1;
  return 0;
}

static void process_request(struct ndpi_detection_module_struct *ndpi_struct,
			    struct ndpi_flow_struct *flow,
			    u_int16_t filename_start) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  u_int16_t master_protocol;

  ndpi_parse_packet_line_info(ndpi_struct, flow);

  master_protocol = NDPI_PROTOCOL_HTTP;

  if(packet->parsed_lines == 0 ||
     !(packet->line[0].len >= (9 + filename_start) &&
       strncasecmp((const char *)&packet->line[0].ptr[packet->line[0].len - 9], " HTTP/1.", 8) == 0)) {
    NDPI_LOG_DBG2(ndpi_struct, "Request with an incomplete or invalid first line\n");
    /* Since we don't save data across different packets, we will never have
       the complete url: we can't check for HTTP_PROXY */
    if(filename_start == 8 &&
       strncasecmp((const char *)packet->payload, "CONNECT ", 8) == 0) {
      master_protocol = NDPI_PROTOCOL_HTTP_CONNECT;
    }
  } else {
    /* First line is complete (example: "GET / HTTP/1.1"): extract url */

    packet->http_url_name.ptr = &packet->payload[filename_start];
    packet->http_url_name.len = packet->line[0].len - (filename_start + 9);

    packet->http_method.ptr = packet->line[0].ptr;
    packet->http_method.len = filename_start - 1;

    /* Set the HTTP requested version: 0=HTTP/1.0 and 1=HTTP/1.1 */
    if(memcmp(&packet->line[0].ptr[packet->line[0].len - 1], "1", 1) == 0)
      flow->metadata.http.request_version = 1;
    else
      flow->metadata.http.request_version = 0;

    if(packet->http_url_name.len > 7 &&
       !strncasecmp((const char*) packet->http_url_name.ptr, "http://", 7)) {
      master_protocol = NDPI_PROTOCOL_HTTP_PROXY;
    }
    if(filename_start == 8 &&
       strncasecmp((const char *)packet->payload, "CONNECT ", 8) == 0) {
      master_protocol = NDPI_PROTOCOL_HTTP_CONNECT;
    }
  }
  ndpi_int_http_add_connection(ndpi_struct, flow, master_protocol);
  check_content_type_and_change_protocol(ndpi_struct, flow);

  if(flow->core.category != NDPI_PROTOCOL_CATEGORY_CONNECTIVITY_CHECK && /* It is common to have ConnChecks without useragent */
     (flow->metadata.http.user_agent == NULL ||
      flow->metadata.http.user_agent[0] == '\0')) {
    ndpi_set_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_USER_AGENT, "Empty or missing User-Agent");
  }
}

static void process_response(struct ndpi_detection_module_struct *ndpi_struct,
			     struct ndpi_flow_struct *flow) {

  ndpi_parse_packet_line_info(ndpi_struct, flow);
  parse_response_code(ndpi_struct, flow);
  check_content_type_and_change_protocol(ndpi_struct, flow);

  ndpi_validate_http_content(ndpi_struct, flow);
  ndpi_http_check_suspicious_mp4(ndpi_struct, flow);
}

static void reset(struct ndpi_detection_module_struct *ndpi_struct,
                  struct ndpi_flow_struct *flow) {

  NDPI_LOG_DBG2(ndpi_struct, "Reset status and risks\n");

  /* Reset everything in flow->metadata.http.
     TODO: Could we be smarter? Probably some info don't change across
     different req-res transactions... */

  flow->metadata.http.method = 0;
  flow->metadata.http.request_version = 0;
  flow->metadata.http.response_status_code = 0;
  if(flow->metadata.http.mp4 != NULL) {
    ndpi_free(flow->metadata.http.mp4);
    flow->metadata.http.mp4 = NULL;
  }
  if(flow->metadata.http.url) {
    ndpi_free(flow->metadata.http.url);
    flow->metadata.http.url = NULL;
  }
  if(flow->metadata.http.content_type) {
    ndpi_free(flow->metadata.http.content_type);
    flow->metadata.http.content_type = NULL;
  }
  if(flow->metadata.http.request_content_type) {
    ndpi_free(flow->metadata.http.request_content_type);
    flow->metadata.http.request_content_type = NULL;
  }
  if(flow->metadata.http.user_agent) {
    ndpi_free(flow->metadata.http.user_agent);
    flow->metadata.http.user_agent = NULL;
  }
  if(flow->metadata.http.server) {
    ndpi_free(flow->metadata.http.server);
    flow->metadata.http.server = NULL;
  }
  if(flow->metadata.http.referer) {
    ndpi_free(flow->metadata.http.referer);
    flow->metadata.http.referer = NULL;
  }
  if(flow->metadata.http.host) {
    ndpi_free(flow->metadata.http.host);
    flow->metadata.http.host = NULL;
  }
  if(flow->metadata.http.detected_os) {
    ndpi_free(flow->metadata.http.detected_os);
    flow->metadata.http.detected_os = NULL;
  }
  if(flow->metadata.http.nat_ip) {
    ndpi_free(flow->metadata.http.nat_ip);
    flow->metadata.http.nat_ip = NULL;
  }
  if(flow->metadata.http.filename) {
    ndpi_free(flow->metadata.http.filename);
    flow->metadata.http.filename = NULL;
  }
  if(flow->metadata.http.username) {
    ndpi_free(flow->metadata.http.username);
    flow->metadata.http.username = NULL;
  }
  if(flow->metadata.http.password) {
    ndpi_free(flow->metadata.http.password);
    flow->metadata.http.password = NULL;
  }

  /* Reset flow risks. We should reset only those risks triggered by
     the previous HTTP response... */
  /* TODO */
  ndpi_unset_risk(ndpi_struct, &flow->core, NDPI_BINARY_APPLICATION_TRANSFER);
  ndpi_unset_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_CONTENT);
  ndpi_unset_risk(ndpi_struct, &flow->core, NDPI_POSSIBLE_EXPLOIT);
  ndpi_unset_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_USER_AGENT);
  ndpi_unset_risk(ndpi_struct, &flow->core, NDPI_HTTP_CRAWLER_BOT);
  ndpi_unset_risk(ndpi_struct, &flow->core, NDPI_NUMERIC_IP_HOST);
  ndpi_unset_risk(ndpi_struct, &flow->core, NDPI_URL_POSSIBLE_RCE_INJECTION);
  ndpi_unset_risk(ndpi_struct, &flow->core, NDPI_HTTP_OBSOLETE_SERVER);
  ndpi_unset_risk(ndpi_struct, &flow->core, NDPI_CLEAR_TEXT_CREDENTIALS);
  ndpi_unset_risk(ndpi_struct, &flow->core, NDPI_INVALID_CHARACTERS);
  ndpi_unset_risk(ndpi_struct, &flow->core, NDPI_HTTP_SUSPICIOUS_HEADER);
  ndpi_unset_risk(ndpi_struct, &flow->core, NDPI_ERROR_CODE_DETECTED);
  ndpi_unset_risk(ndpi_struct, &flow->core, NDPI_MALFORMED_PACKET);
}

static void ndpi_check_http_tcp(struct ndpi_detection_module_struct *ndpi_struct,
				struct ndpi_flow_struct *flow) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  u_int16_t filename_start;

  NDPI_LOG_DBG(ndpi_struct, "http_stage %d dir %d req/res %d/%d\n",
	       flow->metadata.l4.tcp.http_stage, packet->packet_direction,
	       is_request(ndpi_struct), is_response(ndpi_struct));

  if(flow->metadata.l4.tcp.http_stage == 0) { /* Start: waiting for (the beginning of) a request */
    filename_start = is_request(ndpi_struct);
    if(filename_start == 0) {
      /* Flow starting with a response? */
      if(is_response(ndpi_struct)) {
        NDPI_LOG_DBG2(ndpi_struct, "Response where a request were expected\n");
	/* This is tricky. Two opposing goals:
	   1) We want to correctly match request with response!! -> Skip this response
	      and keep looking for a request.
	   2) We want to support asymmetric detection
	   Trade-off:
	   a) set HTTP as master (it is a guess; we can't know it from the reply only)
	   b) process the response(s) and save the metadata
	   c) look for a request. If we found it, reset everything (master,
	      classification and metadata!) */
        ndpi_int_http_add_connection(ndpi_struct, flow, NDPI_PROTOCOL_HTTP);
        process_response(ndpi_struct, flow);

	flow->metadata.l4.tcp.http_stage = packet->packet_direction + 3; // packet_direction 0: stage 3, packet_direction 1: stage 4
        return;
      }
      /* The first pkt is neither a request nor a response -> no http */
      NDPI_LOG_DBG2(ndpi_struct, "Neither req nor response -> exclude\n");
      NDPI_EXCLUDE_DISSECTOR(ndpi_struct, flow);
      return;
    }
    NDPI_LOG_DBG2(ndpi_struct, "Request where expected\n");

    process_request(ndpi_struct, flow, filename_start);

    /* Wait for the response */
    flow->metadata.l4.tcp.http_stage = packet->packet_direction + 1; // packet_direction 0: stage 1, packet_direction 1: stage 2

    return;
  } else if(flow->metadata.l4.tcp.http_stage == 1 || flow->metadata.l4.tcp.http_stage == 2) {
    /* Found a request, looking for the response */

    if(flow->metadata.l4.tcp.http_stage - packet->packet_direction == 1) {
      /* Another pkt from the same direction (probably another fragment of the request)
         Keep lookng for the response */
      NDPI_LOG_DBG2(ndpi_struct, "Another piece of request\n");
      filename_start = is_request(ndpi_struct);
      if(filename_start > 0) {
        /* Probably a new, separated request (asymmetric flow or missing pkts?).
	   What should we do? We definitely don't want to mix data from different
	   requests. The easiest (but costly) idea is to reset the state and
	   process it (i.e. we keep the metadata of the last request that we
	   have processed) */
        if(flow->metadata.l4.tcp.http_asymmetric_stage < 2)
          flow->metadata.l4.tcp.http_asymmetric_stage++;
        reset(ndpi_struct, flow);
        process_request(ndpi_struct, flow, filename_start);
	return;
      }
      ndpi_parse_packet_line_info(ndpi_struct, flow);
      check_content_type_and_change_protocol(ndpi_struct, flow);
      return;
    } else if(is_response(ndpi_struct)) {
      NDPI_LOG_DBG2(ndpi_struct, "Response where expected\n");

      process_response(ndpi_struct, flow);

      if(ndpi_http_mp4_pending(flow))
        flow->metadata.l4.tcp.http_stage = packet->packet_direction + 3;
      else
        flow->metadata.l4.tcp.http_stage = 0;
    } else {
      NDPI_LOG_DBG2(ndpi_struct, "The msg from the server doesn't look like a response...\n");
      /* TODO */
    }
  } else if(flow->metadata.l4.tcp.http_stage == 3 || flow->metadata.l4.tcp.http_stage == 4) {
    /* Found a response but we want a request */

    if(flow->metadata.l4.tcp.http_stage - packet->packet_direction == 3) {
      /* Another pkt from the same direction (probably another fragment of the response)
         Keep lookng for the request */
      NDPI_LOG_DBG2(ndpi_struct, "Another piece of response\n");
      if(is_response(ndpi_struct)) {
        /* See the comment above about how we handle consecutive requests/responses */
        if(flow->metadata.l4.tcp.http_asymmetric_stage < 2)
          flow->metadata.l4.tcp.http_asymmetric_stage++;
        reset(ndpi_struct, flow);
        process_response(ndpi_struct, flow);
	return;
      }
      ndpi_parse_packet_line_info(ndpi_struct, flow);
      check_content_type_and_change_protocol(ndpi_struct, flow);
      ndpi_http_check_suspicious_mp4(ndpi_struct, flow);
      if(!ndpi_http_mp4_pending(flow))
        flow->metadata.l4.tcp.http_stage = 0;
      return;
    }

    NDPI_LOG_DBG2(ndpi_struct, "Found a request. We need to reset the state!\n");

    reset(ndpi_struct, flow);
    flow->metadata.l4.tcp.http_stage = 0;
    ndpi_check_http_tcp(ndpi_struct, flow);
  }
}

/* ********************************* */

void ndpi_search_http_tcp(struct ndpi_detection_module_struct *ndpi_struct,
			  struct ndpi_flow_struct *flow) {
  /* Keep the default budget for HTTP; extend only a likely MP4 carrier. */
  if(flow->core.packet_counter >
     (ndpi_http_mp4_likely_carrier(flow) ? NDPI_HTTP_MP4_MAX_PACKETS : 20)) {
    NDPI_EXCLUDE_DISSECTOR(ndpi_struct, flow);
    return;
  }

  NDPI_LOG_DBG(ndpi_struct, "search HTTP\n");
  ndpi_check_http_tcp(ndpi_struct, flow);

  if((ndpi_struct->cfg.http_parse_response_enabled &&
      flow->core.host_server_name != NULL &&
      flow->core.host_server_name[0] != '\0' &&
      flow->metadata.http.response_status_code != 0 &&
      !ndpi_http_mp4_pending(flow)) ||
     (!ndpi_struct->cfg.http_parse_response_enabled &&
      ((flow->core.host_server_name != NULL &&
        flow->core.host_server_name[0] != '\0') ||
       flow->metadata.http.response_status_code != 0) &&
      !ndpi_http_mp4_pending(flow)) ||
     /* We have found 3 consecutive requests (without the reply) or 3
        consecutive replies (without the request). If the traffic is really
        asymmetric, stop here, because we will never find the metadata from
        both the request and the reply. We wait for 3 events (instead of 2)
        to avoid false positives triggered by missing/dropped packets */
     (flow->metadata.l4.tcp.http_asymmetric_stage == 2 &&
      (flow->core.packet_direction_complete_counter[0] == 0 ||
       flow->core.packet_direction_complete_counter[1] == 0))) {
    flow->core.extra_packets_func = NULL; /* We're good now */

    if(flow->core.initial_binary_bytes_len) ndpi_analyze_content_signature(ndpi_struct, flow);
  }
}

void init_http_dissector(struct ndpi_detection_module_struct *ndpi_struct) {
  ndpi_register_dissector("HTTP", ndpi_struct,
                     ndpi_search_http_tcp,
                     NDPI_SELECTION_BITMASK_PROTOCOL_V4_V6_TCP_WITH_PAYLOAD_WITHOUT_RETRANSMISSION,
                     DISSECTOR_LICENSE_LGPL,
                     1, NDPI_PROTOCOL_HTTP);
}
