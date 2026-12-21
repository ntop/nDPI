/*
 * ndpi_fingerprint.c
 *
 * Copyright (C) 2011-26 - ntop.org and contributors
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


#include <stdlib.h>
#include <errno.h>
#include <math.h>
#include <sys/types.h>

#define NDPI_CURRENT_PROTO NDPI_PROTOCOL_UNKNOWN

#include "ndpi_config.h"
#include "ndpi_api.h"
#include "ndpi_private.h"
#include "ndpi_sha256.h"
#include "ndpi_os_fingerprint.c.inc"


/* ************************************************************** */

void ndpi_load_tcp_fingerprints(struct ndpi_detection_module_struct *ndpi_str) {

  if(ndpi_str->tcp_fingerprint_hashmap ||
     ndpi_hash_init(&ndpi_str->tcp_fingerprint_hashmap) == 0) {
    u_int i;

    if(ndpi_str->cfg.tcp_fingerprint_format != NDPI_NATIVE_TCP_FINGERPRINT)
      return; /* Built-in fingerprints are in native format */

    for(i=0; tcp_fps[i].fingerprint != NULL; i++)
      ndpi_add_tcp_fingerprint(ndpi_str, (char*)tcp_fps[i].fingerprint, tcp_fps[i].os);
  }
}

/* ************************************************************** */

ndpi_os ndpi_get_os_from_tcp_fingerprint(struct ndpi_detection_module_struct *ndpi_str,
					 char *tcp_fingerprint) {
  if(tcp_fingerprint && (ndpi_str->tcp_fingerprint_hashmap != NULL)) {
    u_int64_t ret;

    if(ndpi_hash_find_entry(ndpi_str->tcp_fingerprint_hashmap,
			    tcp_fingerprint, strlen(tcp_fingerprint), &ret) == 0)
      return(ret);
  }

  return(ndpi_os_unknown);
}

/* ************************************************************** */

/*
  Add a new TCP fingerprint

  Return code:
  0   OK
  -1  Duplicated fingerprint
  -2  Unable to add a new entry
 */
int ndpi_add_tcp_fingerprint(struct ndpi_detection_module_struct *ndpi_str,
			     char *fingerprint, ndpi_os os) {
  u_int len;
  u_int64_t ret;

  len = strlen(fingerprint);

  if((ndpi_str->tcp_fingerprint_hashmap != NULL)
     && (ndpi_hash_find_entry(ndpi_str->tcp_fingerprint_hashmap, fingerprint, len, &ret) == 0)) {
    /* Duplicate fingerprint found */
    return(-1);
  } else {
    if(ndpi_hash_add_entry(&ndpi_str->tcp_fingerprint_hashmap, fingerprint, len,
			   (u_int64_t)os, NULL) == 0) {
      return(0);
    } else
      return(-2);
  }
}

/* ******************************************************************** */

/*
 * Format:
 *
 * <TCP fingerprint>,<numeric OS>
 * Example: 2_64_14600_b88686e220ac,5
 *
 */
int ndpi_load_tcp_fingerprint_file(struct ndpi_detection_module_struct *ndpi_str, const char *path) {
  int rc;
  FILE *fd;

  if(!ndpi_str || !path)
    return(-1);

  fd = fopen(path, "r");
  if(fd == NULL) {
    NDPI_LOG_ERR(ndpi_str, "Unable to open file %s [%s]\n", path, strerror(errno));
    return -1;
  }

  rc = load_tcp_fingerprint_file_fd(ndpi_str, fd);

  fclose(fd);

  return rc;
}

/* ******************************************************************** */

int load_tcp_fingerprint_file_fd(struct ndpi_detection_module_struct *ndpi_str, FILE *fd) {
  char buffer[128];
  int num = 0;

  if(!ndpi_str || !fd)
    return(-1);

  if(ndpi_str->tcp_fingerprint_hashmap == NULL
     && ndpi_hash_init(&ndpi_str->tcp_fingerprint_hashmap) != 0)
    return(-1);

  while (fgets(buffer, sizeof(buffer), fd) != NULL) {
    char *fingerprint, *os, *tmp;
    ndpi_os os_num;
    size_t len = strlen(buffer);

    if(len <= 1 || buffer[0] == '#')
      continue;

    fingerprint = strtok_r(buffer, ",", &tmp);
    if(!fingerprint) continue;

    os = strtok_r(NULL, "\n", &tmp);
    if(!os) continue; else os_num = (ndpi_os)atoi(os);

    if(os_num >= ndpi_os_MAX_OS) continue;

    if(ndpi_add_tcp_fingerprint(ndpi_str, fingerprint, os_num) == 0)
      num++;
  }

  return num;
}

/* **************************************** */

/* Writes "type=len,type=len,..." for the first max_blocks TLS blocks. Returns the length. */
static u_int16_t ndpi_tls_blocks_string(struct ndpi_flow_struct *flow, u_int16_t max_blocks,
					char *fp_buf, u_int fp_buf_len) {
  u_int16_t i, idx = 0;
  int ret;

  fp_buf[0] = '\0'; /* Not really necessary, but just to be sure */

  for(i=0; i<max_blocks; i++) {
    u_int avail;

    if(idx >= fp_buf_len - 1)
      break;

    avail = fp_buf_len - idx;

    ret = snprintf(&fp_buf[idx], avail, "%s%u=%d",
		   (i > 0) ? "," : "",
		   flow->metadata.l4.tcp.tls.tls_blocks[i].core.block_type,
		   flow->metadata.l4.tcp.tls.tls_blocks[i].core.len);

    if(ret <= 0)
      break;

    if((u_int)ret >= avail) {
      /* Truncated: snprintf() returns the would-be length, not what was
	 written. Keep the avail-1 chars that fit and stop, or idx walks
	 past the buffer and avail underflows on the next round. */
      idx = fp_buf_len - 1;
      break;
    }

    idx += ret;
  } /* for */

  return(idx);
}

/* **************************************** */

static char* ndpi_compute_tls_blocks_flow_fingerprint(struct ndpi_flow_struct *flow,
						      char *fp_buf, u_int fp_buf_len) {
  u_int16_t idx;
  u_int8_t sha_hash[NDPI_SHA256_BLOCK_SIZE];

  if((flow->core.l4_proto != IPPROTO_TCP) || (flow->metadata.l4.tcp.tls.num_tls_blocks == 0))
    return("");

  idx = ndpi_tls_blocks_string(flow, flow->metadata.l4.tcp.tls.num_tls_blocks, fp_buf, fp_buf_len);

#if 0
  fprintf(stderr, "#### [sport=%u] %s\n", ntohs(flow->core.c_port), fp_buf);
#endif

  ndpi_sha256((u_char*)fp_buf, idx, sha_hash);

  ndpi_snprintf((char*)fp_buf, fp_buf_len-1,
		"%02x%02x%02x%02x%02x%02x%02x%02x"
		"%02x%02x%02x%02x%02x%02x%02x%02x",
		sha_hash[0], sha_hash[1], sha_hash[2],    sha_hash[3],
		sha_hash[4], sha_hash[5], sha_hash[6],    sha_hash[7],
		sha_hash[8], sha_hash[9], sha_hash[10],   sha_hash[11],
		sha_hash[12], sha_hash[13], sha_hash[14], sha_hash[15]
		);

#if 0
  fprintf(stderr, " [%s]\n", fp_buf);
#endif

  return(fp_buf);
}

/* **************************************** */

u_int64_t ndpi_compare_flow_tls_blocks(struct ndpi_detection_module_struct *ndpi_str,
				       struct ndpi_flow_struct *flow,
				       ndpi_list *extra_data,
				       u_int64_t proto_id) {
  if((flow->core.l4_proto == IPPROTO_TCP)
     && (flow->metadata.l4.tcp.tls.num_tls_blocks == ndpi_str->cfg.tls_max_num_blocks_to_analyze)
     && (ndpi_str->cfg.tls_max_num_blocks_to_analyze <= 8 /* (&) */)
     && (flow->metadata.l4.tcp.tls.tls_blocks != NULL)) {
    float best_res = 9999999.;

    while(extra_data != NULL) {
      /* Multiple matches: let's find the best match (if any) */
      struct ndpi_tls_block *tls_blocks = (struct ndpi_tls_block*)extra_data->value;

      if(tls_blocks != NULL) {
	float res = ndpi_tls_blocks_len_compare(flow->metadata.l4.tcp.tls.tls_blocks, tls_blocks, 8 /* (&) */);


	if((res < 4) && (res < best_res)) {
	  best_res = res;
	  proto_id = tls_blocks->msec_delta; /* It stores the protocolId. See (*%*) in ndpi_main.c */

	  if(res == 0) /* identical TLS blocks */
	    break; /* No match better than this ! */
	}
      }

      extra_data = extra_data->next;
    }
  }

  return(proto_id);
}

/* **************************************** */

char* ndpi_compute_ndpi_flow_fingerprint(struct ndpi_detection_module_struct *ndpi_str,
					 struct ndpi_flow_struct *flow) {
  char *tcp_fp = (flow->core.l4_proto == IPPROTO_TCP) ? flow->metadata.l4.tcp.fingerprint : NULL;

  if(ndpi_str->cfg.ndpi_fingerprint_enabled &&
     (flow->metadata.ndpi.client_fingerprint == NULL) &&
     ndpi_stack_is_tls_like(&flow->core.protocol_stack) &&
     /*
       We need TCP & TLS handshake. What should we do if we don't have them?
       For the time being, keep calculating the fingerprint if we have at least
       one of them. That means:
	* we might have a fingerprint also for DTS/QUIC
	* no fingerprint for mid-flows
	TODO: is that what we really want?
     */
     (tcp_fp || flow->metadata.protos.tls_quic.ja4_ndpi_client[0] != '\0')) {
    char *l4_fp = "no_l4_fp";
    char *l7_pf = "no_app_fp_cli";
    char *l7_pf_tls_blocks = "";
    char *l7_pf_server = "no_app_fp_srv";
    u_int8_t sha_hash[NDPI_SHA256_BLOCK_SIZE];
    size_t s;
    u_int8_t fp_buf[128];
    char l7_pf_tls_blocks_buf[256];

    if((!ndpi_str->cfg.tls_ndpifp_ignore_tcp_fingerprint)
       && (tcp_fp != NULL))
      l4_fp = tcp_fp;

    if(flow->metadata.protos.tls_quic.ja4_ndpi_client[0] != '\0')
      l7_pf = flow->metadata.protos.tls_quic.ja4_ndpi_client;

    if(ndpi_str->cfg.tls_max_num_blocks_to_analyze > 0)
      l7_pf_tls_blocks = ndpi_compute_tls_blocks_flow_fingerprint(flow,
								  l7_pf_tls_blocks_buf, sizeof(l7_pf_tls_blocks_buf));

    if(ndpi_str->cfg.ndpi_fingerprint_format == NDPI_CLIENT_SERVER_NDPI_FINGERPRINT) {
      if(flow->metadata.protos.tls_quic.sha1_certificate_fingerprint[0] != '\0')
	l7_pf_server = (char*)flow->metadata.protos.tls_quic.sha1_certificate_fingerprint;
      else {
	if(flow->metadata.protos.tls_quic.ja3_server[0] != '\0')
	  l7_pf_server = flow->metadata.protos.tls_quic.ja3_server;
      }
    }

    s = snprintf((char*)fp_buf, sizeof(fp_buf)-1, "%s-%s%s-%s",
		 l4_fp, l7_pf, l7_pf_tls_blocks, l7_pf_server);

    if(ndpi_str->cfg.tls_ndpifp_ignore_sni_extension) {
      size_t sni_off = strlen(l4_fp) + 4;

      if(sni_off < ndpi_min(s, sizeof(fp_buf)-1))
	fp_buf[sni_off] = '_';
    }

#if 0
    fprintf(stderr, "#### [sport=%u] %s\n", ntohs(flow->core.c_port), fp_buf);
#endif

    if(s > 0) {
      s = ndpi_min(s, sizeof(fp_buf)-1);
      ndpi_sha256(fp_buf, s, sha_hash);

      ndpi_snprintf((char*)fp_buf, sizeof(fp_buf),
		    "%02x%02x%02x%02x%02x%02x%02x%02x"
		    "%02x%02x%02x%02x%02x%02x%02x%02x",
		    sha_hash[0], sha_hash[1], sha_hash[2],    sha_hash[3],
		    sha_hash[4], sha_hash[5], sha_hash[6],    sha_hash[7],
		    sha_hash[8], sha_hash[9], sha_hash[10],   sha_hash[11],
		    sha_hash[12], sha_hash[13], sha_hash[14], sha_hash[15]
		    );

      flow->metadata.ndpi.client_fingerprint = ndpi_strdup((char*)fp_buf);

      if((flow->metadata.ndpi.client_fingerprint != NULL)
	 && (ndpi_str->ndpifp_custom_protos != NULL)) {
	u_int64_t proto_id;
	ndpi_list *extra_data = NULL;
	
	/* This protocol has been defined in protos.txt-like files */
	if(ndpi_hash_find_entry_extra(ndpi_str->ndpifp_custom_protos,
				      flow->metadata.ndpi.client_fingerprint, strlen(flow->metadata.ndpi.client_fingerprint),
				      &proto_id, &extra_data) == 0) {

	  proto_id = ndpi_compare_flow_tls_blocks(ndpi_str, flow, extra_data, proto_id);
	  
	  if(proto_id != NDPI_PROTOCOL_UNKNOWN) {
	    ndpi_set_detected_protocol(ndpi_str, &flow->core, proto_id,
				       ndpi_get_master_proto(ndpi_str, flow),
				       NDPI_CONFIDENCE_CUSTOM_RULE);
	    
	    flow->core.category = ndpi_str->proto_defaults[proto_id].protoCategory,
	      flow->core.breed = ndpi_str->proto_defaults[proto_id].protoBreed;
	  }
	}
      }
    }
  }

  return(flow->metadata.ndpi.client_fingerprint);
}

/* **************************************** */

/*
  TLSF-C, TLSF-S and the flow hash (tlsf_cs): see TLSF/TLSF-C.md, TLSF/TLSF-S.md and TLSF/FLOW.md
  (https://github.com/ntop/fingerprint). All hashes are MurmurHash3_x86_32, seed 0.
*/

#define TLSF_G_CIPHER   0x01
#define TLSF_G_EXT      0x02
#define TLSF_G_GROUPS   0x04
#define TLSF_G_SIGALGS  0x08
#define TLSF_G_VERSIONS 0x10
#define TLSF_SEP        0x0000 /* between two lists of one hash input */
#define TLSF_BUF_LEN    (3 * 2 * MAX_NUM_JA + 8) /* Worst case: 3 lists of MAX_NUM_JA u16s, 2 separators and g; server <= 518 */
#define TLSF_N_BLOCKS   8

/* Extension class (registry v9, TLSF/TLSF-C.md Appendix B): excluded, app, or lib (default) */
#define TLSF_EXCLUDED 'E'
#define TLSF_APP      'A'
#define TLSF_LIB      'L'

static char tlsf_class(u_int16_t t) {
  switch(t) {
  case 0x0000: case 0x0015: case 0x0023: case 0x0029: case 0x002A: case 0x002C:
  case 0x001B: case 0x002D: case 0x003A: case 0xFE0D: case 0xFFCE: case 0x754F: case 0x7550:
  case 0x000A: case 0x000D: case 0x002B: case 0x0033: /* contents hashed in lib and policy (v9) */
    return(TLSF_EXCLUDED);
  case 0x0001: case 0x0005: case 0x000E: case 0x0010: case 0x0011: case 0x0012:
  case 0x002F: case 0x0031: case 0x3374: case 0x4469: case 0x44CD:
    return(TLSF_APP);
  default:
    return(TLSF_LIB);
  }
}

/* ****************************************** */

static int tlsf_cmp_u16(const void *a, const void *b) {
  u_int16_t x = *(const u_int16_t*)a, y = *(const u_int16_t*)b;

  return((x > y) - (x < y));
}

static void tlsf_put16(u_int8_t *b, u_int *n, u_int16_t v) {
  if(*n + 2 > TLSF_BUF_LEN)
    return;

  b[(*n)++] = v >> 8;
  b[(*n)++] = v & 0xFF;
}

/* The values in wire order, without GREASE */
static void tlsf_put_list(u_int8_t *b, u_int *n, const u_int16_t *v, u_int16_t num) {
  u_int16_t i;

  for(i=0; (i<num) && (i<MAX_NUM_JA); i++)
    if(!ndpi_is_grease_value(v[i]))
      tlsf_put16(b, n, v[i]);
}

/* The extension types of one class, sorted, without GREASE */
static void tlsf_put_types(u_int8_t *b, u_int *n, const u_int16_t *types, u_int16_t num, char ext_class) {
  u_int16_t i, k = 0, tmp[MAX_NUM_JA];

  for(i=0; (i<num) && (i<MAX_NUM_JA); i++)
    if(!ndpi_is_grease_value(types[i]) && (tlsf_class(types[i]) == ext_class))
      tmp[k++] = types[i];

  qsort(tmp, k, sizeof(tmp[0]), tlsf_cmp_u16);
  tlsf_put_list(b, n, tmp, k);
}

static u_int8_t tlsf_has_grease(const u_int16_t *v, u_int16_t num, u_int8_t flag) {
  u_int16_t i;

  for(i=0; (i<num) && (i<MAX_NUM_JA); i++)
    if(ndpi_is_grease_value(v[i]))
      return(flag);

  return(0);
}

static u_int32_t tlsf_hash(const u_int8_t *b, u_int n) {
  return(ndpi_murmur_hash_seed((const char*)b, n, 0 /* not the default seed of ndpi_murmur_hash() */));
}

/* ****************************************** */

/* TLSF-C: "lib-policy-app_ext", 8 hex digits each (out_len >= 27) */
void ndpi_compute_tlsf_client(const ndpi_tls_client_info *c, char *out, u_int out_len) {
  u_int8_t b[TLSF_BUF_LEN], g;
  u_int n;
  u_int32_t lib, policy, app_ext;

  g = c->grease_flags /* GREASE already removed while parsing */
    | tlsf_has_grease(c->cipher, c->num_ciphers, TLSF_G_CIPHER)
    | tlsf_has_grease(c->tls_extension, c->num_tls_extensions, TLSF_G_EXT)
    | tlsf_has_grease(c->supported_group, c->num_supported_groups, TLSF_G_GROUPS)
    | tlsf_has_grease(c->signature_algorithm, c->num_signature_algorithms, TLSF_G_SIGALGS)
    | tlsf_has_grease(c->supported_version, c->num_supported_versions, TLSF_G_VERSIONS);

  /* Sorted lib extension types, groups, signature algorithms, GREASE flags */
  n = 0, tlsf_put_types(b, &n, c->tls_extension, c->num_tls_extensions, TLSF_LIB);
  tlsf_put16(b, &n, TLSF_SEP);
  tlsf_put_list(b, &n, c->supported_group, c->num_supported_groups);
  tlsf_put16(b, &n, TLSF_SEP);
  tlsf_put_list(b, &n, c->signature_algorithm, c->num_signature_algorithms);
  b[n++] = g;
  lib = tlsf_hash(b, n);

  n = 0;
  tlsf_put_list(b, &n, c->cipher, c->num_ciphers);
  tlsf_put16(b, &n, TLSF_SEP);
  tlsf_put_list(b, &n, c->supported_version, c->num_supported_versions);
  policy = tlsf_hash(b, n);

  /* SNI is not hashed: it does not say which software the client is */
  n = 0, tlsf_put_types(b, &n, c->tls_extension, c->num_tls_extensions, TLSF_APP);
  app_ext = tlsf_hash(b, n);

  ndpi_snprintf(out, out_len, "%08x-%08x-%08x", lib, policy, app_ext);
}

/* ****************************************** */

/* TLSF-S: 8 hex digits (out_len >= 9) */
void ndpi_compute_tlsf_server(const ndpi_tls_server_info *s, char *out, u_int out_len) {
  u_int8_t b[TLSF_BUF_LEN];
  u_int n = 0, alpn_len = strnlen(s->alpn, sizeof(s->alpn));
  u_int16_t i, k = 0, tmp[MAX_NUM_JA];

  /* supported_versions if present, else legacy_version */
  tlsf_put16(b, &n, s->tls_supported_version ? s->tls_supported_version : s->tls_handshake_version);
  tlsf_put16(b, &n, (s->num_ciphers > 0) ? s->cipher[0] : 0);

  /* The ALPN has its 1-byte length in front; nothing if the extension is missing */
  if((alpn_len > 0) && (alpn_len < 256)) {
    b[n++] = alpn_len;
    memcpy(&b[n], s->alpn, alpn_len), n += alpn_len;
  }

  /* Selected key_share group, if any */
  if(s->num_key_share_groups > 0)
    tlsf_put16(b, &n, s->key_share_group[0]);

  for(i=0; (i<s->num_tls_extensions) && (i<MAX_NUM_JA); i++)
    if(tlsf_class(s->tls_extension[i]) != TLSF_EXCLUDED) /* Same classes as TLSF-C */
      tmp[k++] = s->tls_extension[i];

  qsort(tmp, k, sizeof(tmp[0]), tlsf_cmp_u16);
  for(i=0; i<k; i++)
    tlsf_put16(b, &n, tmp[i]);

  ndpi_snprintf(out, out_len, "%08x", tlsf_hash(b, n));
}

/* ****************************************** */

/*
  The flow hash (tlsf_cs, TLSF/FLOW.md): hash of the string of the first TLSF_N_BLOCKS TLS blocks
  of both directions. It needs --cfg=tls,max_num_blocks_to_analyze,8 and, to be comparable with the
  specification, --cfg=tls,metadata.ndpifp_ignore_sni_tls_extn,1 and
  --cfg=tls,metadata.ja_ignore_ephemeral_tls_extn,1. Computed once.
*/
void ndpi_compute_tlsf_cs(struct ndpi_detection_module_struct *ndpi_str,
			  struct ndpi_flow_struct *flow) {
  char buf[256];
  u_int16_t n;

  if(!ndpi_str->cfg.tlsf_fingerprint_enabled
     || (flow->metadata.ndpi.tlsf_cs[0] != '\0')
     || (flow->metadata.ndpi.tlsf_client[0] == '\0') /* No TLSF-C: no TLSF-CS */
     || (flow->core.l4_proto != IPPROTO_TCP)
     || (flow->metadata.l4.tcp.tls.tls_blocks == NULL)
     || (flow->metadata.l4.tcp.tls.num_tls_blocks == 0))
    return;

  n = ndpi_tls_blocks_string(flow, ndpi_min(flow->metadata.l4.tcp.tls.num_tls_blocks, TLSF_N_BLOCKS),
			     buf, sizeof(buf));

  if(n > 0)
    ndpi_snprintf(flow->metadata.ndpi.tlsf_cs, sizeof(flow->metadata.ndpi.tlsf_cs),
		  "%08x", tlsf_hash((u_int8_t*)buf, n));
}
