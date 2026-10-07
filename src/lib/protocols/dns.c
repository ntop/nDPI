/*
 * dns.c
 *
 * Copyright (C) 2012-26 - ntop.org
 *
 * This dissector is dual Licensed under LGPLv3 and
 * commercial nDPI license. Please read README.license.md
 * for details.
 *
 */

#include "ndpi_protocol_ids.h"

#define NDPI_CURRENT_PROTO NDPI_PROTOCOL_DNS

#include "ndpi_api.h"
#include "ndpi_private.h"

#define FLAGS_MASK 0x8000

/* #define DNS_DEBUG 1 */

#define DNS_PORT   53
#define LLMNR_PORT 5355
#define MDNS_PORT  5353

#define PKT_LEN_ALERT 512

/* Max DNS message size is 65535.
 * Over TCP we also have the 2-byte prefix -> max L5 length is 65537
 * However our internal engine doesn't handle pkt/message bigger than 65535
 * (because ip length and packet->payload_packet_len are 16 bits long) ->
 * clamp to 65533. That shouldn't have any practical effects.... */
#define DNS_TCP_MAX_MSG_LEN 65533


static void search_dns_tcp_udp(struct ndpi_detection_module_struct *ndpi_struct,
                               struct ndpi_flow_struct *flow,
			       struct ndpi_flow_struct_dns_metadata *dns,
			       u_int8_t strict_geometry);

static int search_dns_again(struct ndpi_detection_module_struct *ndpi_struct,
			    struct ndpi_flow_struct *flow);

static int dns_tcp_process(struct ndpi_detection_module_struct *ndpi_struct,
                           struct ndpi_flow_struct *flow,
			   struct ndpi_flow_struct_dns_metadata *dns);

/* *********************************************** */

static void ndpi_check_dns_type(struct ndpi_detection_module_struct *ndpi_struct,
				struct ndpi_flow_core_struct *core,
				u_int16_t dns_type) {
  char str[128];
  /* https://en.wikipedia.org/wiki/List_of_DNS_record_types */

  switch(dns_type) {
    /* Obsolete record types */
  case 3:
  case 4:
  case 254:
  case 7:
  case 8:
  case 9:
  case 14:
  case 253:
  case 11:
    /* case 33: */ /* SRV */
  case 10:
  case 38:
  case 30:
  case 25:
  case 24:
  case 13:
  case 17:
  case 19:
  case 20:
  case 21:
  case 22:
  case 23:
  case 26:
  case 31:
  case 32:
  case 34:
  case 42:
  case 40:
  case 27:
  case 100:
  case 101:
  case 102:
  case 103:
  case 99:
  case 56:
  case 57:
  case 58:
  case 104:
  case 105:
  case 106:
  case 107:
  case 259:
    snprintf(str, sizeof(str), "Obsolete DNS record type: %d", dns_type);
    ndpi_set_risk(ndpi_struct, core, NDPI_DNS_SUSPICIOUS_TRAFFIC, str);
    break;
  }
}

/* *********************************************** */

static int isMDNSMulticastAddress(struct ndpi_packet_struct * const packet)
{
  return (packet->iph && ntohl(packet->iph->daddr) == 0xE00000FB /* multicast: 224.0.0.251 */) ||
    (packet->iphv6 && ntohl(packet->iphv6->ip6_dst.u6_addr.u6_addr32[0]) == 0xFF020000 &&
     ntohl(packet->iphv6->ip6_dst.u6_addr.u6_addr32[1]) == 0x00000000 &&
     ntohl(packet->iphv6->ip6_dst.u6_addr.u6_addr32[2]) == 0x00000000 &&
     ntohl(packet->iphv6->ip6_dst.u6_addr.u6_addr32[3]) == 0x000000FB /* multicast: FF02::FB */);
}

/* *********************************************** */

static int isLLMNRMulticastAddress(struct ndpi_packet_struct *const packet)
{
  return (packet->iph && ntohl(packet->iph->daddr) == 0xE00000FC /* multicast: 224.0.0.252 */) ||
    (packet->iphv6 && ntohl(packet->iphv6->ip6_dst.u6_addr.u6_addr32[0]) == 0xFF020000 &&
     ntohl(packet->iphv6->ip6_dst.u6_addr.u6_addr32[1]) == 0x00000000 &&
     ntohl(packet->iphv6->ip6_dst.u6_addr.u6_addr32[2]) == 0x00000000 &&
     ntohl(packet->iphv6->ip6_dst.u6_addr.u6_addr32[3]) == 0x00010003 /* multicast: FF02::1:3 */);
}

/* *********************************************** */

/*
  Classification is based on the current packet only (not on the flow
  client/server ports, that are a guess and can be wrong, i.e. on
  response-only flows or with queries sent from port 53):
  * queries: the multicast group is authoritative; otherwise the
    responder (i.e. destination) port. Unicast queries are allowed both
    by MDNS (RFC6762 5.5) and by LLMNR (RFC4795 2.4, also over TCP)
  * responses: the responder (i.e. source) port is authoritative
*/
static u_int16_t checkDNSSubprotocol(struct ndpi_packet_struct *packet,
				     bool is_response) {
  u_int16_t responder_port = 0;

  if(!is_response) {
    if(isMDNSMulticastAddress(packet))
      return(NDPI_PROTOCOL_MDNS);
    if(isLLMNRMulticastAddress(packet))
      return(NDPI_PROTOCOL_LLMNR);
  }

  if(packet->udp)
    responder_port = ntohs(is_response ? packet->udp->source : packet->udp->dest);
  else if(packet->tcp)
    responder_port = ntohs(is_response ? packet->tcp->source : packet->tcp->dest);

  switch(responder_port) {
  case MDNS_PORT:
    return(NDPI_PROTOCOL_MDNS);
  case LLMNR_PORT:
    return(NDPI_PROTOCOL_LLMNR);
  default:
    return(NDPI_PROTOCOL_DNS);
  }
}

/* *********************************************** */

static u_int16_t get16(u_int *i, const u_int8_t *payload) {
  u_int16_t v = get_u_int16_t(payload, *i);

  (*i) += 2;

  return(ntohs(v));
}

/* *********************************************** */

static int is_valid_qclass(u_int16_t qclass) {
  return qclass == 1   /* IN */   ||
         qclass == 3   /* CH */   ||
         qclass == 4   /* HS */   ||
         qclass == 254 /* NONE */ ||
         qclass == 255 /* ANY */;
}

/* *********************************************** */

static u_int getNameLength(u_int i, const u_int8_t *payload, u_int payloadLen,
                           u_int message_offset, u_int8_t validate_encoding) {
  u_int x = i, encoded_len = 0, name_len = 0;
  u_int8_t jumped = 0;

  /* Strict validation gates arbitrary-port detection. Compatibility mode keeps
     established parsing and risk behavior for traffic on trusted DNS ports. */
  while(x < payloadLen) {
    u_int8_t len = payload[x];

    if(len == 0) {
      if(name_len + 1 > 255)
        return 0;

      if(!jumped)
        encoded_len++;

      return encoded_len;
    }

    if((len & 0xC0) == 0xC0) {
      u_int pointer;

      if(!validate_encoding)
        return encoded_len + 2;

      if(x + 1 >= payloadLen)
        return 0;

      pointer = message_offset + (((u_int)(len & 0x3F) << 8) | payload[x + 1]);
      /* RFC 1035 compression pointers refer to a prior occurrence. */
      if(pointer < message_offset + sizeof(struct ndpi_dns_packet_header) ||
         pointer >= x)
        return 0;

      if(!jumped) {
        encoded_len += 2;
        jumped = 1;
      }

      x = pointer;
      continue;
    }

    if(validate_encoding) {
      if((len & 0xC0) != 0 ||
         x + 1 + len > payloadLen || name_len + 1 + len > 254)
        return 0;

      name_len += 1 + len;
    }

    if(!jumped)
      encoded_len += 1 + len;

    x += 1 + len;
  }

  return validate_encoding ? 0 : encoded_len;
}
/*
  See
  - RFC 1035
  - https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/naming-conventions-for-computer-domain-site-ou

  Allowed chars for dns names A-Z 0-9 _ -
  Perl script for generation map:
  my @M;
  for(my $ch=0; $ch < 256; $ch++) {
  $M[$ch >> 5] |= 1 << ($ch & 0x1f) if chr($ch) =~ /[a-z0-9_-]/i;
  }
  print join(',', map { sprintf "0x%08x",$_ } @M),"\n";
*/

static uint32_t dns_validchar[8] = {
  0x00000000,0x03ff2000,0x87fffffe,0x07fffffe,0,0,0,0
};

/* *********************************************** */

static char* dns_error_code2string(u_int16_t error_code, char *buf, u_int buf_len) {
  switch(error_code) {
  case 1: return((char*)"FORMERR");
  case 2: return((char*)"SERVFAIL");
  case 3: return((char*)"NXDOMAIN");
  case 4: return((char*)"NOTIMP");
  case 5: return((char*)"REFUSED");
  case 6: return((char*)"YXDOMAIN");
  case 7: return((char*)"XRRSET");
  case 8: return((char*)"NOTAUTH");
  case 9: return((char*)"NOTZONE");

  default:
    snprintf(buf, buf_len, "%u", error_code);
    return(buf);
  }
}

/* *********************************************** */

u_int64_t fpc_dns_cache_key_from_flow(struct ndpi_flow_struct *flow) {
  u_int64_t key;

  if(flow->core.is_ipv6)
    key = ndpi_quick_hash64((const char *)flow->core.s_address.v6.u6_addr.u6_addr8, 16);
  else
    key = (u_int64_t)(flow->core.s_address.v4);

  return key;
}

/* *********************************************** */

static u_int64_t fpc_dns_cache_key_from_packet(const unsigned char *ip, int ip_len) {
  u_int64_t key;

  if(ip_len == 16)
    key = ndpi_quick_hash64((const char *)ip, 16);
  else
    key = (u_int64_t)get_u_int32_t(ip, 0);

  return key;
}

/* *********************************************** */

static u_int8_t ndpi_grab_dns_name(struct ndpi_packet_struct *packet,
				   u_int *off /* payload offset */,
				   char *_hostname, u_int max_len,
				   u_int *_hostname_len,
				   u_int8_t ignore_checks,
                                   char *invalid_character) {
  u_int8_t hostname_is_valid = 1;
  u_int j = 0;
  u_int offset = *off;
  u_int loop_count = 0;
  const u_int max_loops = 256; /* Prevent infinite loops */
  u_int8_t first_label = 1; /* Track if we're at the first label */

  max_len--;

  while ((j < max_len)
      && (offset < packet->payload_packet_len)
      && (packet->payload[offset] != '\0')
      && (loop_count++ < max_loops)) {
      u_int8_t c, cl = packet->payload[offset];

      if ((cl & 0xc0) == 0xc0) {
          /* Compressed name - pointer to another location */
          u_int16_t pointer;
          u_int ptr_offset;

          if (offset + 1 >= packet->payload_packet_len) {
              /* Invalid pointer */
              j = 0;
              break;
          }

          /* Get the pointer offset (14 bits) */
          pointer = ((cl & 0x3f) << 8) | packet->payload[offset + 1];
          ptr_offset = pointer;

          if (ptr_offset >= packet->payload_packet_len) {
              /* Invalid pointer - points beyond packet */
              j = 0;
              break;
          }

          /* Resolve the pointer */
          u_int saved_offset = offset;
          u_int ptr_off = ptr_offset;
          u_int8_t ptr_valid = 1;
          u_int ptr_loop = 0;
          u_int8_t ptr_first_label = 1;

          while ((j < max_len)
              && (ptr_off < packet->payload_packet_len)
              && (packet->payload[ptr_off] != '\0')
              && (ptr_loop++ < max_loops)) {
              u_int8_t ptr_cl = packet->payload[ptr_off];

              if ((ptr_cl & 0xc0) == 0xc0) {
                  /* Nested compression - resolve further */
                  u_int16_t nested_pointer;
                  u_int nested_offset;

                  if (ptr_off + 1 >= packet->payload_packet_len) {
                      ptr_valid = 0;
                      break;
                  }

                  nested_pointer = ((ptr_cl & 0x3f) << 8) | packet->payload[ptr_off + 1];
                  nested_offset = nested_pointer;

                  if (nested_offset >= packet->payload_packet_len) {
                      ptr_valid = 0;
                      break;
                  }

                  /* Add dot before nested pointer only if we already have content */
                  if (j > 0 && j < max_len) {
                      _hostname[j++] = '.';
                  }

                  ptr_off = nested_offset;
                  ptr_first_label = 0;
                  continue;
              }

              /* Regular label */
              u_int8_t label_len = ptr_cl;

              if (ptr_off + 1 + label_len >= packet->payload_packet_len) {
                  ptr_valid = 0;
                  break;
              }

              ptr_off++;

              /* Add dot before this label if we already have content */
              if (j && (j < max_len)) _hostname[j++] = '.';


              while ((j < max_len) && (label_len > 0)) {
                  c = packet->payload[ptr_off++];

                  if (ignore_checks)
                      _hostname[j++] = tolower(c);
                  else {
                      u_int32_t shift;

                      shift = ((u_int32_t)1) << (c & 0x1f);

                      if ((dns_validchar[c >> 5] & shift)) {
                          _hostname[j++] = tolower(c);
                      }
                      else {
                          if (hostname_is_valid == 1 && invalid_character) {
                              /* Report the first one */
                              *invalid_character = c;
                          }
                          hostname_is_valid = 0;
                          if (ndpi_isprint(c) == 0) {
                              _hostname[j++] = '?';
                          }
                          else {
                              _hostname[j++] = '_';
                          }
                      }
                  }
                  label_len--;
              }

              ptr_first_label = 0;
          }

          /* After resolving the pointer, advance the main offset past the pointer */
          offset = saved_offset + 2;

          /* We've reached the end of this label chain */
          break;

      }
      else {
          /* Regular (non-compressed) label */
          u_int8_t label_len = cl;

          if ((offset + 1 + label_len >= packet->payload_packet_len)) {
              /* Invalid label length */
              j = 0;
              break;
          }

          offset++;

          /* Add dot before this label if we already have content */
          if (j > 0 && j < max_len) {
              _hostname[j++] = '.';
          }

          while ((j < max_len) && (label_len > 0)) {
              c = packet->payload[offset++];

              if (ignore_checks) {
                  _hostname[j++] = tolower(c);
              }
              else {
                  u_int32_t shift;
                  shift = ((u_int32_t)1) << (c & 0x1f);

                  if ((dns_validchar[c >> 5] & shift)) {
                      _hostname[j++] = tolower(c);
                  }
                  else {
                      if (hostname_is_valid == 1 && invalid_character) {
                          /* Report the first one */
                          *invalid_character = c;
                      }
                      hostname_is_valid = 0;

                      if (ndpi_isprint(c) == 0) {
                          _hostname[j++] = '?';
                      }
                      else {
                          _hostname[j++] = '_';
                      }
                  }
              }
              label_len--;
          }
          first_label = 0;
      }
  }

  /* Update the offset only if we successfully parsed at least one label */
  if (j > 0) {
      *off = offset;
  }
  else {
      /* If parsing failed, don't update the offset */
  }

  _hostname[j] = '\0', * _hostname_len = j;

  return(hostname_is_valid);
}

/* *********************************************** */

static int process_queries(struct ndpi_detection_module_struct *ndpi_struct,
			   struct ndpi_flow_core_struct *core,
			   struct ndpi_flow_struct_dns_metadata *dns,
                           struct ndpi_dns_packet_header *dns_header,
                           u_int payload_offset,
                           u_int16_t *first_query_type,
                           u_int8_t *valid_query_fields) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  u_int x = payload_offset;
  u_int16_t rsp_type;
  u_int16_t num;

  for(num = 0; num < dns_header->num_queries; num++) {
    u_int16_t data_len;

    if(x >= packet->payload_packet_len)
      return -1;

    if((data_len = getNameLength(x, packet->payload,
                                 packet->payload_packet_len,
                                 packet->tcp ? 2 : 0,
                                 valid_query_fields != NULL)) == 0) {
      return -1;
    } else
      x += data_len;

    if(data_len > 255 && core != NULL)
      ndpi_set_risk(ndpi_struct, core, NDPI_MALFORMED_PACKET, "Invalid DNS Query Lenght");

    if((x+4) > packet->payload_packet_len) {
      if(core != NULL)
        ndpi_set_risk(ndpi_struct, core, NDPI_MALFORMED_PACKET, "Invalid DNS Query Lenght");
      return -1;
    }

    rsp_type = get16(&x, packet->payload);

    if(valid_query_fields != NULL &&
       (rsp_type == 0 || !is_valid_qclass(ntohs(get_u_int16_t(packet->payload, x)))))
      *valid_query_fields = 0;

    if(num == 0 && first_query_type != NULL)
      *first_query_type = rsp_type;

#ifdef DNS_DEBUG
    printf("[DNS] [response (query)] response_type=%d\n", rsp_type);
#endif

    if(dns != NULL && dns->query_type == 0) {
      /* In case we missed the query packet... */
      dns->query_type = rsp_type;
    }

    /* here x points to the response "class" field */
    x += 2; /* Skip class */
  }

  return x;
}

/* *********************************************** */

static int process_answers(struct ndpi_detection_module_struct *ndpi_struct,
			   struct ndpi_flow_core_struct *core,
			   struct ndpi_flow_struct_dns_metadata *dns,
                           struct ndpi_dns_packet_header *dns_header,
                           u_int payload_offset,
                           ndpi_master_app_protocol *proto) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  u_int x = payload_offset;
  u_int16_t rsp_type;
  u_int32_t rsp_ttl;
  u_int16_t num;
  u_int8_t found = 0;
  int ignore_checks;

  ignore_checks = (proto->master_protocol == NDPI_PROTOCOL_MDNS);

  if (dns->cnames == NULL && ndpi_struct->cfg.dns_cnames_enabled)
      dns->cnames = ndpi_calloc(1, sizeof(struct ndpi_dns_cname_info));

  for(num = 0; num < dns_header->num_answers; num++) {
    u_int16_t data_len;

    if((data_len = getNameLength(x, packet->payload,
                                 packet->payload_packet_len,
                                 packet->tcp ? 2 : 0, 0)) == 0) {
      return -1;
    } else
      x += data_len;

    if((x+8) >= packet->payload_packet_len) {
      return -1;
    }

    rsp_type = get16(&x, packet->payload);
    rsp_ttl  = ntohl(get_u_int32_t(packet->payload, x + 2));

    if(rsp_ttl == 0)
      ndpi_set_risk(ndpi_struct, core, NDPI_MINOR_ISSUES, "DNS Record with zero TTL");

#ifdef DNS_DEBUG
    printf("[DNS] Date len %u; TTL = %u\n", data_len, rsp_ttl);
    printf("[DNS] [response] response_type=%d\n", rsp_type);
#endif

    if(found == 0) {
      ndpi_check_dns_type(ndpi_struct, core, rsp_type);
      dns->rsp_type = rsp_type;
    }

    /* x points to the response "class" field */
    if((x+12) <= packet->payload_packet_len) {
      u_int32_t ttl = ntohl(get_u_int32_t(packet->payload, x + 2));

      x += 6;
      data_len = get16(&x, packet->payload);

      if((x + data_len) <= packet->payload_packet_len) {
#ifdef DNS_DEBUG
        printf("[DNS] [rsp_type: %u][data_len: %u]\n", rsp_type, data_len);
#endif

        if(rsp_type == 0x05 && dns->cnames && ndpi_struct->cfg.dns_cnames_enabled) {
            /* Capture CNAME records */
            if (dns->cnames->num_cnames < MAX_NUM_DNS_CNAMES) {
                u_int len, orig_x;

                orig_x = x;
                ndpi_grab_dns_name(packet, &x,
                    dns->cnames->cname_domain_names[dns->cnames->num_cnames],
                    MAX_CNAME_LEN - 1, &len,
                    ignore_checks, NULL);
                /* ndpi_grab_dns_name doesn't update the offset if it failed.
                   We unconditionally update it at the end of the for loop */
                x = orig_x;

                if (len > 0) {
                    dns->cnames->cname_ttls[dns->cnames->num_cnames] = ttl;
                    dns->cnames->num_cnames++;
                }
            }

            /* Also add CNAME to FPC DNS cache if applicable */
            if (ndpi_struct->cfg.fpc_enabled &&
                proto->app_protocol != NDPI_PROTOCOL_UNKNOWN &&
                proto->app_protocol != proto->master_protocol &&
                ndpi_struct->fpc_dns_cache) {
                /* We could cache CNAMEs too, though they're less useful for IP-based lookups */
            }
        } else if(rsp_type == 0x0C /* PTR */) {
          u_int16_t ptr_len = (packet->payload[x-2] << 8) + packet->payload[x-1];

          if((x + ptr_len) <= packet->payload_packet_len) {
            if(found == 0) {
              u_int len, orig_x;

              orig_x = x;
              ndpi_grab_dns_name(packet, &x,
                                 dns->ptr_domain_name,
                                 sizeof(dns->ptr_domain_name), &len,
                                 ignore_checks, NULL);
              /* ndpi_grab_dns_name doesn't update the offset if it failed.
                 We unconditionally update it at the end of the for loop */
              x = orig_x;
              found = 1;
            }
          }
        } else if((((rsp_type == 0x1) && (data_len == 4)) /* A */
                   || ((rsp_type == 0x1c) && (data_len == 16)) /* AAAA */
                   )) {
          if(found == 0) {

            if(dns->num_rsp_addr < MAX_NUM_DNS_RSP_ADDRESSES) {
              /* Necessary for IP address comparison */
              memset(&dns->rsp_addr[dns->num_rsp_addr], 0, sizeof(ndpi_ip_addr_t));

              memcpy(&dns->rsp_addr[dns->num_rsp_addr], packet->payload + x, data_len);
              dns->is_rsp_addr_ipv6[dns->num_rsp_addr] = (data_len == 16) ? 1 : 0;
              dns->rsp_addr_ttl[dns->num_rsp_addr] = ttl;

              if(ndpi_struct->cfg.address_cache_size)
                ndpi_cache_address(ndpi_struct,
                                   dns->rsp_addr[dns->num_rsp_addr],
                                   core->host_server_name,
                                   packet->current_time_ms/1000,
                                   dns->rsp_addr_ttl[dns->num_rsp_addr]);

	      if(ndpi_struct->cfg.hostname_dns_check_enabled)
		ndpi_cache_hostname_ip(ndpi_struct,
				       &dns->rsp_addr[dns->num_rsp_addr],
				       core->host_server_name);

              ++dns->num_rsp_addr;
            }

            if(dns->num_rsp_addr >= MAX_NUM_DNS_RSP_ADDRESSES)
              found = 1;
          }

          /* Add (all addresses) to FPC DNS cache */
          if(ndpi_struct->cfg.fpc_enabled &&
             proto->app_protocol != NDPI_PROTOCOL_UNKNOWN &&
             proto->app_protocol != proto->master_protocol &&
             ndpi_struct->lru_caches[NDPI_LRUCACHE_FPC_DNS]) {
            ndpi_lru_add_to_cache(ndpi_struct->lru_caches[NDPI_LRUCACHE_FPC_DNS],
                                  fpc_dns_cache_key_from_packet(packet->payload + x, data_len),
                                  proto->app_protocol,
                                  ndpi_get_current_time(core));

            NDPI_LOG_DBG(ndpi_struct, "Adding entry to fpc_dns: %s proto %d\n",
                         data_len == 4 ? "ipv4" : "ipv6", proto->app_protocol);
          }
        }

        x += data_len;
      }
    }

    if(found && (dns_header->additional_rrs == 0)) {
      /*
        In case we have RR we need to iterate
        all the answers and not just consider the
        first one as we need to properly move 'x'
        to the right offset
      */
      break;
    }
  }

  return x;
}

/* *********************************************** */

static int process_additionals(struct ndpi_detection_module_struct *ndpi_struct,
			       struct ndpi_flow_struct_dns_metadata *dns,
                               struct ndpi_dns_packet_header *dns_header,
                               u_int payload_offset) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  u_int x = payload_offset;

  /*
    Dissect the rest of the packet only if there are
    additional_rrs as we need to check for:
    * EDNS(0)
    * NSID

    In this case we need to go through the whole packet
    as we need to update the 'x' offset
  */

  if(dns_header->additional_rrs == 0)
    return x;

  if(dns_header->authority_rrs > 0) {
#ifdef DNS_DEBUG
    u_int16_t rsp_type;
#endif
    u_int16_t num;

    for(num = 0; num < dns_header->authority_rrs; num++) {
      u_int16_t data_len;

      if((x+6) >= packet->payload_packet_len) {
        return -1;
      }

      if((data_len = getNameLength(x, packet->payload,
                                   packet->payload_packet_len,
                                   packet->tcp ? 2 : 0, 0)) == 0) {
        return -1;
      } else
        x += data_len;

      if((x+8) >= packet->payload_packet_len) {
        return -1;
      }

      /* To avoid warning: variable ‘rsp_type’ set but not used [-Wunused-but-set-variable] */
#ifdef DNS_DEBUG
      rsp_type = get16(&x, packet->payload);
#else
      get16(&x, packet->payload);
#endif

#ifdef DNS_DEBUG
      printf("[DNS] [RRS response] response_type=%d\n", rsp_type);
#endif

      /* here x points to the response "class" field */
      if((x+12) <= packet->payload_packet_len) {
        x += 6;
        data_len = get16(&x, packet->payload);

        if((x + data_len) <= packet->payload_packet_len)
          x += data_len;
      }
    }
  }

  if(dns_header->additional_rrs > 0) {
    u_int16_t rsp_type;
    u_int16_t num;

    for(num = 0; num < dns_header->additional_rrs; num++) {
      u_int16_t data_len, rdata_len, opt_code, opt_len;
      const unsigned char *opt;

#ifdef DNS_DEBUG
      printf("[DNS] [RR response %d/%d]\n", num + 1, dns_header->additional_rrs);
#endif

      if((x+6) > packet->payload_packet_len) {
        return -1;
      }

      if((data_len = getNameLength(x, packet->payload, packet->payload_packet_len,
                                   packet->tcp ? 2 : 0, 0)) == 0) {
        return -1;
      } else
        x += data_len;

      if((x+10) > packet->payload_packet_len) {
        return -1;
      }

      rsp_type = get16(&x, packet->payload);

#ifdef DNS_DEBUG
      printf("[DNS] [RR response] response_type=%d\n", rsp_type);
#endif

      if(rsp_type == 41 /* OPT */) {
        /* https://en.wikipedia.org/wiki/Extension_Mechanisms_for_DNS */
        dns->edns0_udp_payload_size = ntohs(get_u_int16_t(packet->payload, x)); /* EDNS(0) */

#ifdef DNS_DEBUG
        printf("[DNS] [response] edns0_udp_payload_size: %u\n", dns->edns0_udp_payload_size);
#endif
        x += 6;

        rdata_len = ntohs(get_u_int16_t(packet->payload, x));
#ifdef DNS_DEBUG
        printf("[DNS] [response] rdata len: %u\n", rdata_len);
#endif
        if(rdata_len > 0 &&
           x + 6 <= packet->payload_packet_len) {
          opt_code = ntohs(get_u_int16_t(packet->payload, x + 2));
          opt_len = ntohs(get_u_int16_t(packet->payload, x + 4));
          opt = &packet->payload[x + 6];
          /* TODO: parse the TLV list */
          if(opt_code == 0x03 &&
             opt_len <= rdata_len + 4 &&
             opt_len > 6 &&
             x + 6 + opt_len <= packet->payload_packet_len) {
#ifdef DNS_DEBUG
            printf("[DNS] NSID: [%.*s]\n", opt_len, opt);
#endif
            if(memcmp(opt, "gpdns-", 6) == 0) {
#ifdef DNS_DEBUG
              printf("[DNS] NSID Airport code [%.*s]\n", opt_len - 6, opt + 6);
#endif
              memcpy(dns->geolocation_iata_code, opt + 6,
                     ndpi_min(opt_len - 6, (int)sizeof(dns->geolocation_iata_code) - 1));
            }
          }

        }
      } else {
        x += 6;
      }

      if((data_len = getNameLength(x, packet->payload, packet->payload_packet_len,
                                   packet->tcp ? 2 : 0, 0)) == 0) {
        return -1;
      } else
        x += data_len;
    }
  }

  return x;
}

/* *********************************************** */

static int is_valid_dns(struct ndpi_detection_module_struct *ndpi_struct,
			struct ndpi_dns_packet_header *dns_header,
			u_int payload_offset, u_int8_t *is_query) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;

  if(packet->payload_packet_len < sizeof(struct ndpi_dns_packet_header) + payload_offset)
    return 0;

  memcpy(dns_header, (struct ndpi_dns_packet_header*)&packet->payload[payload_offset],
	 sizeof(struct ndpi_dns_packet_header));

  dns_header->tr_id = ntohs(dns_header->tr_id);
  dns_header->flags = ntohs(dns_header->flags);
  dns_header->num_queries = ntohs(dns_header->num_queries);
  dns_header->num_answers = ntohs(dns_header->num_answers);
  dns_header->authority_rrs = ntohs(dns_header->authority_rrs);
  dns_header->additional_rrs = ntohs(dns_header->additional_rrs);

  if((dns_header->flags & FLAGS_MASK) == 0x0000)
    *is_query = 1;
  else
    *is_query = 0;

  if(dns_header->num_answers > NDPI_MAX_DNS_REQUESTS ||
     dns_header->authority_rrs > NDPI_MAX_DNS_REQUESTS ||
     dns_header->additional_rrs > NDPI_MAX_DNS_REQUESTS) {
    return 0;
  }

  if(*is_query) {
    if(dns_header->num_answers == 0 && dns_header->num_queries == 0 &&
       dns_header->additional_rrs == 0 && dns_header->authority_rrs == 0)
      return 0;

    if(dns_header->num_queries <= NDPI_MAX_DNS_REQUESTS &&
       /* dns_header->num_answers == 0 && */
       ((dns_header->flags & 0x2800) == 0x2800 /* Dynamic DNS Update */ ||
	(dns_header->flags & 0xFCF0) == 0x00 /* Standard Query */ ||
	(dns_header->flags & 0xFCFF) == 0x0800 /* Inverse query */ ||
	(dns_header->num_answers == 0 && dns_header->authority_rrs == 0))) {
      /* This is a good query */
      return 1;
    }
  } else {
    if(((dns_header->num_queries > 0 && dns_header->num_queries <= NDPI_MAX_DNS_REQUESTS) || /* Don't assume that num_queries must be zero */
        (checkDNSSubprotocol(packet, true) == NDPI_PROTOCOL_MDNS && dns_header->num_queries == 0)) &&
       ((dns_header->num_answers > 0 && dns_header->num_answers <= NDPI_MAX_DNS_REQUESTS) ||
        (dns_header->authority_rrs > 0 && dns_header->authority_rrs <= NDPI_MAX_DNS_REQUESTS) ||
        (dns_header->additional_rrs > 0 && dns_header->additional_rrs <= NDPI_MAX_DNS_REQUESTS) ||
        (dns_header->num_answers == 0 && dns_header->authority_rrs == 0 && dns_header->additional_rrs == 0))) {
      /* This is a good reply */
      return 1;
    }
    if(dns_header->num_queries == 0 && dns_header->num_answers == 0 &&
       dns_header->authority_rrs == 0 && dns_header->additional_rrs == 0 &&
       packet->payload_packet_len == sizeof(struct ndpi_dns_packet_header)) {
      /* This is a good empty reply */
      return 1;
    }
  }

  return 0;
}

/* *********************************************** */

static void dns_tcp_reasm_free_dir(struct ndpi_dns_tcp_reasm *reasm)
{
  if(reasm->buf != NULL) {
    ndpi_free(reasm->buf);
    reasm->buf = NULL;
  }

  reasm->cur_len = 0;
  reasm->msg_len = 0;
}

/* *********************************************** */

/*
 * Schedule extra packets only after DNS is classified (see search_dns_tcp_udp()).
 * While UNKNOWN, ndpi_search_dns keeps running on later segments.
 */
static void dns_tcp_reasm_enable_extra(struct ndpi_detection_module_struct *ndpi_struct,
				       struct ndpi_flow_core_struct *core)
{
  if(core->extra_packets_func != NULL ||
     core->detected_protocol_stack[0] == NDPI_PROTOCOL_UNKNOWN)
    return;

  if(!ndpi_struct->cfg.dns_parse_response_enabled ||
     ndpi_struct->cfg.dns_max_packets_extra_dissection == 0)
    return;

  if(core->detected_protocol_stack[0] == NDPI_PROTOCOL_LLMNR ||
     core->detected_protocol_stack[1] == NDPI_PROTOCOL_LLMNR)
    return;

  core->max_extra_packets_to_check = ndpi_struct->cfg.dns_max_packets_extra_dissection;
  core->extra_packets_func = search_dns_again;
}

/* *********************************************** */

static int dns_tcp_reasm_append(struct ndpi_dns_tcp_reasm *reasm,
				const u_int8_t *data, u_int16_t len)
{
  u_int32_t new_len;
  u_int8_t *new_buf;

  if(len == 0)
    return 0;

  new_len = (u_int32_t)reasm->cur_len + len;
  if(new_len > (u_int32_t)(DNS_TCP_MAX_MSG_LEN + 2))
    return -1;

  if(reasm->buf == NULL) {
    reasm->buf = ndpi_malloc(new_len);
    if(reasm->buf == NULL)
      return -1;

    memcpy(reasm->buf, data, len);
    reasm->cur_len = len;
    return 0;
  }

  new_buf = (u_int8_t *)ndpi_realloc(reasm->buf, new_len);
  if(new_buf == NULL)
    return -1;

  reasm->buf = new_buf;

  memcpy(&reasm->buf[reasm->cur_len], data, len);
  reasm->cur_len = new_len;

  return 0;
}

/* *********************************************** */

static void dns_tcp_reasm_consume(struct ndpi_dns_tcp_reasm *reasm, u_int32_t consumed)
{
  if(consumed >= reasm->cur_len) {
    dns_tcp_reasm_free_dir(reasm);
    return;
  }

  memmove(reasm->buf, &reasm->buf[consumed], reasm->cur_len - consumed);
  reasm->cur_len -= consumed;
  reasm->msg_len = 0;
}

/* *********************************************** */

/*
 * DNS over TCP uses a 2-byte length prefix followed by the DNS message (RFC 7766).
 * Avoid per-packet reassembly allocations when the full message(s) fit in the segment.
 */
static int dns_tcp_process(struct ndpi_detection_module_struct *ndpi_struct,
                           struct ndpi_flow_struct *flow,
			   struct ndpi_flow_struct_dns_metadata *dns) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  struct ndpi_dns_tcp_reasm *reasm = NULL;
  const u_int8_t *original_payload;
  u_int16_t original_payload_len;
  u_int32_t msg_len, total_len, offset;
  int processed = 0;
  struct ndpi_flow_core_struct *core = &flow->core;

  original_payload = packet->payload;
  original_payload_len = packet->payload_packet_len;

  /* Message already split: append this segment and parse from the reassembly buffer. */
  if(core->dns_tcp_reasm != NULL) {
    reasm = &core->dns_tcp_reasm->dir[packet->packet_direction];
    if(reasm->buf != NULL || reasm->cur_len > 0)
      goto append_and_reasm;
  }

  /* Fast path: dissect every complete length-prefixed message in this TCP payload. */
  for(offset = 0; offset + 2 <= original_payload_len; ) {
    msg_len = ntohs(get_u_int16_t(&original_payload[offset], 0));
    if(msg_len < sizeof(struct ndpi_dns_packet_header) ||
       msg_len > DNS_TCP_MAX_MSG_LEN)
      return -1;

    total_len = 2 + msg_len;
    if(offset + total_len > original_payload_len)
      break; /* incomplete message: handled below */

    if(msg_len == 0) {
      offset += 2;
      continue;
    }

    packet->payload = (u_int8_t *)&original_payload[offset];
    packet->payload_packet_len = (u_int16_t)total_len;
    search_dns_tcp_udp(ndpi_struct, flow, dns, 0);
    processed = 1;

    packet->payload = original_payload;
    packet->payload_packet_len = original_payload_len;
    offset += total_len;
  }

  /*
   * Fast path finished the whole segment (no trailing bytes for reassembly).
   * Return 1 if we dissected at least one message; 0 otherwise.
   */
  if(offset >= original_payload_len)
    return processed > 0 ? 1 : 0;

  /* Split segment: store only the trailing bytes; wait for the next TCP packet. */
  if(core->dns_tcp_reasm == NULL) {
    core->dns_tcp_reasm = ndpi_calloc(1, sizeof(struct ndpi_dns_tcp_reasm_state));
    if(core->dns_tcp_reasm == NULL)
      return -1;
  }

  reasm = &core->dns_tcp_reasm->dir[packet->packet_direction];
  if(dns_tcp_reasm_append(reasm, &original_payload[offset],
			  (u_int16_t)(original_payload_len - offset)) < 0) {
    dns_tcp_reasm_free_dir(reasm);
    return -1;
  }

  dns_tcp_reasm_enable_extra(ndpi_struct, core);
  return processed > 0 ? 1 : 0;

 append_and_reasm:
  if(dns_tcp_reasm_append(reasm, packet->payload, packet->payload_packet_len) < 0) {
    dns_tcp_reasm_free_dir(reasm);
    return -1;
  }

  /* Decode complete messages from the buffer; leave a short tail if still incomplete. */
  while(1) {
    if(reasm->cur_len < 2) {
      dns_tcp_reasm_enable_extra(ndpi_struct, core);
      packet->payload = original_payload;
      packet->payload_packet_len = original_payload_len;
      return processed > 0 ? 1 : 0;
    }

    if(reasm->msg_len == 0) {
      msg_len = ntohs(get_u_int16_t(reasm->buf, 0));
      if(msg_len < sizeof(struct ndpi_dns_packet_header) ||
         msg_len > DNS_TCP_MAX_MSG_LEN) {
        dns_tcp_reasm_free_dir(reasm);
        packet->payload = original_payload;
        packet->payload_packet_len = original_payload_len;
      }
      reasm->msg_len = msg_len;
    } else
      msg_len = reasm->msg_len;

    total_len = 2 + msg_len;

    if(reasm->cur_len < total_len) {
      dns_tcp_reasm_enable_extra(ndpi_struct, core);
      packet->payload = original_payload;
      packet->payload_packet_len = original_payload_len;
      return processed > 0 ? 1 : 0;
    }

    if(msg_len == 0) {
      dns_tcp_reasm_consume(reasm, 2);
      continue;
    }

    packet->payload = (u_int8_t *)reasm->buf;
    packet->payload_packet_len = (u_int16_t)total_len;
    search_dns_tcp_udp(ndpi_struct, flow, dns, 0);
    processed = 1;

    packet->payload = original_payload;
    packet->payload_packet_len = original_payload_len;

    dns_tcp_reasm_consume(reasm, total_len);
  }
}

/* *********************************************** */

static int keep_extra_dissection(struct ndpi_flow_struct_dns_metadata *dns)
{
  /* As a general rule, we wait for a valid response
     (in the ideal world, we want to process the request/response pair) */
  return !(!dns->is_query && dns->num_answers != 0);
}

/* *********************************************** */

static int search_dns_again(struct ndpi_detection_module_struct *ndpi_struct, struct ndpi_flow_struct *flow) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;

  if(packet->tcp_retransmission || packet->payload_packet_len == 0) {
    return keep_extra_dissection(&flow->metadata.protos.dns);
  }

  if(packet->tcp != NULL) {
    if(dns_tcp_process(ndpi_struct, flow, &flow->metadata.protos.dns) < 0) {
      return 0; /* Something is seriously wrong: stop here */
    }
    return keep_extra_dissection(&flow->metadata.protos.dns);
  }

  /* possibly dissect the DNS reply */
  search_dns_tcp_udp(ndpi_struct, flow, &flow->metadata.protos.dns, 0);

  return keep_extra_dissection( &flow->metadata.protos.dns);
}

/* *********************************************** */

static int process_hostname(struct ndpi_detection_module_struct *ndpi_struct,
                            struct ndpi_flow_struct *flow,
                            struct ndpi_dns_packet_header *dns_header,
                            ndpi_master_app_protocol *proto,
			    bool is_response) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  char *dot;
  u_int len, is_mdns, off = sizeof(struct ndpi_dns_packet_header) + (packet->tcp ? 2 : 0);
  char _hostname[256];
  u_int8_t hostname_is_valid;
  char invalid_character = 0;
  struct ndpi_flow_core_struct *core = &flow->core;

  proto->master_protocol = checkDNSSubprotocol(packet, is_response);
  proto->app_protocol = core->detected_protocol_stack[1] != NDPI_PROTOCOL_UNKNOWN ? core->detected_protocol_stack[0] : NDPI_PROTOCOL_UNKNOWN;

  /* We try to get hostname only from "standard" query/answer */
  if(dns_header->num_queries == 0 && dns_header->num_answers == 0)
    return -1;

  is_mdns = (proto->master_protocol == NDPI_PROTOCOL_MDNS);

  /* TODO: should we overwrite existing hostname?
     For the time being, keep the old/current behavior */

  hostname_is_valid = ndpi_grab_dns_name(packet, &off, _hostname, sizeof(_hostname), &len, is_mdns, &invalid_character);

#ifdef DNS_DEBUG
  printf("[DNS] [%s]\n", _hostname);
#endif

  /* Sets flow->.host_server_name */
  ndpi_hostname_sni_set(flow, (const u_int8_t *)_hostname, len, is_mdns ? NDPI_HOSTNAME_NORM_LC : NDPI_HOSTNAME_NORM_ALL);

  if (hostname_is_valid == 0) {
    char str[128];

    if (ndpi_isprint(invalid_character))
      snprintf(str, sizeof(str), "Invalid printable char(s) [%c] detected in domain name", invalid_character);
    else
      snprintf(str, sizeof(str), "Invalid non printable char(s) [0x%02X] detected in domain name", (unsigned char)invalid_character);

    ndpi_set_risk(ndpi_struct, core, NDPI_INVALID_CHARACTERS, str);
  }

  /* Ignore reverse DNS queries */
  if(strstr(_hostname, ".in-addr.") == NULL) {
    dot = strchr(_hostname, '.');

    if(dot) {
      uintptr_t first_element_len = dot - _hostname;

      if((first_element_len > 48) && (!is_mdns)) {
        /*
          The length of the first element in the query is very long
          and this might be an issue or indicate an exfiltration
        */

        if(ndpi_ends_with(ndpi_struct, _hostname, "multi.surbl.org")
           || ndpi_ends_with(ndpi_struct, _hostname, "spamhaus.org")
           || ndpi_ends_with(ndpi_struct, _hostname, "rackcdn.com")
           || ndpi_ends_with(ndpi_struct, _hostname, "akamaiedge.net")
           || ndpi_ends_with(ndpi_struct, _hostname, "mx-verification.google.com")
           || ndpi_ends_with(ndpi_struct, _hostname, "amazonaws.com")
           )
          ; /* Check common domain exceptions [TODO: if the list grows too much use a different datastructure] */
        else
          ndpi_set_risk(ndpi_struct, core, NDPI_DNS_SUSPICIOUS_TRAFFIC, "Long DNS host name");
      }
    }
  }

  if(core->host_server_name && strlen(core->host_server_name) > 0) {
    ndpi_protocol_match_result ret_match;

    if(core->detected_protocol_stack[1] == NDPI_PROTOCOL_UNKNOWN) {
      proto->app_protocol = ndpi_match_host_subprotocol(ndpi_struct, core,
                                                        core->host_server_name,
                                                        strlen(core->host_server_name),
                                                        &ret_match,
                                                        proto->master_protocol,
                                                        /* Avoid updating classification if subclassification is disabled */
                                                        ndpi_struct->cfg.dns_subclassification_enabled ? 1 : 0);
    }

    if(core->host_server_name)
      ndpi_check_dga_name(ndpi_struct, core, core->host_server_name, 1, 0, proto->app_protocol != NDPI_PROTOCOL_UNKNOWN);
  }

  return 0;
}

/* *********************************************** */

static void search_dns_tcp_udp(struct ndpi_detection_module_struct *ndpi_struct,
                               struct ndpi_flow_struct *flow,
			       struct ndpi_flow_struct_dns_metadata *dns,
			       u_int8_t strict_geometry) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  int payload_offset = 0;
  u_int8_t is_query;
  struct ndpi_dns_packet_header dns_header;
  u_int off;
  u_int16_t strict_query_type = 0;
  u_int8_t valid_query_fields = 1;
  ndpi_master_app_protocol proto;
  int rc, strict_questions_end = -1;
  struct ndpi_flow_core_struct *core = &flow->core;

  if(packet->udp != NULL) {
    payload_offset = 0;
  } else if(packet->tcp != NULL) {
    payload_offset = 2;
  }

  if(!is_valid_dns(ndpi_struct, &dns_header, payload_offset, &is_query)) {
#ifdef DNS_DEBUG
    printf("[DNS] invalid packet\n");
#endif
    if(core->extra_packets_func == NULL) {
      NDPI_EXCLUDE_CORE_DISSECTOR(ndpi_struct, core);
    } else {
      ndpi_set_risk(ndpi_struct, core, NDPI_MALFORMED_PACKET, "Invalid DNS Header");
    }

    return;
  }

  off = sizeof(struct ndpi_dns_packet_header) + payload_offset;

  /* Validate arbitrary-port candidates before touching the protocol union. */
  if(strict_geometry) {
    if(dns_header.num_queries == 0 ||
       dns_header.num_queries > NDPI_MAX_DNS_REQUESTS ||
       (strict_questions_end = process_queries(ndpi_struct, NULL, NULL, &dns_header, off,
                                               &strict_query_type,
                                               &valid_query_fields)) == -1 ||
       !valid_query_fields) {
      NDPI_EXCLUDE_CORE_DISSECTOR(ndpi_struct, core);
      return;
    }
  }

  process_hostname(ndpi_struct, flow, &dns_header, &proto, !is_query);

  if(is_query) {
    dns->is_query = 1;
    dns->transaction_id = dns_header.tr_id;

    if(strict_geometry) {
      rc = strict_questions_end;
      if(dns->query_type == 0)
        dns->query_type = strict_query_type;
    } else {
      rc = process_queries(ndpi_struct, core, dns, &dns_header, off, NULL, NULL);
    }
#ifdef DNS_DEBUG
    if(rc == -1)
      printf("[DNS] Error queries (query msg)\n");
#endif
  } else {
    dns->is_query = 0;
    dns->transaction_id = dns_header.tr_id;
    dns->reply_code = dns_header.flags & 0x0F;
    dns->num_queries = dns_header.num_queries;
    dns->num_answers = dns_header.num_answers + dns_header.authority_rrs + dns_header.additional_rrs;

    if(dns->reply_code != 0) {
      if(is_flowrisk_info_enabled(ndpi_struct, NDPI_ERROR_CODE_DETECTED)) {
        char str[32], buf[16];

        snprintf(str, sizeof(str), "DNS Error Code %s",
                 dns_error_code2string(dns->reply_code, buf, sizeof(buf)));
        ndpi_set_risk(ndpi_struct, core, NDPI_ERROR_CODE_DETECTED, str);
      } else {
        ndpi_set_risk(ndpi_struct, core, NDPI_ERROR_CODE_DETECTED, NULL);
      }
    } else {
      if(ndpi_isset_risk(core, NDPI_SUSPICIOUS_DGA_DOMAIN)) {
        ndpi_set_risk(ndpi_struct, core, NDPI_RISKY_DOMAIN, "DGA Name Query with no Error Code");
      }
    }

    if(strict_geometry) {
      rc = strict_questions_end;
      if(dns->query_type == 0)
        dns->query_type = strict_query_type;
    } else {
      rc = process_queries(ndpi_struct, core, dns, &dns_header, off, NULL, NULL);
    }
    if(rc == -1) {
#ifdef DNS_DEBUG
      printf("[DNS] Error queries (response msg)\n");
#endif
    } else {
      off = rc;
      rc = process_answers(ndpi_struct, core, dns, &dns_header, off, &proto);

      if(rc == -1) {
#ifdef DNS_DEBUG
        printf("[DNS] Error answers\n");
#endif
      } else {
        off = rc;
        rc = process_additionals(ndpi_struct, dns, &dns_header, off);
#ifdef DNS_DEBUG
        if(rc == -1)
          printf("[DNS] Error additionals\n");
#endif
      }
    }

    if(proto.master_protocol == NDPI_PROTOCOL_DNS &&
       /* TODO: add support to RFC6891 to avoid some false positives */
       packet->udp &&
       packet->payload_packet_len > PKT_LEN_ALERT &&
       packet->payload_packet_len > dns->edns0_udp_payload_size) {
      if(is_flowrisk_info_enabled(ndpi_struct, NDPI_DNS_LARGE_PACKET)) {
        char str[48];

        snprintf(str, sizeof(str), "%u Bytes DNS Packet", packet->payload_packet_len);
        ndpi_set_risk(ndpi_struct, core, NDPI_DNS_LARGE_PACKET, str);
      } else {
        ndpi_set_risk(ndpi_struct, core, NDPI_DNS_LARGE_PACKET, NULL);
      }
    }

    NDPI_LOG_DBG2(ndpi_struct, "Response: [num_queries=%d][num_answers=%d][reply_code=%u][rsp_type=%u][metadata.host_server_name=%s]\n",
                  dns->num_queries, dns->num_answers,
                  dns->reply_code, dns->rsp_type, core->host_server_name);
  }

  if(core->detected_protocol_stack[0] == NDPI_PROTOCOL_UNKNOWN) {
    if(ndpi_struct->cfg.dns_subclassification_enabled)
      ndpi_set_detected_protocol(ndpi_struct, core, proto.app_protocol, proto.master_protocol, NDPI_CONFIDENCE_DPI);
    else
      ndpi_set_detected_protocol(ndpi_struct, core,
				 (proto.master_protocol == NDPI_PROTOCOL_UNKNOWN) ? NDPI_PROTOCOL_DNS : proto.master_protocol,
				 NDPI_PROTOCOL_UNKNOWN, NDPI_CONFIDENCE_DPI);
  }
  /* Category is always NDPI_PROTOCOL_CATEGORY_NETWORK, regardless of the subprotocol. Same for the breed */
  core->category = NDPI_PROTOCOL_CATEGORY_NETWORK;
  core->breed = NDPI_PROTOCOL_ACCEPTABLE;

  if(!core->extra_packets_func &&
     ndpi_struct->cfg.dns_parse_response_enabled &&
     ndpi_struct->cfg.dns_max_packets_extra_dissection > 0 &&
     /* We have never triggered extra-dissection for LLMNR. Keep the old behavior */
     core->detected_protocol_stack[0] != NDPI_PROTOCOL_LLMNR &&
     core->detected_protocol_stack[1] != NDPI_PROTOCOL_LLMNR) {

    if(keep_extra_dissection(dns)) {
      NDPI_LOG_DBG(ndpi_struct, "Enabling extra dissection\n");
      core->max_extra_packets_to_check = ndpi_struct->cfg.dns_max_packets_extra_dissection;
      core->extra_packets_func = search_dns_again;
    }
  }

  /* The bigger packets are usually the replies, but it shouldn't harm
     to check the requests, too */
  if((core->detected_protocol_stack[0] == NDPI_PROTOCOL_DNS)
     || (core->detected_protocol_stack[1] == NDPI_PROTOCOL_DNS)) {

    if(packet->iph != NULL) {
      /* IPv4 */
      u_int8_t flags = ((u_int8_t*)packet->iph)[6];

      /* 0: fragmented; 1: not fragmented */
      if((flags & 0x20)
	 || (iph_is_valid_and_not_fragmented(ndpi_struct, packet->iph, packet->l3_packet_len) == 0)) {
	ndpi_set_risk(ndpi_struct, core, NDPI_DNS_FRAGMENTED, NULL);
      }
    } else if(packet->iphv6 != NULL) {
      /* IPv6 */
      const struct ndpi_ip6_hdrctl *ip6_hdr = &packet->iphv6->ip6_hdr;

      if(ip6_hdr->ip6_un1_nxt == 0x2C /* Next Header: Fragment Header for IPv6 (44) */) {
	ndpi_set_risk(ndpi_struct, core, NDPI_DNS_FRAGMENTED, NULL);
      }
    }
  }
}

/* *********************************************** */

bool ndpi_search_dns_tcp_udp_internal(struct ndpi_detection_module_struct *ndpi_struct,
				      struct ndpi_flow_struct *flow,
				      struct ndpi_flow_metadata_struct *metadata,
				      struct ndpi_flow_struct_dns_metadata *dns) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  u_int16_t s_port = 0, d_port = 0;
  u_int8_t strict_geometry = 0;
  struct ndpi_flow_core_struct *core = &flow->core;

  NDPI_LOG_DBG(ndpi_struct, "search DNS\n");

  if(packet->udp != NULL) {
    s_port = ntohs(packet->udp->source);
    d_port = ntohs(packet->udp->dest);
  } else if(packet->tcp != NULL) {
    s_port = ntohs(packet->tcp->source);
    d_port = ntohs(packet->tcp->dest);
  }

  /* DNS on nonstandard ports is opt-in to avoid false positives. */
  if(s_port == DNS_PORT   || d_port == DNS_PORT  ||
     s_port == MDNS_PORT  || d_port == MDNS_PORT ||
     s_port == LLMNR_PORT || d_port == LLMNR_PORT ||
     (ndpi_struct->cfg.dns_custom_port > 0 &&
      (s_port == (u_int16_t)ndpi_struct->cfg.dns_custom_port ||
       d_port == (u_int16_t)ndpi_struct->cfg.dns_custom_port))) {
    /* Standard case, keep going */
  } else if(ndpi_struct->cfg.dns_custom_port == 0 &&
            !ndpi_is_multi_or_broadcast(core) &&
            (core->l4_proto == IPPROTO_UDP) /* No TCP to avoid too many false positives */
            /* Avoid collision with other protocols requiring multiple pkts. */
	    && (
		(metadata == NULL)
		|| ((metadata->rtp.rtp_stage == 0)
		    && (metadata->rtcp_stage == 0)
		    && (metadata->teamviewer_stage == 0)
		    && (metadata->l4.udp.eaq_pkt_id == 0)
		    && (metadata->l4.udp.eaq_sequence == 0))
		)) {
    strict_geometry = 1;
  } else {
    NDPI_EXCLUDE_CORE_DISSECTOR(ndpi_struct, core);
    return(false);
  }

  if(packet->tcp != NULL) {
    if(dns_tcp_process(ndpi_struct, flow, dns) < 0)
      NDPI_EXCLUDE_CORE_DISSECTOR(ndpi_struct, core);
  } else {
    /*
      Since every UDP packet must contain a complete/valid DNS message,
      we must be able to detect these protocols on the first packet
    */
    if(packet->payload_packet_len < sizeof(struct ndpi_dns_packet_header)) {
      NDPI_EXCLUDE_CORE_DISSECTOR(ndpi_struct, core);
      return(false);
    }

    search_dns_tcp_udp(ndpi_struct, flow, dns, strict_geometry);
  }

  return(true);
}

/* *********************************************** */

void ndpi_search_dns_tcp_udp(struct ndpi_detection_module_struct *ndpi_struct,
			     struct ndpi_flow_struct *flow) {
  (void)ndpi_search_dns_tcp_udp_internal(ndpi_struct, flow,
					 &flow->metadata, &flow->metadata.protos.dns);
}

/* *********************************************** */

void init_dns_dissector(struct ndpi_detection_module_struct *ndpi_struct) {
  ndpi_register_dissector("DNS", ndpi_struct,
			  ndpi_search_dns_tcp_udp,
			  NDPI_SELECTION_BITMASK_PROTOCOL_V4_V6_TCP_OR_UDP_WITH_PAYLOAD_WITHOUT_RETRANSMISSION,
			  DISSECTOR_LICENSE_NTOP_DUAL_LICENSE,
			  1, NDPI_PROTOCOL_DNS);
}
