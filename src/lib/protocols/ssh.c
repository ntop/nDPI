/*
 * ssh.c
 *
 * Copyright (C) 2011-26 - ntop.org
 * Copyright (C) 2009-11 - ipoque GmbH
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

#include "ndpi_protocol_ids.h"

#define NDPI_CURRENT_PROTO NDPI_PROTOCOL_SSH

#include "ndpi_api.h"
#include "ndpi_private.h"
#include "ndpi_md5.h"

#include <string.h>

/*
  HASSH - https://github.com/salesforce/hassh

  https://github.com/salesforce/hassh/blob/master/python/hassh.py

  [server]
  skex = packet.ssh.kex_algorithms
  seastc = packet.ssh.encryption_algorithms_server_to_client
  smastc = packet.ssh.mac_algorithms_server_to_client
  scastc = packet.ssh.compression_algorithms_server_to_client
  hasshs_str = ';'.join([skex, seastc, smastc, scastc]) 

  [client]
  ckex = packet.ssh.kex_algorithms
  ceacts = packet.ssh.encryption_algorithms_client_to_server
  cmacts = packet.ssh.mac_algorithms_client_to_server
  ccacts = packet.ssh.compression_algorithms_client_to_server
  hassh_str = ';'.join([ckex, ceacts, cmacts, ccacts]) 

  NOTE
  THe ECDSA key fingerprint is SHA256 -> ssh.kex.h_sig (wireshark)
  is in the Message Code: Diffie-Hellman Key Exchange Reply (31) 
  that usually is packet 14
*/

// #define SSH_DEBUG 1

static void ndpi_search_ssh_tcp(struct ndpi_detection_module_struct *ndpi_struct, struct ndpi_flow_struct *flow);

typedef struct {
  const char *signature;
  u_int16_t major, minor, patch;
} ssh_pattern;

/* ************************************************************************ */

static void ssh_analyze_signature_version(struct ndpi_detection_module_struct *ndpi_struct,
                                          struct ndpi_flow_struct *flow,
					  char *str_to_check,
					  u_int8_t is_client_signature) {
  u_int i;
  u_int8_t obsolete_ssh_version = 0;  
  const ssh_pattern ssh_servers_strings[] =
    {
     { (const char*)"SSH-%*f-OpenSSH_%d.%d.%d", 10, 0, 0 },    /* OpenSSH */
     { (const char*)"SSH-%*f-APACHE-SSHD-%d.%d.%d", 2, 5, 1 }, /* Apache MINA SSHD */
     { (const char*)"SSH-%*f-FileZilla_%d.%d.%d", 3, 40, 0 },  /* FileZilla SSH*/
     { (const char*)"SSH-%*f-paramiko_%d.%d.%d", 2, 4, 0 },    /* Paramiko SSH */
     { (const char*)"SSH-%*f-dropbear_%d.%d", 2020, 0, 0 },    /* Dropbear SSH */
     { NULL, 0, 0, 0 } 
    };

  for(i = 0; ssh_servers_strings[i].signature != NULL; i++) {
    int matches;
    int major   = 0;
    int minor   = 0;
    int patch   = 0;
    matches = sscanf(str_to_check, ssh_servers_strings[i].signature, &major, &minor, &patch);

    if(matches == 3 || matches == 2) {
      /* checking if is an old version */ 
      if(major < ssh_servers_strings[i].major)
	obsolete_ssh_version = 1;      
      else if(major == ssh_servers_strings[i].major) {   
	if(minor < ssh_servers_strings[i].minor)
	  obsolete_ssh_version = 1;	
	else if(minor == ssh_servers_strings[i].minor)
	  if(patch < ssh_servers_strings[i].patch)
	    obsolete_ssh_version = 1;
      }

#ifdef SSH_DEBUG
      printf("[SSH] [SSH Version: %d.%d.%d]\n", major, minor, patch);
#endif
     
      break;
    }
  }
  
  if(obsolete_ssh_version) {
    char str[64];

    snprintf(str, sizeof(str), "Found version %s", str_to_check);
    ndpi_set_risk(ndpi_struct, &flow->core,
                  (is_client_signature ? NDPI_SSH_OBSOLETE_CLIENT_VERSION_OR_CIPHER : NDPI_SSH_OBSOLETE_SERVER_VERSION_OR_CIPHER),
                  str);
  }
}
  
/* ************************************************************************ */

/* Check for an exact, comma-delimited algorithm name. */
static int ssh_algorithm_list_contains(const char *list,
                                       const char *algorithm,
                                       size_t algorithm_len) {
  const char *token = list;

  if(!list || !algorithm)
    return 0;

  while(*token != '\0') {
    const char *separator = strchr(token, ',');
    size_t token_len = separator ? (size_t)(separator - token) : strlen(token);

    if(token_len == algorithm_len &&
       memcmp(token, algorithm, algorithm_len) == 0)
      return 1;

    if(!separator)
      break;
    token = separator + 1;
  }

  return 0;
}

/* Returns a newly allocated string with the first algo from client_list that
   also appears in server_list (SSH negotiation rule, RFC 4253 §7.1), or NULL. */
static char* ssh_negotiate_algorithm(const char *client_list, const char *server_list) {
  const char *token = client_list;

  if(!client_list || !server_list)
    return NULL;

  while(*token != '\0') {
    const char *separator = strchr(token, ',');
    size_t token_len = separator ? (size_t)(separator - token) : strlen(token);

    if(token_len > 0 && ssh_algorithm_list_contains(server_list, token, token_len)) {
      char *negotiated = (char*)ndpi_malloc(token_len + 1);

      if(!negotiated)
        return NULL;
      memcpy(negotiated, token, token_len);
      negotiated[token_len] = '\0';
      return negotiated;
    }

    if(!separator)
      break;
    token = separator + 1;
  }

  return NULL;
}

/* Recognize only classical methods registered in the IANA SSH KEX registry. */
static int ssh_is_classical_kex(const char *method) {
  static const char *const classical_methods[] = {
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group15-sha512",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group17-sha512",
    "diffie-hellman-group18-sha512",
    "ecmqv-sha2",
    "curve25519-sha256",
    "curve448-sha512",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "rsa1024-sha1",
    "rsa2048-sha256",
    NULL
  };
  static const char *const classical_prefixes[] = {
    /* IANA registers these wildcard families; the general gss- prefix is reserved. */
    "ecdh-sha2-",
    "gss-group1-sha1-",
    "gss-group14-sha1-",
    "gss-gex-sha1-",
    "gss-group14-sha256-",
    "gss-group15-sha512-",
    "gss-group16-sha512-",
    "gss-group17-sha512-",
    "gss-group18-sha512-",
    "gss-nistp256-sha256-",
    "gss-nistp384-sha384-",
    "gss-nistp521-sha512-",
    "gss-curve25519-sha256-",
    "gss-curve448-sha512-",
    NULL
  };
  u_int i;

  if(!method || !*method)
    return(0);
  if(strchr(method, '@'))
    return(0);

  for(i = 0; classical_methods[i] != NULL; i++)
    if(strcmp(method, classical_methods[i]) == 0)
      return(1);
  for(i = 0; classical_prefixes[i] != NULL; i++)
    if(strncmp(method, classical_prefixes[i], strlen(classical_prefixes[i])) == 0 &&
       method[strlen(classical_prefixes[i])] != '\0')
      return(1);

  return(0);
}

static int ssh_algorithm_list_contains_n(const char *list, size_t list_len,
                                         const char *algorithm, size_t algorithm_len) {
  size_t offset = 0;

  while(offset < list_len) {
    size_t token_len = 0;

    while(offset + token_len < list_len && list[offset + token_len] != ',')
      token_len++;
    if(token_len == algorithm_len &&
       memcmp(list + offset, algorithm, algorithm_len) == 0)
      return(1);
    offset += token_len + 1;
  }

  return(0);
}

static const char *ssh_find_negotiated_kex(const char *client_list, size_t client_list_len,
                                           const char *server_list, size_t server_list_len,
                                           size_t *method_len) {
  size_t offset = 0;

  while(offset < client_list_len) {
    size_t token_len = 0;

    while(offset + token_len < client_list_len && client_list[offset + token_len] != ',')
      token_len++;
    if(token_len > 0 &&
       ssh_algorithm_list_contains_n(server_list, server_list_len,
                                     client_list + offset, token_len)) {
      *method_len = token_len;
      return(client_list + offset);
    }
    offset += token_len + 1;
  }

  return(NULL);
}

/* Reuse the SSH metadata list slots for the first proposal; inspect the
   opposite proposal directly from its KEXINIT packet without copying it. */
static void ssh_process_kexinit(struct ndpi_detection_module_struct *ndpi_struct,
                                struct ndpi_flow_struct *flow,
                                struct ndpi_packet_struct *packet,
                                u_int8_t is_client) {
  const u_int32_t kex_list_offset = 22;
  u_int32_t kex_list_len;
  const char *algorithms, *client_list, *server_list, *negotiated;
  size_t client_list_len, server_list_len, method_len;
  char **current_list, **peer_list;
  char method[128];
  char risk_info[sizeof("SSH negotiated non-PQ KEX: ") + sizeof(method)];

  if(packet->payload_packet_len < kex_list_offset + sizeof(u_int32_t))
    return;

  kex_list_len = ntohl(get_u_int32_t(packet->payload, kex_list_offset));
  if(kex_list_len == 0 ||
     kex_list_len > packet->payload_packet_len - kex_list_offset - sizeof(u_int32_t))
    return;

  algorithms = (const char *)&packet->payload[kex_list_offset + sizeof(u_int32_t)];
  if(memchr(algorithms, '\0', kex_list_len))
    return;

  current_list = is_client ? &flow->metadata.protos.ssh.client_key_exchange_algorithms :
                             &flow->metadata.protos.ssh.server_key_exchange_algorithms;
  peer_list = is_client ? &flow->metadata.protos.ssh.server_key_exchange_algorithms :
                          &flow->metadata.protos.ssh.client_key_exchange_algorithms;

  /* With SSH data enabled, keep the first metadata lists as before. */
  if(*current_list && ndpi_struct->cfg.ssh_hassh_data_enabled)
    return;
  if(*current_list) {
    ndpi_free(*current_list);
    *current_list = NULL;
  }

  if(!*peer_list) {
    *current_list = (char *)ndpi_malloc(kex_list_len + 1);
    if(*current_list) {
      memcpy(*current_list, algorithms, kex_list_len);
      (*current_list)[kex_list_len] = '\0';
    }
    return;
  }

  if(is_client) {
    client_list = algorithms;
    client_list_len = kex_list_len;
    server_list = *peer_list;
    server_list_len = strlen(server_list);
  } else {
    client_list = *peer_list;
    client_list_len = strlen(client_list);
    server_list = algorithms;
    server_list_len = kex_list_len;
  }

  negotiated = ssh_find_negotiated_kex(client_list, client_list_len,
                                       server_list, server_list_len, &method_len);
  if(negotiated && method_len < sizeof(method)) {
    memcpy(method, negotiated, method_len);
    method[method_len] = '\0';
    if(ssh_is_classical_kex(method)) {
      snprintf(risk_info, sizeof(risk_info), "SSH negotiated non-PQ KEX: %s", method);
      ndpi_set_risk(ndpi_struct, &flow->core, NDPI_NON_PQC, risk_info);
    }
  }

  if(!ndpi_struct->cfg.ssh_hassh_data_enabled) {
    ndpi_free(*peer_list);
    *peer_list = NULL;
  }
}

/* ************************************************************************ */

static void ssh_analyse_cipher(struct ndpi_detection_module_struct *ndpi_struct,
                               struct ndpi_flow_struct *flow,
			       char *ciphers, u_int cipher_len,
			       u_int8_t is_client_signature) {

  char *rem;
  char *cipher;
  int found_obsolete_cipher = -1;
  char *cipher_copy;
  /*
    List of obsolete ciphers can be found at
    https://www.linuxminion.com/deprecated-ssh-cryptographic-settings/
  */
  const char *obsolete_ciphers[] = {
				    "arcfour256",
				    "arcfour128",
				    "3des-cbc",
				    "blowfish-cbc",
				    "cast128-cbc",
				    "arcfour",
				    NULL, 
  };

  if((cipher_copy = (char*)ndpi_malloc(cipher_len+1)) == NULL) {
#ifdef SSH_DEBUG
    printf("[SSH] Nout enough memory\n");
#endif
    return;
  }

  strncpy(cipher_copy, ciphers, cipher_len);
  cipher_copy[cipher_len] = '\0';

  cipher = strtok_r(cipher_copy, ",", &rem);

  while(cipher && found_obsolete_cipher < 0) {
    u_int i;
    
    for(i = 0; obsolete_ciphers[i]; i++) {
      if(strcmp(cipher, obsolete_ciphers[i]) == 0) {
        found_obsolete_cipher = (int)i;
#ifdef SSH_DEBUG
	printf("[SSH] [SSH obsolete %s cipher][%s]\n",
	       is_client_signature ? "client" : "server",
	       obsolete_ciphers[i]);
#endif   
        break;
      }
    }

    cipher = strtok_r(NULL, ",", &rem);
  }

  if(found_obsolete_cipher >= 0) {
    char str[64];

    snprintf(str, sizeof(str), "Found cipher %s", obsolete_ciphers[found_obsolete_cipher]);
    ndpi_set_risk(ndpi_struct, &flow->core,
		  (is_client_signature ? NDPI_SSH_OBSOLETE_CLIENT_VERSION_OR_CIPHER : NDPI_SSH_OBSOLETE_SERVER_VERSION_OR_CIPHER),
		  str);
  }

  ndpi_free(cipher_copy);
}

/* ************************************************************************ */

static int search_ssh_again(struct ndpi_detection_module_struct *ndpi_struct, struct ndpi_flow_struct *flow) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;

  if(packet->payload_packet_len == 0 ||
     packet->tcp_retransmission) {
#ifdef SSH_DEBUG
    printf("[SSH] Ack or retransmission %d/%d. Skip\n",
           packet->payload_packet_len, packet->tcp_retransmission);
#endif
    return(1); /* Keep working */
  }

  ndpi_search_ssh_tcp(ndpi_struct, flow);

  if((flow->metadata.protos.ssh.hassh_client[0] != '\0')
     && (flow->metadata.protos.ssh.hassh_server[0] != '\0')) {
    /* stop extra processing */
    flow->core.extra_packets_func = NULL; /* We're good now */
    return(0);
  }

  /* Possibly more processing */
  return(1);
}

/* ************************************************************************ */

static void ndpi_int_ssh_add_connection(struct ndpi_detection_module_struct
					*ndpi_struct, struct ndpi_flow_struct *flow) {
  if(flow->core.extra_packets_func != NULL)
    return;

  NDPI_LOG_INFO(ndpi_struct, "Found SSH\n");

  flow->core.max_extra_packets_to_check = 12;
  flow->core.extra_packets_func = search_ssh_again;
  
  ndpi_set_detected_protocol(ndpi_struct, &flow->core, NDPI_PROTOCOL_SSH, NDPI_PROTOCOL_UNKNOWN, NDPI_CONFIDENCE_DPI);
}

/* ************************************************************************ */

static u_int16_t concat_hash_string(struct ndpi_detection_module_struct *ndpi_struct,
                                    struct ndpi_flow_struct *flow,
				    struct ndpi_packet_struct *packet,
				    char *buf, u_int8_t client_hash) {
  u_int32_t offset = 22, len, buf_out_len = 0;
  if (packet->payload_packet_len < 4)
    goto invalid_payload;
  u_int32_t max_payload_len = packet->payload_packet_len - sizeof(u_int32_t);
  const u_int32_t len_max = 65565;
    
  if(offset >= max_payload_len)
    goto invalid_payload;

  len = ntohl(*(u_int32_t*)&packet->payload[offset]);
  if(len > len_max)
    goto invalid_payload;
  offset += 4;

  /* -1 for ';' */
  if((offset >= packet->payload_packet_len) || (len >= packet->payload_packet_len-offset-1))
    goto invalid_payload;
    
  /* ssh.kex_algorithms [C/S] */
  strncpy(buf, (const char *)&packet->payload[offset], buf_out_len = len);

  if(ndpi_struct->cfg.ssh_hassh_data_enabled) {
    buf[buf_out_len] = '\0';
    
    if(client_hash) {
      if(flow->metadata.protos.ssh.client_key_exchange_algorithms == NULL)
        flow->metadata.protos.ssh.client_key_exchange_algorithms = ndpi_strdup(buf);
    } else {
      if(flow->metadata.protos.ssh.server_key_exchange_algorithms == NULL)
        flow->metadata.protos.ssh.server_key_exchange_algorithms = ndpi_strdup(buf);
    }

    /* The first KEXINIT lists are retained; compute this metadata only once. */
    if(flow->metadata.protos.ssh.client_key_exchange_algorithms
       && flow->metadata.protos.ssh.server_key_exchange_algorithms
       && !flow->metadata.protos.ssh.key_exchange_method) {
      /* Compute the negotiated key exchange algorithm */
      flow->metadata.protos.ssh.key_exchange_method =
        ssh_negotiate_algorithm(flow->metadata.protos.ssh.client_key_exchange_algorithms,
                                flow->metadata.protos.ssh.server_key_exchange_algorithms);
    }
  }

  if(!ndpi_struct->cfg.ssh_hassh_fingerprint_enabled)
    return(0);
    
  buf[buf_out_len++] = ';';
  offset += len;

  if(offset >= max_payload_len)
    goto invalid_payload;
  
  /* ssh.server_host_key_algorithms [None] */
  len = ntohl(get_u_int32_t(packet->payload, offset));
  if(len > len_max)
    goto invalid_payload;

  offset += 4;
  if(ndpi_struct->cfg.ssh_hassh_data_enabled && len > 0 &&
     offset + len <= packet->payload_packet_len) {
    char *tmp = (char*)ndpi_malloc(len + 1);
    if(tmp) {
      strncpy(tmp, (const char*)&packet->payload[offset], len);
      tmp[len] = '\0';
      if(client_hash) {
        if(!flow->metadata.protos.ssh.client_hostkey_algorithms)
          flow->metadata.protos.ssh.client_hostkey_algorithms = tmp;
        else
          ndpi_free(tmp);
      } else {
        /* Negotiate hostkey_alg using client's stored list */
        if(flow->metadata.protos.ssh.client_hostkey_algorithms && !flow->metadata.protos.ssh.negotiated_hostkey_alg)
          flow->metadata.protos.ssh.negotiated_hostkey_alg =
            ssh_negotiate_algorithm(flow->metadata.protos.ssh.client_hostkey_algorithms, tmp);
        ndpi_free(tmp);
      }
    }
  }
  offset += len;

  if(offset >= max_payload_len)
    goto invalid_payload;

  /* ssh.encryption_algorithms_client_to_server [C] */
  len = ntohl(get_u_int32_t(packet->payload, offset));
  if(len > len_max)
    goto invalid_payload;

  offset += 4;
  if(client_hash) {
    if((offset >= packet->payload_packet_len) || (len >= packet->payload_packet_len-offset-1))
      goto invalid_payload;

    strncpy(&buf[buf_out_len], (const char *)&packet->payload[offset], len);
    ssh_analyse_cipher(ndpi_struct, flow, (char*)&packet->payload[offset], len, 1 /* client */);
    buf_out_len += len;
    buf[buf_out_len++] = ';';

    if(ndpi_struct->cfg.ssh_hassh_data_enabled && !flow->metadata.protos.ssh.client_cipher_c2s) {
      char *tmp = (char*)ndpi_malloc(len + 1);
      if(tmp) {
        strncpy(tmp, (const char*)&packet->payload[offset], len);
        tmp[len] = '\0';
        flow->metadata.protos.ssh.client_cipher_c2s = tmp;

        /* The server KEXINIT was received first */
        if(flow->metadata.protos.ssh.server_cipher_c2s && !flow->metadata.protos.ssh.negotiated_cipher_c2s)
          flow->metadata.protos.ssh.negotiated_cipher_c2s =
            ssh_negotiate_algorithm(tmp, flow->metadata.protos.ssh.server_cipher_c2s);
      }
    }
  } else if(ndpi_struct->cfg.ssh_hassh_data_enabled && len > 0 &&
            offset + len <= packet->payload_packet_len) {
    char *tmp = (char*)ndpi_malloc(len + 1);
    if(tmp) {
      strncpy(tmp, (const char*)&packet->payload[offset], len);
      tmp[len] = '\0';
      if(flow->metadata.protos.ssh.client_cipher_c2s && !flow->metadata.protos.ssh.negotiated_cipher_c2s)
        flow->metadata.protos.ssh.negotiated_cipher_c2s =
          ssh_negotiate_algorithm(flow->metadata.protos.ssh.client_cipher_c2s, tmp);

      /* The list of the server is kept: the client KEXINIT can be received later */
      if(!flow->metadata.protos.ssh.server_cipher_c2s)
        flow->metadata.protos.ssh.server_cipher_c2s = tmp;
      else
        ndpi_free(tmp);
    }
  }

  offset += len;

  if(offset >= max_payload_len)
    goto invalid_payload;

  /* ssh.encryption_algorithms_server_to_client [S] */
  len = ntohl(get_u_int32_t(packet->payload, offset));
  if(len > len_max)
    goto invalid_payload;

  offset += 4;
  if(!client_hash) {
    if((offset >= packet->payload_packet_len) || (len >= packet->payload_packet_len-offset-1))
      goto invalid_payload;

    strncpy(&buf[buf_out_len], (const char *)&packet->payload[offset], len);
    ssh_analyse_cipher(ndpi_struct, flow, (char*)&packet->payload[offset], len, 0 /* server */);
    buf_out_len += len;
    buf[buf_out_len++] = ';';

    if(ndpi_struct->cfg.ssh_hassh_data_enabled && len > 0 &&
       flow->metadata.protos.ssh.client_cipher_s2c && !flow->metadata.protos.ssh.negotiated_cipher_s2c) {
      char *tmp = (char*)ndpi_malloc(len + 1);
      if(tmp) {
        strncpy(tmp, (const char*)&packet->payload[offset], len);
        tmp[len] = '\0';
        flow->metadata.protos.ssh.negotiated_cipher_s2c =
          ssh_negotiate_algorithm(flow->metadata.protos.ssh.client_cipher_s2c, tmp);
        ndpi_free(tmp);
      }
    }

    /* The list of the server is kept: the client KEXINIT can be received later */
    if(ndpi_struct->cfg.ssh_hassh_data_enabled && len > 0 && !flow->metadata.protos.ssh.server_cipher_s2c) {
      char *tmp = (char*)ndpi_malloc(len + 1);
      if(tmp) {
        strncpy(tmp, (const char*)&packet->payload[offset], len);
        tmp[len] = '\0';
        flow->metadata.protos.ssh.server_cipher_s2c = tmp;
      }
    }
  } else if(ndpi_struct->cfg.ssh_hassh_data_enabled && len > 0 &&
            offset + len <= packet->payload_packet_len) {
    if(!flow->metadata.protos.ssh.client_cipher_s2c) {
      char *tmp = (char*)ndpi_malloc(len + 1);
      if(tmp) {
        strncpy(tmp, (const char*)&packet->payload[offset], len);
        tmp[len] = '\0';
        flow->metadata.protos.ssh.client_cipher_s2c = tmp;

        /* The server KEXINIT was received first */
        if(flow->metadata.protos.ssh.server_cipher_s2c && !flow->metadata.protos.ssh.negotiated_cipher_s2c)
          flow->metadata.protos.ssh.negotiated_cipher_s2c =
            ssh_negotiate_algorithm(tmp, flow->metadata.protos.ssh.server_cipher_s2c);
      }
    }
  }

  offset += len;

  if(offset >= max_payload_len)
    goto invalid_payload;

  /* ssh.mac_algorithms_client_to_server [C] */
  len = ntohl(get_u_int32_t(packet->payload, offset));
  if(len > len_max)
    goto invalid_payload;

  offset += 4;
  if(client_hash) {
    if((offset >= packet->payload_packet_len) || (len >= packet->payload_packet_len-offset-1))
      goto invalid_payload;

    strncpy(&buf[buf_out_len], (const char *)&packet->payload[offset], len);
    buf_out_len += len;
    buf[buf_out_len++] = ';';

    if(ndpi_struct->cfg.ssh_hassh_data_enabled && !flow->metadata.protos.ssh.client_mac_c2s) {
      char *tmp = (char*)ndpi_malloc(len + 1);
      if(tmp) {
        strncpy(tmp, (const char*)&packet->payload[offset], len);
        tmp[len] = '\0';
        flow->metadata.protos.ssh.client_mac_c2s = tmp;
      }
    }
  } else if(ndpi_struct->cfg.ssh_hassh_data_enabled && len > 0 &&
            offset + len <= packet->payload_packet_len) {
    char *tmp = (char*)ndpi_malloc(len + 1);
    if(tmp) {
      strncpy(tmp, (const char*)&packet->payload[offset], len);
      tmp[len] = '\0';
      if(!flow->metadata.protos.ssh.negotiated_mac_c2s) {
        if(flow->metadata.protos.ssh.client_mac_c2s)
          flow->metadata.protos.ssh.negotiated_mac_c2s =
            ssh_negotiate_algorithm(flow->metadata.protos.ssh.client_mac_c2s, tmp);
        else
          flow->metadata.protos.ssh.negotiated_mac_c2s =
            ssh_negotiate_algorithm(tmp, tmp);
      }
      ndpi_free(tmp);
    }
  }

  offset += len;

  if(offset >= max_payload_len)
    goto invalid_payload;

  /* ssh.mac_algorithms_server_to_client [S] */
  len = ntohl(get_u_int32_t(packet->payload, offset));
  if(len > len_max)
    goto invalid_payload;

  offset += 4;
  if(!client_hash) {
    if((offset >= packet->payload_packet_len) || (len >= packet->payload_packet_len-offset-1))
      goto invalid_payload;

    strncpy(&buf[buf_out_len], (const char *)&packet->payload[offset], len);
    buf_out_len += len;
    buf[buf_out_len++] = ';';

    if(ndpi_struct->cfg.ssh_hassh_data_enabled && len > 0 &&
       !flow->metadata.protos.ssh.negotiated_mac_s2c) {
      char *tmp = (char*)ndpi_malloc(len + 1);
      if(tmp) {
        strncpy(tmp, (const char*)&packet->payload[offset], len);
        tmp[len] = '\0';
        if(flow->metadata.protos.ssh.client_mac_s2c)
          flow->metadata.protos.ssh.negotiated_mac_s2c =
            ssh_negotiate_algorithm(flow->metadata.protos.ssh.client_mac_s2c, tmp);
        else
          /* client list missed due to TCP segmentation; take server's first preference */
          flow->metadata.protos.ssh.negotiated_mac_s2c =
            ssh_negotiate_algorithm(tmp, tmp);
        ndpi_free(tmp);
      }
    }
  } else if(ndpi_struct->cfg.ssh_hassh_data_enabled && len > 0 &&
            offset + len <= packet->payload_packet_len) {
    if(!flow->metadata.protos.ssh.client_mac_s2c) {
      char *tmp = (char*)ndpi_malloc(len + 1);
      if(tmp) {
        strncpy(tmp, (const char*)&packet->payload[offset], len);
        tmp[len] = '\0';
        flow->metadata.protos.ssh.client_mac_s2c = tmp;
      }
    }
  }

  offset += len;

  /* ssh.compression_algorithms_client_to_server [C] */
  if(offset >= max_payload_len)
    goto invalid_payload;
  
  len = ntohl(get_u_int32_t(packet->payload, offset));
  if(len > len_max)
    goto invalid_payload;

  offset += 4;
  if(client_hash) {
    if((offset >= packet->payload_packet_len) || (len >= packet->payload_packet_len-offset-1))
      goto invalid_payload;

    strncpy(&buf[buf_out_len], (const char *)&packet->payload[offset], len);
    buf_out_len += len;
  }

  offset += len;

  if(offset >= max_payload_len)
    goto invalid_payload;

  /* ssh.compression_algorithms_server_to_client [S] */
  len = ntohl(get_u_int32_t(packet->payload, offset));
  if(len > len_max)
    goto invalid_payload;

  offset += 4;
  if(!client_hash) {
    if((offset >= packet->payload_packet_len) || (len >= packet->payload_packet_len-offset-1))
      goto invalid_payload;

    strncpy(&buf[buf_out_len], (const char *)&packet->payload[offset], len);
    buf_out_len += len;
  }

  /* ssh.languages_client_to_server [None] */

  /* ssh.languages_server_to_client [None] */

#ifdef SSH_DEBUG
  printf("[SSH] %s\n", buf);
#endif

  return(buf_out_len);

 invalid_payload:
#ifdef SSH_DEBUG
  printf("[SSH] Invalid packet payload\n");
#endif

  return(0);
}

/* ************************************************************************ */

static void ndpi_ssh_zap_cr(char *str, int len) {
  int i;

  for(i = 0; i < len; i++) {
    if((str[i] == '\n') || (str[i] == '\r')) {
      str[i] = '\0';
      break;
    }
  }
}

/* ************************************************************************ */

/*
  The KEXINIT of some clients (e.g. OpenSSH) is larger than a TCP segment: collect the segments in a buffer.
  Return 1 while the message is incomplete (nothing to dissect yet). When it is complete (return 0) the
  packet points to the whole message, to be released with ssh_release_kexinit()
*/
static int ssh_reassemble_kexinit(struct ndpi_detection_module_struct *ndpi_struct,
				  struct ndpi_flow_struct *flow) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  u_int32_t expected;

  if(flow->metadata.protos.ssh.kexinit_buf) {
    u_int32_t n;

    if(packet->packet_direction != flow->metadata.protos.ssh.kexinit_dir)
      return(0); /* Other direction: not part of the message */

    n = ndpi_min((u_int32_t)packet->payload_packet_len,
		 (u_int32_t)(flow->metadata.protos.ssh.kexinit_expected - flow->metadata.protos.ssh.kexinit_len));
    memcpy(&flow->metadata.protos.ssh.kexinit_buf[flow->metadata.protos.ssh.kexinit_len], packet->payload, n);
    flow->metadata.protos.ssh.kexinit_len += n;

    if(flow->metadata.protos.ssh.kexinit_len < flow->metadata.protos.ssh.kexinit_expected)
      return(1);

    packet->payload = flow->metadata.protos.ssh.kexinit_buf;
    packet->payload_packet_len = flow->metadata.protos.ssh.kexinit_len;
    return(0);
  }

  if(packet->payload_packet_len > 5 && packet->payload[5] == 20 /* key exchange init */) {
    expected = ntohl(get_u_int32_t(packet->payload, 0)) + 4;

    if(expected > packet->payload_packet_len && expected <= 0xFFFF) {
      flow->metadata.protos.ssh.kexinit_buf = (u_int8_t*)ndpi_malloc(expected);

      if(flow->metadata.protos.ssh.kexinit_buf) {
	memcpy(flow->metadata.protos.ssh.kexinit_buf, packet->payload, packet->payload_packet_len);
	flow->metadata.protos.ssh.kexinit_len = packet->payload_packet_len;
	flow->metadata.protos.ssh.kexinit_expected = expected;
	flow->metadata.protos.ssh.kexinit_dir = packet->packet_direction;
	return(1);
      }
    }
  }

  return(0);
}

/* ************************************************************************ */

static void ssh_release_kexinit(struct ndpi_flow_struct *flow) {
  if(flow->metadata.protos.ssh.kexinit_buf) {
    ndpi_free(flow->metadata.protos.ssh.kexinit_buf);
    flow->metadata.protos.ssh.kexinit_buf = NULL;
  }
}

/* ************************************************************************ */

static void ndpi_search_ssh_tcp(struct ndpi_detection_module_struct *ndpi_struct,
				struct ndpi_flow_struct *flow) {
  struct ndpi_packet_struct *packet = &ndpi_struct->packet;
  
#ifdef SSH_DEBUG
  printf("[SSH] %s() stage %d\n", __FUNCTION__, flow->metadata.l4.tcp.ssh_stage);
#endif

  if(flow->metadata.l4.tcp.ssh_stage <= 1) {
    if(packet->payload_packet_len > 7 && memcmp(packet->payload, "SSH-", 4) == 0) {
      if(current_pkt_from_client_to_server(ndpi_struct, &flow->core)) {
	int len = ndpi_min(sizeof(flow->metadata.protos.ssh.client_signature)-1, packet->payload_packet_len);
      
	strncpy(flow->metadata.protos.ssh.client_signature, (const char *)packet->payload, len);
	flow->metadata.protos.ssh.client_signature[len] = '\0';
	ndpi_ssh_zap_cr(flow->metadata.protos.ssh.client_signature, len);

	ssh_analyze_signature_version(ndpi_struct, flow, flow->metadata.protos.ssh.client_signature, 1);
      
#ifdef SSH_DEBUG
	printf("[SSH] [client_signature: %s]\n", flow->metadata.protos.ssh.client_signature);
#endif      
      
	ndpi_int_ssh_add_connection(ndpi_struct, flow);
      } else {
	int len = ndpi_min(sizeof(flow->metadata.protos.ssh.server_signature)-1, packet->payload_packet_len);
      
	strncpy(flow->metadata.protos.ssh.server_signature, (const char *)packet->payload, len);
	flow->metadata.protos.ssh.server_signature[len] = '\0';
	ndpi_ssh_zap_cr(flow->metadata.protos.ssh.server_signature, len);

	ssh_analyze_signature_version(ndpi_struct, flow, flow->metadata.protos.ssh.server_signature, 0);
      
#ifdef SSH_DEBUG
	printf("[SSH] [server_signature: %s]\n", flow->metadata.protos.ssh.server_signature);
#endif
      
	NDPI_LOG_DBG2(ndpi_struct, "ssh stage 1 passed\n");
      
#ifdef SSH_DEBUG
	printf("[SSH] [completed stage: %u]\n", flow->metadata.l4.tcp.ssh_stage);
#endif

	ndpi_int_ssh_add_connection(ndpi_struct, flow);
      }

      flow->metadata.l4.tcp.ssh_stage++;
      return;	
    } else {
      /* Unexpected msg. Check if this is an unidirectional flow with
       * banner + key exchange only in one direction */
      if(flow->metadata.l4.tcp.ssh_stage == 1 &&
         (flow->core.packet_direction_counter[0] == 0 || flow->core.packet_direction_counter[1] == 0)) {
#ifdef SSH_DEBUG
        printf("[SSH] Check if this is an unidirectional flow\n");
#endif
        flow->metadata.l4.tcp.ssh_stage++;
        ndpi_search_ssh_tcp(ndpi_struct, flow); /* Recursion */
        return;
      }

    }
  } else if(packet->payload_packet_len > 5) {
    const u_int8_t *orig_payload = packet->payload;
    u_int16_t orig_payload_len = packet->payload_packet_len;
    u_int8_t msgcode;
    ndpi_MD5_CTX ctx;

    if(ssh_reassemble_kexinit(ndpi_struct, flow))
      return; /* Waiting for the other segments of the KEXINIT */

    msgcode = *(packet->payload + 5);
    
    if(msgcode == 20 /* key exchange init */) {
      ssh_process_kexinit(ndpi_struct, flow, packet,
                          current_pkt_from_client_to_server(ndpi_struct, &flow->core));

      if(ndpi_struct->cfg.ssh_hassh_fingerprint_enabled || ndpi_struct->cfg.ssh_hassh_data_enabled) {
	char *hassh_buf = ndpi_calloc(packet->payload_packet_len, sizeof(char));
	u_int i, len;

#ifdef SSH_DEBUG
	printf("[SSH] [stage: %u][msg: %u][direction: %u][key exchange init]\n", flow->metadata.l4.tcp.ssh_stage, msgcode, packet->packet_direction);
#endif

	if(hassh_buf) {
	  if(current_pkt_from_client_to_server(ndpi_struct, &flow->core)) {
	    u_char fingerprint_client[16];

	    len = concat_hash_string(ndpi_struct, flow, packet, hassh_buf, 1 /* client */);

	    if(ndpi_struct->cfg.ssh_hassh_fingerprint_enabled) {
	      ndpi_MD5Init(&ctx);
	      ndpi_MD5Update(&ctx, (const unsigned char *)hassh_buf, len);
	      ndpi_MD5Final(fingerprint_client, &ctx);

#ifdef SSH_DEBUG
	      {
		printf("[SSH] [client][%s][", hassh_buf);
		for(i=0; i<16; i++) printf("%02X", fingerprint_client[i]);
		printf("]\n");
	      }
#endif
	      for(i=0; i<16; i++)
		snprintf(&flow->metadata.protos.ssh.hassh_client[i*2],
			 sizeof(flow->metadata.protos.ssh.hassh_client) - (i*2),
			 "%02X", fingerprint_client[i] & 0xFF);
	  
	      flow->metadata.protos.ssh.hassh_client[32] = '\0';
	    }
	  } else {
	    u_char fingerprint_server[16];

	    len = concat_hash_string(ndpi_struct, flow, packet, hassh_buf, 0 /* server */);

	    if(ndpi_struct->cfg.ssh_hassh_fingerprint_enabled) {
	      ndpi_MD5Init(&ctx);
	      ndpi_MD5Update(&ctx, (const unsigned char *)hassh_buf, len);
	      ndpi_MD5Final(fingerprint_server, &ctx);

#ifdef SSH_DEBUG
	      {
		printf("[SSH] [server][%s][", hassh_buf);
		for(i=0; i<16; i++) printf("%02X", fingerprint_server[i]);
		printf("]\n");
	      }
#endif

	      for(i=0; i<16; i++)
		snprintf(&flow->metadata.protos.ssh.hassh_server[i*2],
			 sizeof(flow->metadata.protos.ssh.hassh_server) - (i*2),
			 "%02X", fingerprint_server[i] & 0xFF);
	      flow->metadata.protos.ssh.hassh_server[32] = '\0';
	    }
	  }

	  ndpi_free(hassh_buf);
	}
      }
      
      ndpi_int_ssh_add_connection(ndpi_struct, flow);
    }

    if((flow->metadata.protos.ssh.hassh_client[0] != '\0') && (flow->metadata.protos.ssh.hassh_server[0] != '\0')) {
#ifdef SSH_DEBUG
      printf("[SSH] Dissection completed\n");
#endif
      flow->core.extra_packets_func = NULL; /* We're good now */
    }

    if(packet->payload != orig_payload) {
      ssh_release_kexinit(flow);
      packet->payload = orig_payload;
      packet->payload_packet_len = orig_payload_len;
    }

    return;
  }

#ifdef SSH_DEBUG
  printf("[SSH] Excluding SSH");
#endif

  NDPI_LOG_DBG(ndpi_struct, "excluding ssh at stage %d\n", flow->metadata.l4.tcp.ssh_stage);
  NDPI_EXCLUDE_DISSECTOR(ndpi_struct, flow);
}

/* ************************************************************************ */

void init_ssh_dissector(struct ndpi_detection_module_struct *ndpi_struct)
{
  ndpi_register_dissector("SSH", ndpi_struct,
                     ndpi_search_ssh_tcp,
                     NDPI_SELECTION_BITMASK_PROTOCOL_V4_V6_TCP_WITH_PAYLOAD_WITHOUT_RETRANSMISSION,
                     DISSECTOR_LICENSE_LGPL,
                     1, NDPI_PROTOCOL_SSH);
}
