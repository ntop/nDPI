/*
 * ndpi_typedefs.h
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

#ifndef __NDPI_TYPEDEFS_H__
#define __NDPI_TYPEDEFS_H__

#ifndef NDPI_CFFI_PREPROCESSING
#ifdef USE_GLOBAL_CONTEXT
#include "ndpi_config.h"
#define HAVE_STRUCT_TIMESPEC
#include <pthread.h>
#endif
#endif

#include "ndpi_define.h"
#ifndef NDPI_CFFI_PREPROCESSING
#include "ndpi_includes.h"
#endif
#include "ndpi_protocol_ids.h"

/* Used by both nDPI core and patricia code under third-party */
#include "ndpi_patricia_typedefs.h"

#ifndef NDPI_CFFI_PREPROCESSING
#ifndef u_char
typedef unsigned char u_char;
#endif

#ifndef u_short
typedef unsigned short u_short;
#endif

#ifndef u_int
typedef unsigned int u_int;
#endif
#endif

#ifdef __APPLE__
typedef unsigned char u_char;
typedef unsigned short u_short;
typedef unsigned int u_int;
#endif

/* NDPI_LOG_LEVEL */
typedef enum {
  NDPI_LOG_ERROR,
  NDPI_LOG_TRACE,
  NDPI_LOG_DEBUG,
  NDPI_LOG_DEBUG_EXTRA
} ndpi_log_level_t;

/* License under which the nDPI library (and its dissectors) can be used */
enum ndpi_license_type {
  /*
    Use this value if you use nDPI in a not-for-profit project and you
    do not have a license from ntop for dual-licensed components: all
    components LGPL and dual-license are enabled
  */
  NDPI_LICENSE_NOT_FOR_PROFIT_LGPL = 0,

  /*
    Use this value if you use nDPI in a for profit project and you
    do not have a license from ntop for dual-licensed components
    hence only the LGPL components are enabled
  */
  NDPI_LICENSE_FOR_PROFIT_LGPL,

  /*
    Select this option if you have signed a license agreement
    with ntop for using dual-licensed nDPI componenets
  */
  NDPI_LICENSE_FOR_PROFIT_DUAL_LICENSE,
};

typedef enum {
  ndpi_multimedia_unknown_flow          = 0x00,
  ndpi_multimedia_audio_flow            = 0x01,
  ndpi_multimedia_video_flow            = 0x02,
  ndpi_multimedia_screen_sharing_flow   = 0x04,
} ndpi_multimedia_flow_type;

typedef enum {
  ndpi_l4_proto_unknown = 0,
  ndpi_l4_proto_tcp_only,
  ndpi_l4_proto_udp_only,
  ndpi_l4_proto_tcp_and_udp,
} ndpi_l4_proto_info;

typedef enum {
  ndpi_no_tunnel = 0,
  ndpi_gtp_tunnel,
  ndpi_capwap_tunnel,
  ndpi_tzsp_tunnel,
  ndpi_l2tp_tunnel,
  ndpi_vxlan_tunnel,
  ndpi_gre_tunnel,
} ndpi_packet_tunnel;

/*
  NOTE
  When the typedef below is modified don't forget to update
  - nDPI/wireshark/ndpi.lua
  - ndpi_risk2str, ndpi_risk2code, ndpi_code2risk, ndpi_risk_shortnames (in ndpi_utils.c)
  - doc/flow_risks.rst
  - ndpi_known_risks (ndpi_main.c)

  To make sure the risk is also seen by ntopng:
  1. Add a new flow alert key to the enum FlowAlertTypeEnum in include/ntop_typedefs.h
  2. Add the very same flow alert key to the table flow_alert_keys in scripts/lua/modules/alert_keys/flow_alert_keys.lua
  3. Add the risk to the array risk_enum_to_alert_type in src/FlowRiskAlerts.cpp
  4. Create a new file in scripts/lua/modules/alert_definitions/flow/ with the new alert risk defined
  5. Create a new file in scripts/lua/modules/check_definitions/flow for turning on/off the behavioral check

  Example: https://github.com/ntop/ntopng/commit/aecc1e3e6505a0522439dbb2b295a3703d3d0f9a
 */
typedef enum {
  NDPI_NO_RISK = 0,
  NDPI_URL_POSSIBLE_XSS,
  NDPI_URL_POSSIBLE_SQL_INJECTION,
  NDPI_URL_POSSIBLE_RCE_INJECTION,
  NDPI_BINARY_APPLICATION_TRANSFER,
  NDPI_KNOWN_PROTOCOL_ON_NON_STANDARD_PORT,
  NDPI_TLS_SELFSIGNED_CERTIFICATE,
  NDPI_TLS_OBSOLETE_VERSION,
  NDPI_TLS_WEAK_CIPHER,
  NDPI_TLS_CERTIFICATE_EXPIRED,
  NDPI_TLS_CERTIFICATE_MISMATCH, /* 10 */
  NDPI_HTTP_SUSPICIOUS_USER_AGENT,
  NDPI_NUMERIC_IP_HOST,
  NDPI_HTTP_SUSPICIOUS_URL,
  NDPI_HTTP_SUSPICIOUS_HEADER,
  NDPI_TLS_NOT_CARRYING_HTTPS,
  NDPI_SUSPICIOUS_DGA_DOMAIN,
  NDPI_MALFORMED_PACKET,
  NDPI_SSH_OBSOLETE_CLIENT_VERSION_OR_CIPHER,
  NDPI_SSH_OBSOLETE_SERVER_VERSION_OR_CIPHER,
  NDPI_SMB_INSECURE_VERSION, /* 20 */
  NDPI_MISMATCHING_PROTOCOL_WITH_IP,
  NDPI_UNSAFE_PROTOCOL,
  NDPI_DNS_SUSPICIOUS_TRAFFIC,
  NDPI_TLS_MISSING_SNI,
  NDPI_HTTP_SUSPICIOUS_CONTENT,
  NDPI_RISKY_ASN,
  NDPI_RISKY_DOMAIN,
  NDPI_MALICIOUS_FINGERPRINT,
  NDPI_MALICIOUS_SHA1_CERTIFICATE,
  NDPI_DESKTOP_OR_FILE_SHARING_SESSION, /* 30 */
  NDPI_TLS_UNCOMMON_ALPN,
  NDPI_TLS_CERT_VALIDITY_TOO_LONG,
  NDPI_TLS_SUSPICIOUS_EXTENSION,
  NDPI_TLS_FATAL_ALERT,
  NDPI_SUSPICIOUS_ENTROPY,
  NDPI_CLEAR_TEXT_CREDENTIALS,
  NDPI_DNS_LARGE_PACKET,
  NDPI_DNS_FRAGMENTED,
  NDPI_INVALID_CHARACTERS,
  NDPI_POSSIBLE_EXPLOIT, /* 40 */ /* Log4J, Wordpress and other exploits */
  NDPI_TLS_CERTIFICATE_ABOUT_TO_EXPIRE,
  NDPI_PUNYCODE_IDN, /* https://en.wikipedia.org/wiki/Punycode */
  NDPI_ERROR_CODE_DETECTED,
  NDPI_HTTP_CRAWLER_BOT,
  NDPI_ANONYMOUS_SUBSCRIBER,
  NDPI_UNIDIRECTIONAL_TRAFFIC, /* NOTE: as nDPI can detect a protocol with one packet, make sure
				  your app will clear this risk if future packets (not sent to nDPI)
				  are received in the opposite direction */
  NDPI_HTTP_OBSOLETE_SERVER,
  NDPI_PERIODIC_FLOW,          /* Set in case a flow repeats at a specific pace [used by apps on top of nDPI] */
  NDPI_MINOR_ISSUES,           /* Generic packet issues (e.g. DNS with 0 TTL) */
  NDPI_TCP_ISSUES,    /* 50 */ /* TCP issues such as connection failed or scan */
  NDPI_UNRESOLVED_HOSTNAME,    /* Set in case a client issues a request towards a symbolic hostname not previously resolved */
  NDPI_TLS_ALPN_SNI_MISMATCH,  /* Invalid ALPN/SNI combination */
  NDPI_MALWARE_HOST_CONTACTED, /* Flow client contacted a malware host */
  NDPI_BINARY_DATA_TRANSFER,   /* Attempt to transfer something in binary format */
  NDPI_PROBING_ATTEMPT,        /* Probing attempt (e.g. TCP connection with no data exchanged or unidirection traffic for bidirectional flows such as SSH) */
  NDPI_OBFUSCATED_TRAFFIC,
  NDPI_SLOW_DOS,
  NDPI_NON_PQC,                /* Set in case an encryped traffic stream does not comply with post-quantum encryotion */
  NDPI_AI_INFERENCE_TRAFFIC,
  NDPI_NON_PQC_FLOW,            /* TLS flow negotiated a non-post-quantum key-exchange group */

  /* Before allocating a new risk here, check if there are FREE entries above */

  /* Leave this as last member */
  NDPI_MAX_RISK /* must be <= 63 due to (**) */
} ndpi_risk_enum;

typedef u_int64_t ndpi_risk; /* (**) */

/*Used mainly by configuration */
extern const char *ndpi_risk_shortnames[NDPI_MAX_RISK];

typedef enum {
  NDPI_PARAM_HOSTNAME  /* char* */,
  NDPI_PARAM_ISSUER_DN /* char* */,
  NDPI_PARAM_HOST_IPV4 /* u_int32_t* */, /* Network byte order */

  /*
    IMPORTANT
    please update ndpi_check_flow_risk_exceptions()
    (in ndpi_utils.c) whenever you add a new parameter
  */

  /* Leave this as last member */
  NDPI_MAX_RISK_PARAM_ID
} ndpi_risk_param_id;

typedef struct {
  ndpi_risk_param_id id;
  void *value; /* char* for strings, u_int32_t* for IPv4 addresses */
} ndpi_risk_params;

typedef enum {
  NDPI_RISK_LOW,
  NDPI_RISK_MEDIUM,
  NDPI_RISK_HIGH,
  NDPI_RISK_SEVERE,
  NDPI_RISK_CRITICAL,
  NDPI_RISK_EMERGENCY
} ndpi_risk_severity;

typedef enum {
  NDPI_SCORE_RISK_LOW       =  10,
  NDPI_SCORE_RISK_MEDIUM    =  50,
  NDPI_SCORE_RISK_HIGH      = 100,
  NDPI_SCORE_RISK_SEVERE    = 150,
  NDPI_SCORE_RISK_CRITICAL  = 200,
  NDPI_SCORE_RISK_EMERGENCY = 250,
} ndpi_risk_score;

typedef enum {
  CLIENT_NO_RISK_PERCENTAGE   =   0, /* 100% server risk */
  CLIENT_LOW_RISK_PERCENTAGE  =  10, /* 90%  server risk */
  CLIENT_FAIR_RISK_PERCENTAGE =  50, /* 50%  server risk */
  CLIENT_HIGH_RISK_PERCENTAGE =  90, /* 10%  server risk */
  CLIENT_FULL_RISK_PERCENTAGE = 100  /* 0%   server risk */
} risk_percentage;

typedef enum {
  NDPI_NO_ACCOUNTABILITY = 0,
  NDPI_CLIENT_ACCOUNTABLE, /* flow client triggered the risk */
  NDPI_SERVER_ACCOUNTABLE, /* flow server triggered the risk */
  NDPI_BOTH_ACCOUNTABLE    /* Both actors are responsible */
} ndpi_risk_accountability;

typedef struct {
  ndpi_risk_enum risk;
  ndpi_risk_severity severity;
  risk_percentage default_client_risk_pctg; /* 0-100 */
  ndpi_risk_accountability accountability;
} ndpi_risk_info;

/* NDPI_VISIT */
typedef enum {
   ndpi_preorder,
   ndpi_postorder,
   ndpi_endorder,
   ndpi_leaf
} ndpi_VISIT;

typedef enum {
  NDPI_CFG_INVALID_CONTEXT = -1,
  NDPI_CFG_NOT_FOUND = -2,
  NDPI_CFG_INVALID_PARAM = -3,
  NDPI_CFG_CONTEXT_ALREADY_INITIALIZED = -4,
  NDPI_CFG_CALLBACK_ERROR = -5,

  NDPI_CFG_OK = 0,
} ndpi_cfg_error;

/* NDPI_MASK_SIZE */
typedef u_int32_t ndpi_ndpi_mask;

#define MAX_NUM_RISK_INFOS    8

struct ndpi_bitmask {
  u_int16_t max_bits;
  u_int16_t num_fds;
  ndpi_ndpi_mask *fds;
};

#define NDPI_MAX_NUM_DISSECTORS                 288      /* Multiple of 32 */
#ifndef NDPI_CFFI_PREPROCESSING
#define NDPI_NUM_FDS_DISSECTORS                 howmanybits(NDPI_MAX_NUM_DISSECTORS, 32)
#else
#define NDPI_NUM_FDS_DISSECTORS    9
#endif

/* Similar to `struct ndpi_bitmask` but with pre-allocated memory, i.e. fixed size.
   Used only internally in `ndpi_flow_struct`
 */
struct ndpi_dissector_bitmask {
  ndpi_ndpi_mask fds[NDPI_NUM_FDS_DISSECTORS];
};

struct ndpi_detection_module_struct;

/* NDPI_DEBUG_FUNCTION_PTR (cast) */
typedef void (*ndpi_debug_function_ptr) (u_int16_t protocol, struct ndpi_detection_module_struct *module_struct,
					 ndpi_log_level_t log_level, const char *file,
					 const char *func, unsigned line,
					 const char *format, ...);

#ifndef NDPI_CFFI_PREPROCESSING_EXCLUDE_PACKED
/* ************************************************************ */
/* ******************* NDPI NETWORKS HEADERS ****************** */
/* ************************************************************ */

/* ++++++++++++++++++++++++ Cisco headers +++++++++++++++++++++ */

/* Cisco HDLC */
#ifdef _MSC_VER
/* Windows */
#define PACK_ON   __pragma(pack(push, 1))
#define PACK_OFF  __pragma(pack(pop))
#elif defined(__GNUC__)
/* GNU C */
#define PACK_ON
#define PACK_OFF  __attribute__((packed))
#endif

/* PLEASE DO NOT REMOVE OR CHANGE THE ORDER OF WHAT IS DELIMITED BY CFFI.NDPI_PACKED_STRUCTURES FLAG AS IT IS USED FOR
   PYTHON BINDINGS AUTO GENERATION */
#ifdef NDPI_CFFI_PREPROCESSING
#undef PACK_ON
#undef PACK_OFF
#define PACK_ON
#define PACK_OFF
#endif
//CFFI.NDPI_PACKED_STRUCTURES
PACK_ON
struct ndpi_chdlc
{
  u_int8_t addr;          /* 0x0F (Unicast) - 0x8F (Broadcast) */
  u_int8_t ctrl;          /* always 0x00                       */
  u_int16_t proto_code;   /* protocol type (e.g. 0x0800 IP)    */
} PACK_OFF;

/* SLARP - Serial Line ARP http://tinyurl.com/qa54e95 */
PACK_ON
struct ndpi_slarp
{
  /* address requests (0x00)
     address replies  (0x01)
     keep-alive       (0x02)
  */
  u_int32_t slarp_type;
  u_int32_t addr_1;
  u_int32_t addr_2;
} PACK_OFF;

/* Cisco Discovery Protocol http://tinyurl.com/qa6yw9l */
PACK_ON
struct ndpi_cdp
{
  u_int8_t version;
  u_int8_t ttl;
  u_int16_t checksum;
  u_int16_t type;
  u_int16_t length;
} PACK_OFF;

/* +++++++++++++++ Ethernet header (IEEE 802.3) +++++++++++++++ */

PACK_ON
struct ndpi_ethhdr
{
  u_char h_dest[6];       /* destination eth addr */
  u_char h_source[6];     /* source ether addr    */
  u_int16_t h_proto;      /* data length (<= 1500) or type ID proto (>=1536) */
} PACK_OFF;

/* +++++++++++++++ ARP header +++++++++++++++ */
PACK_ON
struct ndpi_arphdr {
  u_int16_t ar_hrd;/* Format of hardware address.  */
  u_int16_t ar_pro;/* Format of protocol address.  */
  u_int8_t  ar_hln;/* Length of hardware address.  */
  u_int8_t  ar_pln;/* Length of protocol address.  */
  u_int16_t ar_op;/* ARP opcode (command).  */
  u_char arp_sha[6];/* sender hardware address */
  u_int32_t arp_spa;/* sender protocol address */
  u_char arp_tha[6];/* target hardware address */
  u_int32_t arp_tpa;/* target protocol address */
} PACK_OFF;

/* +++++++++++++++ DHCP header +++++++++++++++ */
PACK_ON
struct ndpi_dhcphdr {
  u_int8_t      msgType;
  u_int8_t      htype;
  u_int8_t      hlen;
  u_int8_t      hops;
  u_int32_t     xid;/* 4 */
  u_int16_t     secs;/* 8 */
  u_int16_t     flags;
  u_int32_t     ciaddr;/* 12 */
  u_int32_t     yiaddr;/* 16 */
  u_int32_t     siaddr;/* 20 */
  u_int32_t     giaddr;/* 24 */
  u_int8_t      chaddr[16]; /* 28 */
  u_int8_t      sname[64]; /* 44 */
  u_int8_t      file[128]; /* 108 */
  u_int32_t     magic; /* 236 */
  u_int8_t      options[308];
} PACK_OFF;

/* +++++++++++++++ MDNS rsp header +++++++++++++++ */
PACK_ON
struct ndpi_mdns_rsp_entry {
  u_int16_t rsp_type, rsp_class;
  u_int32_t ttl;
  u_int16_t data_len;
} PACK_OFF;

/* +++++++++++++++++++ LLC header (IEEE 802.2) ++++++++++++++++ */

PACK_ON
struct ndpi_snap_extension
{
  u_int16_t   oui;
  u_int8_t    oui2;
  u_int16_t   proto_ID;
} PACK_OFF;

PACK_ON
struct ndpi_llc_header_snap
{
  u_int8_t    dsap;
  u_int8_t    ssap;
  u_int8_t    ctrl;
  struct ndpi_snap_extension snap;
} PACK_OFF;

/* ++++++++++ RADIO TAP header (for IEEE 802.11) +++++++++++++ */
PACK_ON
struct ndpi_radiotap_header
{
  u_int8_t  version;         /* set to 0 */
  u_int8_t  pad;
  u_int16_t len;
  u_int32_t present;
  u_int64_t MAC_timestamp;
  u_int8_t flags;
} PACK_OFF;

/* ++++++++++++ Wireless header (IEEE 802.11) ++++++++++++++++ */
PACK_ON
struct ndpi_wifi_header
{
  u_int16_t fc;
  u_int16_t duration;
  u_char rcvr[6];
  u_char trsm[6];
  u_char dest[6];
  u_int16_t seq_ctrl;
  /* u_int64_t ccmp - for data encryption only - check fc.flag */
} PACK_OFF;

/* +++++++++++++++++++++++ MPLS header +++++++++++++++++++++++ */

PACK_ON
struct ndpi_mpls_header
{
  /* Before using this strcut to parse an MPLS header, you will need to convert
   * the 4-byte data to the correct endianness with ntohl(). */
#if defined(__LITTLE_ENDIAN__)
  u_int32_t ttl:8, s:1, exp:3, label:20;
#elif defined(__BIG_ENDIAN__)
  u_int32_t label:20, exp:3, s:1, ttl:8;
#else
# error "Byte order must be defined"
#endif
} PACK_OFF;

/* ++++++++++++++++++++++++ IP header ++++++++++++++++++++++++ */

PACK_ON
struct ndpi_iphdr {
#if defined(__LITTLE_ENDIAN__)
  u_int8_t ihl:4, version:4;
#elif defined(__BIG_ENDIAN__)
  u_int8_t version:4, ihl:4;
#else
# error "Byte order must be defined"
#endif
  u_int8_t tos;
  u_int16_t tot_len;
  u_int16_t id;
  u_int16_t frag_off;
  u_int8_t ttl;
  u_int8_t protocol;
  u_int16_t check;
  u_int32_t saddr;
  u_int32_t daddr;
} PACK_OFF;

/* +++++++++++++++++++++++ IPv6 header +++++++++++++++++++++++ */
/* rfc3542 */

PACK_ON
struct ndpi_in6_addr {
  union {
    u_int8_t   u6_addr8[16];
    u_int16_t  u6_addr16[8];
    u_int32_t  u6_addr32[4];
    u_int64_t  u6_addr64[2];
  } u6_addr;  /* 128-bit IP6 address */
} PACK_OFF;

PACK_ON
struct ndpi_ip6_hdrctl {
  u_int32_t ip6_un1_flow;
  u_int16_t ip6_un1_plen;
  u_int8_t ip6_un1_nxt;
  u_int8_t ip6_un1_hlim;
} PACK_OFF;

PACK_ON
struct ndpi_ipv6hdr {
  struct ndpi_ip6_hdrctl ip6_hdr;
  struct ndpi_in6_addr ip6_src;
  struct ndpi_in6_addr ip6_dst;
} PACK_OFF;

/* +++++++++++++++++++++++ TCP header +++++++++++++++++++++++ */

PACK_ON
struct ndpi_tcphdr
{
  u_int16_t source;
  u_int16_t dest;
  u_int32_t seq;
  u_int32_t ack_seq;
#if defined(__LITTLE_ENDIAN__)
  u_int16_t res1:4, doff:4, fin:1, syn:1, rst:1, psh:1, ack:1, urg:1, ece:1, cwr:1;
#elif defined(__BIG_ENDIAN__)
  u_int16_t doff:4, res1:4, cwr:1, ece:1, urg:1, ack:1, psh:1, rst:1, syn:1, fin:1;
#else
# error "Byte order must be defined"
#endif
  u_int16_t window;
  u_int16_t check;
  u_int16_t urg_ptr;
} PACK_OFF;

/* +++++++++++++++++++++++ UDP header +++++++++++++++++++++++ */

PACK_ON
struct ndpi_udphdr
{
  u_int16_t source;
  u_int16_t dest;
  u_int16_t len;
  u_int16_t check;
} PACK_OFF;

PACK_ON
struct ndpi_dns_packet_header {
  u_int16_t tr_id;
  u_int16_t flags;
  u_int16_t num_queries;
  u_int16_t num_answers;
  u_int16_t authority_rrs;
  u_int16_t additional_rrs;
} PACK_OFF;


/* +++++++++++++++++++++++ ICMP header +++++++++++++++++++++++ */

PACK_ON
struct ndpi_icmphdr {
  u_int8_t type;/* message type */
  u_int8_t code;/* type sub-code */
  u_int16_t checksum;
  union {
    struct {
      u_int16_t id;
      u_int16_t sequence;
    } echo; /* echo datagram */

    u_int32_t gateway; /* gateway address */
    struct {
      u_int16_t _unused;
      u_int16_t mtu;
    } frag;/* path mtu discovery */
  } un;
} PACK_OFF;

/* +++++++++++++++++++++++ ICMP6 header +++++++++++++++++++++++ */

PACK_ON
struct ndpi_icmp6hdr {
  u_int8_t     icmp6_type;   /* type field */
  u_int8_t     icmp6_code;   /* code field */
  u_int16_t    icmp6_cksum;  /* checksum field */
  union {
    u_int32_t  icmp6_un_data32[1]; /* type-specific field */
    u_int16_t  icmp6_un_data16[2]; /* type-specific field */
    u_int8_t   icmp6_un_data8[4];  /* type-specific field */
  } icmp6_dataun;
} PACK_OFF;

/* +++++++++++++++++++++++ VXLAN header +++++++++++++++++++++++ */

PACK_ON
struct ndpi_vxlanhdr {
  u_int16_t flags;
  u_int16_t groupPolicy;
  u_int8_t vni[3];
  u_int8_t reserved;
} PACK_OFF;

#ifndef IPPROTO_GRE
#define IPPROTO_GRE 47
#endif

#define NDPI_GRE_CSUM        ntohs(0x8000)
#define NDPI_GRE_ROUTING     ntohs(0x4000)
#define NDPI_GRE_KEY         ntohs(0x2000)
#define NDPI_GRE_SEQ         ntohs(0x1000)
#define NDPI_GRE_STRICT      ntohs(0x0800)
#define NDPI_GRE_REC         ntohs(0x0700)
#define NDPI_GRE_ACK         ntohs(0x0080)
#define NDPI_GRE_FLAGS       ntohs(0x0078)
#define NDPI_GRE_VERSION     ntohs(0x0007)

#define NDPI_GRE_IS_CSUM(f)		((f) & NDPI_GRE_CSUM)
#define NDPI_GRE_IS_ROUTING(f)	((f) & NDPI_GRE_ROUTING)
#define NDPI_GRE_IS_KEY(f)		((f) & NDPI_GRE_KEY)
#define NDPI_GRE_IS_SEQ(f)		((f) & NDPI_GRE_SEQ)
#define NDPI_GRE_IS_STRICT(f)	((f) & NDPI_GRE_STRICT)
#define NDPI_GRE_IS_REC(f)		((f) & NDPI_GRE_REC)
#define NDPI_GRE_IS_FLAGS(f)		((f) & NDPI_GRE_FLAGS)
#define NDPI_GRE_IS_ACK(f)		((f) & NDPI_GRE_ACK)
#define NDPI_GRE_IS_VERSION_0(f) (((f) & NDPI_GRE_VERSION) == ntohs(0x0000))
#define NDPI_GRE_IS_VERSION_1(f) (((f) & NDPI_GRE_VERSION) == ntohs(0x0001))

#define NDPI_GRE_PROTO_PPP ntohs(0x880b)
#define NDPI_PPP_HDRLEN	4	/* octets for standard ppp header */

/* +++++++++++++++++++++++ GRE basic header +++++++++++++++++++++++ */
PACK_ON
struct ndpi_gre_basehdr {
	uint16_t flags;
	uint16_t protocol;
} PACK_OFF;

/* ************************************************************ */

/**
 * The application might inform the library about client/server direction
 */
#define NDPI_IN_PKT_DIR_UNKNOWN		0	/**< The application doesn't provide this kind of information */
#define NDPI_IN_PKT_DIR_C_TO_S		1	/**< Current packet is from client to server */
#define NDPI_IN_PKT_DIR_S_TO_C		2	/**< Current packet is from server to client */

/**
 * The application might choose to not pass TCP handshake packets to the library
 * (for performance reasons), but it might want to inform the library itlsef that these
 * packets have been captured/seen anyway (to avoid losing classifiation capabilities).
 */
#define NDPI_FLOW_BEGINNING_UNKNOWN	0	/**< The application doesn't provide this kind of information */
#define NDPI_FLOW_BEGINNING_SEEN	1	/**< The application informs the library that the TCP handshake has been seen (even if its packets might not have been passed to the library) */
#define NDPI_FLOW_BEGINNING_NOT_SEEN	2	/**< The application informs the library that the TCP handshake has not been seen */

/**
 * Optional information about flow management (per packet)
 */
struct ndpi_flow_input_info {
  unsigned char in_pkt_dir; /* If unknown, the library might *returns* to the application the direction calculated internally */
  unsigned char seen_flow_beginning;
};

PACK_ON
struct ndpi_binary_bitmap_entry {
#ifdef SAVE_BINARY_BITMAP_MEMORY
  u_int64_t value:56, category:8;
#else
  u_int64_t value;
  u_int8_t category;
#endif
} PACK_OFF;

/* ******************* ********************* ****************** */
/* ************************************************************ */

//CFFI.NDPI_PACKED_STRUCTURES
#endif // NDPI_CFFI_PREPROCESSING_EXCLUDE_PACKED


typedef union
{
  u_int32_t ipv4;
  struct ndpi_in6_addr ipv6;
} ndpi_ip_addr_t;


typedef struct message {
  u_int8_t *buffer;
  u_int buffer_len, buffer_used;
  u_int32_t next_seq;
} message_t;

/* NDPI_PROTOCOL_TINC */
#define TINC_CACHE_MAX_SIZE 10

/*
   In case the typedef below is modified, please update
   ndpi_http_method2str (ndpi_utils.c)
*/
typedef enum {
	      NDPI_HTTP_METHOD_UNKNOWN = 0,
	      NDPI_HTTP_METHOD_OPTIONS,
	      NDPI_HTTP_METHOD_GET,
	      NDPI_HTTP_METHOD_HEAD,
	      NDPI_HTTP_METHOD_PATCH,
	      NDPI_HTTP_METHOD_POST,
	      NDPI_HTTP_METHOD_PUT,
	      NDPI_HTTP_METHOD_DELETE,
	      NDPI_HTTP_METHOD_TRACE,
	      NDPI_HTTP_METHOD_CONNECT,
	      NDPI_HTTP_METHOD_RPC_CONNECT,
	      NDPI_HTTP_METHOD_RPC_IN_DATA,
	      NDPI_HTTP_METHOD_RPC_OUT_DATA,
	      NDPI_HTTP_METHOD_MKCOL,
	      NDPI_HTTP_METHOD_MOVE,
	      NDPI_HTTP_METHOD_COPY,
	      NDPI_HTTP_METHOD_LOCK,
	      NDPI_HTTP_METHOD_UNLOCK,
	      NDPI_HTTP_METHOD_PROPFIND,
	      NDPI_HTTP_METHOD_PROPPATCH,
} ndpi_http_method;

/*
  Kerberos S4U (MS-SFU): a service requests a ticket on behalf of a user. The
  client name of the reply is the user, but the client of the flow is the
  service
*/
typedef enum {
  NDPI_KERBEROS_S4U_NONE = 0,
  NDPI_KERBEROS_S4U2SELF,  /* TGS-REQ with PA-FOR-USER or PA-S4U-X509-USER */
  NDPI_KERBEROS_S4U2PROXY, /* TGS-REQ with the cname-in-addl-tkt option (constrained delegation) */
} ndpi_kerberos_s4u;

typedef enum {
  NDPI_PTREE_RISK_MASK = 0,
  NDPI_PTREE_RISK_MASK6,
  NDPI_PTREE_RISK,
  NDPI_PTREE_RISK6,
  NDPI_PTREE_PROTOCOLS,
  NDPI_PTREE_PROTOCOLS6,

  NDPI_PTREE_MAX	/* Last one! */
} ptree_type;

enum {
  NO_RTP_RTCP = 0,
  IS_RTP = 1,
  IS_RTCP = 2,
};

typedef enum {
  NDPI_AUTOMA_HOST = 0,
  NDPI_AUTOMA_DOMAIN,
  NDPI_AUTOMA_TLS_CERT,
  NDPI_AUTOMA_RISK_MASK,
  NDPI_AUTOMA_COMMON_ALPNS,

  NDPI_AUTOMA_MAX	/* Last one! */
} automa_type;

struct ndpi_automa_stats {
  u_int64_t n_search;
  u_int64_t n_found;
};

typedef enum {
  NDPI_STR_HASH_MALICIOUS_JA4 = 0,
  NDPI_STR_HASH_MALICIOUS_SHA1,
  NDPI_STR_HASH_TCP_FINGERPRINTS,
  NDPI_STR_HASH_PUBLIC_DOMAIN_SUFFIX,
  NDPI_STR_HASH_JA4_CUSTOM_PROTOS,
  NDPI_STR_HASH_FP_CUSTOM_PROTOS,
  NDPI_STR_HASH_HTTP_URL,

  NDPI_STR_HASH_MAX       /* Last one! */
} str_hash_type;

struct ndpi_str_hash_stats {
  u_int64_t n_search;
  u_int64_t n_found;
};

/*
  To add a new LRU cache:
   * add a new entry here (append only: values are part of the API)
   * add its name in ndpi_lru_cache_idx_to_name()
   * add its "lru.<name>.{size,ttl,scope}" options in ndpi_config.c
*/
typedef enum {
  NDPI_LRUCACHE_OOKLA = 0,	/* NDPI_PROTOCOL_OOKLA */
  NDPI_LRUCACHE_BITTORRENT,	/* NDPI_PROTOCOL_BITTORRENT */
  NDPI_LRUCACHE_STUN,		/* NDPI_PROTOCOL_STUN and subprotocols */
  NDPI_LRUCACHE_TLS_CERT,	/* NDPI_PROTOCOL_TLS and subprotocols */
  NDPI_LRUCACHE_MINING,		/* NDPI_PROTOCOL_MINING and subprotocols */
  NDPI_LRUCACHE_MSTEAMS,	/* NDPI_PROTOCOL_MSTEAMS */
  NDPI_LRUCACHE_FPC_DNS,	/* FPC DNS cache */
  NDPI_LRUCACHE_SIGNAL,		/* NDPI_PROTOCOL_SIGNAL (on top of STUN) */
  NDPI_LRUCACHE_FTP,		/* FTP_DATA */
  NDPI_LRUCACHE_MAX		/* Last one! */
} lru_cache_type;

typedef enum {
  NDPI_LRUCACHE_SCOPE_LOCAL = 0,
  NDPI_LRUCACHE_SCOPE_GLOBAL,
} lru_cache_scope;

struct ndpi_lru_cache_entry {
  u_int64_t key; /* Store the whole key to avoid ambiguities */
  u_int32_t is_full:1, value:16, pad:15;
  u_int32_t timestamp; /* sec */
};

struct ndpi_lru_cache_stats {
  u_int64_t n_insert;
  u_int64_t n_search;
  u_int64_t n_found;
};

struct ndpi_lru_cache {
  u_int32_t num_entries;
  u_int32_t ttl : 31, shared : 1;
#ifndef NDPI_CFFI_PREPROCESSING
#ifdef USE_GLOBAL_CONTEXT
  pthread_mutex_t mutex;
#endif
#endif
  struct ndpi_lru_cache_stats stats;
  struct ndpi_lru_cache_entry *entries;
};

#define NDPI_GIVEUP_GUESS_BY_PORT	0x01
#define NDPI_GIVEUP_GUESS_BY_IP		0x02

/* Aggressiveness values */

#define NDPI_AGGRESSIVENESS_DISABLED			0x00 /* For all protocols */

/* Ookla */
#define NDPI_AGGRESSIVENESS_OOKLA_TLS			0x01 /* Enable detection over TLS (using ookla cache) */

/* FTP */
#define NDPI_AGGRESSIVENESS_FTP_DATA_CONTENT		0x01 /* Enable FTP_DATA detection via payload patterns (file magic, directory listings) */

/* OpenVPN */
#define NDPI_HEURISTICS_OPENVPN_OPCODE			0x01 /* Enable heuristic based on opcode frequency */

/* TLS */
#define NDPI_HEURISTICS_TLS_OBFUSCATED_PLAIN		0x01 /* Enable heuristic to detect proxied/obfuscated TLS flows over generic/unknown flows */
#define NDPI_HEURISTICS_TLS_OBFUSCATED_TLS		0x02 /* Enable heuristic to detect proxied/obfuscated TLS flows over TLS tunnels, i.e. TLS over TLS */
#define NDPI_HEURISTICS_TLS_OBFUSCATED_HTTP		0x04 /* Enable heuristic to detect proxied/obfuscated TLS flows over HTTP/WebSocket */

/* ************************************************** */

typedef enum {
  tls_unknown = 0,
  tls_change_cipher,
  tls_alert,
  tls_handshake_encrypted_message,
  tls_handshake_client_hello,
  tls_handshake_server_hello,
  tls_handshake_new_session_ticket,
  tls_handshake_encrypted_extn,
  tls_handshake_certificate,
  tls_handshake_server_key_exchange,
  tls_handshake_certificate_request,
  tls_handshake_server_hello_done,
  tls_handshake_certificate_verify,
  tls_handshake_client_key_exchange,
  tls_handshake_finished,
  tls_application_data,
  tls_heartbeat,
} ndpi_tls_block_type;

struct ndpi_tls_block_core {
  u_int8_t block_type /* ndpi_tls_block_type */;
  int16_t len; /* + = src->dst, - = dst->src */
};

struct ndpi_tls_block {
  struct ndpi_tls_block_core core;
  /* Optional, leave it at the end */
  u_int8_t same_pkt:1, _unused:7;
  u_int16_t msec_delta; /* Used to store protocol_id in ja4 hash */
};

typedef enum {
  ndpi_os_unknown     = 0,
  ndpi_os_windows     = 1,
  ndpi_os_apple       = 2, /* macOS / iPadOS / iOS */
  ndpi_os_android     = 3,
  ndpi_os_linux       = 4,
  ndpi_os_freebsd     = 5,
  ndpi_os_MAX_OS      = 6 /* Keep it as last */
} ndpi_os;

struct ndpi_flow_tcp_struct {
  struct {
    u_int64_t syn_time, syn_ack_time, ack_time;
  } three_way_handshake;

  /* TCP sequence number */
  u_int32_t next_tcp_seq_nr[2];
  u_int16_t last_tcp_pkt_payload_len;

  /* Part of the TCP header */
  u_int8_t cli2srv_tcp_flags, srv2cli_tcp_flags;

  /* **** Protocols **** */

  /* NDPI_PROTOCOL_MAIL_SMTP */
  /* NDPI_PROTOCOL_MAIL_POP */
  /* NDPI_PROTOCOL_MAIL_IMAP */
  /* NDPI_PROTOCOL_FTP_CONTROL */
  /* TODO: something clever to save memory */
  struct {
    u_int8_t auth_found:1, auth_failed:1, auth_tls:1, auth_done:1, _pad:4;
    char username[32], password[16];
  } ftp_imap_pop_smtp;

  struct {
    /* NDPI_PROTOCOL_TLS */
    u_int8_t app_data_seen[2];
    u_int8_t num_tls_blocks /* used internally for dissection */;
    u_int64_t last_tls_block_time_ms;
    struct ndpi_tls_block *tls_blocks; /* ndpi_struct->cfg.tls_num_blocks_analyzed */
  } tls;

  /* NDPI_PROTOCOL_MAIL_SMTP */
  u_int16_t smtp_command_bitmask;

  /* NDPI_PROTOCOL_MAIL_POP */
  u_int16_t pop_command_bitmask;

  /* NDPI_PROTOCOL_RTMP */
  u_int16_t rtmp_client_buffer_len;

  /* NDPI_PROTOCOL_HCL_NOTES */
  u_int8_t hcl_notes_packet_id;

  /* NDPI_PROTOCOL_WHATSAPP */
  u_int8_t wa_matched_so_far;

  /* NDPI_PROTOCOL_NEST_LOG_SINK */
  u_int8_t nest_log_sink_matches;

  /* NDPI_PROTOCOL_MEMCACHED */
  u_int8_t memcached_matches;

  /* Part of the TCP header */
  u_int8_t seen_syn:1, seen_syn_ack:1, seen_ack:1;

  /* NDPI_PROTOCOL_IRC */
  u_int8_t irc_stage:2;

  /* NDPI_PROTOCOL_USENET */
  u_int8_t usenet_stage:2;

  /* NDPI_PROTOCOL_HTTP */
  u_int8_t http_stage:3, http_asymmetric_stage:2;

  /* NDPI_PROTOCOL_GNUTELLA */
  u_int8_t gnutella_stage:2;

  /* NDPI_PROTOCOL_SSH */
  u_int8_t ssh_stage:3;

  /* NDPI_PROTOCOL_VNC */
  u_int8_t vnc_stage:2;

  /* NDPI_PROTOCOL_RADMIN */
  u_int8_t radmin_stage:1;

  /* NDPI_PROTOCOL_FTP_CONTROL */
  u_int8_t ftp_control_stage:2;

  /* NDPI_PROTOCOL_SOAP */
  u_int8_t soap_stage:1;

  /* NDPI_PROTOCOL_SOCKS */
  u_int8_t socks5_stage:2, socks4_stage:2;

  /* NDPI_PROTOCOL_Z3950 */
  u_int8_t z3950_stage:2;

  /* NDPI_PROTOCOL_RTMP */
  u_int8_t rtmp_stage:2;

  /* NDPI_PROTOCOL_POSTGRES */
  u_int8_t postgres_stage:3;

  /* NDPI_PROTOCOL_MAIL_POP */
  u_int8_t mail_pop_stage:2;

  /* NDPI_PROTOCOL_MAIL_IMAP */
  u_int8_t mail_imap_stage:3, mail_imap_starttls:1;

  /* NDPI_PROTOCOL_RDP */
  u_int8_t rdp_protocol_detected:1;

  /* NDPI_PROTOCOL_MQTT */
  u_int8_t mqtt_weak_match:1;

  /* Reserved for future use */
  u_int64_t reserved:21;

  char *fingerprint, *fingerprint_raw;
  ndpi_os os_hint;
  u_int16_t mss;     /* MSS of the fingerprinted SYN (0 = no MSS option) */
  u_int8_t fastopen; /* TCP Fast Open: 0 = none, 1 = cookie request, 2 = cookie */
};

/* ************************************************** */

struct ndpi_quic_flow_state;

struct ndpi_flow_udp_struct {
  /* NDPI_PROTOCOL_TFTP */
  u_int16_t tftp_stage:2,

  /* NDPI_PROTOCOL_XBOX */
    xbox_stage:1,

  /* NDPI_PROTOCOL_QUIC */
    quic_server_cid_stage:2,
    quic_0rtt_found:1,
    quic_vn_pair:1,

  /* NDPI_PROTOCOL_LOLWILDRIFT */
    lolwildrift_stage:1,

  /* NDPI_PROTOCOL_ZOOM */
   zoom_p2p:1,

  /* NDPI_PROTOCOL_RAKNET */
    raknet_custom:1,

  /* NDPI_PROTOCOL_MUMBLE */
   mumble_stage:1,

  /* NDPI_PROTOCOL_HAMACHI */
   hamachi_stage:2,

  /* NDPI_PROTOCOL_NETMOTION */
   netmotion_stage:2,

  /* NDPI_PROTOCOL_EPICGAMES */
   epicgames_stage:1;
  u_int32_t epicgames_word;

  /* NDPI_PROTOCOL_RX */
  u_int32_t rx_conn_epoch;
  u_int32_t rx_conn_id;

  /* NDPI_PROTOCOL_WIREGUARD */
  u_int32_t wireguard_peer_index[2];
  u_int8_t wireguard_stage;

  /* NDPI_PROTOCOL_MEMCACHED */
  u_int8_t memcached_matches;

  /* NDPI_PROTOCOL_EAQ */
  u_int8_t eaq_pkt_id;
  u_int32_t eaq_sequence;

  /* NDPI_PROTOCOL_MUMBLE */
  u_int64_t mumble_ident;

  /* NDPI_PROTOCOL_HAMACHI */
  u_int32_t hamachi_long[2];
  u_int16_t hamachi_short[2];

  /* NDPI_PROTOCOL_NETMOTION */
  u_int32_t netmotion_token[2];
  u_int16_t netmotion_cid[2];

  /* NDPI_PROTOCOL_QUIC */
  struct ndpi_quic_flow_state *quic_state; /* Opaque, private to the QUIC dissector */
#define QUIC_SERVER_CID_HEURISTIC_LENGTH	8
  u_int8_t quic_server_cid[QUIC_SERVER_CID_HEURISTIC_LENGTH];
  u_int8_t quic_client_last_byte;
  /* DCID of the first Initial sent by the client */
  u_int8_t quic_orig_dest_conn_id[20]; /* Max length is 20 on all QUIC versions */
  u_int8_t quic_orig_dest_conn_id_len;

  /* NDPI_PROTOCOL_RDP */
  u_int8_t rdp_to_srv[3], rdp_from_srv[3], rdp_to_srv_pkts, rdp_from_srv_pkts;

  /* NDPI_PROTOCOL_IMO */
  u_int8_t imo_last_one_byte_pkt, imo_last_byte;

  /* NDPI_PROTOCOL_LINE_CALL */
  u_int8_t line_pkts[2];
  u_int8_t line_base_cnt[2];

  /* NDPI_PROTOCOL_TFTP */
  u_int16_t tftp_data_num;
  u_int16_t tftp_ack_num;

  /* NDPI_PROTOCOL_NTP*/
  u_int8_t ntp_stage;

  /* Reserved for the state of the dissectors available only in the enterprise version.
     Always present, to have the same flow layout in every build.
     No pointers here: they would never be freed */
  union {
    u_int8_t data[16];
    u_int64_t align; /* Force alignment */
  } enterprise;
};

/* ************************************************** */


struct ndpi_global_context;
struct ndpi_detection_module_struct;
struct ndpi_flow_struct;

typedef struct {
  u_int16_t port_low, port_high;
  u_int8_t is_custom;            /* Is this range created by a custom rules? */
} ndpi_port_range;

typedef enum {
  NDPI_CONFIDENCE_UNKNOWN           = 0,    /* Unknown classification */
  NDPI_CONFIDENCE_MATCH_BY_PORT,            /* Classification obtained looking only at the L4 ports */
  NDPI_CONFIDENCE_NBPF,                     /* PF_RING nBPF (custom protocol) */
  NDPI_CONFIDENCE_DPI_PARTIAL,              /* Classification results based on partial/incomplete DPI information */
  NDPI_CONFIDENCE_DPI_PARTIAL_CACHE,        /* Classification results based on some LRU cache with partial/incomplete DPI information */
  NDPI_CONFIDENCE_DPI_CACHE,                /* Classification results based on some LRU cache (i.e. correlation among sessions) */
  NDPI_CONFIDENCE_DPI,                      /* Deep packet inspection */
  NDPI_CONFIDENCE_MATCH_BY_IP,              /* Classification obtained looking only at the IP addresses */
  NDPI_CONFIDENCE_DPI_AGGRESSIVE,           /* Aggressive DPI: it might be a false positive */
  NDPI_CONFIDENCE_CUSTOM_RULE,              /* Matching a custom rules */

  /*
    IMPORTANT

    Please keep in sync with
    ndpi_confidence_get_name()
    in ndpi_main.c
  */

  /* Last one */
  NDPI_CONFIDENCE_MAX,
} ndpi_confidence_t;

typedef enum {
  NDPI_FPC_CONFIDENCE_UNKNOWN           = 0,    /* Unknown First Packet Classification */
  NDPI_FPC_CONFIDENCE_IP,                       /* FPC based on IP address */
  NDPI_FPC_CONFIDENCE_DNS,                      /* FPC based on DNS information */
  NDPI_FPC_CONFIDENCE_DPI,                      /* FPC based on DPI information (i.e. flow classified via DPI with only one packet)*/
  NDPI_FPC_CONFIDENCE_CUSTOM_RULE,              /* FPC based on custom rule matching (i.e. flow classified via custom rule with only one packet) */

  /*
    IMPORTANT

    Please keep in sync with
    ndpi_fpc_confidence_get_name()
    in ndpi_main.c
  */

  /* Last one */
  NDPI_FPC_CONFIDENCE_MAX,
} ndpi_fpc_confidence_t;

typedef enum {
  NDPI_PROTOCOL_UNRATED = 0,           /* No idea, not implemented or impossible to classify */
  NDPI_PROTOCOL_SAFE,                  /* Surely doesn't provide risks for the network. (e.g., a news site) */
  NDPI_PROTOCOL_ACCEPTABLE,            /* Probably doesn't provide risks, but could be malicious (e.g., Dropbox) */
  NDPI_PROTOCOL_FUN,                   /* Pure fun protocol, which may be prohibited by the user policy (e.g., Netflix) */
  NDPI_PROTOCOL_UNSAFE,                /* Probably provides risks, but could be a normal traffic. Unencrypted protocols with clear pass should be here (e.g., telnet) */
  NDPI_PROTOCOL_POTENTIALLY_DANGEROUS, /* Possibly dangerous (ex. Tor). */
  NDPI_PROTOCOL_DANGEROUS,             /* Surely is dangerous (ex. smbv1). Be prepared to troubles */
  NDPI_PROTOCOL_TRACKER_ADS,           /* Trackers, Advertisements... */
} ndpi_protocol_breed_t;

#define NDPI_NUM_BREEDS (NDPI_PROTOCOL_TRACKER_ADS+1)

/*
  Abstract categories to group the protocols.

  IMPORTANT
  Keep in sync with categories[] on ndpi_main.c
*/
typedef enum {
  NDPI_PROTOCOL_CATEGORY_UNSPECIFIED = 0,   /* For general services and unknown protocols */
  NDPI_PROTOCOL_CATEGORY_MEDIA,             /* Multimedia and streaming */
  NDPI_PROTOCOL_CATEGORY_VPN,               /* Virtual Private Networks */
  NDPI_PROTOCOL_CATEGORY_MAIL,              /* Protocols to send/receive/sync emails */
  NDPI_PROTOCOL_CATEGORY_DATA_TRANSFER,     /* AFS/NFS and similar protocols */
  NDPI_PROTOCOL_CATEGORY_WEB,               /* Web/mobile protocols and services */
  NDPI_PROTOCOL_CATEGORY_SOCIAL_NETWORK,    /* Social networks */
  NDPI_PROTOCOL_CATEGORY_DOWNLOAD_FT,       /* Download, FTP, file transfer/sharing */
  NDPI_PROTOCOL_CATEGORY_GAME,              /* Online games */
  NDPI_PROTOCOL_CATEGORY_CHAT,              /* Instant messaging */
  NDPI_PROTOCOL_CATEGORY_VOIP,              /* Real-time communications and conferencing */ /* 10 */
  NDPI_PROTOCOL_CATEGORY_DATABASE,          /* Protocols for database communication */
  NDPI_PROTOCOL_CATEGORY_REMOTE_ACCESS,     /* Remote access and control */
  NDPI_PROTOCOL_CATEGORY_CLOUD,             /* Online cloud services */
  NDPI_PROTOCOL_CATEGORY_NETWORK,           /* Network infrastructure protocols */
  NDPI_PROTOCOL_CATEGORY_COLLABORATIVE,     /* Software for collaborative development, including Webmail */
  NDPI_PROTOCOL_CATEGORY_RPC,               /* High level network communication protocols */
  NDPI_PROTOCOL_CATEGORY_STREAMING,         /* Streaming protocols */
  NDPI_PROTOCOL_CATEGORY_SYSTEM_OS,         /* System/Operating System level applications */
  NDPI_PROTOCOL_CATEGORY_SW_UPDATE,         /* Software update */

  /* See #define NUM_CUSTOM_CATEGORIES */
  NDPI_PROTOCOL_CATEGORY_CUSTOM_1,          /* User custom category 1 */ /* 20 */
  NDPI_PROTOCOL_CATEGORY_CUSTOM_2,          /* User custom category 2 */
  NDPI_PROTOCOL_CATEGORY_CUSTOM_3,          /* User custom category 3 */
  NDPI_PROTOCOL_CATEGORY_CUSTOM_4,          /* User custom category 4 */
  NDPI_PROTOCOL_CATEGORY_CUSTOM_5,          /* User custom category 5 */

  /* Further categories... */
  NDPI_PROTOCOL_CATEGORY_MUSIC,
  NDPI_PROTOCOL_CATEGORY_VIDEO,
  NDPI_PROTOCOL_CATEGORY_SHOPPING,
  NDPI_PROTOCOL_CATEGORY_PRODUCTIVITY,
  NDPI_PROTOCOL_CATEGORY_FILE_SHARING,

  /*
    The category below is used by sites who are used
    to test connectivity
  */
  NDPI_PROTOCOL_CATEGORY_CONNECTIVITY_CHECK, /* 30 */
  NDPI_PROTOCOL_CATEGORY_IOT_SCADA,
  /*
    The category below is used for vocal assistance services.
  */
  NDPI_PROTOCOL_CATEGORY_VIRTUAL_ASSISTANT,
  NDPI_PROTOCOL_CATEGORY_CYBERSECURITY,
  NDPI_PROTOCOL_CATEGORY_ADULT_CONTENT, /* 34 */

  /* Free 35... 98 */

  NDPI_PROTOCOL_CATEGORY_MINING           = 99,
  NDPI_PROTOCOL_CATEGORY_MALWARE          = 100,
  NDPI_PROTOCOL_CATEGORY_ADVERTISEMENT    = 101, /* Advertisement, ADS & analytics */
  NDPI_PROTOCOL_CATEGORY_BANNED_SITE      = 102,
  NDPI_PROTOCOL_CATEGORY_SITE_UNAVAILABLE = 103,
  NDPI_PROTOCOL_CATEGORY_ALLOWED_SITE     = 104,
  /*
    The category below is used to track communications made by
    security applications (e.g. sophosxl.net, spamhaus.org)
    to track malware, spam etc.
  */
  NDPI_PROTOCOL_CATEGORY_ANTIMALWARE      = 105,

  /* Crypto Currency e.g Bitcoin, Litecoin, Etherum ..et. */
  NDPI_PROTOCOL_CATEGORY_CRYPTO_BLOCKCHAIN = 106,

  /* Gambling websites */
  NDPI_PROTOCOL_CATEGORY_GAMBLING = 107,
  NDPI_PROTOCOL_CATEGORY_HEALTH,
  NDPI_PROTOCOL_CATEGORY_ARTIFICIAL_INTELLIGENCE,
  NDPI_PROTOCOL_CATEGORY_FINANCE, /* 110 */
  NDPI_PROTOCOL_CATEGORY_NEWS,
  NDPI_PROTOCOL_CATEGORY_SPORT,
  NDPI_PROTOCOL_CATEGORY_BUSINESS,
  NDPI_PROTOCOL_CATEGORY_INTERNET_HOSTING,          /* Internet sites including hosting */
  NDPI_PROTOCOL_CATEGORY_BLOCKCHAIN_CRYPTO,
  NDPI_PROTOCOL_CATEGORY_BLOG_FORUM,
  NDPI_PROTOCOL_CATEGORY_GOVERNMENT,
  NDPI_PROTOCOL_CATEGORY_EDU_CATION,
  NDPI_PROTOCOL_CATEGORY_CDN_PROXY,
  NDPI_PROTOCOL_CATEGORY_HARDWARE_SOFTWARE, /* 120 */
  NDPI_PROTOCOL_CATEGORY_DATING,
  NDPI_PROTOCOL_CATEGORY_TRAVEL,
  NDPI_PROTOCOL_CATEGORY_FOOD,
  NDPI_PROTOCOL_CATEGORY_BOTS, /* Crawlers, bots */
  NDPI_PROTOCOL_CATEGORY_SCANNERS, /* e.g. shodan.io, censys.io */
  NDPI_PROTOCOL_CATEGORY_HOSTING,
  NDPI_PROTOCOL_CATEGORY_ART,
  NDPI_PROTOCOL_CATEGORY_FASHION,
  NDPI_PROTOCOL_CATEGORY_BOOKS,
  NDPI_PROTOCOL_CATEGORY_SCIENCE, /* 130 */
  NDPI_PROTOCOL_CATEGORY_MAPS_NAVIGATION,
  NDPI_PROTOCOL_CATEGORY_LOGIN_PORTAL,
  NDPI_PROTOCOL_CATEGORY_LEGAL,
  NDPI_PROTOCOL_CATEGORY_ENVIRONMENTAL_SERVICES,
  NDPI_PROTOCOL_CATEGORY_CULTURE,
  NDPI_PROTOCOL_CATEGORY_HOUSING,
  NDPI_PROTOCOL_CATEGORY_TELECOMMUNICATION,
  NDPI_PROTOCOL_CATEGORY_TRANSPORTATION,
  NDPI_PROTOCOL_CATEGORY_DESIGN,
  NDPI_PROTOCOL_CATEGORY_EMPLOYMENT, /* 140 */
  NDPI_PROTOCOL_CATEGORY_EVENTS,
  NDPI_PROTOCOL_CATEGORY_WEATHER,
  NDPI_PROTOCOL_CATEGORY_LIFESTYLE,
  NDPI_PROTOCOL_CATEGORY_REAL_ESTATE,
  NDPI_PROTOCOL_CATEGORY_SECURITY,
  NDPI_PROTOCOL_CATEGORY_ENVIRONMENT,
  NDPI_PROTOCOL_CATEGORY_HOBBY,
  NDPI_PROTOCOL_CATEGORY_COMPUTER_SCIENCE,
  NDPI_PROTOCOL_CATEGORY_CONSTRUCTION,
  NDPI_PROTOCOL_CATEGORY_ENGINEERING, /* 150 */
  NDPI_PROTOCOL_CATEGORY_RELIGION,
  NDPI_PROTOCOL_CATEGORY_ENTERTAINMENT,
  NDPI_PROTOCOL_CATEGORY_AGRICULTURE,
  NDPI_PROTOCOL_CATEGORY_TECHNOLOGY,
  NDPI_PROTOCOL_CATEGORY_BEAUTY,
  NDPI_PROTOCOL_CATEGORY_HISTORY,
  NDPI_PROTOCOL_CATEGORY_POLITICS,
  NDPI_PROTOCOL_CATEGORY_VEHICLES, /* 157 */
  NDPI_PROTOCOL_CATEGORY_SEARCH_ENGINE, /* 158 - search engines */
  NDPI_PROTOCOL_CATEGORY_CHILDREN,      /* 159 - content targeted at children */
  NDPI_PROTOCOL_CATEGORY_VIOLENCE,      /* 160 - explicit violent content */
  NDPI_PROTOCOL_CATEGORY_DRUGS,         /* 161 - drug-related content */
  NDPI_PROTOCOL_CATEGORY_WEAPONS,       /* 162 - firearms, ammunition, and weaponry */

  /*
    IMPORTANT

    Please keep in sync with

    static const char* categories[] = { ..}

    in ndpi_main.c
  */

  NDPI_PROTOCOL_NUM_CATEGORIES, /*
				  NOTE: Keep this as last member
				  Unused as value but useful to getting the number of elements
				  in this datastructure
				*/
  NDPI_PROTOCOL_ANY_CATEGORY /* Used to handle wildcards */
} ndpi_protocol_category_t;

typedef enum {
  NDPI_PROTOCOL_QOE_CATEGORY_UNSPECIFIED = 0,    /* Unspecified/default QoE constraints          */
  NDPI_PROTOCOL_QOE_CATEGORY_VOIP_CALLS,         /* VoIP Calls (G.711, RTP, SIP)                 */
  NDPI_PROTOCOL_QOE_CATEGORY_VIDEO_CONFERENCING, /* Video Conferencing (Zoom, WebRTC, Skype)     */
  NDPI_PROTOCOL_QOE_CATEGORY_ONLINE_GAMING,      /* Online Gaming (FPS, MOBA, MMO)               */
  NDPI_PROTOCOL_QOE_CATEGORY_CLOUD_GAMING,       /* Cloud Gaming (GeForce NOW, Stadia, xCloud)   */
  NDPI_PROTOCOL_QOE_CATEGORY_WEB_BROWSING,       /* Web Browsing (HTTP, HTTPS)                   */
  NDPI_PROTOCOL_QOE_CATEGORY_DNS_QUERIES,        /* DNS Queries (UDP/53)                         */
  NDPI_PROTOCOL_QOE_CATEGORY_LIVE_STREAMING,     /* Live Streaming (Twitch, YouTube Live, etc.)  */
  NDPI_PROTOCOL_QOE_CATEGORY_BUFFERED_STREAMING, /* Buffered Streaming (Netflix, YouTube, etc.)  */
  NDPI_PROTOCOL_QOE_CATEGORY_REMOTE_ACCESS,      /* Remote Desktop (RDP, VNC, AnyDesk)           */
  NDPI_PROTOCOL_QOE_CATEGORY_HFT,                /* High-Frequency Trading (HFT, Stock Trading)  */
  NDPI_PROTOCOL_QOE_CATEGORY_IOT_OT,             /* IoT Smart Home (Zigbee, Z-Wave, MQTT)        */
  NDPI_PROTOCOL_QOE_CATEGORY_AV,                 /* Autonomous Vehicles (V2X, 5G C-V2X)          */

  NDPI_PROTOCOL_QOE_CATEGORY_MAX                 /* Leave it as last entry !!!                   */
} ndpi_protocol_qoe_category_t;

typedef struct ndpi_proto_defaults {
  char protoName[32];
  ndpi_protocol_category_t protoCategory;
  u_int8_t isClearTextProto:1, isAppProtocol:1, isCustomProto:1, performIPcheck:1,
    partialClassificationCanChange:1, _notused:3;
  u_int16_t *subprotocols;
  u_int32_t subprotocol_count;
  u_int16_t protoId, dissector_idx;
  ndpi_port_range tcp_default_ports[MAX_DEFAULT_PORTS], udp_default_ports[MAX_DEFAULT_PORTS];
  ndpi_protocol_breed_t protoBreed;
  ndpi_protocol_qoe_category_t qoeCategory;
} ndpi_proto_defaults_t;


typedef struct _ndpi_automa {
  void *ac_automa; /* Real type is AC_AUTOMATA_t */
  struct ndpi_automa_stats stats;
} ndpi_automa;

typedef struct ndpi_list_struct {
  char *value;
  struct ndpi_list_struct *next;
} ndpi_list;

typedef struct ndpi_str_hash {
  void *priv;
  struct ndpi_str_hash_stats stats;
} ndpi_str_hash;

typedef struct {
  /*
    Note
    below we do not use ndpi_protocol_id_t as users can define their own
    custom protocols and thus the typedef could be too short in size.
  */
  u_int16_t master_protocol /* e.g. HTTP */, app_protocol /* e.g. FaceBook */;
} ndpi_master_app_protocol;

struct ndpi_fpc_info {
  ndpi_master_app_protocol proto;
  ndpi_fpc_confidence_t confidence;
};

typedef struct ndpi_proto_stack {
  u_int16_t protos[NDPI_PROTOCOL_STACK_SIZE];
  u_int16_t protos_num;
} ndpi_proto_stack;

/* Flow classification state */
typedef enum ndpi_classification_state {
  NDPI_STATE_INSPECTING = 0, /* Initial state; work in progress: nDPI is trying to get a proper classification and all metadata */
  NDPI_STATE_PARTIAL,        /* Work in progress: we have a partial/temporary classification that can change/improve later.
                                More metadata might be extracted */
  NDPI_STATE_MONITORING,     /* Classification is final, but nDPI will keep processing all the flow packets to extract more metadata.
                                Note that a flow in this state will never move to classified state */
  NDPI_STATE_CLASSIFIED,     /* Job done; the flow is fully classified and all metadata have been extracted. nDPI doesn't want/need more packets for this flow */

} ndpi_classification_state;

typedef struct ndpi_proto {
  ndpi_master_app_protocol proto;
  struct ndpi_proto_stack protocol_stack;
  u_int16_t protocol_by_ip;
  ndpi_protocol_category_t category;
  ndpi_protocol_breed_t breed;
  struct ndpi_fpc_info fpc;
  void *custom_category_userdata;
  ndpi_classification_state state;
} ndpi_protocol;


#define NUM_CUSTOM_CATEGORIES      5
#define CUSTOM_CATEGORY_LABEL_LEN 32

typedef void ndpi_bitmap;
typedef void ndpi_bitmap64;
typedef void ndpi_bitmap64_fuse; /* probabilistic */
typedef void ndpi_bitmap_iterator;
typedef void ndpi_filter;

typedef struct {
  u_int32_t num_allocated_entries, num_used_entries;
  struct ndpi_binary_bitmap_entry *entries;
  bool is_compressed;
} ndpi_binary_bitmap;

#define MAX_NUM_NDPI_DOMAIN_CLASSIFICATIONS          16

typedef struct {
  ndpi_str_hash *domains;
} ndpi_domain_classify;

typedef enum {
   ndpi_cipher_safe = NDPI_CIPHER_SAFE,
   ndpi_cipher_weak = NDPI_CIPHER_WEAK,
   ndpi_cipher_insecure = NDPI_CIPHER_INSECURE
} ndpi_cipher_weakness;

/* Post-quantum level of a key exchange: the order matters (a higher level is stronger) */
typedef enum {
  NDPI_KEX_LEVEL_UNKNOWN = 0, /* Not seen or not classified */
  NDPI_KEX_LEVEL_CLASSICAL,   /* Breakable by a quantum computer (e.g. ECDHE, DH) */
  NDPI_KEX_LEVEL_HYBRID,      /* Classical + post-quantum (e.g. X25519MLKEM768) */
  NDPI_KEX_LEVEL_PQ           /* Post-quantum only (e.g. MLKEM768) */
} ndpi_kex_level;

#define MAX_NUM_TLS_SIGNATURE_ALGORITHMS 16
#define MAX_NUM_DNS_RSP_ADDRESSES         8

typedef struct {
  union {
    u_int32_t v4;
    u_int8_t v6[16];
  } address; /* Network-order */

  u_int16_t port;
  u_int16_t is_ipv6: 1, _pad: 15;
} ndpi_address_port;

struct tls_heuristics {
  /*
    TLS heuristics for detecting browsers usage
    NOTE: expect false positives
  */
  u_int8_t is_safari_tls:1, is_firefox_tls:1, is_chrome_tls:1, notused:5;
};

struct ndpi_risk_information {
  ndpi_risk_enum id;
  char *info;
};

struct ndpi_metadata_monitoring {
  union {
    struct {
      ndpi_address_port mapped_address;
      ndpi_address_port peer_address;
      ndpi_address_port relayed_address;
      ndpi_address_port response_origin;
      ndpi_address_port other_address;
    } dtls_stun_rtp;

    struct {
      u_int8_t num_blocks;
      struct ndpi_tls_block_core blocks[MAX_NUM_TLS_MONITORED_BLOCKS];
    } tls_quic;
  } protos;
};

struct os_fingerprint {
  const char *fingerprint;
  ndpi_os os;
};

struct rtp_info {
  u_int8_t payload_type;
  bool payload_detected;
  u_int32_t evs_subtype;
};

typedef enum {
  ndpi_serialization_format_unknown = 0,
  ndpi_serialization_format_tlv,
  ndpi_serialization_format_json,
  ndpi_serialization_format_csv,
  ndpi_serialization_format_multiline_json, /* new-line separated records */
  ndpi_serialization_format_inner_json /* no outer braces */
} ndpi_serialization_format;

/* Note:
 * - up to 16 types (TLV encoding: "4 bit key type" << 4 | "4 bit value type")
 * - key supports string and uint32 (compressed to uint8/uint16) only, this is also enforced by the API
 * - always add new enum at the end of the list (to avoid breaking backward compatibility) */
typedef enum {
  ndpi_serialization_unknown        =  0,
  ndpi_serialization_end_of_record  =  1,
  ndpi_serialization_uint8          =  2,
  ndpi_serialization_uint16         =  3,
  ndpi_serialization_uint32         =  4,
  ndpi_serialization_uint64         =  5,
  ndpi_serialization_int8           =  6,
  ndpi_serialization_int16          =  7,
  ndpi_serialization_int32          =  8,
  ndpi_serialization_int64          =  9,
  ndpi_serialization_float          = 10,
  ndpi_serialization_string         = 11,
  ndpi_serialization_start_of_block = 12,
  ndpi_serialization_end_of_block   = 13,
  ndpi_serialization_start_of_list  = 14,
  ndpi_serialization_end_of_list    = 15,
  /* Do not add new types!
   * Exceeding 16 types requires reworking the TLV encoding due to key type limit (4 bit) */
  ndpi_serialization_double         = 16 /* FIXX this is currently unusable */
} ndpi_serialization_type;

#define NDPI_SERIALIZER_DEFAULT_HEADER_SIZE 1024
#define NDPI_SERIALIZER_DEFAULT_BUFFER_SIZE  256
#define NDPI_SERIALIZER_DEFAULT_BUFFER_INCR 1024

#define NDPI_SERIALIZER_STATUS_COMMA     (1 << 0)
#define NDPI_SERIALIZER_STATUS_ARRAY     (1 << 1)
#define NDPI_SERIALIZER_STATUS_EOR       (1 << 2)
#define NDPI_SERIALIZER_STATUS_SOB       (1 << 3)
#define NDPI_SERIALIZER_STATUS_NOT_EMPTY (1 << 4)
#define NDPI_SERIALIZER_STATUS_LIST      (1 << 5)
#define NDPI_SERIALIZER_STATUS_SOL       (1 << 6)
#define NDPI_SERIALIZER_STATUS_HDR_DONE  (1 << 7)
#define NDPI_SERIALIZER_STATUS_CEOB      (1 << 8)

typedef struct {
  u_int32_t size_used;
} ndpi_private_serializer_buffer_status;

typedef struct {
  u_int32_t flags;
  ndpi_private_serializer_buffer_status buffer;
  ndpi_private_serializer_buffer_status header;
} ndpi_private_serializer_status;

typedef struct {
  u_int32_t initial_size;
  u_int32_t size;
  u_int8_t *data;
} ndpi_private_serializer_buffer;

typedef struct {
  ndpi_private_serializer_status status;
  ndpi_private_serializer_buffer buffer;
  ndpi_private_serializer_buffer header;
  ndpi_serialization_format fmt;
  char csv_separator[2];
  u_int8_t has_snapshot;
  u_int8_t multiline_json_array;
  u_int8_t inner_json;
  u_int8_t skip_header;
  ndpi_private_serializer_status snapshot;
} ndpi_private_serializer;

#define ndpi_private_deserializer ndpi_private_serializer

/*
 * The public serializer is opaque, but its storage is reinterpreted as
 * ndpi_private_serializer by the implementation. Keep the private type as a
 * union member so the public object carries the private type's alignment while
 * retaining the existing character-buffer storage contract. The union member
 * is the alignment guarantee; the assertion below protects the storage size.
 */
#ifdef NDPI_CFFI_PREPROCESSING
typedef union { ndpi_private_serializer _alignment; char c[72]; } ndpi_serializer;
#else
typedef union { ndpi_private_serializer _alignment; char c[sizeof(ndpi_private_serializer)]; } ndpi_serializer;
#endif

#if !defined(NDPI_CFFI_PREPROCESSING) \
    && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(ndpi_serializer) == sizeof(ndpi_private_serializer),
               "ndpi_serializer storage size must match ndpi_private_serializer");
#endif

#define ndpi_deserializer ndpi_serializer

/* **************************************** */

typedef void (*nDPIPluginFctn)(struct ndpi_detection_module_struct *ndpi_struct);
typedef void (*nDPIPluginFreeFlowFctn)(void *plugin_data);
typedef void (*nDPIPluginJsonExportFlowFctn)(struct ndpi_detection_module_struct *ndpi_struct,
					     struct ndpi_flow_struct *flow,
					     ndpi_serializer *serializer);

typedef struct ndpi_protocol_plugin {
  u_int32_t ndpi_revision;
  const char *protocol_name, *version, *description, *author;
  nDPIPluginFctn initFctn;
  nDPIPluginFreeFlowFctn freeFlowFctn;
  nDPIPluginJsonExportFlowFctn jsonExportFctn;
} NDPIProtocolPluginEntryPoint;

/* **************************************** */

typedef int (*ProcessExtraPacketsFunc) (struct ndpi_detection_module_struct *, struct ndpi_flow_struct *flow);

typedef struct {
  u_int16_t tls_handshake_version;
  u_int16_t num_ciphers, cipher[MAX_NUM_JA];
  u_int16_t num_tls_extensions, tls_extension[MAX_NUM_JA];
  u_int16_t num_supported_groups, supported_group[MAX_NUM_JA];
  u_int16_t num_elliptic_curve_point_format, elliptic_curve_point_format[MAX_NUM_JA];
  u_int16_t num_signature_algorithms, signature_algorithm[MAX_NUM_JA];
  u_int16_t num_supported_versions, supported_version[MAX_NUM_JA];
  u_int16_t num_key_share_groups, key_share_group[MAX_NUM_JA];
  char signature_algorithms_str[MAX_JA_STRLEN], alpn[MAX_JA_STRLEN];
  char alpn_original_last;  /* Store original last character before null terminator */
  u_int8_t grease_flags;    /* TLSF-C: 0x01 ciphers, 0x02 extensions, 0x04 groups had GREASE (removed above) */
} ndpi_tls_client_info;

typedef struct {
  u_int16_t tls_handshake_version;
  u_int16_t num_ciphers, cipher[MAX_NUM_JA];
  u_int16_t num_tls_extensions, tls_extension[MAX_NUM_JA];
  u_int16_t tls_supported_version;
  u_int16_t num_elliptic_curve_point_format, elliptic_curve_point_format[MAX_NUM_JA];
  u_int16_t num_key_share_groups, key_share_group[MAX_NUM_JA];
  char alpn[MAX_JA_STRLEN];
} ndpi_tls_server_info;

/* Maximum number of IKEv2 SA proposals stored per flow */
#define NDPI_IKEV2_REQUEST_PROPOSAL  0
#define NDPI_IKEV2_RESPONSE_PROPOSAL 1

#define OPENVPN_HEUR_MAX_NUM_OPCODES 4

struct ndpi_ipsec_tranform {
  u_int8_t  transform_type;
  u_int16_t transform_id;
};

#define MAX_NUM_TRANSFORMS 16

/* Per-proposal crypto algorithm selection from an IKEv2 SA payload (RFC 7296 §3.3) */
struct ndpi_ipsec_proposal {
  u_int8_t  proto_id;        /* 1=IKE, 2=AH, 3=ESP */
  u_int8_t  num_transforms;
  struct ndpi_ipsec_tranform transforms[MAX_NUM_TRANSFORMS];
  u_int16_t encr_alg;        /* Encryption algorithm transform ID */
  u_int16_t encr_key_bits;   /* Key length attribute in bits (0 if not present) */
  u_int16_t prf_alg;         /* Pseudo-random function transform ID */
  u_int16_t integ_alg;       /* Integrity algorithm transform ID */
  u_int16_t dh_group;        /* Diffie-Hellman group transform ID */
  u_int8_t  esn;             /* ESN: 0 = no ESN, 1 = ESN */
};

/* ************************ */

struct ndpi_ipsec_details {
  u_int8_t version;             /* Version: major (upper 4 bits) and minor (lower 4 bits) */
  u_int8_t exchange_type;       /* IKEv2 exchange type (34=SA_INIT, 35=IKE_AUTH, ...) */
  struct ndpi_ipsec_proposal proposal[2]; /* [0]=IKEV2_REQUEST_PROPOSAL, [1]=IKEV2_RESPONSE_PROPOSAL */
};

/* ************************ */

struct ndpi_flow_struct_dns_metadata {
  u_int8_t num_queries, num_answers, reply_code, num_rsp_addr;
  u_int8_t is_query:1, pad:7;
  u_int16_t transaction_id, query_type, query_class, rsp_type, edns0_udp_payload_size;
  u_int8_t is_rsp_addr_ipv6[MAX_NUM_DNS_RSP_ADDRESSES];
  ndpi_ip_addr_t rsp_addr[MAX_NUM_DNS_RSP_ADDRESSES]; /* The first num_rsp_addr address in a DNS response packet (A and AAAA) */
  u_int32_t rsp_addr_ttl[MAX_NUM_DNS_RSP_ADDRESSES];
  char geolocation_iata_code[4];
  char ptr_domain_name[64 /* large enough but smaller than { } tls */];
};

/* ************************ */

struct ndpi_smb_metadata {
  char *filename;
};

/* ************************ */

struct ndpi_kerberos_metadata {
  /* Lowercase (ASCII only), UTF-8 */
  char hostname[64], domain[64], username[96];
  u_int8_t req_msg_type, rep_msg_type;
  u_int8_t name_type_found:1, /* name_type is valid */
    hostname_truncated:1, domain_truncated:1, username_truncated:1, _pad:4;
  u_int8_t s4u; /* ndpi_kerberos_s4u, of the request */
  int32_t error_code; /* Valid only if rep_msg_type is KRB-ERROR (30) */
  int32_t name_type; /* Of the client name (e.g. 1 principal, 2 service, 10 enterprise) */
};

/* ************************ */

struct ndpi_flow_tls_quic_core_struct {
  message_t message[2]; /* Directions */
  u_int8_t certificate_processed:1, change_cipher_from_client:1, change_cipher_from_server:1, from_opportunistic_tls:1, from_rdp:1, alert:1, pad:2;
  struct tls_obfuscated_heuristic_state *obfuscated_heur_state;
  char *opaque; /* Plugin custom storage. If not NULL will be deleted automatically by ndpi_free_flow() */
};

/* ************************ */

struct ndpi_flow_core_struct {
  u_int16_t detected_protocol_stack[NDPI_PROTOCOL_SIZE];
  struct ndpi_proto_stack protocol_stack;
  ndpi_classification_state state;

  u_int16_t guessed_protocol_id;       /* Classification by-port. Set with the first pkt and never updated */
  u_int16_t guessed_protocol_id_by_ip; /* Classification by-ip. Set with the first pkt and never updated */
  u_int16_t fast_callback_protocol_id; /* Partial/incomplete classification. Used internally as first callback when iterating all the protocols */
  u_int16_t guessed_header_category;
  u_int8_t l4_proto, protocol_id_already_guessed:1,
    init_finished:1, client_packet_direction:1, packet_direction:1, is_ipv6:1, first_pkt_fully_encrypted:1, skip_entropy_check: 1, protocol_was_guessed:1;
  u_int8_t already_gaveup:1, _pad:6;
  void *custom_category_userdata;

  u_int16_t num_dissector_calls;
  ndpi_confidence_t confidence; /* ndpi_confidence_t */

  /* First Packet Classification info */
  struct ndpi_fpc_info fpc;

  /*
    Flow addresses (useful for LRU lookups in ndpi_detection_giveup())
    and ports. All in *network* byte order.
    Client and server.
  */
  union {
    u_int32_t v4;
    struct ndpi_in6_addr v6;
  } c_address, s_address;	/* For some unknown reasons, x86_64-w64-mingw32-gcc doesn't like the name "s_addr" */
  u_int16_t c_port, s_port;

  // -----------------------------------------

  u_int16_t max_extra_packets_to_check;
  u_int16_t num_extra_packets_checked;
  u_int16_t num_processed_pkts; /* <= WARNING it can wrap but we do expect people to giveup earlier */

  ProcessExtraPacketsFunc extra_packets_func;

  u_int64_t last_packet_time_ms;

  ndpi_protocol_category_t category;
  ndpi_protocol_breed_t breed;

  /* Counters with only packets with L5 data (ie no TCP SYN, pure ACKs, ...) */
  u_int16_t packet_counter;
  u_int16_t packet_direction_counter[2];
  /* Counters with all packets even those without payload */
  u_int16_t all_packets_counter;
  u_int16_t packet_direction_complete_counter[2];

  u_int8_t initial_binary_bytes[8], initial_binary_bytes_len;
  u_int8_t ip_risk_mask_evaluated:1, host_risk_mask_evaluated:1, tree_risk_checked:1, _notused:5;
  ndpi_risk risk_mask; /* Stores the flow risk mask for flow peers */
  ndpi_risk risk, risk_shadow; /* Issues found with this flow [bitmask of ndpi_risk] */
  struct ndpi_risk_information risk_infos[MAX_NUM_RISK_INFOS]; /* String that contains information about the risks found */
  u_int8_t num_risk_infos;
  struct ndpi_dissector_bitmask excluded_dissectors_bitmask;

  struct ndpi_dns_tcp_reasm_state *dns_tcp_reasm; /* TCP DNS reassembly */
  struct ndpi_dcerpc_tcp_reasm_state *dcerpc_tcp_reasm; /* TCP DCERPC reassembly */

  /* General purpose field used to save mainly hostname/SNI information.
   * In details it used for: MGCP, COLLECTD, DNS, SSDP and NETBIOS name, HTTP, MUNIN and DHCP hostname,
   * WHOIS request, TLS/QUIC server name, XIAOMI domain and STUN realm.
   *
   * Please, think *very* hard before increasing its size!
   */
  char *host_server_name;

  /*
    The field below has to be into the flow core as it's used by TCP-based protocols that can be potentially
    TLS-based hence that will mess around with it
  */
  struct ndpi_flow_tls_quic_core_struct tls_quic;

  /* Flow payload */
  u_int16_t flow_payload_len;
  char *flow_payload;
};

/* ************************ */

struct ndpi_flow_tls_quic_metadata_struct {
  char *server_names, *advertised_alpns, *negotiated_alpn, *tls_supported_versions, *issuerDN, *subjectDN;
  u_int32_t notBefore, notAfter;
  char ja3_server[33], ja4_client[37], ja4_ndpi_client[37], *ja4_client_raw;
  char tlsfp_client[50]; /* nDPI TLS client fingerprint */
  u_int16_t server_cipher;
  u_int16_t key_exchange_group; /* ServerHello key_share (TLS 1.3) or ServerKeyExchange curve (TLS <= 1.2) */
  u_int8_t sha1_certificate_fingerprint[20];
  u_int8_t client_hello_processed:1, ch_direction:1, subprotocol_detected:1,
    server_hello_processed:1, fingerprint_set:1, webrtc:1,
    hello_retry_request:1; /* The last ServerHello is a TLS 1.3 HelloRetryRequest: the real one follows */

  struct tls_heuristics browser_heuristics;
  u_int16_t ssl_version, server_names_len;

  struct {
    u_int16_t version;
  } encrypted_ch;

  u_int16_t signature_algorithms; /* TLS 1.2 and earlier */
  ndpi_cipher_weakness server_unsafe_cipher;

  u_int32_t quic_version;
  u_int32_t quic_idle_timeout_sec;

  /* Optionally allocated based on nDPI configuration */
  ndpi_tls_client_info *ja_client;
  ndpi_tls_server_info *ja_server;
};

/* ************************ */

struct ndpi_flow_metadata_struct {
  /*
    the tcp / udp / other l4 value union
    used to reduce the number of bytes for tcp or udp protocol states
  */
  union {
    struct ndpi_flow_tcp_struct tcp;
    struct ndpi_flow_udp_struct udp;
  } l4;

  /* Some protocols calculate the entropy. */
  float entropy;

  struct {
    char *client_fingerprint, *server_fingerprint;
    char tlsf_client[36], tlsf_server[9], tlsf_cs[9]; /* TLSF-C, TLSF-S, TLSF-CS (empty if not computed) */
  } ndpi;

  /*
    This structure below will not not stay inside the protos
    structure below as HTTP is used by many subprotocols
    such as FaceBook, Google... so it is hard to know
    when to use it or not. Thus we leave it outside for the
    time being.
  */
  struct {
    ndpi_http_method method;
    u_int8_t request_version; /* 0=1.0 and 1=1.1. Create an enum for this? */
    u_int8_t websocket:1, request_header_observed:1, first_payload_after_header_observed:1, is_form:1, _pad:4;
    u_int16_t response_status_code; /* 200, 404, etc. */
    char *url, *content_type /* response */, *request_content_type /* e.g. for POST */, *user_agent, *server, *referer, *host;
    char *detected_os; /* Via HTTP/QUIC User-Agent */
    char *nat_ip; /* Via HTTP X-Forwarded-For */
    char *filename; /* Via HTTP Content-Disposition */
    char *username, *password;
  } http;

  u_int8_t flow_multimedia_types;

  /*
     Put outside of the union to avoid issues in case the protocol
     is remapped to something other than Kerberos due to a faulty
     dissector
  */
  struct {
    char *pktbuf;
    u_int16_t pktbuf_maxlen, pktbuf_currlen;
    u_int8_t prefix; /* Only the beginning of the message is buffered */
  } kerberos_buf;

  struct {
    u_int8_t maybe_dtls:1, rtcp_seen:1, is_turn : 1, is_client_controlling:1, recursion_depth : 3, pad : 1;
    ndpi_address_port mapped_address, peer_address, relayed_address, response_origin, other_address;
    u_int8_t num_xor_relayed_addresses, num_xor_mapped_addresses;
    u_int8_t num_non_stun_pkt, non_stun_pkt_len[2];
    u_int16_t rtp_counters[2];
    u_int32_t t_start, t_end;
  } stun;

  struct {
    struct rtp_info rtp[2 /* directions */];
    /* NDPI_PROTOCOL_RTP */
    u_int8_t rtp_stage:2;
    u_int8_t rtp_seq_set[2];
    u_int16_t rtp_seq[2];
  } rtp;

  union {
    /* the only fields useful for nDPI and ntopng */
    struct ndpi_flow_struct_dns_metadata dns;

    struct ndpi_flow_tls_quic_metadata_struct tls_quic; /* Used also by DTLS and POPS/IMAPS/SMTPS/FTPS */

    struct ntp_info {
      u_int8_t leap_indicator: 2, version: 3, mode: 3;
      u_int8_t stratum;
      int8_t ppol, precision;
      float root_delay, root_dispersion;
      char ref_id[20];
      uint64_t ref_time, org_time, rec_time, trans_time;
    } ntp[2];

    struct ndpi_kerberos_metadata kerberos;

    struct {
      char ip[16];
      char port[6];
      char hostname[48];
      char fqdn[48];
    } softether;

    struct {
      char currency[16];
    } mining;

    struct {
      char client_signature[48], server_signature[48];
      char hassh_client[33], hassh_server[33];
      char *client_key_exchange_algorithms,
	*server_key_exchange_algorithms,
	*key_exchange_method;
      /* Intermediate client KEXINIT lists needed for negotiation */
      char *client_hostkey_algorithms;
      char *client_cipher_c2s, *client_cipher_s2c;
      char *client_mac_c2s,    *client_mac_s2c;
      /* Negotiated algorithm strings (set once server KEXINIT is processed) */
      char *negotiated_hostkey_alg;
      char *negotiated_cipher_c2s, *negotiated_cipher_s2c;
      char *negotiated_mac_c2s,    *negotiated_mac_s2c;
      /* KEXINIT split in multiple TCP segments (e.g. OpenSSH clients): reassembly buffer */
      /* Server ciphers received before the client ones: negotiated when the client KEXINIT arrives */
      char *server_cipher_c2s, *server_cipher_s2c;
      u_int8_t *kexinit_buf;
      u_int16_t kexinit_len, kexinit_expected;
      u_int8_t kexinit_dir;
    } ssh;

    struct {
      char filename[128];
    } tftp;

    struct {
      u_int8_t username_detected:1, username_found:1,
	password_detected:1, password_found:1,
	_pad:4;
      u_int8_t character_id;
      char username[32], password[32];
    } telnet;

    struct {
      char client_username[32];
      char server_username[32];
      char command[48];
    } rsh;

    struct {
      char client_username[32];
    } collectd;

    struct {
      char client_ip[16];
    } discord;

    struct {
      char version[64];
    } ubntac2;

    /* In TLS.Bittorent flows there is no hash.
       Nonetheless, we must pay attention to NOT write to /read from this field
       with these flows */
    struct {
      /* Bittorrent hash */
      u_char hash[20];
    } bittorrent;

    struct {
      char options[48];
      char fingerprint[48];
      char class_ident[48];
    } dhcp;

    struct {
      u_int8_t version;   /* 0 = SNMPv1, 1 = SNMPv2c, 3 = SNMPv3 */
      u_int8_t primitive; /* GET, SET... */
      u_int8_t error_status;
    } snmp;

    struct {
      char identity_uuid[37];
      char machine[48];
      char platform[32];
      char services[48];
    } tivoconnect;

    struct {
      u_int16_t result_code;
      u_int16_t internal_port;
      u_int16_t external_port;
      ndpi_ip_addr_t external_address;
    } natpmp;

    struct {
      u_int8_t message_type;
      char method[64];
    } thrift;

    struct {
      u_int8_t url_count;
      char url[4][48];
    } slp;

    struct {
      char *from;
      char from_imsi[16]; /* IMSI is 15 digit long, at most; + 1 for NULL terminator */
      char *to;
      char to_imsi[16];
    } sip;

    struct {
      char mac_addr[6], identity[16], version[48], sw_id[16], board[32], iface_name[32];
      u_int32_t ipv4_addr, uptime;
      struct ndpi_in6_addr ipv6_addr;
    } mikrotik;

    struct {
      char *method;
      char *bootid;
      char *usn;
      char *cache_controle;
      char *location;
      char *household_smart_speaker_audio;
      char *rincon_household;
      char *rincon_bootseq;
      char *rincon_wifimode;
      char *rincon_variant;
      char *sonos_securelocation;
      char *securelocation_upnp;
      char *location_smart_speaker_audio;
      char *nt;
      char *nts;
      char *server;
      char *man;
      char *mx;
      char *st;
      char *user_agent;
    } ssdp;

    struct {
      ndpi_http_method method;
      char user_agent[32];
      char url[64];
    } fast_cgi;

    struct {
      u_int32_t conference_id;
      u_int16_t user_id;
    } bfcp;

    struct {
      u_int16_t num_requests;       /* Total number of requests (Job messages) */
      u_int16_t num_responses;      /* Total number of responses (Ack_Data messages) */
      u_int8_t num_acks;            /* Number of acknowledgments without data */
      u_int8_t num_userdata;        /* Number of UserData messages */
      /* Function code counters (top 8 most common S7Comm functions) */
      u_int8_t num_read_var;        /* Read Var (0x04) */
      u_int8_t num_write_var;       /* Write Var (0x05) */
      u_int8_t num_setup_comm;      /* Setup Communication (0xF0) */
      u_int8_t num_download;        /* Download (0x1A) */
      u_int8_t num_upload;          /* Upload (0x1B) */
      u_int8_t num_plc_control;     /* PLC Control (0x28) */
      u_int8_t num_plc_stop;        /* PLC Stop (0x29) */
      u_int8_t num_other_funcs;     /* Other function codes */
    } s7comm;

    struct ndpi_ipsec_details ipsec;

    struct ndpi_smb_metadata smb;
  } protos;

  struct {
    /* NDPI_PROTOCOL_OPENVPN */
    u_int8_t ovpn_session_id[2][8];
    u_int8_t ovpn_alg_standard_state:2, ovpn_alg_heur_opcode_state:2, ovpn_heur_opcode__codes_num:4;
    u_int8_t ovpn_heur_opcode__num_msgs;
    u_int8_t ovpn_heur_opcode__codes[OPENVPN_HEUR_MAX_NUM_OPCODES];
    u_int8_t ovpn_heur_opcode__resets[2];
    u_int16_t ovpn_heur_opcode__missing_bytes[2];
  } openvpn;

  struct {
    NDPIProtocolPluginEntryPoint *plugin;
    void *plugin_data;
  } custom;

  /* **Packet** metadata for flows where monitoring is enabled. It is reset after each packet! */
  struct ndpi_metadata_monitoring *monit;

  /* NDPI_PROTOCOL_BITTORRENT */
  u_int8_t bittorrent_stage; // can be 0 - 255
  u_int8_t bt_check_performed : 1;

  /* NDPI_PROTOCOL_OOKLA */
  u_int8_t ookla_stage : 1;

  /* NDPI_PROTOCOL_TEAMVIEWER */
  u_int8_t teamviewer_stage : 3;

  /* NDPI_PROTOCOL_TINC */
  u_int8_t tinc_state;

   /* NDPI_PROTOCOL_RTCP */
   u_int8_t rtcp_stage:2;
};

struct ndpi_flow_struct {
  struct ndpi_flow_core_struct core;
  struct ndpi_flow_metadata_struct metadata;
};

#if !defined(NDPI_CFFI_PREPROCESSING) && defined(__linux__)
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(((struct ndpi_flow_struct *)0)->metadata.protos) <= 328,
               "Size of the struct member protocols increased to more than 328 bytes, "
               "please check if this change is necessary.");
_Static_assert(sizeof(struct ndpi_flow_struct) <= 1392,
               "Size of the flow struct increased to more than 1392 bytes, "
               "please check if this change is necessary.");
#endif
#endif

#define NDPI_PROTOCOL_DEFAULT_LEVEL	0

typedef struct {
  char *string_to_match, *proto_name;
  u_int16_t protocol_id;
  ndpi_protocol_category_t protocol_category;
  ndpi_protocol_breed_t protocol_breed;
  int level; /* NDPI_PROTOCOL_DEFAULT_LEVEL (0) by default */
} ndpi_protocol_match;

typedef struct {
  u_int32_t network;
  u_int8_t cidr;
  u_int16_t value;
} ndpi_network;

typedef struct {
  char *network;
  u_int8_t cidr;
  u_int16_t value;
} ndpi_network6;

typedef struct {
  u_int32_t protocol_id;
  ndpi_protocol_category_t protocol_category;
  ndpi_protocol_breed_t protocol_breed;
} ndpi_protocol_match_result;

typedef struct {
  char *str;
  u_int16_t str_len;
} ndpi_string;

/* A TLV item (key and value) read in one pass: see ndpi_deserialize_get_item() */
typedef struct {
  ndpi_serialization_type key_type;   /* As ndpi_deserialize_get_item_type(): uint32 or string */
  ndpi_serialization_type value_type; /* As ndpi_deserialize_get_item_type(): uint8/uint16 as uint32, int8/int16 as int32 */
  u_int32_t key_id;                   /* key_type uint32 */
  ndpi_string key_str;                /* key_type string (not NUL-terminated, points into the buffer) */
  union {
    u_int32_t uint32_value;
    int32_t int32_value;
    u_int64_t uint64_value;
    int64_t int64_value;
    float float_value;
    double double_value;
    ndpi_string string_value;         /* value_type string (not NUL-terminated, points into the buffer) */
  } value;
  u_int32_t size;                     /* Bytes of the whole item, see ndpi_deserialize_next_item() */
} ndpi_deserialized_item;

/* **************************************** */

struct ndpi_analyze_struct {
  u_int64_t *values;
  u_int64_t min_val, max_val, sum_total, jitter_total;
  u_int32_t num_data_entries, next_value_insert_index;
  u_int16_t num_values_array_len /* length of the values array */;

  struct {
    u_int64_t sum_square_total;
  } stddev;
};

#define DEFAULT_SERIES_LEN  64
#define MAX_SERIES_LEN      512
#define MIN_SERIES_LEN      8

/* **************************************** */

struct ndpi_rsi_struct {
  u_int8_t empty:1, rsi_ready:1, _notused:6;
  u_int16_t num_values, next_index;
  u_int32_t *gains, *losses;
  u_int32_t last_value, total_gains, total_losses;
};

/* **************************************** */

struct ndpi_jitter_struct {
  u_int8_t empty:1, jitter_ready:1, _notused:6;
  u_int16_t num_values, next_index;
  float *observations, last_value, jitter_total;
};

/* **************************************** */

#ifndef AF_MAC
#define AF_MAC            99
#endif

typedef void (*ndpi_void_fn_t)(void *data);
typedef void (*ndpi_void_fn2_t)(ndpi_prefix_t *prefix, void *data);
typedef void (*ndpi_void_fn3_t)(ndpi_patricia_node_t *node, void *data, void *user_data);

/* **************************************** */

typedef struct ndpi_ptree
{
  ndpi_patricia_tree_t *v4;
  ndpi_patricia_tree_t *v6;
} ndpi_ptree_t;

/* **************************************** */

struct ndpi_hll {
  u_int8_t bits;
  size_t size;
  u_int8_t *registers;
};

struct ndpi_cm_sketch {
  u_int16_t num_hashes;       /* depth: Number of hash tables   */
  u_int32_t num_hash_buckets; /* Number pf nuckets of each hash */
  u_int32_t *tables;
};

struct ndpi_popcount {
  u_int64_t pop_count;       /* Number of bits set to 1 found so far */
  u_int64_t tot_bytes_count; /* Total number of bytes processed so far */
};

/* **************************************** */

enum ndpi_bin_family {
   ndpi_bin_family8,
   ndpi_bin_family16,
   ndpi_bin_family32,
   ndpi_bin_family64,

   kMaxValue = ndpi_bin_family64, /* To ease fuzzing */
};

struct ndpi_bin {
  u_int8_t is_empty;
  u_int16_t num_bins;
  enum ndpi_bin_family family;

  union {
    u_int8_t  *bins8; /* num_bins bins */
    u_int16_t *bins16; /* num_bins bins */
    u_int32_t *bins32; /* num_bins bins */
    u_int64_t *bins64; /* num_bins bins */
  } u;
};

/* **************************************** */

/* Implemented in third_party/src/kdtree.c */
typedef void ndpi_kd_tree;
typedef void ndpi_kd_tree_result;

/* Implemented in third_party/src/ball.c */
typedef void ndpi_btree;

typedef struct {
  double **distances;
  int    **indices;
  int    n_samples;
  int    n_neighbors;
} ndpi_knn;

/* **************************************** */

#define HW_HISTORY_LEN               4
#define MAX_SQUARE_ERROR_ITERATIONS 64 /* MUST be < num_values_rollup (256 max) */

struct ndpi_hw_struct {
  struct {
    u_int8_t use_hw_additive_seasonal;
    double alpha, beta, gamma, ro;
    u_int16_t num_season_periods; /* num of values of a season */
  } params;

  struct {
    double sum_square_error;
    u_int8_t num_values_rollup;
  } prev_error;

  u_int32_t num_values;
  double    u, v, sum_square_error;

  /* These two values need to store the signal history */
  u_int64_t *y;
  double    *s;
};

struct ndpi_ses_struct {
  struct {
    double alpha, ro;
  } params;

  struct {
    double sum_square_error;
    u_int8_t num_values_rollup;
  } prev_error;

  u_int32_t num_values;
  double sum_square_error, last_forecast, last_value;
};

struct ndpi_des_struct {
  struct {
    double alpha, beta, ro;
  } params;

  struct {
    double sum_square_error;
    u_int8_t num_values_rollup;
  } prev_error;

  u_int32_t num_values;
  double sum_square_error, last_forecast, last_trend, last_value;
};

/* **************************************** */

struct ndpi_address_cache_item {
  ndpi_ip_addr_t addr; /* key */
  char *hostname; /* value */
  u_int32_t expire_epoch;
  struct ndpi_address_cache_item *next; /* Linked list */
};

struct ndpi_address_cache {
  u_int32_t num_cached_addresses, num_root_nodes;
  u_int32_t num_entries, max_num_entries;
  struct ndpi_address_cache_item **address_cache_root;
};

/* **************************************** */

/* Prototype used to define custom DGA detection function */
typedef int (*ndpi_custom_dga_predict_fctn)(const char* domain, int domain_length);

/* **************************************** */

#define NDPI_RANKING_VERSION  1

typedef struct {
  u_int32_t item_unique_id; /* e.g. IP address or ASN */
  u_int64_t value;          /* current measurement */
} ndpi_ranking_epoch_entry;

typedef ndpi_ranking_epoch_entry ndpi_ranking_change;

typedef struct {
  u_int32_t epoch;
  ndpi_ranking_epoch_entry *entries;
} ndpi_ranking_epoch;

typedef struct {
  u_int8_t  ranking_version;
  u_int32_t epochs_memory_len;
  u_int16_t max_num_entries;
  u_int8_t  num_epochs;    /* max # of recently stored measurements */
  u_int8_t  next_epoch_id; /* Next epoch to be written */
} ndpi_ranking_header;

typedef struct {
  ndpi_ranking_header header;
  char *epochs;
  u_int32_t num_updates_without_ranking_changes;
} ndpi_ranking;

typedef struct {
  double *training_data;
  u_int32_t tot_memory;
  u_int32_t n_samples;  /* num_rows    */
  u_int16_t n_features; /* num columns */
  double max_distance;
} ndpi_anomaly_model;

/* **************************************** */

/* ASN.1 BER Type-Length-Value; "value" points into the decoded buffer */
struct ndpi_asn1_ber_tlv {
  u_int8_t tag;             /* Raw identifier octet (class, constructed bit, tag number) */
  const u_int8_t *value;
  u_int32_t length;
};

/* **************************************** */

#ifndef DLT_PPI
#define DLT_PPI 192
#endif

#endif /* __NDPI_TYPEDEFS_H__ */
