/*
 * unit.c
 *
 * Copyright (C) 2019-20 - ntop.org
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

#ifdef __linux__
#include <sched.h>
#endif /* linux */

#ifdef WIN32
#include <winsock2.h>
#include <process.h>
#include <io.h>
#else
#include <getopt.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/mman.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <search.h>
#include <pcap.h>
#include <signal.h>
#include <pthread.h>
#include <assert.h>
#include <math.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <libgen.h>

#include "ndpi_config.h"
#include "ndpi_api.h"
#include "ndpi_main.h"
#include "ndpi_define.h"

#include "json.h" /* JSON-C */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static int verbose = 0;

/* *********************************************** */

#define FLT_MAX 3.402823466e+38F

int serializerUnitTest() {
  ndpi_serializer serializer, serializer_cloned, deserializer;
  int i, loop_id;
  ndpi_serialization_format fmt = {0};
  u_int32_t buffer_len;
  char *buffer;
  enum json_tokener_error jerr;
  json_object *j;

  memset(&serializer, 0, sizeof(serializer));
  memset(&serializer_cloned, 0, sizeof(serializer_cloned));
  memset(&deserializer, 0, sizeof(deserializer));
  
  for(loop_id=0; loop_id<3; loop_id++) {
    switch(loop_id) {
    case 0:
      if (verbose) printf("--- TLV test ---\n");
      fmt = ndpi_serialization_format_tlv;
      break;

    case 1:
      if (verbose) printf("--- JSON test ---\n");
      fmt = ndpi_serialization_format_json;
      break;

    case 2:
      if (verbose) printf("--- CSV test ---\n");
      fmt = ndpi_serialization_format_csv;
      break;
    }
    assert(ndpi_init_serializer(&serializer, fmt) != -1);

    for(i=0; i<16; i++) {
      char kbuf[32], vbuf[32];
      int j = 0;
      ndpi_snprintf(vbuf, sizeof(vbuf), "Value %d \t with special chars:\n$!@?", i);
      assert(ndpi_serialize_uint32_uint32(&serializer, j++, i*i) != -1);
      assert(ndpi_serialize_uint32_string(&serializer, j++, "Data") != -1);
      ndpi_snprintf(kbuf, sizeof(kbuf), "Key %d", j++);
      assert(ndpi_serialize_string_string(&serializer, kbuf, vbuf) != -1);
      ndpi_snprintf(kbuf, sizeof(kbuf), "Key %d", j++);
      assert(ndpi_serialize_string_uint32(&serializer, kbuf, i*i) != -1);
      ndpi_snprintf(kbuf, sizeof(kbuf), "Key %d", j++);
      assert(ndpi_serialize_string_float(&serializer,  kbuf, (float)(i*i), "%f") != -1);
      if (fmt != ndpi_serialization_format_tlv) {
        ndpi_snprintf(kbuf, sizeof(kbuf), "Key %d", j++);
        assert(ndpi_serialize_string_double(&serializer, kbuf, ((double)(FLT_MAX))*2, "%lf") != -1);
      }
      ndpi_snprintf(kbuf, sizeof(kbuf), "Key %d", j++);
      assert(ndpi_serialize_string_int64(&serializer,  kbuf, INT64_MAX) != -1);
      assert(ndpi_serialize_string_string(&serializer, "utf-8", "küche") != -1);
      if ((i&0x3) == 0x3) ndpi_serialize_end_of_record(&serializer);
    }

    if (fmt == ndpi_serialization_format_json) {
      assert(ndpi_serialize_start_of_list(&serializer, "List") != -1);

      for(i=0; i<4; i++) {
	char kbuf[32], vbuf[32];
	ndpi_snprintf(kbuf, sizeof(kbuf), "Ignored");
	ndpi_snprintf(vbuf, sizeof(vbuf), "Item %d", i);
	assert(ndpi_serialize_uint32_uint32(&serializer, i, i*i) != -1);
	assert(ndpi_serialize_string_string(&serializer, kbuf, vbuf) != -1);
	assert(ndpi_serialize_string_float(&serializer,  kbuf, (float)(i*i), "%f") != -1);
      }
      assert(ndpi_serialize_end_of_list(&serializer) != -1);
      assert(ndpi_serialize_string_string(&serializer, "Last", "Ok") != -1);

      buffer = ndpi_serializer_get_buffer(&serializer, &buffer_len);

      if(verbose)
	printf("%s\n", buffer);

      /* Decoding JSON to validate syntax */
      jerr = json_tokener_success;
      j = json_tokener_parse_verbose(buffer, &jerr);
      if (j == NULL) {
        printf("%s: ERROR (json validation failed: `%s')\n",
               __func__, json_tokener_error_desc(jerr));
        return -1;
      } else {
        /* Validation ok */
        json_object_put(j);
      }

    } else if (fmt == ndpi_serialization_format_csv) {
      if(verbose) {

	buffer_len = 0;
	buffer = ndpi_serializer_get_header(&serializer, &buffer_len);
	printf("%s\n", buffer);

	buffer_len = 0;
	buffer = ndpi_serializer_get_buffer(&serializer, &buffer_len);
	printf("%s\n", buffer);
      }

    } else {
      if(verbose)
	printf("Serialization size: %u\n", ndpi_serializer_get_buffer_len(&serializer));

      assert(ndpi_init_deserializer(&deserializer, &serializer) != -1);

      while(1) {
	ndpi_serialization_type kt, et;

	et = ndpi_deserialize_get_item_type(&deserializer, &kt);

	if(et == ndpi_serialization_unknown) {
	  break;
        } else if(et == ndpi_serialization_end_of_record) {
          if (verbose) printf("EOR\n");
	} else {
	  u_int32_t k32, v32;
          int64_t v64;
	  ndpi_string ks, vs;
	  float vf;
	  double vd;

	  switch(kt) {
          case ndpi_serialization_uint32:
            ndpi_deserialize_key_uint32(&deserializer, &k32);
	    if(verbose) printf("%u=", k32);
	    break;
          case ndpi_serialization_string:
            ndpi_deserialize_key_string(&deserializer, &ks);
            if (verbose) {
              u_int8_t bkp = ks.str[ks.str_len];
	      ks.str[ks.str_len] = '\0';
              printf("%s=", ks.str);
	      ks.str[ks.str_len] = bkp;
            }
	    break;
          default:
            printf("%s: ERROR Unsupported TLV key type %u (value type %u)\n", __func__, kt, et);
	    return -1;
	  }

	  switch(et) {
          case ndpi_serialization_uint32:
	    assert(ndpi_deserialize_value_uint32(&deserializer, &v32) != -1);
	    if(verbose) printf("%u\n", v32);
	    break;

          case ndpi_serialization_int64:
	    assert(ndpi_deserialize_value_int64(&deserializer, &v64) != -1);
	    if(verbose) printf("%" PRId64 "\n", v64);
	    break;

          case ndpi_serialization_string:
	    assert(ndpi_deserialize_value_string(&deserializer, &vs) != -1);
	    if(verbose) {
	      u_int8_t bkp = vs.str[vs.str_len];
	      vs.str[vs.str_len] = '\0';
	      printf("%s\n", vs.str);
	      vs.str[vs.str_len] = bkp;
	    }
	    break;

          case ndpi_serialization_float:
	    assert(ndpi_deserialize_value_float(&deserializer, &vf) != -1);
	    if(verbose) printf("%f\n", vf);
	    break;

          case ndpi_serialization_double:
	    assert(ndpi_deserialize_value_double(&deserializer, &vd) != -1);
	    if(verbose) printf("%lf\n", vd);
	    break;

          default:
	    if (verbose) printf("\n");
            printf("%s: ERROR Unsupported TLV value type %u (key type %u)\n", __func__, et, kt);
	    return -1;
	  }
	}

	ndpi_deserialize_next(&deserializer);
      }

      /* Converting from TLV to JSON */

      assert(ndpi_init_deserializer(&deserializer, &serializer) != -1);
      assert(ndpi_init_serializer(&serializer_cloned, ndpi_serialization_format_json) != -1);
      assert(ndpi_deserialize_clone_all(&deserializer, &serializer_cloned) == 0);

      buffer = ndpi_serializer_get_buffer(&serializer_cloned, &buffer_len);
      if(verbose)
        printf("TLV->JSON: %s\n", buffer);

      ndpi_term_serializer(&serializer_cloned);
    }

    ndpi_term_serializer(&serializer);
  }

  printf("%30s                      OK\n", __func__);
  return 0;
}

/* *********************************************** */

/* JSON: a tiny initial buffer must not change the output */
int serializerJsonSmallBufferUnitTest(void)
{
  ndpi_serializer serializer, ref;
  u_int32_t buffer_len, ref_len;
  char *buffer, *ref_buffer;

  assert(ndpi_init_serializer_ll(&ref, ndpi_serialization_format_json, 256) != -1);
  assert(ndpi_serialize_string_uint32(&ref, "a", 1) != -1);
  assert(ndpi_serialize_string_string(&ref, "b", "x") != -1);
  assert(ndpi_serialize_end_of_record(&ref) != -1);
  ref_buffer = ndpi_serializer_get_buffer(&ref, &ref_len);

  assert(ndpi_init_serializer_ll(&serializer, ndpi_serialization_format_json, 3) != -1);
  assert(ndpi_serialize_string_uint32(&serializer, "a", 1) != -1);
  assert(ndpi_serialize_string_string(&serializer, "b", "x") != -1);
  assert(ndpi_serialize_end_of_record(&serializer) != -1);
  buffer = ndpi_serializer_get_buffer(&serializer, &buffer_len);

  if(buffer_len != ref_len || memcmp(buffer, ref_buffer, ref_len) != 0) {
    printf("%s: ERROR: output with a 3 bytes initial buffer: %.*s, expected: %.*s\n",
           __func__, (int)buffer_len, buffer, (int)ref_len, ref_buffer);
    return -1;
  }

  ndpi_term_serializer(&serializer);
  ndpi_term_serializer(&ref);

  printf("%30s                      OK\n", __func__);
  return 0;
}

/* *********************************************** */

/* The CSV fast path of ndpi_serialize_string_string_len() used to size the
   buffer growth request in u_int16_t: a value of exactly 65535 bytes wrapped
   "value_len + 1" to 0, skipping the growth, and the following needed-- re-wrapped
   it to 65535, resulting in an out-of-bounds heap write (and in a size_used
   larger than buffer.size, corrupting every later write on the serializer). */
int serializerCsvMaxLengthUnitTest(void)
{
  ndpi_serializer serializer;
  char *value, *buffer;
  u_int32_t buffer_len, i;

  /* Default buffer is NDPI_SERIALIZER_DEFAULT_BUFFER_SIZE bytes: the values
     below force the growth path */
  assert(ndpi_init_serializer(&serializer, ndpi_serialization_format_csv) != -1);

  value = (char*)malloc(0xFFFF + 2);
  if(value == NULL)
    return -1;

  /* Longest value the u_int16_t API can represent: must grow the buffer and
     copy the whole value in bounds */
  memset(value, 'a', 0xFFFF), value[0xFFFF] = '\0';
  if(ndpi_serialize_string_string(&serializer, "server_names", value) == -1) {
    printf("%s: ERROR cannot serialize a 0xFFFF long value\n", __func__);
    free(value);
    return -1;
  }

  /* One byte longer than the API can represent: must fail instead of being
     silently truncated to (len % 65536) */
  value[0xFFFF] = 'a', value[0xFFFF + 1] = '\0';
  if(ndpi_serialize_string_string(&serializer, "too_long", value) != -1) {
    printf("%s: ERROR a 0x10000 long value must be rejected\n", __func__);
    free(value);
    return -1;
  }
  value[0xFFFF] = '\0';

  /* The serializer must still be usable after the max length value */
  if(ndpi_serialize_string_string(&serializer, "after", "ok") == -1) {
    printf("%s: ERROR serializer unusable after the max length value\n", __func__);
    free(value);
    return -1;
  }

  buffer = ndpi_serializer_get_buffer(&serializer, &buffer_len);
  if(buffer_len != 0xFFFF + 1 /* separator */ + 2 /* "ok" */) {
    printf("%s: ERROR bad buffer len %u\n", __func__, buffer_len);
    free(value);
    return -1;
  }

  for(i=0; i<0xFFFF; i++) {
    if(buffer[i] != 'a') {
      printf("%s: ERROR bad content at offset %u\n", __func__, i);
      free(value);
      return -1;
    }
  }

  if((buffer[0xFFFF] != ',') || (buffer[0xFFFF + 1] != 'o') || (buffer[0xFFFF + 2] != 'k')) {
    printf("%s: ERROR bad fields trailer\n", __func__);
    free(value);
    return -1;
  }

  free(value);
  ndpi_term_serializer(&serializer);

  printf("%30s                      OK\n", __func__);
  return 0;
}

/* *********************************************** */

/* JSON: writing after ndpi_serializer_set_buffer_len(s, 0) must stay inside the buffer */
int serializerJsonSetBufferLenUnitTest(void)
{
  ndpi_serialization_format fmts[] = { ndpi_serialization_format_json, ndpi_serialization_format_multiline_json };
  ndpi_serializer serializer;
  u_int32_t buffer_len;
  u_int i;

  for(i = 0; i < sizeof(fmts) / sizeof(fmts[0]); i++) {
    /* Key/value write */
    assert(ndpi_init_serializer(&serializer, fmts[i]) != -1);
    assert(ndpi_serializer_set_buffer_len(&serializer, 0) == 0);
    assert(ndpi_serialize_string_uint32(&serializer, "a", 1) != -1);
    ndpi_serializer_get_buffer(&serializer, &buffer_len);
    if(buffer_len > ndpi_serializer_get_internal_buffer_size(&serializer)) {
      printf("%s: ERROR: bad buffer len %u after set_buffer_len(0)\n", __func__, buffer_len);
      return -1;
    }
    ndpi_term_serializer(&serializer);
  }

  /* Raw record */
  assert(ndpi_init_serializer(&serializer, ndpi_serialization_format_json) != -1);
  assert(ndpi_serializer_set_buffer_len(&serializer, 0) == 0);
  assert(ndpi_serialize_raw_record(&serializer, (u_char *)"{}", 2) != -1);
  ndpi_serializer_get_buffer(&serializer, &buffer_len);
  if(buffer_len > ndpi_serializer_get_internal_buffer_size(&serializer)) {
    printf("%s: ERROR: bad buffer len %u after raw record\n", __func__, buffer_len);
    return -1;
  }
  ndpi_term_serializer(&serializer);

  /* Snapshot and rollback */
  assert(ndpi_init_serializer(&serializer, ndpi_serialization_format_json) != -1);
  assert(ndpi_serializer_set_buffer_len(&serializer, 0) == 0);
  ndpi_serializer_create_snapshot(&serializer);
  ndpi_serializer_rollback_snapshot(&serializer);
  if(ndpi_serializer_get_buffer_len(&serializer) != 0) {
    printf("%s: ERROR: bad buffer len after rollback\n", __func__);
    return -1;
  }
  ndpi_term_serializer(&serializer);

  printf("%30s                      OK\n", __func__);
  return 0;
}

/* *********************************************** */

/* ndpi_reset_serializer() must bring the serializer back to its initial state */
int serializerResetUnitTest(void)
{
  ndpi_serializer serializer, fresh;
  u_int32_t buffer_len, fresh_len;
  char *buffer, *fresh_buffer;

  /* TLV: the header is restored even if overwritten after set_buffer_len() */
  assert(ndpi_init_serializer(&fresh, ndpi_serialization_format_tlv) != -1);
  assert(ndpi_serialize_string_uint32(&fresh, "a", 101) != -1);
  assert(ndpi_serialize_end_of_record(&fresh) != -1);
  fresh_buffer = ndpi_serializer_get_buffer(&fresh, &fresh_len);

  assert(ndpi_init_serializer(&serializer, ndpi_serialization_format_tlv) != -1);
  assert(ndpi_serializer_set_buffer_len(&serializer, 0) == 0);
  assert(ndpi_serialize_uint32_uint32(&serializer, 3, 33) != -1);
  ndpi_reset_serializer(&serializer);
  assert(ndpi_serialize_string_uint32(&serializer, "a", 101) != -1);
  assert(ndpi_serialize_end_of_record(&serializer) != -1);
  buffer = ndpi_serializer_get_buffer(&serializer, &buffer_len);
  if(buffer_len != fresh_len || memcmp(buffer, fresh_buffer, fresh_len) != 0) {
    printf("%s: ERROR: TLV output after reset differs from a fresh serializer\n", __func__);
    return -1;
  }
  ndpi_term_serializer(&serializer);
  ndpi_term_serializer(&fresh);

  /* A snapshot taken before the reset can not be restored after it */
  assert(ndpi_init_serializer(&serializer, ndpi_serialization_format_tlv) != -1);
  assert(ndpi_serialize_uint32_uint32(&serializer, 1, 11) != -1);
  ndpi_serializer_create_snapshot(&serializer);
  assert(ndpi_serialize_uint32_uint32(&serializer, 2, 22) != -1);
  ndpi_reset_serializer(&serializer);
  ndpi_serializer_rollback_snapshot(&serializer);
  buffer = ndpi_serializer_get_buffer(&serializer, &buffer_len);
  if(buffer_len != 2) {
    printf("%s: ERROR: rollback after reset restored a pre-reset snapshot\n", __func__);
    return -1;
  }
  ndpi_term_serializer(&serializer);

  /* CSV: the skip_header hint is preserved across reset */
  assert(ndpi_init_serializer(&serializer, ndpi_serialization_format_csv) != -1);
  ndpi_serializer_skip_header(&serializer);
  ndpi_reset_serializer(&serializer);
  assert(ndpi_serialize_string_uint32(&serializer, "a", 101) != -1);
  assert(ndpi_serialize_end_of_record(&serializer) != -1);
  buffer_len = 0;
  ndpi_serializer_get_header(&serializer, &buffer_len);
  if(buffer_len != 0) {
    printf("%s: ERROR: CSV header built after reset despite skip_header\n", __func__);
    return -1;
  }
  ndpi_term_serializer(&serializer);

  /* CSV: without the hint, the header is built again after reset */
  assert(ndpi_init_serializer(&serializer, ndpi_serialization_format_csv) != -1);
  assert(ndpi_serialize_string_uint32(&serializer, "a", 101) != -1);
  assert(ndpi_serialize_end_of_record(&serializer) != -1);
  ndpi_reset_serializer(&serializer);
  assert(ndpi_serialize_string_uint32(&serializer, "b", 102) != -1);
  assert(ndpi_serialize_end_of_record(&serializer) != -1);
  buffer_len = 0;
  buffer = ndpi_serializer_get_header(&serializer, &buffer_len);
  if(buffer_len != 1 || buffer[0] != 'b') {
    printf("%s: ERROR: CSV header not rebuilt after reset\n", __func__);
    return -1;
  }
  ndpi_term_serializer(&serializer);

  printf("%30s                      OK\n", __func__);
  return 0;
}

/* *********************************************** */

/* TLV: ndpi_serialize_end_of_list() must succeed when the buffer is exactly full */
int serializerTlvEndOfListUnitTest(void)
{
  ndpi_serializer serializer;
  u_char record[512];
  u_int32_t size, used;

  memset(record, 'a', sizeof(record));
  assert(ndpi_init_serializer(&serializer, ndpi_serialization_format_tlv) != -1);
  assert(ndpi_serialize_start_of_list(&serializer, "l") != -1);
  assert(ndpi_serialize_uint32_uint32(&serializer, 1, 1) != -1);

  /* Fill the buffer up to its last byte (a TLV raw record takes one more byte) */
  size = ndpi_serializer_get_internal_buffer_size(&serializer);
  used = ndpi_serializer_get_buffer_len(&serializer);
  assert(size > used + 1 && size - used - 1 <= sizeof(record));
  assert(ndpi_serialize_raw_record(&serializer, record, size - used - 1) != -1);
  assert(ndpi_serializer_get_buffer_len(&serializer) == ndpi_serializer_get_internal_buffer_size(&serializer));

  if(ndpi_serialize_end_of_list(&serializer) != 0) {
    printf("%s: ERROR: end_of_list failed on a full buffer\n", __func__);
    return -1;
  }
  if(ndpi_serializer_get_buffer_len(&serializer) != size + 1) {
    printf("%s: ERROR: end_of_list not written\n", __func__);
    return -1;
  }

  ndpi_term_serializer(&serializer);

  printf("%30s                      OK\n", __func__);
  return 0;
}

/* *********************************************** */

int serializeProtoUnitTest(void)
{
  ndpi_serializer serializer;
  int loop_id;
  ndpi_serialization_format fmt = {0};
  u_int32_t buffer_len;
  char * buffer;

  for(loop_id=0; loop_id<3; loop_id++) {
    switch(loop_id) {
    case 0:
      if (verbose) printf("--- TLV test ---\n");
      fmt = ndpi_serialization_format_tlv;
      break;

    case 1:
      if (verbose) printf("--- JSON test ---\n");
      fmt = ndpi_serialization_format_json;
      break;

    case 2:
      if (verbose) printf("--- CSV test ---\n");
      fmt = ndpi_serialization_format_csv;
      break;
    }
    assert(ndpi_init_serializer(&serializer, fmt) != -1);

    ndpi_protocol ndpi_proto;
    ndpi_risk risks = 0;

    ndpi_proto.proto.master_protocol = NDPI_PROTOCOL_TLS,
      ndpi_proto.proto.app_protocol = NDPI_PROTOCOL_FACEBOOK,
      ndpi_proto.protocol_by_ip = NDPI_PROTOCOL_FACEBOOK,
      ndpi_proto.category = NDPI_PROTOCOL_CATEGORY_SOCIAL_NETWORK,
      ndpi_proto.breed = NDPI_PROTOCOL_FUN;
       
    NDPI_SET_BIT(risks, NDPI_MALFORMED_PACKET);
    NDPI_SET_BIT(risks, NDPI_TLS_WEAK_CIPHER);
    NDPI_SET_BIT(risks, NDPI_TLS_OBSOLETE_VERSION);
    NDPI_SET_BIT(risks, NDPI_TLS_SELFSIGNED_CERTIFICATE);
    ndpi_serialize_proto(ndpi_info_mod, &serializer, risks, NDPI_CONFIDENCE_DPI, ndpi_proto);
    assert(ndpi_serialize_string_float(&serializer,  "float", FLT_MAX, "%f") != -1);
    if (fmt != ndpi_serialization_format_tlv)
      assert(ndpi_serialize_string_double(&serializer,  "double", ((double)(FLT_MAX))*2, "%lf") != -1);

    if (fmt == ndpi_serialization_format_json)
    {
      buffer_len = 0;
      buffer = ndpi_serializer_get_buffer(&serializer, &buffer_len);
#ifndef WIN32
      char const * const expected_json_str = "{\"flow_risk\": {\"6\": {\"risk\":\"Self-signed Cert\",\"severity\":\"High\",\"risk_score\": {\"total\":300,\"client\":270,\"server\":30}},\"7\": {\"risk\":\"Obsolete TLS (v1.1 or older)\",\"severity\":\"High\",\"risk_score\": {\"total\":310,\"client\":275,\"server\":35}},\"8\": {\"risk\":\"Weak TLS Cipher\",\"severity\":\"High\",\"risk_score\": {\"total\":150,\"client\":135,\"server\":15}},\"17\": {\"risk\":\"Malformed Packet\",\"severity\":\"Low\",\"risk_score\": {\"total\":160,\"client\":80,\"server\":80}}},\"confidence\": {\"6\":\"DPI\"},\"proto\":\"TLS.Facebook\",\"proto_id\":\"91.119\",\"proto_by_ip\":\"Facebook\",\"proto_by_ip_id\":119,\"encrypted\":1,\"breed\":\"Fun\",\"category_id\":6,\"category\":\"SocialNetwork\",\"float\":340282346638528859811704183484516925440.000000,\"double\":680564693277057719623408366969033850880.000000}";

      if (strncmp(buffer, expected_json_str, buffer_len) != 0)
      {
        printf("%s: ERROR: expected JSON str: \"%s\"\n", __func__, expected_json_str);
        printf("%s: ERROR: got JSON str.....: \"%.*s\"\n", __func__, (int)buffer_len, buffer);
        return -1;
      }
#endif

      if(verbose)
        printf("%s\n", buffer);

      /* Decoding JSON to validate syntax */
      enum json_tokener_error jerr = json_tokener_success;
      json_object * const j = json_tokener_parse_verbose(buffer, &jerr);
      if (j == NULL) {
        printf("%s: ERROR (json validation failed: `%s')\n",
               __func__, json_tokener_error_desc(jerr));
        return -1;
      } else {
        /* Validation ok */
        json_object_put(j);
      }
    } else if (fmt == ndpi_serialization_format_csv)
    {
      char const * const expected_csv_hdr_str = "risk,severity,total,client,server,risk,severity,total,client,server,risk,severity,total,client,server,risk,severity,total,client,server,6,proto,proto_id,proto_by_ip,proto_by_ip_id,encrypted,breed,category_id,category,float,double";
      buffer_len = 0;
      buffer = ndpi_serializer_get_header(&serializer, &buffer_len);
      assert(buffer != NULL && buffer_len != 0);
      if (verbose)
        printf("%s\n", buffer);
      if (strncmp(buffer, expected_csv_hdr_str, buffer_len) != 0)
      {
        printf("%s: ERROR: expected CSV str: \"%s\"\n", __func__, expected_csv_hdr_str);
        printf("%s: ERROR: got CSV str.....: \"%.*s\"\n", __func__, (int)buffer_len, buffer);
      }

#ifndef WIN32
      char const * const expected_csv_buf_str = "Self-signed Cert,High,300,270,30,Obsolete TLS (v1.1 or older),High,310,275,35,Weak TLS Cipher,High,150,135,15,Malformed Packet,Low,160,80,80,DPI,TLS.Facebook,91.119,Facebook,119,1,Fun,6,SocialNetwork,340282346638528859811704183484516925440.000000,680564693277057719623408366969033850880.000000";
      buffer_len = 0;
      buffer = ndpi_serializer_get_buffer(&serializer, &buffer_len);
      assert(buffer != NULL && buffer_len != 0);
      if (verbose)
          printf("%s\n", buffer);
      if (strncmp(buffer, expected_csv_buf_str, buffer_len) != 0)
      {
        printf("%s: ERROR: expected CSV str: \"%s\"\n", __func__, expected_csv_buf_str);
        printf("%s: ERROR: got CSV str.....: \"%.*s\"\n", __func__, (int)buffer_len, buffer);
      }
#endif
    }

    ndpi_term_serializer(&serializer);
  }

  printf("%30s                      OK\n", __func__);

  return 0;
}

/* *********************************************** */

static const ndpi_risk_enum risk_info_test_risks[MAX_NUM_RISK_INFOS + 1] = {
  NDPI_TLS_SELFSIGNED_CERTIFICATE,
  NDPI_TLS_OBSOLETE_VERSION,
  NDPI_TLS_WEAK_CIPHER,
  NDPI_TLS_CERTIFICATE_EXPIRED,
  NDPI_TLS_CERTIFICATE_MISMATCH,
  NDPI_HTTP_SUSPICIOUS_USER_AGENT,
  NDPI_NUMERIC_IP_HOST,
  NDPI_HTTP_SUSPICIOUS_URL,
  NDPI_HTTP_SUSPICIOUS_HEADER
};

static int configureRiskInfoUnitTest(void) {
  u_int i;

  for(i = 0; i < sizeof(risk_info_test_risks) / sizeof(risk_info_test_risks[0]); i++) {
    char param[64];

    snprintf(param, sizeof(param), "flow_risk.%u", (unsigned)risk_info_test_risks[i]);
    if(ndpi_set_config(ndpi_info_mod, NULL, param, "enable") != NDPI_CFG_OK)
      return -1;

    snprintf(param, sizeof(param), "flow_risk.%u.info", (unsigned)risk_info_test_risks[i]);
    if(ndpi_set_config(ndpi_info_mod, NULL, param, "enable") != NDPI_CFG_OK)
      return -1;
  }

  return 0;
}

static int riskInfosUnitTest(void) {
  struct ndpi_flow_struct flow;
  char output[256];
  u_int i;

  memset(&flow, 0, sizeof(flow));
  if(flow.core.risk_infos != NULL || flow.core.num_risk_infos != 0 ||
     ndpi_get_flow_risk_info(&flow, output, sizeof(output), 0) != NULL) {
    printf("%s: ERROR: a new zero-risk flow has risk information\n", __func__);
    return -1;
  }
  ndpi_free_flow_core_data(&flow.core);
  if(flow.core.risk_infos != NULL || flow.core.num_risk_infos != 0) {
    printf("%s: ERROR: empty-flow cleanup changed risk-info state incorrectly\n", __func__);
    return -1;
  }

  for(i = 0; i < MAX_NUM_RISK_INFOS + 1; i++) {
    char message[32];
    u_int expected_count = (i < MAX_NUM_RISK_INFOS) ? i + 1 : MAX_NUM_RISK_INFOS;

    snprintf(message, sizeof(message), "risk-info-%u", i);
    ndpi_set_risk(ndpi_info_mod, &flow.core, risk_info_test_risks[i], message);
    if(flow.core.num_risk_infos != expected_count ||
       (expected_count != 0 && flow.core.risk_infos == NULL)) {
      printf("%s: ERROR: allocation/count mismatch after risk %u (count=%u)\n",
             __func__, i, flow.core.num_risk_infos);
      ndpi_free_flow_core_data(&flow.core);
      return -1;
    }
  }

  for(i = 0; i < MAX_NUM_RISK_INFOS; i++) {
    char expected[32];

    snprintf(expected, sizeof(expected), "risk-info-%u", i);
    if(flow.core.risk_infos[i].id != risk_info_test_risks[i] ||
       flow.core.risk_infos[i].info == NULL ||
       strcmp(flow.core.risk_infos[i].info, expected) != 0) {
      printf("%s: ERROR: risk-info entry %u is incorrect\n", __func__, i);
      ndpi_free_flow_core_data(&flow.core);
      return -1;
    }
  }

  ndpi_free_flow_data(&flow);
  if(flow.core.risk_infos != NULL || flow.core.num_risk_infos != 0) {
    printf("%s: ERROR: flow cleanup did not release risk info\n", __func__);
    return -1;
  }
  ndpi_free_flow_data(&flow);

  memset(&flow, 0, sizeof(flow));
  ndpi_set_risk(ndpi_info_mod, &flow.core, risk_info_test_risks[0], "allowed-risk");
  ndpi_set_risk(ndpi_info_mod, &flow.core, risk_info_test_risks[1], "masked-risk");
  flow.core.risk_mask = (ndpi_risk)1 << risk_info_test_risks[0];
  flow.core.host_risk_mask_evaluated = 1;
  flow.core.ip_risk_mask_evaluated = 1;
  ndpi_handle_risk_exceptions(ndpi_info_mod, &flow.core);

  if(flow.core.num_risk_infos != 1 ||
     flow.core.risk_infos[0].id != risk_info_test_risks[0] ||
     ndpi_isset_risk(&flow.core, risk_info_test_risks[1])) {
    printf("%s: ERROR: exception mask left a filtered risk detail\n", __func__);
    ndpi_free_flow_core_data(&flow.core);
    return -1;
  }

  ndpi_set_risk(ndpi_info_mod, &flow.core, risk_info_test_risks[1], "masked-after-exception");
  if(flow.core.num_risk_infos != 1 ||
     ndpi_get_flow_risk_info(&flow, output, sizeof(output), 0) == NULL ||
     strstr(output, "masked") != NULL || strstr(output, "allowed-risk") == NULL) {
    printf("%s: ERROR: a masked risk was stored or reported\n", __func__);
    ndpi_free_flow_core_data(&flow.core);
    return -1;
  }

  ndpi_unset_risk(ndpi_info_mod, &flow.core, risk_info_test_risks[0]);
  if(flow.core.num_risk_infos != 0) {
    printf("%s: ERROR: unset risk retained its detail\n", __func__);
    ndpi_free_flow_core_data(&flow.core);
    return -1;
  }
  ndpi_free_flow_core_data(&flow.core);

  memset(&flow, 0, sizeof(flow));
  flow.core.risk_mask = (ndpi_risk)1 << risk_info_test_risks[0];
  flow.core.ip_risk_mask_evaluated = 1;
  ndpi_set_risk(ndpi_info_mod, &flow.core, risk_info_test_risks[0], "ip-allowed-risk");
  ndpi_set_risk(ndpi_info_mod, &flow.core, risk_info_test_risks[1], "ip-masked-risk");
  if(flow.core.num_risk_infos != 1 ||
     flow.core.risk_infos[0].id != risk_info_test_risks[0] ||
     ndpi_isset_risk(&flow.core, risk_info_test_risks[1]) ||
     ndpi_get_flow_risk_info(&flow, output, sizeof(output), 0) == NULL ||
     strstr(output, "ip-masked") != NULL || strstr(output, "ip-allowed-risk") == NULL) {
    printf("%s: ERROR: IP exception mask retained a filtered risk/detail\n", __func__);
    ndpi_free_flow_core_data(&flow.core);
    return -1;
  }
  ndpi_free_flow_data(&flow);

  printf("%30s                      OK\n", __func__);
  return 0;
}

/* *********************************************** */

int main(int argc, char **argv) {
#ifndef WIN32
  int c;
#endif
  (void)argc;
  (void)argv;
  
  if (ndpi_get_api_version() != NDPI_API_VERSION) {
    printf("nDPI Library version mismatch: please make sure this code and the nDPI library are in sync\n");
    return -1;
  }

  ndpi_info_mod = ndpi_init_detection_module(NULL, NDPI_LICENSE_NOT_FOR_PROFIT_LGPL);

  if (ndpi_info_mod == NULL)
    return -1;

  if(configureRiskInfoUnitTest() != 0) {
    printf("Unable to configure flow-risk info unit test\n");
    return -1;
  }

  if(ndpi_finalize_initialization(ndpi_info_mod) != 0)
    return -1;

/*
 * If we want argument parsing on Windows,
 * we need to re-implement it as Windows has no such function.
 */
#ifndef WIN32
  while((c = getopt(argc, argv, "vh")) != -1) {
    switch(c) {
    case 'v':
      verbose = 1;
      break;
      
    default:
      printf("Usage: unit [-v] [-h]\n");
      return(0);
    }
  }
#else
  verbose = 0;
#endif
    
  /* Tests */
  if (serializerUnitTest() != 0) return -1;
  if (serializerJsonSetBufferLenUnitTest() != 0) return -1;
  if (serializerCsvMaxLengthUnitTest() != 0) return -1;
  if (serializerJsonSmallBufferUnitTest() != 0) return -1;
  if (serializerResetUnitTest() != 0) return -1;
  if (serializerTlvEndOfListUnitTest() != 0) return -1;
  if (serializeProtoUnitTest() != 0) return -1;
  if (riskInfosUnitTest() != 0) return -1;

  return 0;
}
