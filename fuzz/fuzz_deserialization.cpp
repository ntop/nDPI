#include "ndpi_api.h"
#include "fuzz_common_code.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "fuzzer/FuzzedDataProvider.h"

/* This fuzzer feeds *untrusted, attacker-controlled* bytes directly to the
 * nDPI TLV deserializer public API (ndpi_init_deserializer_buf() + the
 * deserialize/clone/iterate functions).
 *
 * This is exactly the usage pattern of an embedder that receives nDPI TLV
 * records from the network (e.g. a collector reading them off a socket).
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* To allow memory allocation failures */
  fuzz_set_alloc_callbacks_and_seed(size);

  /* The deserializer needs at least a 2-byte header (version + format) */
  if(size < 2)
    return 0;

  /* ndpi_init_deserializer_buf() does NOT copy the input: it stores the
   * pointer and reads through it in place. Copy into an exactly-sized heap
   * buffer so that any read past the logical end lands in an ASan redzone
   * and is reported, instead of silently hitting valid adjacent memory.
   *
   * Use libc malloc() (not ndpi_malloc()) on purpose: this models the bytes
   * an embedder received off the network, which do not come from nDPI's
   * allocator, and keeps the input buffer present regardless of the
   * allocation-failure injection above (so the truncated-input defects
   * reproduce deterministically). */
  u_int8_t *buf = (u_int8_t *) malloc(size);
  if(buf == NULL)
    return 0;
  memcpy(buf, data, size);

  /* Force a valid version byte (and, most of the time, the TLV format byte) so
   * the header gates don't reject most inputs; everything after them (the TLV
   * records) stays attacker-controlled. */
  buf[0] = 1;
  if(buf[size - 1] & 0x1)
    buf[1] = ndpi_serialization_format_tlv;

  ndpi_deserializer deserializer;
  ndpi_serializer serializer;
  int rc;

  /* 1) Clone the current item into a TLV serializer (ndpi_deserialize_clone_item) */
  if(ndpi_init_deserializer_buf(&deserializer, buf, size) == 0) {
    if(ndpi_init_serializer(&serializer, ndpi_serialization_format_tlv) == 0) {
      ndpi_deserialize_clone_item(&deserializer, &serializer);
      ndpi_term_serializer(&serializer);
    }
  }

  /* 2) Clone the whole stream into a JSON serializer (ndpi_deserialize_clone_all) */
  if(ndpi_init_deserializer_buf(&deserializer, buf, size) == 0) {
    if(ndpi_init_serializer(&serializer, ndpi_serialization_format_json) == 0) {
      ndpi_deserialize_clone_all(&deserializer, &serializer);
      ndpi_term_serializer(&serializer);
    }
  }

  /* 2b) Clone the whole stream into a TLV serializer: string keys read from
   *     the input are not NUL-terminated and must never be strlen()'d */
  if(ndpi_init_deserializer_buf(&deserializer, buf, size) == 0) {
    if(ndpi_init_serializer(&serializer, ndpi_serialization_format_tlv) == 0) {
      ndpi_deserialize_clone_all(&deserializer, &serializer);
      ndpi_term_serializer(&serializer);
    }
  }

  /* 3) Walk the stream with the public iteration API, reading keys/values
   *    according to the advertised types (exercises ndpi_deserialize_next()
   *    and the single_string / single value readers). Bounded to avoid long
   *    loops on adversarial inputs. */
  if(ndpi_init_deserializer_buf(&deserializer, buf, size) == 0) {
    ndpi_serialization_type kt, et;
    unsigned int guard = 0;

    while(guard++ < 1024 &&
          (et = ndpi_deserialize_get_item_type(&deserializer, &kt)) != ndpi_serialization_unknown) {

      /* Read the key */
      if(kt == ndpi_serialization_string) {
        ndpi_string ks;
        ndpi_deserialize_key_string(&deserializer, &ks);
      } else {
        u_int32_t k32;
        ndpi_deserialize_key_uint32(&deserializer, &k32);
      }

      /* Read the value according to its type */
      switch(et) {
      case ndpi_serialization_uint8:
      case ndpi_serialization_uint16:
      case ndpi_serialization_uint32: {
        u_int32_t v; ndpi_deserialize_value_uint32(&deserializer, &v); break;
      }
      case ndpi_serialization_uint64: {
        u_int64_t v; ndpi_deserialize_value_uint64(&deserializer, &v); break;
      }
      case ndpi_serialization_int8:
      case ndpi_serialization_int16:
      case ndpi_serialization_int32: {
        int32_t v; ndpi_deserialize_value_int32(&deserializer, &v); break;
      }
      case ndpi_serialization_int64: {
        int64_t v; ndpi_deserialize_value_int64(&deserializer, &v); break;
      }
      case ndpi_serialization_float: {
        float v; ndpi_deserialize_value_float(&deserializer, &v); break;
      }
      case ndpi_serialization_string:
      case ndpi_serialization_start_of_block:
      case ndpi_serialization_start_of_list: {
        ndpi_string vs; ndpi_deserialize_value_string(&deserializer, &vs); break;
      }
      default:
        break;
      }

      rc = ndpi_deserialize_next(&deserializer);
      if(rc != 0) /* 0 = advanced; "rc <= 0" stopped after the first item */
        break;
    }
  }

  /* 4) The one-pass item API must read the same items as the calls above:
   *    walk the stream with both and abort at the first difference */
  {
    ndpi_deserializer d_old, d_new;

    if(ndpi_init_deserializer_buf(&d_old, buf, size) == 0 &&
       ndpi_init_deserializer_buf(&d_new, buf, size) == 0) {
      ndpi_private_deserializer *p_old = (ndpi_private_deserializer *)&d_old;
      ndpi_private_deserializer *p_new = (ndpi_private_deserializer *)&d_new;
      ndpi_serialization_type kt, et;
      ndpi_deserialized_item item;
      unsigned int guard = 0;

      while(guard++ < 1024) {
        int krc = 0, vrc = 0, rc_old, rc_new;

        et = ndpi_deserialize_get_item_type(&d_old, &kt);
        rc_new = ndpi_deserialize_get_item(&d_new, &item);

        if(et == ndpi_serialization_unknown) {
          if(rc_new != -1) abort(); /* End of the items for both */
          break;
        }

        /* A truncated item: both report it (the old calls on the key or the value) */
        if(kt == ndpi_serialization_string) {
          ndpi_string ks;
          krc = ndpi_deserialize_key_string(&d_old, &ks);
          if(rc_new == 0 && (item.key_type != kt || item.key_str.str_len != ks.str_len ||
                             (ks.str_len && memcmp(item.key_str.str, ks.str, ks.str_len))))
            abort();
        } else if(kt == ndpi_serialization_uint32) {
          u_int32_t k32;
          krc = ndpi_deserialize_key_uint32(&d_old, &k32);
          if(rc_new == 0 && krc == 0 && (item.key_type != kt || item.key_id != k32))
            abort();
        } else if(rc_new == 0 && item.key_type != kt)
          abort();

        switch(et) {
        case ndpi_serialization_uint32: {
          u_int32_t v; vrc = ndpi_deserialize_value_uint32(&d_old, &v);
          if(rc_new == 0 && (item.value_type != et || item.value.uint32_value != v)) abort();
          break;
        }
        case ndpi_serialization_uint64: {
          u_int64_t v; vrc = ndpi_deserialize_value_uint64(&d_old, &v);
          if(rc_new == 0 && (item.value_type != et || item.value.uint64_value != v)) abort();
          break;
        }
        case ndpi_serialization_int32: {
          int32_t v; vrc = ndpi_deserialize_value_int32(&d_old, &v);
          if(rc_new == 0 && (item.value_type != et || item.value.int32_value != v)) abort();
          break;
        }
        case ndpi_serialization_int64: {
          int64_t v; vrc = ndpi_deserialize_value_int64(&d_old, &v);
          if(rc_new == 0 && (item.value_type != et || item.value.int64_value != v)) abort();
          break;
        }
        case ndpi_serialization_float: {
          float v; vrc = ndpi_deserialize_value_float(&d_old, &v);
          if(rc_new == 0 && (item.value_type != et || memcmp(&item.value.float_value, &v, sizeof(v)))) abort();
          break;
        }
        case ndpi_serialization_string: {
          ndpi_string vs; vrc = ndpi_deserialize_value_string(&d_old, &vs);
          if(rc_new == 0 && (item.value_type != et || item.value.string_value.str_len != vs.str_len ||
                             (vs.str_len && memcmp(item.value.string_value.str, vs.str, vs.str_len))))
            abort();
          break;
        }
        default:
          if(rc_new == 0 && item.value_type != et) abort();
          break;
        }

        /* Same position after the move (or both fail on a truncated item) */
        rc_old = ndpi_deserialize_next(&d_old);
        if(rc_new == 0) rc_new = ndpi_deserialize_next_item(&d_new, &item);

        if((rc_old == 0) != (rc_new == 0)) abort();
        if(rc_old != 0) break;
        if(p_old->status.buffer.size_used != p_new->status.buffer.size_used) abort();
        (void)krc, (void)vrc;
      }
    }
  }

  free(buf);

  return 0;
}
