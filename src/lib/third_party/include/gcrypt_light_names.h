/*
 * gcrypt_light_names.h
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

/*
  Names of all the global symbols defined by the builtin gcrypt-light
  implementation (and by the mbedtls code it is based on).

  These symbols must not use the names of the real libraries (libgcrypt,
  libgpg-error, mbedtls): otherwise, in a process where the real library is
  loaded too (for example as an indirect dependency of libpcap), the calls of
  the other libraries might bind to our (incompatible) implementation, and
  vice versa. The code keeps using the original names: this header transparently
  renames them, adding the "ndpi_" prefix.

  This header is used only with gcrypt-light (i.e. not with
  --with-local-libgcrypt): it must be included before any declaration of
  these symbols.
*/

#ifndef GCRYPT_LIGHT_NAMES_H
#define GCRYPT_LIGHT_NAMES_H

#define aes_aesni_has_support                ndpi_aes_aesni_has_support
#define gcry_check_version                   ndpi_gcry_check_version
#define gcry_cipher_authenticate             ndpi_gcry_cipher_authenticate
#define gcry_cipher_checktag                 ndpi_gcry_cipher_checktag
#define gcry_cipher_close                    ndpi_gcry_cipher_close
#define gcry_cipher_ctl                      ndpi_gcry_cipher_ctl
#define gcry_cipher_decrypt                  ndpi_gcry_cipher_decrypt
#define gcry_cipher_encrypt                  ndpi_gcry_cipher_encrypt
#define gcry_cipher_get_algo_keylen          ndpi_gcry_cipher_get_algo_keylen
#define gcry_cipher_open                     ndpi_gcry_cipher_open
#define gcry_cipher_reset                    ndpi_gcry_cipher_reset
#define gcry_cipher_setiv                    ndpi_gcry_cipher_setiv
#define gcry_cipher_setkey                   ndpi_gcry_cipher_setkey
#define gcry_control                         ndpi_gcry_control
#define gcry_errstr                          ndpi_gcry_errstr
#define gcry_md_close                        ndpi_gcry_md_close
#define gcry_md_get_algo                     ndpi_gcry_md_get_algo
#define gcry_md_get_algo_dlen                ndpi_gcry_md_get_algo_dlen
#define gcry_md_open                         ndpi_gcry_md_open
#define gcry_md_read                         ndpi_gcry_md_read
#define gcry_md_reset                        ndpi_gcry_md_reset
#define gcry_md_setkey                       ndpi_gcry_md_setkey
#define gcry_md_write                        ndpi_gcry_md_write
#define gpg_strerror_r                       ndpi_gpg_strerror_r
#define hmac_sha256                          ndpi_hmac_sha256
#define mbedtls_aes_crypt_ecb                ndpi_mbedtls_aes_crypt_ecb
#define mbedtls_aes_free                     ndpi_mbedtls_aes_free
#define mbedtls_aes_init                     ndpi_mbedtls_aes_init
#define mbedtls_aesni_crypt_ecb              ndpi_mbedtls_aesni_crypt_ecb
#define mbedtls_aesni_gcm_mult               ndpi_mbedtls_aesni_gcm_mult
#define mbedtls_aesni_has_support            ndpi_mbedtls_aesni_has_support
#define mbedtls_aesni_inverse_key            ndpi_mbedtls_aesni_inverse_key
#define mbedtls_aesni_setkey_enc             ndpi_mbedtls_aesni_setkey_enc
#define mbedtls_aes_setkey_dec               ndpi_mbedtls_aes_setkey_dec
#define mbedtls_aes_setkey_enc               ndpi_mbedtls_aes_setkey_enc
#define mbedtls_cipher_check_tag             ndpi_mbedtls_cipher_check_tag
#define mbedtls_cipher_crypt                 ndpi_mbedtls_cipher_crypt
#define mbedtls_cipher_definitions           ndpi_mbedtls_cipher_definitions
#define mbedtls_cipher_finish                ndpi_mbedtls_cipher_finish
#define mbedtls_cipher_info_from_string      ndpi_mbedtls_cipher_info_from_string
#define mbedtls_cipher_info_from_type        ndpi_mbedtls_cipher_info_from_type
#define mbedtls_cipher_info_from_values      ndpi_mbedtls_cipher_info_from_values
#define mbedtls_cipher_init                  ndpi_mbedtls_cipher_init
#define mbedtls_cipher_list                  ndpi_mbedtls_cipher_list
#define mbedtls_cipher_reset                 ndpi_mbedtls_cipher_reset
#define mbedtls_cipher_set_iv                ndpi_mbedtls_cipher_set_iv
#define mbedtls_cipher_setkey                ndpi_mbedtls_cipher_setkey
#define mbedtls_cipher_supported             ndpi_mbedtls_cipher_supported
#define mbedtls_cipher_update                ndpi_mbedtls_cipher_update
#define mbedtls_cipher_update_ad             ndpi_mbedtls_cipher_update_ad
#define mbedtls_cipher_write_tag             ndpi_mbedtls_cipher_write_tag
#define mbedtls_gcm_auth_decrypt             ndpi_mbedtls_gcm_auth_decrypt
#define mbedtls_gcm_crypt_and_tag            ndpi_mbedtls_gcm_crypt_and_tag
#define mbedtls_gcm_finish                   ndpi_mbedtls_gcm_finish
#define mbedtls_gcm_free                     ndpi_mbedtls_gcm_free
#define mbedtls_gcm_init                     ndpi_mbedtls_gcm_init
#define mbedtls_gcm_setkey                   ndpi_mbedtls_gcm_setkey
#define mbedtls_gcm_starts                   ndpi_mbedtls_gcm_starts
#define mbedtls_gcm_update                   ndpi_mbedtls_gcm_update
#define mbedtls_gcm_update_ad                ndpi_mbedtls_gcm_update_ad
#define mbedtls_internal_aes_decrypt         ndpi_mbedtls_internal_aes_decrypt
#define mbedtls_internal_aes_encrypt         ndpi_mbedtls_internal_aes_encrypt

#endif /* GCRYPT_LIGHT_NAMES_H */
