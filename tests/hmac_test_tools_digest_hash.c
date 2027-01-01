/*
 * Tools digest hash functions test program
 *
 * Copyright (C) 2011-2027, Joachim Metz <joachim.metz@gmail.com>
 *
 * Refer to AUTHORS for acknowledgements.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include <common.h>
#include <file_stream.h>
#include <narrow_string.h>
#include <system_string.h>
#include <types.h>
#include <wide_string.h>

#if defined( HAVE_STDLIB_H ) || defined( WINAPI )
#include <stdlib.h>
#endif

#include "hmac_test_libcerror.h"
#include "hmac_test_macros.h"
#include "hmac_test_unused.h"

#include "../hmactools/digest_hash.h"

static const uint8_t hmac_test_tools_digest_hash_data[ 16 ] = {
	0x00, 0x01, 0xab, 0xff, 0x90, 0x01, 0x50, 0x98,
	0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d };

static const uint8_t hmac_test_tools_digest_hash_md5_data[ 16 ] = {
	0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0,
	0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72 };

/* Tests the digest_hash_copy_to_string function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_digest_hash_copy_to_string(
     void )
{
	system_character_t md5_string[ 33 ];
	system_character_t string[ 33 ];

	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test regular cases
	 */
	result = digest_hash_copy_to_string(
	          hmac_test_tools_digest_hash_data,
	          4,
	          string,
	          9,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = system_string_compare(
	          string,
	          _SYSTEM_STRING( "0001abff" ),
	          8 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	/* Test the MD5 digest hash of abc
	 */
	result = digest_hash_copy_to_string(
	          hmac_test_tools_digest_hash_md5_data,
	          16,
	          md5_string,
	          33,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = system_string_compare(
	          md5_string,
	          _SYSTEM_STRING( "900150983cd24fb0d6963f7d28e17f72" ),
	          32 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	/* Test a digest hash size of 0
	 */
	result = digest_hash_copy_to_string(
	          hmac_test_tools_digest_hash_data,
	          0,
	          string,
	          1,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "string[ 0 ]",
	 (int) string[ 0 ],
	 0 );

	/* Test error cases
	 */
	result = digest_hash_copy_to_string(
	          NULL,
	          4,
	          string,
	          9,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = digest_hash_copy_to_string(
	          hmac_test_tools_digest_hash_data,
	          (size_t) SSIZE_MAX + 1,
	          string,
	          9,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = digest_hash_copy_to_string(
	          hmac_test_tools_digest_hash_data,
	          4,
	          NULL,
	          9,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = digest_hash_copy_to_string(
	          hmac_test_tools_digest_hash_data,
	          4,
	          string,
	          (size_t) SSIZE_MAX + 1,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = digest_hash_copy_to_string(
	          hmac_test_tools_digest_hash_data,
	          16,
	          string,
	          32,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	return( 0 );
}

/* The main program
 */
#if defined( HAVE_WIDE_SYSTEM_CHARACTER )
int wmain(
     int argc HMAC_TEST_ATTRIBUTE_UNUSED,
     wchar_t * const argv[] HMAC_TEST_ATTRIBUTE_UNUSED )
#else
int main(
     int argc HMAC_TEST_ATTRIBUTE_UNUSED,
     char * const argv[] HMAC_TEST_ATTRIBUTE_UNUSED )
#endif
{
	HMAC_TEST_UNREFERENCED_PARAMETER( argc )
	HMAC_TEST_UNREFERENCED_PARAMETER( argv )

	HMAC_TEST_RUN(
	 "digest_hash_copy_to_string",
	 hmac_test_tools_digest_hash_copy_to_string );

	return( EXIT_SUCCESS );

on_error:
	return( EXIT_FAILURE );
}
