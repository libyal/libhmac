/*
 * Tools byte size string functions test program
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

#include "../hmactools/byte_size_string.h"

/* Tests the byte_size_string_create function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_byte_size_string_create(
     void )
{
	system_character_t byte_size_string[ 32 ];

	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test regular cases
	 */
	result = byte_size_string_create(
	          byte_size_string,
	          32,
	          (uint64_t) 0,
	          BYTE_SIZE_STRING_UNIT_MEGABYTE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = system_string_compare(
	          byte_size_string,
	          _SYSTEM_STRING( "0 B" ),
	          3 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	result = byte_size_string_create(
	          byte_size_string,
	          32,
	          (uint64_t) 999,
	          BYTE_SIZE_STRING_UNIT_MEGABYTE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = system_string_compare(
	          byte_size_string,
	          _SYSTEM_STRING( "999 B" ),
	          5 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	result = byte_size_string_create(
	          byte_size_string,
	          32,
	          (uint64_t) 15000,
	          BYTE_SIZE_STRING_UNIT_MEGABYTE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = system_string_compare(
	          byte_size_string,
	          _SYSTEM_STRING( "15 KB" ),
	          5 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	result = byte_size_string_create(
	          byte_size_string,
	          32,
	          (uint64_t) 15000,
	          BYTE_SIZE_STRING_UNIT_MEBIBYTE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = system_string_compare(
	          byte_size_string,
	          _SYSTEM_STRING( "14 KiB" ),
	          6 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	result = byte_size_string_create(
	          byte_size_string,
	          32,
	          (uint64_t) 2024,
	          BYTE_SIZE_STRING_UNIT_MEBIBYTE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = byte_size_string_create(
	          byte_size_string,
	          32,
	          (uint64_t) 15000000UL,
	          BYTE_SIZE_STRING_UNIT_MEGABYTE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = system_string_compare(
	          byte_size_string,
	          _SYSTEM_STRING( "15 MB" ),
	          5 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	result = byte_size_string_create(
	          byte_size_string,
	          32,
	          (uint64_t) 15000000000ULL,
	          BYTE_SIZE_STRING_UNIT_MEGABYTE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = system_string_compare(
	          byte_size_string,
	          _SYSTEM_STRING( "15 GB" ),
	          5 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	result = byte_size_string_create(
	          byte_size_string,
	          32,
	          (uint64_t) 15000000000000ULL,
	          BYTE_SIZE_STRING_UNIT_MEGABYTE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = system_string_compare(
	          byte_size_string,
	          _SYSTEM_STRING( "15 TB" ),
	          5 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	result = byte_size_string_create(
	          byte_size_string,
	          32,
	          (uint64_t) 15000000000000000ULL,
	          BYTE_SIZE_STRING_UNIT_MEGABYTE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = system_string_compare(
	          byte_size_string,
	          _SYSTEM_STRING( "15 PB" ),
	          5 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	result = byte_size_string_create(
	          byte_size_string,
	          32,
	          (uint64_t) 15000000000000000000ULL,
	          BYTE_SIZE_STRING_UNIT_MEGABYTE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = system_string_compare(
	          byte_size_string,
	          _SYSTEM_STRING( "15 EB" ),
	          5 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	/* Test factor 7 (Z), factor 8 (Y) and factor > 8 error with small unit base
	 */
	result = byte_size_string_create(
	          byte_size_string,
	          32,
	          (uint64_t) 10000000,
	          10,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = byte_size_string_create(
	          byte_size_string,
	          32,
	          (uint64_t) 100000000,
	          10,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = byte_size_string_create(
	          byte_size_string,
	          32,
	          (uint64_t) 1000000000,
	          10,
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

	/* Test error cases
	 */
	result = byte_size_string_create(
	          NULL,
	          32,
	          (uint64_t) 15000,
	          BYTE_SIZE_STRING_UNIT_MEGABYTE,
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

	result = byte_size_string_create(
	          byte_size_string,
	          8,
	          (uint64_t) 15000,
	          BYTE_SIZE_STRING_UNIT_MEGABYTE,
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

/* Tests the byte_size_string_convert function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_byte_size_string_convert(
     void )
{
	system_character_t converted_byte_size_string[ 32 ];

	libcerror_error_t *error = NULL;
	size_t string_length     = 0;
	uint64_t size            = 0;
	int result               = 0;

	/* Test regular cases
	 */
	result = byte_size_string_convert(
	          _SYSTEM_STRING( "8 kB" ),
	          4,
	          &size,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_UINT64(
	 "size",
	 size,
	 (uint64_t) 8000 );

	result = byte_size_string_convert(
	          _SYSTEM_STRING( "8 KiB" ),
	          6,
	          &size,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_UINT64(
	 "size",
	 size,
	 (uint64_t) 8 * 1024 );

	result = byte_size_string_convert(
	          _SYSTEM_STRING( "1KiB" ),
	          4,
	          &size,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_UINT64(
	 "size",
	 size,
	 (uint64_t) 1024 );

	result = byte_size_string_convert(
	          _SYSTEM_STRING( "1kB" ),
	          3,
	          &size,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_UINT64(
	 "size",
	 size,
	 (uint64_t) 1000 );

	result = byte_size_string_convert(
	          _SYSTEM_STRING( "8 GiB" ),
	          5,
	          &size,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_UINT64(
	 "size",
	 size,
	 (uint64_t) 8 * 1024 * 1024 * 1024 );

	result = byte_size_string_convert(
	          _SYSTEM_STRING( "1024" ),
	          4,
	          &size,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_UINT64(
	 "size",
	 size,
	 (uint64_t) 1024 );

	result = byte_size_string_convert(
	          _SYSTEM_STRING( "1 MB" ),
	          4,
	          &size,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_UINT64(
	 "size",
	 size,
	 (uint64_t) 1000000UL );

	result = byte_size_string_convert(
	          _SYSTEM_STRING( "1 TB" ),
	          4,
	          &size,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_UINT64(
	 "size",
	 size,
	 (uint64_t) 1000000000000ULL );

	result = byte_size_string_convert(
	          _SYSTEM_STRING( "1 PB" ),
	          4,
	          &size,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_UINT64(
	 "size",
	 size,
	 (uint64_t) 1000000000000000ULL );

	result = byte_size_string_convert(
	          _SYSTEM_STRING( "1 EB" ),
	          4,
	          &size,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_UINT64(
	 "size",
	 size,
	 (uint64_t) 1000000000000000000ULL );

	result = byte_size_string_convert(
	          _SYSTEM_STRING( "0 ZB" ),
	          4,
	          &size,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_UINT64(
	 "size",
	 size,
	 (uint64_t) 0 );

	result = byte_size_string_convert(
	          _SYSTEM_STRING( "0 YB" ),
	          4,
	          &size,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_UINT64(
	 "size",
	 size,
	 (uint64_t) 0 );

	result = byte_size_string_convert(
	          _SYSTEM_STRING( "1.256 kB" ),
	          8,
	          &size,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = byte_size_string_create(
	          converted_byte_size_string,
	          32,
	          (uint64_t) 1500,
	          BYTE_SIZE_STRING_UNIT_MEGABYTE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	string_length = system_string_length(
	                 converted_byte_size_string );

	result = byte_size_string_convert(
	          converted_byte_size_string,
	          string_length,
	          &size,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases that depend on the locale decimal point
	 * by creating a byte size string and converting it back
	 */
	result = byte_size_string_create(
	          converted_byte_size_string,
	          32,
	          (uint64_t) 1000,
	          BYTE_SIZE_STRING_UNIT_MEGABYTE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	string_length = system_string_length(
	                 converted_byte_size_string );

	result = byte_size_string_convert(
	          converted_byte_size_string,
	          string_length,
	          &size,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_UINT64(
	 "size",
	 size,
	 (uint64_t) 1000 );

	result = byte_size_string_create(
	          converted_byte_size_string,
	          32,
	          (uint64_t) 1024,
	          BYTE_SIZE_STRING_UNIT_MEBIBYTE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	string_length = system_string_length(
	                 converted_byte_size_string );

	result = byte_size_string_convert(
	          converted_byte_size_string,
	          string_length,
	          &size,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_UINT64(
	 "size",
	 size,
	 (uint64_t) 1024 );

	result = byte_size_string_create(
	          converted_byte_size_string,
	          32,
	          (uint64_t) 1048576,
	          BYTE_SIZE_STRING_UNIT_MEBIBYTE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	string_length = system_string_length(
	                 converted_byte_size_string );

	result = byte_size_string_convert(
	          converted_byte_size_string,
	          string_length,
	          &size,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_UINT64(
	 "size",
	 size,
	 (uint64_t) 1048576 );

	/* Test error cases
	 */
	result = byte_size_string_convert(
	          NULL,
	          4,
	          &size,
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

	result = byte_size_string_convert(
	          _SYSTEM_STRING( "8 kB" ),
	          4,
	          NULL,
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

	result = byte_size_string_convert(
	          _SYSTEM_STRING( "8 XX" ),
	          5,
	          &size,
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

	result = byte_size_string_convert(
	          _SYSTEM_STRING( "8x" ),
	          2,
	          &size,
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
	 "byte_size_string_create",
	 hmac_test_tools_byte_size_string_create );

	HMAC_TEST_RUN(
	 "byte_size_string_convert",
	 hmac_test_tools_byte_size_string_convert );

	return( EXIT_SUCCESS );

on_error:
	return( EXIT_FAILURE );
}
