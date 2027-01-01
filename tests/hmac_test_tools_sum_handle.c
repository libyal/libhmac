/*
 * Tools sum handle type test program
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
#include <memory.h>
#include <system_string.h>
#include <types.h>

#if defined( HAVE_STDLIB_H ) || defined( WINAPI )
#include <stdlib.h>
#endif

#include "hmac_test_libcerror.h"
#include "hmac_test_libhmac.h"
#include "hmac_test_macros.h"
#include "hmac_test_memory.h"
#include "hmac_test_unused.h"

#include "../hmactools/sum_handle.h"

#define HMAC_TEST_TOOLS_SUM_HANDLE_INPUT_FILENAME	"hmac_test_tools_sum_handle_input.tmp"

static uint8_t hmac_test_tools_sum_handle_data[ 3 ] = {
	(uint8_t) 'a',
	(uint8_t) 'b',
	(uint8_t) 'c' };

/* Creates the test input file that consists of abc
 * Returns 1 if successful or 0 if not
 */
static int hmac_test_tools_sum_handle_create_input_file(
            void )
{
	FILE *stream       = NULL;
	size_t write_count = 0;
	int result         = 0;

	stream = fopen(
	          HMAC_TEST_TOOLS_SUM_HANDLE_INPUT_FILENAME,
	          "wb" );

	if( stream == NULL )
	{
		return( 0 );
	}
	write_count = fwrite(
	               "abc",
	               1,
	               3,
	               stream );

	if( write_count != 3 )
	{
		fclose(
		 stream );

		return( 0 );
	}
	result = fclose(
	          stream );

	if( result != 0 )
	{
		return( 0 );
	}
	return( 1 );
}

/* Removes the test input file
 * Returns 1 if successful or 0 if not
 */
static int hmac_test_tools_sum_handle_remove_input_file(
            void )
{
	int result = 0;

	result = remove(
	          HMAC_TEST_TOOLS_SUM_HANDLE_INPUT_FILENAME );

	if( result != 0 )
	{
		return( 0 );
	}
	return( 1 );
}

/* Tests the sum_handle_initialize function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_sum_handle_initialize(
     void )
{
	libcerror_error_t *error        = NULL;
	sum_handle_t *sum_handle        = NULL;
	int result                      = 0;

#if defined( HAVE_HMAC_TEST_MEMORY )
	int number_of_malloc_fail_tests = 3;
	int number_of_memset_fail_tests = 1;
	int test_number                 = 0;
#endif

	/* Test regular cases
	 */
	result = sum_handle_initialize(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_free(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = sum_handle_initialize(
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

	sum_handle = (sum_handle_t *) 0x12345678UL;

	result = sum_handle_initialize(
	          &sum_handle,
	          &error );

	sum_handle = NULL;

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

#if defined( HAVE_HMAC_TEST_MEMORY )

	/* 1 fail in memory_allocate_structure
	 */
	for( test_number = 0;
	     test_number < number_of_malloc_fail_tests;
	     test_number++ )
	{
		hmac_test_malloc_attempts_before_fail = test_number;

		result = sum_handle_initialize(
		          &sum_handle,
		          &error );

		if( hmac_test_malloc_attempts_before_fail != -1 )
		{
			hmac_test_malloc_attempts_before_fail = -1;

			if( sum_handle != NULL )
			{
				sum_handle_free(
				 &sum_handle,
				 NULL );
			}
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NULL(
			 "sum_handle",
			 sum_handle );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
	/* 1 fail in memory_set
	 */
	for( test_number = 0;
	     test_number < number_of_memset_fail_tests;
	     test_number++ )
	{
		hmac_test_memset_attempts_before_fail = test_number;

		result = sum_handle_initialize(
		          &sum_handle,
		          &error );

		if( hmac_test_memset_attempts_before_fail != -1 )
		{
			hmac_test_memset_attempts_before_fail = -1;

			if( sum_handle != NULL )
			{
				sum_handle_free(
				 &sum_handle,
				 NULL );
			}
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NULL(
			 "sum_handle",
			 sum_handle );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
#endif /* defined( HAVE_HMAC_TEST_MEMORY ) */

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( sum_handle != NULL )
	{
		sum_handle_free(
		 &sum_handle,
		 NULL );
	}
	return( 0 );
}

/* Tests the sum_handle_free function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_sum_handle_free(
     void )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test error cases
	 */
	result = sum_handle_free(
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

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	return( 0 );
}

/* Tests the sum_handle_signal_abort function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_sum_handle_signal_abort(
     void )
{
	sum_handle_t *sum_handle      = NULL;
	libcerror_error_t *error      = NULL;
	int result                    = 0;

	/* Test error cases
	 */
	result = sum_handle_signal_abort(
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

	/* Test regular cases
	 */
	result = sum_handle_initialize(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_signal_abort(
	          sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "abort",
	 (int) sum_handle->abort,
	 1 );

	result = sum_handle_free(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( sum_handle != NULL )
	{
		sum_handle_free(
		 &sum_handle,
		 NULL );
	}
	return( 0 );
}

/* Tests the sum_handle_open_input and sum_handle_close functions
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_sum_handle_open_input(
     void )
{
	sum_handle_t *sum_handle      = NULL;
	libcerror_error_t *error      = NULL;
	int result                    = 0;

	/* Test error cases
	 */
	result = sum_handle_open_input(
	          NULL,
	          _SYSTEM_STRING( HMAC_TEST_TOOLS_SUM_HANDLE_INPUT_FILENAME ),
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

	result = sum_handle_initialize(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_open_input(
	          sum_handle,
	          _SYSTEM_STRING( "hmac_test_tools_sum_handle_non_existent_input.tmp" ),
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

	result = sum_handle_open_input(
	          sum_handle,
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

	/* Test regular cases
	 */
	result = hmac_test_tools_sum_handle_create_input_file();

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = sum_handle_open_input(
	          sum_handle,
	          _SYSTEM_STRING( HMAC_TEST_TOOLS_SUM_HANDLE_INPUT_FILENAME ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_close(
	          sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = hmac_test_tools_sum_handle_remove_input_file();

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = sum_handle_free(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( sum_handle != NULL )
	{
		sum_handle_free(
		 &sum_handle,
		 NULL );
	}
	hmac_test_tools_sum_handle_remove_input_file();
	return( 0 );
}

/* Tests the sum_handle_close function with an invalid sum handle
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_sum_handle_close(
     void )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test error cases
	 */
	result = sum_handle_close(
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

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	return( 0 );
}

/* Tests the sum_handle_read_buffer function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_sum_handle_read_buffer(
     void )
{
	uint8_t buffer[ 16 ];

	libcerror_error_t *error = NULL;
	sum_handle_t *sum_handle = NULL;
	size_t maximum_size      = 0;
	ssize_t read_count       = 0;
	int result               = 0;

	maximum_size = (size_t) SSIZE_MAX;

	/* Test error cases
	 */
	read_count = sum_handle_read_buffer(
	              NULL,
	              buffer,
	              16,
	              &error );

	HMAC_TEST_ASSERT_EQUAL_SSIZE(
	 "read_count",
	 read_count,
	 (ssize_t) -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = sum_handle_initialize(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	read_count = sum_handle_read_buffer(
	              sum_handle,
	              NULL,
	              16,
	              &error );

	HMAC_TEST_ASSERT_EQUAL_SSIZE(
	 "read_count",
	 read_count,
	 (ssize_t) -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	if( maximum_size > 0 )
	{
		read_count = sum_handle_read_buffer(
		              sum_handle,
		              buffer,
		              maximum_size + 1,
		              &error );

		HMAC_TEST_ASSERT_EQUAL_SSIZE(
		 "read_count",
		 read_count,
		 (ssize_t) -1 );

		HMAC_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
	/* Test reading from an unopened input handle
	 */
	read_count = sum_handle_read_buffer(
	              sum_handle,
	              buffer,
	              16,
	              &error );

	HMAC_TEST_ASSERT_EQUAL_SSIZE(
	 "read_count",
	 read_count,
	 (ssize_t) -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Test regular cases
	 */
	result = hmac_test_tools_sum_handle_create_input_file();

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = sum_handle_open_input(
	          sum_handle,
	          _SYSTEM_STRING( HMAC_TEST_TOOLS_SUM_HANDLE_INPUT_FILENAME ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	read_count = sum_handle_read_buffer(
	              sum_handle,
	              buffer,
	              16,
	              &error );

	HMAC_TEST_ASSERT_EQUAL_SSIZE(
	 "read_count",
	 read_count,
	 (ssize_t) 3 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	read_count = sum_handle_read_buffer(
	              sum_handle,
	              buffer,
	              16,
	              &error );

	HMAC_TEST_ASSERT_EQUAL_SSIZE(
	 "read_count",
	 read_count,
	 (ssize_t) 0 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_close(
	          sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = hmac_test_tools_sum_handle_remove_input_file();

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = sum_handle_free(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( sum_handle != NULL )
	{
		sum_handle_free(
		 &sum_handle,
		 NULL );
	}
	hmac_test_tools_sum_handle_remove_input_file();
	return( 0 );
}

/* Tests the sum_handle_initialize_integrity_hash, sum_handle_update_integrity_hash
 * and sum_handle_finalize_integrity_hash functions
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_sum_handle_integrity_hash(
     void )
{
	libcerror_error_t *error           = NULL;
	sum_handle_t *sum_handle           = NULL;
	system_character_t *saved_string   = NULL;
	libhmac_md5_context_t *saved_md5   = NULL;
	libhmac_sha1_context_t *saved_sha1 = NULL;
	size_t maximum_size                = 0;
	int result                         = 0;

	maximum_size = (size_t) SSIZE_MAX;

	/* Test error cases
	 */
	result = sum_handle_initialize_integrity_hash(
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

	result = sum_handle_update_integrity_hash(
	          NULL,
	          hmac_test_tools_sum_handle_data,
	          3,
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

	result = sum_handle_finalize_integrity_hash(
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

	/* Test regular cases
	 */
	result = sum_handle_initialize(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_initialize_integrity_hash(
	          sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "md5_context",
	 sum_handle->md5_context );

	result = sum_handle_update_integrity_hash(
	          sum_handle,
	          NULL,
	          3,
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

	result = sum_handle_update_integrity_hash(
	          sum_handle,
	          hmac_test_tools_sum_handle_data,
	          0,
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

	if( maximum_size > 0 )
	{
		result = sum_handle_update_integrity_hash(
		          sum_handle,
		          hmac_test_tools_sum_handle_data,
		          maximum_size + 1,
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
	}
	result = sum_handle_update_integrity_hash(
	          sum_handle,
	          hmac_test_tools_sum_handle_data,
	          3,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_finalize_integrity_hash(
	          sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* The MD5 digest hash of abc
	 */
	result = system_string_compare(
	          sum_handle->calculated_md5_hash_string,
	          _SYSTEM_STRING( "900150983cd24fb0d6963f7d28e17f72" ),
	          32 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	result = sum_handle_free(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases for all digest types in initialize, update and finalize
	 */
	result = sum_handle_initialize(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_set_digest_types(
	          sum_handle,
	          _SYSTEM_STRING( "md5,sha1,sha224,sha256,sha512" ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test initialize_integrity_hash failing for each digest type
	 */
	result = libhmac_md5_context_initialize(
	          &( sum_handle->md5_context ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_initialize_integrity_hash(
	          sum_handle,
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

	result = libhmac_sha1_context_initialize(
	          &( sum_handle->sha1_context ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_initialize_integrity_hash(
	          sum_handle,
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

	result = libhmac_sha224_context_initialize(
	          &( sum_handle->sha224_context ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_initialize_integrity_hash(
	          sum_handle,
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

	result = libhmac_sha256_context_initialize(
	          &( sum_handle->sha256_context ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_initialize_integrity_hash(
	          sum_handle,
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

	result = libhmac_sha512_context_initialize(
	          &( sum_handle->sha512_context ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_initialize_integrity_hash(
	          sum_handle,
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

	result = libhmac_sha512_context_free(
	          &( sum_handle->sha512_context ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test update_integrity_hash and finalize_integrity_hash failing for each digest type
	 */
	result = sum_handle_initialize_integrity_hash(
	          sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	saved_md5               = sum_handle->md5_context;
	sum_handle->md5_context = NULL;

	result = sum_handle_update_integrity_hash(
	          sum_handle,
	          hmac_test_tools_sum_handle_data,
	          3,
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

	result = sum_handle_finalize_integrity_hash(
	          sum_handle,
	          &error );

	sum_handle->md5_context = saved_md5;

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	saved_string                           = sum_handle->calculated_md5_hash_string;
	sum_handle->calculated_md5_hash_string = NULL;

	result = sum_handle_finalize_integrity_hash(
	          sum_handle,
	          &error );

	sum_handle->calculated_md5_hash_string = saved_string;

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	saved_sha1               = sum_handle->sha1_context;
	sum_handle->sha1_context = NULL;

	result = sum_handle_update_integrity_hash(
	          sum_handle,
	          hmac_test_tools_sum_handle_data,
	          3,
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

	result = sum_handle_finalize_integrity_hash(
	          sum_handle,
	          &error );

	sum_handle->sha1_context = saved_sha1;

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	saved_string                            = sum_handle->calculated_sha1_hash_string;
	sum_handle->calculated_sha1_hash_string = NULL;

	result = sum_handle_finalize_integrity_hash(
	          sum_handle,
	          &error );

	sum_handle->calculated_sha1_hash_string = saved_string;

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	sum_handle->calculate_md5  = 0;
	sum_handle->calculate_sha1 = 0;

	/* Free remaining contexts and test SHA224, SHA256, SHA512 missing context and string errors
	 */
	result = sum_handle_free(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_initialize(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_set_digest_types(
	          sum_handle,
	          _SYSTEM_STRING( "sha224,sha256,sha512" ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	sum_handle->calculate_md5 = 0;

	/* SHA224 update & finalize errors
	 */
	result = sum_handle_update_integrity_hash(
	          sum_handle,
	          hmac_test_tools_sum_handle_data,
	          3,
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

	result = sum_handle_finalize_integrity_hash(
	          sum_handle,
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

	saved_string                              = sum_handle->calculated_sha224_hash_string;
	sum_handle->calculated_sha224_hash_string = NULL;

	result = sum_handle_finalize_integrity_hash(
	          sum_handle,
	          &error );

	sum_handle->calculated_sha224_hash_string = saved_string;

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* SHA256 update & finalize errors
	 */
	sum_handle->calculate_sha224 = 0;

	result = sum_handle_update_integrity_hash(
	          sum_handle,
	          hmac_test_tools_sum_handle_data,
	          3,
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

	result = sum_handle_finalize_integrity_hash(
	          sum_handle,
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

	saved_string                              = sum_handle->calculated_sha256_hash_string;
	sum_handle->calculated_sha256_hash_string = NULL;

	result = sum_handle_finalize_integrity_hash(
	          sum_handle,
	          &error );

	sum_handle->calculated_sha256_hash_string = saved_string;

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* SHA512 update & finalize errors
	 */
	sum_handle->calculate_sha256 = 0;

	result = sum_handle_update_integrity_hash(
	          sum_handle,
	          hmac_test_tools_sum_handle_data,
	          3,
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

	result = sum_handle_finalize_integrity_hash(
	          sum_handle,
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

	saved_string                              = sum_handle->calculated_sha512_hash_string;
	sum_handle->calculated_sha512_hash_string = NULL;

	result = sum_handle_finalize_integrity_hash(
	          sum_handle,
	          &error );

	sum_handle->calculated_sha512_hash_string = saved_string;

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = sum_handle_free(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( sum_handle != NULL )
	{
		sum_handle_free(
		 &sum_handle,
		 NULL );
	}
	return( 0 );
}

/* Tests the sum_handle_process_input function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_sum_handle_process_input(
     void )
{
	libcerror_error_t *error             = NULL;
	libcfile_file_t *saved_input_handle  = NULL;
	sum_handle_t *sum_handle             = NULL;
	system_character_t *saved_string     = NULL;
	size_t maximum_size                  = 0;
	int result                           = 0;

	maximum_size = (size_t) SSIZE_MAX;

	/* Test error cases
	 */
	result = sum_handle_process_input(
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

	result = sum_handle_initialize(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test an invalid process buffer size
	 */
	sum_handle->process_buffer_size = 0;

	result = sum_handle_process_input(
	          sum_handle,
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

	if( maximum_size > 0 )
	{
		sum_handle->process_buffer_size = maximum_size + 1;

		result = sum_handle_process_input(
		          sum_handle,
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
	}
	sum_handle->process_buffer_size = 32768;

	/* Test processing with an invalid input handle
	 */
	saved_input_handle       = sum_handle->input_handle;
	sum_handle->input_handle = NULL;

	result = sum_handle_process_input(
	          sum_handle,
	          &error );

	sum_handle->input_handle = saved_input_handle;

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	/* Test regular cases
	 */
	result = hmac_test_tools_sum_handle_create_input_file();

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = sum_handle_set_digest_types(
	          sum_handle,
	          _SYSTEM_STRING( "md5,sha1,sha224,sha256,sha512" ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_open_input(
	          sum_handle,
	          _SYSTEM_STRING( HMAC_TEST_TOOLS_SUM_HANDLE_INPUT_FILENAME ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_process_input(
	          sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* The MD5 digest hash of abc
	 */
	result = system_string_compare(
	          sum_handle->calculated_md5_hash_string,
	          _SYSTEM_STRING( "900150983cd24fb0d6963f7d28e17f72" ),
	          32 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	/* The SHA1 digest hash of abc
	 */
	result = system_string_compare(
	          sum_handle->calculated_sha1_hash_string,
	          _SYSTEM_STRING( "a9993e364706816aba3e25717850c26c9cd0d89d" ),
	          40 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	/* The SHA224 digest hash of abc
	 */
	result = system_string_compare(
	          sum_handle->calculated_sha224_hash_string,
	          _SYSTEM_STRING( "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7" ),
	          56 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	/* The SHA256 digest hash of abc
	 */
	result = system_string_compare(
	          sum_handle->calculated_sha256_hash_string,
	          _SYSTEM_STRING( "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" ),
	          64 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	/* The SHA512 digest hash of abc
	 */
	result = system_string_compare(
	          sum_handle->calculated_sha512_hash_string,
	          _SYSTEM_STRING( "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f" ),
	          128 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	result = sum_handle_close(
	          sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error and abort paths in sum_handle_process_input
	 */
	result = sum_handle_open_input(
	          sum_handle,
	          _SYSTEM_STRING( HMAC_TEST_TOOLS_SUM_HANDLE_INPUT_FILENAME ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

#if defined( HAVE_HMAC_TEST_MEMORY )

	/* Test buffer allocation failure in sum_handle_process_input
	 */
	hmac_test_malloc_attempts_before_fail = 0;

	result = sum_handle_process_input(
	          sum_handle,
	          &error );

	if( hmac_test_malloc_attempts_before_fail != -1 )
	{
		hmac_test_malloc_attempts_before_fail = -1;
	}
	else
	{
		HMAC_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 -1 );

		HMAC_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
#endif /* defined( HAVE_HMAC_TEST_MEMORY ) */

	/* Test initialize_integrity_hash failing in sum_handle_process_input
	 * (contexts are already set from the previous run)
	 */
	result = sum_handle_process_input(
	          sum_handle,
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

	result = sum_handle_close(
	          sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_free(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test abort and finalize error paths on a fresh sum handle
	 */
	result = sum_handle_initialize(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	sum_handle->process_buffer_size = 1;

	result = sum_handle_open_input(
	          sum_handle,
	          _SYSTEM_STRING( HMAC_TEST_TOOLS_SUM_HANDLE_INPUT_FILENAME ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_signal_abort(
	          sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	saved_string                           = sum_handle->calculated_md5_hash_string;
	sum_handle->calculated_md5_hash_string = NULL;

	result = sum_handle_process_input(
	          sum_handle,
	          &error );

	sum_handle->calculated_md5_hash_string = saved_string;

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "error",
	 error );

	libcerror_error_free(
	 &error );

	result = sum_handle_close(
	          sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = hmac_test_tools_sum_handle_remove_input_file();

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = sum_handle_free(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( sum_handle != NULL )
	{
		sum_handle_free(
		 &sum_handle,
		 NULL );
	}
	hmac_test_tools_sum_handle_remove_input_file();
	return( 0 );
}

/* Tests the sum_handle_set_digest_types function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_sum_handle_set_digest_types(
     void )
{
	libcerror_error_t *error = NULL;
	sum_handle_t *sum_handle = NULL;
	int result               = 0;

#if defined( HAVE_HMAC_TEST_MEMORY )
	int test_number          = 0;
#endif

	/* Test error cases
	 */
	result = sum_handle_set_digest_types(
	          NULL,
	          _SYSTEM_STRING( "md5" ),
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

	result = sum_handle_initialize(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_set_digest_types(
	          sum_handle,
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

	/* Test regular cases
	 */
	result = sum_handle_set_digest_types(
	          sum_handle,
	          _SYSTEM_STRING( "md5,sha1,sha224,sha256,sha512" ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "calculate_md5",
	 (int) sum_handle->calculate_md5,
	 1 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "calculate_sha1",
	 (int) sum_handle->calculate_sha1,
	 1 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "calculate_sha224",
	 (int) sum_handle->calculate_sha224,
	 1 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "calculate_sha256",
	 (int) sum_handle->calculate_sha256,
	 1 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "calculate_sha512",
	 (int) sum_handle->calculate_sha512,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "calculated_sha1_hash_string",
	 sum_handle->calculated_sha1_hash_string );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "calculated_sha224_hash_string",
	 sum_handle->calculated_sha224_hash_string );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "calculated_sha256_hash_string",
	 sum_handle->calculated_sha256_hash_string );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "calculated_sha512_hash_string",
	 sum_handle->calculated_sha512_hash_string );

	/* Test the alternative digest type spellings
	 */
	result = sum_handle_set_digest_types(
	          sum_handle,
	          _SYSTEM_STRING( "MD5,SHA1,sha-1,sha_1,SHA-1,SHA_1,SHA224,SHA256,SHA512,sha-224,sha_224,SHA-224,SHA_224,sha-256,sha_256,SHA-256,SHA_256,sha-512,sha_512,SHA-512,SHA_512" ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test an unsupported digest type
	 */
	result = sum_handle_set_digest_types(
	          sum_handle,
	          _SYSTEM_STRING( "xyz" ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_free(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test enabling MD5 when calculate_md5 is 0
	 */
	result = sum_handle_initialize(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	memory_free(
	 sum_handle->calculated_md5_hash_string );

	sum_handle->calculated_md5_hash_string = NULL;
	sum_handle->calculate_md5              = 0;

	result = sum_handle_set_digest_types(
	          sum_handle,
	          _SYSTEM_STRING( "md5" ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "calculated_md5_hash_string",
	 sum_handle->calculated_md5_hash_string );

	result = sum_handle_free(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

#if defined( HAVE_HMAC_TEST_MEMORY )

	/* Test malloc failures in sum_handle_set_digest_types
	 */
	for( test_number = 0;
	     test_number < 15;
	     test_number++ )
	{
		result = sum_handle_initialize(
		          &sum_handle,
		          &error );

		HMAC_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		HMAC_TEST_ASSERT_IS_NULL(
		 "error",
		 error );

		memory_free(
		 sum_handle->calculated_md5_hash_string );

		sum_handle->calculated_md5_hash_string = NULL;
		sum_handle->calculate_md5              = 0;

		hmac_test_malloc_attempts_before_fail = test_number;

		result = sum_handle_set_digest_types(
		          sum_handle,
		          _SYSTEM_STRING( "md5,sha1,sha224,sha256,sha512" ),
		          &error );

		if( hmac_test_malloc_attempts_before_fail != -1 )
		{
			hmac_test_malloc_attempts_before_fail = -1;
		}
		else
		{
			HMAC_TEST_ASSERT_EQUAL_INT(
			 "result",
			 result,
			 -1 );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
		result = sum_handle_free(
		          &sum_handle,
		          &error );

		HMAC_TEST_ASSERT_EQUAL_INT(
		 "result",
		 result,
		 1 );

		HMAC_TEST_ASSERT_IS_NULL(
		 "sum_handle",
		 sum_handle );

		HMAC_TEST_ASSERT_IS_NULL(
		 "error",
		 error );
	}
#endif /* defined( HAVE_HMAC_TEST_MEMORY ) */

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( sum_handle != NULL )
	{
		sum_handle_free(
		 &sum_handle,
		 NULL );
	}
	return( 0 );
}

/* Tests the sum_handle_set_process_buffer_size function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_sum_handle_set_process_buffer_size(
     void )
{
	sum_handle_t *sum_handle      = NULL;
	libcerror_error_t *error      = NULL;
	int result                    = 0;

	/* Test error cases
	 */
	result = sum_handle_set_process_buffer_size(
	          NULL,
	          _SYSTEM_STRING( "1024" ),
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

	result = sum_handle_initialize(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_set_process_buffer_size(
	          sum_handle,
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

	/* Test regular cases
	 */
	result = sum_handle_set_process_buffer_size(
	          sum_handle,
	          _SYSTEM_STRING( "1024" ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_SIZE(
	 "process_buffer_size",
	 sum_handle->process_buffer_size,
	 (size_t) 1024 );

	result = sum_handle_set_process_buffer_size(
	          sum_handle,
	          _SYSTEM_STRING( "1KiB" ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_EQUAL_SIZE(
	 "process_buffer_size",
	 sum_handle->process_buffer_size,
	 (size_t) 1024 );

	/* Test an unsupported value that exceeds the maximum
	 */
	result = sum_handle_set_process_buffer_size(
	          sum_handle,
	          _SYSTEM_STRING( "16EB" ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	/* Test an invalid byte size string
	 */
	result = sum_handle_set_process_buffer_size(
	          sum_handle,
	          _SYSTEM_STRING( "8 XX" ),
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

	result = sum_handle_free(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( sum_handle != NULL )
	{
		sum_handle_free(
		 &sum_handle,
		 NULL );
	}
	return( 0 );
}

/* Tests the sum_handle_hash_values_fprint function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_sum_handle_hash_values_fprint(
     void )
{
	FILE *stream             = NULL;
	libcerror_error_t *error = NULL;
	sum_handle_t *sum_handle = NULL;
	int result               = 0;

	/* Test error cases
	 */
	result = sum_handle_hash_values_fprint(
	          NULL,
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

	result = sum_handle_initialize(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_hash_values_fprint(
	          sum_handle,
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

	/* Finalize the integrity hash to initialize the calculated hash strings
	 */
	result = sum_handle_set_digest_types(
	          sum_handle,
	          _SYSTEM_STRING( "md5,sha1,sha224,sha256,sha512" ),
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_initialize_integrity_hash(
	          sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_update_integrity_hash(
	          sum_handle,
	          hmac_test_tools_sum_handle_data,
	          3,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = sum_handle_finalize_integrity_hash(
	          sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "calculated_md5_hash_string",
	 sum_handle->calculated_md5_hash_string );

	stream = tmpfile();

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "stream",
	 stream );

	result = sum_handle_hash_values_fprint(
	          sum_handle,
	          stream,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = fclose(
	          stream );

	stream = NULL;

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	result = sum_handle_free(
	          &sum_handle,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "sum_handle",
	 sum_handle );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( sum_handle != NULL )
	{
		sum_handle_free(
		 &sum_handle,
		 NULL );
	}
	if( stream != NULL )
	{
		fclose(
		 stream );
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
	 "sum_handle_initialize",
	 hmac_test_tools_sum_handle_initialize );

	HMAC_TEST_RUN(
	 "sum_handle_free",
	 hmac_test_tools_sum_handle_free );

	HMAC_TEST_RUN(
	 "sum_handle_signal_abort",
	 hmac_test_tools_sum_handle_signal_abort );

	HMAC_TEST_RUN(
	 "sum_handle_open_input",
	 hmac_test_tools_sum_handle_open_input );

	HMAC_TEST_RUN(
	 "sum_handle_close",
	 hmac_test_tools_sum_handle_close );

	HMAC_TEST_RUN(
	 "sum_handle_read_buffer",
	 hmac_test_tools_sum_handle_read_buffer );

	HMAC_TEST_RUN(
	 "sum_handle_initialize_integrity_hash",
	 hmac_test_tools_sum_handle_integrity_hash );

	HMAC_TEST_RUN(
	 "sum_handle_process_input",
	 hmac_test_tools_sum_handle_process_input );

	HMAC_TEST_RUN(
	 "sum_handle_set_digest_types",
	 hmac_test_tools_sum_handle_set_digest_types );

	HMAC_TEST_RUN(
	 "sum_handle_set_process_buffer_size",
	 hmac_test_tools_sum_handle_set_process_buffer_size );

	HMAC_TEST_RUN(
	 "sum_handle_hash_values_fprint",
	 hmac_test_tools_sum_handle_hash_values_fprint );

	return( EXIT_SUCCESS );

on_error:
	return( EXIT_FAILURE );
}
