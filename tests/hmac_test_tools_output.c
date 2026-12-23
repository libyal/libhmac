/*
 * Tools output functions test program
 *
 * Copyright (C) 2011-2026, Joachim Metz <joachim.metz@gmail.com>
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
#include <system_string.h>
#include <types.h>

#if defined( HAVE_STDLIB_H ) || defined( WINAPI )
#include <stdlib.h>
#endif

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )
#if !defined( __USE_GNU )
#define __USE_GNU
#define HMAC_TEST_DEFINITION_GNU
#endif

#include <dlfcn.h>

#if defined( HMAC_TEST_DEFINITION_GNU )
#undef __USE_GNU
#undef HMAC_TEST_DEFINITION_GNU
#endif
#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

#include "hmac_test_libcerror.h"
#include "hmac_test_macros.h"
#include "hmac_test_unused.h"

#include "../hmactools/hmactools_output.h"

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )

static int (*hmac_test_real_setvbuf)(FILE *, char *, int, size_t) = NULL;
int hmac_test_setvbuf_attempts_before_fail                        = -1;

/* Custom setvbuf for testing error cases
 * Returns 0 if successful or non-zero otherwise
 */
int setvbuf(
     FILE *stream,
     char *buffer,
     int mode,
     size_t size )
{
	int result = 0;

	if( hmac_test_real_setvbuf == NULL )
	{
		hmac_test_real_setvbuf = dlsym(
		                          RTLD_NEXT,
		                          "setvbuf" );
	}
	if( hmac_test_setvbuf_attempts_before_fail == 0 )
	{
		hmac_test_setvbuf_attempts_before_fail = -1;

		return( -1 );
	}
	else if( hmac_test_setvbuf_attempts_before_fail > 0 )
	{
		hmac_test_setvbuf_attempts_before_fail--;
	}
	result = hmac_test_real_setvbuf(
	          stream,
	          buffer,
	          mode,
	          size );

	return( result );
}

#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

/* Tests the hmactools_output_initialize function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_output_initialize(
     void )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )
	int test_number          = 0;
#endif

	/* Test regular cases
	 */
	result = hmactools_output_initialize(
	          _IONBF,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = hmactools_output_initialize(
	          _IOLBF,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = hmactools_output_initialize(
	          _IOFBF,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = hmactools_output_initialize(
	          -1,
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

	result = hmactools_output_initialize(
	          42,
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

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )

	/* Test hmactools_output_initialize with setvbuf failing for stdout and stderr
	 */
	for( test_number = 0;
	     test_number < 2;
	     test_number++ )
	{
		hmac_test_setvbuf_attempts_before_fail = test_number;

		result = hmactools_output_initialize(
		          _IONBF,
		          &error );

		if( hmac_test_setvbuf_attempts_before_fail != -1 )
		{
			hmac_test_setvbuf_attempts_before_fail = -1;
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
	}
#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	return( 0 );
}

/* Tests the hmactools_output_copyright_fprint function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_output_copyright_fprint(
     void )
{
	FILE *stream = NULL;
	int result   = 0;

	/* Test invocation of function only
	 */
	hmactools_output_copyright_fprint(
	 NULL );

	stream = tmpfile();

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "stream",
	 stream );

	hmactools_output_copyright_fprint(
	 stream );

	result = fclose(
	          stream );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	return( 1 );

on_error:
	if( stream != NULL )
	{
		fclose(
		 stream );
	}
	return( 0 );
}

/* Tests the hmactools_output_version_fprint function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_output_version_fprint(
     void )
{
	FILE *stream                = NULL;
	system_character_t *program = _SYSTEM_STRING( "hmacsum" );
	int result                  = 0;

	/* Test invocation of function only
	 */
	hmactools_output_version_fprint(
	 NULL,
	 NULL );

	hmactools_output_version_fprint(
	 NULL,
	 program );

	stream = tmpfile();

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "stream",
	 stream );

	hmactools_output_version_fprint(
	 stream,
	 program );

	hmactools_output_version_fprint(
	 stream,
	 NULL );

	result = fclose(
	          stream );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	return( 1 );

on_error:
	if( stream != NULL )
	{
		fclose(
		 stream );
	}
	return( 0 );
}

/* Tests the hmactools_output_version_detailed_fprint function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_output_version_detailed_fprint(
     void )
{
	FILE *stream                = NULL;
	system_character_t *program = _SYSTEM_STRING( "hmacsum" );
	int result                  = 0;

	/* Test invocation of function only
	 */
	hmactools_output_version_detailed_fprint(
	 NULL,
	 NULL );

	hmactools_output_version_detailed_fprint(
	 NULL,
	 program );

	stream = tmpfile();

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "stream",
	 stream );

	hmactools_output_version_detailed_fprint(
	 stream,
	 program );

	hmactools_output_version_detailed_fprint(
	 stream,
	 NULL );

	result = fclose(
	          stream );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	return( 1 );

on_error:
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
	 "hmactools_output_initialize",
	 hmac_test_tools_output_initialize );

	HMAC_TEST_RUN(
	 "hmactools_output_copyright_fprint",
	 hmac_test_tools_output_copyright_fprint );

	HMAC_TEST_RUN(
	 "hmactools_output_version_fprint",
	 hmac_test_tools_output_version_fprint );

	HMAC_TEST_RUN(
	 "hmactools_output_version_detailed_fprint",
	 hmac_test_tools_output_version_detailed_fprint );

	return( EXIT_SUCCESS );

on_error:
	return( EXIT_FAILURE );
}
