/*
 * Tools getopt functions test program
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
#include <narrow_string.h>
#include <system_string.h>
#include <types.h>

#if defined( HAVE_STDLIB_H ) || defined( WINAPI )
#include <stdlib.h>
#endif

#include "hmac_test_libcerror.h"
#include "hmac_test_macros.h"
#include "hmac_test_unused.h"

#include "../hmactools/hmactools_getopt.h"

/* The test options
 */
static hmactools_option_t hmac_test_tools_options[ 4 ] = {
	{ 'd', "digest", "The digest types" },
	{ 'h', NULL, "Print the usage" },
	{ 'p', "process buffer size", "The process buffer size" },
	{ 0, "input", "The input file" }
};

static hmactools_option_t hmac_test_tools_long_options[ 8 ] = {
	{ 'a', "first_very_long_option_argument_name", "First very long option description that wraps across multiple lines when printed at eighty columns" },
	{ 'b', "second_very_long_option_argument_name", "Second option" },
	{ 'c', "third_very_long_option_argument_name", "Third option" },
	{ 'd', NULL, "Flag d" },
	{ 'e', NULL, "Flag e" },
	{ 'f', NULL, "Flag f" },
	{ 0, "first_positional_argument_name", "First positional argument" },
	{ 0, "second_positional_argument_name_exceeding_width", "Second positional argument" }
};

/* Tests the hmactools_getopt_wrapped_fprint function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_getopt_wrapped_fprint(
     void )
{
	FILE *stream = NULL;
	int result   = 0;

	/* Test invocation of function only
	 */
	hmactools_getopt_wrapped_fprint(
	 NULL,
	 80,
	 0,
	 "",
	 "The quick brown fox",
	 19 );

	hmactools_getopt_wrapped_fprint(
	 stdout,
	 80,
	 0,
	 "",
	 NULL,
	 0 );

	hmactools_getopt_wrapped_fprint(
	 stdout,
	 80,
	 0,
	 NULL,
	 "The quick brown fox",
	 19 );

	stream = tmpfile();

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "stream",
	 stream );

	hmactools_getopt_wrapped_fprint(
	 stream,
	 80,
	 0,
	 "",
	 "The quick brown fox",
	 19 );

	hmactools_getopt_wrapped_fprint(
	 stream,
	 20,
	 2,
	 "\t",
	 "The quick brown fox jumps over the lazy dog",
	 43 );

	hmactools_getopt_wrapped_fprint(
	 stream,
	 20,
	 0,
	 "",
	 "ExactTwentyCharWord",
	 19 );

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

/* Tests the hmactools_getopt_usage_fprint function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_getopt_usage_fprint(
     void )
{
	FILE *stream = NULL;
	int result   = 0;

	/* Test invocation of function only
	 */
	hmactools_getopt_usage_fprint(
	 NULL,
	 "hmacsum",
	 "The description",
	 hmac_test_tools_options,
	 4 );

	hmactools_getopt_usage_fprint(
	 stdout,
	 NULL,
	 "The description",
	 hmac_test_tools_options,
	 4 );

	hmactools_getopt_usage_fprint(
	 stdout,
	 "hmacsum",
	 NULL,
	 NULL,
	 0 );

	stream = tmpfile();

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "stream",
	 stream );

	hmactools_getopt_usage_fprint(
	 stream,
	 "hmacsum",
	 "The description",
	 hmac_test_tools_options,
	 4 );

	hmactools_getopt_usage_fprint(
	 stream,
	 "hmacsum",
	 NULL,
	 hmac_test_tools_long_options,
	 8 );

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

/* Tests the hmactools_getopt_get_options_string function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_getopt_get_options_string(
     void )
{
	system_character_t options_string[ 32 ];

	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test regular cases
	 */
	result = hmactools_getopt_get_options_string(
	          hmac_test_tools_options,
	          4,
	          options_string,
	          32 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	result = system_string_compare(
	          options_string,
	          _SYSTEM_STRING( "d:hp:" ),
	          5 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	/* Test error cases
	 */
	result = hmactools_getopt_get_options_string(
	          NULL,
	          4,
	          options_string,
	          32 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	result = hmactools_getopt_get_options_string(
	          hmac_test_tools_options,
	          4,
	          NULL,
	          32 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	result = hmactools_getopt_get_options_string(
	          hmac_test_tools_options,
	          4,
	          options_string,
	          1 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	result = hmactools_getopt_get_options_string(
	          hmac_test_tools_options,
	          4,
	          options_string,
	          2 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	result = hmactools_getopt_get_options_string(
	          hmac_test_tools_options,
	          4,
	          options_string,
	          5 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 -1 );

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	return( 0 );
}

#if !defined( HAVE_GETOPT )

/* Tests the hmactools_getopt function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_getopt(
     void )
{
	system_character_t *argument_values[ 5 ];

	system_character_t option        = 0;
	system_integer_t expected_option = 0;
	int argument_index               = 0;
	int result                       = 0;

	argument_values[ 0 ] = _SYSTEM_STRING( "hmacsum" );
	argument_values[ 1 ] = _SYSTEM_STRING( "-d" );
	argument_values[ 2 ] = _SYSTEM_STRING( "md5" );
	argument_values[ 3 ] = _SYSTEM_STRING( "-h" );
	argument_values[ 4 ] = NULL;

	optind = 1;

	/* Test regular cases
	 */
	option = hmactools_getopt(
	          4,
	          argument_values,
	          _SYSTEM_STRING( "d:h" ) );

	expected_option = (system_integer_t) 'd';

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "option",
	 (int) option,
	 (int) expected_option );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "optarg",
	 optarg );

	result = system_string_compare(
	          optarg,
	          _SYSTEM_STRING( "md5" ),
	          3 );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	option = hmactools_getopt(
	          4,
	          argument_values,
	          _SYSTEM_STRING( "d:h" ) );

	expected_option = (system_integer_t) 'h';

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "option",
	 (int) option,
	 (int) expected_option );

	option = hmactools_getopt(
	          4,
	          argument_values,
	          _SYSTEM_STRING( "d:h" ) );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "option",
	 (int) option,
	 -1 );

	return( 1 );

on_error:
	return( 0 );
}

#endif /* !defined( HAVE_GETOPT ) */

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
	 "hmactools_getopt_wrapped_fprint",
	 hmac_test_tools_getopt_wrapped_fprint );

	HMAC_TEST_RUN(
	 "hmactools_getopt_usage_fprint",
	 hmac_test_tools_getopt_usage_fprint );

	HMAC_TEST_RUN(
	 "hmactools_getopt_get_options_string",
	 hmac_test_tools_getopt_get_options_string );

#if !defined( HAVE_GETOPT )

	HMAC_TEST_RUN(
	 "hmactools_getopt",
	 hmac_test_tools_getopt );

#endif /* !defined( HAVE_GETOPT ) */

	return( EXIT_SUCCESS );

on_error:
	return( EXIT_FAILURE );
}
