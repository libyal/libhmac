/*
 * Tools signal functions test program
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
#include <types.h>

#if defined( HAVE_SIGNAL_H )
#include <signal.h>
#endif

#if defined( HAVE_STDLIB_H ) || defined( WINAPI )
#include <stdlib.h>
#endif

#if !defined( WINAPI ) && defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )
#if !defined( __USE_GNU )
#define __USE_GNU
#define HMAC_TEST_DEFINITION_GNU
#endif

#include <dlfcn.h>

#if defined( HMAC_TEST_DEFINITION_GNU )
#undef __USE_GNU
#undef HMAC_TEST_DEFINITION_GNU
#endif
#endif /* !defined( WINAPI ) && defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

#include "hmac_test_libcerror.h"
#include "hmac_test_macros.h"
#include "hmac_test_unused.h"

#include "../hmactools/hmactools_signal.h"

#if !defined( WINAPI ) && defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )

typedef void (*hmac_test_signal_handler_t)(int);

static hmac_test_signal_handler_t (*hmac_test_real_signal)(int, hmac_test_signal_handler_t) = NULL;
int hmac_test_signal_attempts_before_fail                                                   = -1;

/* Custom signal for testing error cases
 * Returns the previous handler if successful or SIG_ERR otherwise
 */
hmac_test_signal_handler_t signal(
                            int signum,
                            hmac_test_signal_handler_t handler )
{
	hmac_test_signal_handler_t result = NULL;

	if( hmac_test_real_signal == NULL )
	{
		hmac_test_real_signal = dlsym(
		                         RTLD_NEXT,
		                         "signal" );
	}
	if( hmac_test_signal_attempts_before_fail == 0 )
	{
		hmac_test_signal_attempts_before_fail = -1;

		return( SIG_ERR );
	}
	else if( hmac_test_signal_attempts_before_fail > 0 )
	{
		hmac_test_signal_attempts_before_fail--;
	}
	result = hmac_test_real_signal(
	          signum,
	          handler );

	return( result );
}

#endif /* !defined( WINAPI ) && defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

void hmac_test_tools_signal_handler_function(
      hmactools_signal_t signal HMAC_TEST_ATTRIBUTE_UNUSED )
{
	HMAC_TEST_UNREFERENCED_PARAMETER( signal )
}

#if defined( WINAPI )

/* Tests the hmactools_signal_handler function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_signal_handler(
     void )
{
	BOOL result = 0;

	/* Test regular cases
	 */
	result = hmactools_signal_handler(
	          CTRL_C_EVENT );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 (int) TRUE );

	result = hmactools_signal_handler(
	          CTRL_LOGOFF_EVENT );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 (int) FALSE );

	return( 1 );

on_error:
	return( 0 );
}

#endif /* defined( WINAPI ) */

/* Tests the hmactools_signal_attach function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_signal_attach(
     void )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test regular cases
	 */
	result = hmactools_signal_attach(
	          hmac_test_tools_signal_handler_function,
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
	result = hmactools_signal_attach(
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

#if !defined( WINAPI ) && defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )

	/* Test hmactools_signal_attach with signal failing
	 */
	hmac_test_signal_attempts_before_fail = 0;

	result = hmactools_signal_attach(
	          hmac_test_tools_signal_handler_function,
	          &error );

	if( hmac_test_signal_attempts_before_fail != -1 )
	{
		hmac_test_signal_attempts_before_fail = -1;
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
#endif /* !defined( WINAPI ) && defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	return( 0 );
}

/* Tests the hmactools_signal_detach function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_tools_signal_detach(
     void )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test regular cases
	 */
	result = hmactools_signal_attach(
	          hmac_test_tools_signal_handler_function,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = hmactools_signal_detach(
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

#if !defined( WINAPI ) && defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )

	/* Test hmactools_signal_detach with signal failing
	 */
	hmac_test_signal_attempts_before_fail = 0;

	result = hmactools_signal_detach(
	          &error );

	if( hmac_test_signal_attempts_before_fail != -1 )
	{
		hmac_test_signal_attempts_before_fail = -1;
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
#endif /* !defined( WINAPI ) && defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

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

#if defined( WINAPI )

	HMAC_TEST_RUN(
	 "hmactools_signal_handler",
	 hmac_test_tools_signal_handler );

#endif /* defined( WINAPI ) */

	HMAC_TEST_RUN(
	 "hmactools_signal_attach",
	 hmac_test_tools_signal_attach );

	HMAC_TEST_RUN(
	 "hmactools_signal_detach",
	 hmac_test_tools_signal_detach );

	return( EXIT_SUCCESS );

on_error:
	return( EXIT_FAILURE );
}
