/*
 * Library SHA-512 context type testing program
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
#include <memory.h>
#include <types.h>

#if defined( HAVE_STDLIB_H ) || defined( WINAPI )
#include <stdlib.h>
#endif

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_SHA_H )
#include <openssl/sha.h>

#elif defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H )
#include <openssl/evp.h>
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
#include "hmac_test_libhmac.h"
#include "hmac_test_macros.h"
#include "hmac_test_memory.h"
#include "hmac_test_unused.h"

/* Make sure libhmac_sha512_context.h is included to define LIBHMAC_HAVE_SHA512_SUPPORT
 */
#include "../libhmac/libhmac_sha512_context.h"

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_SHA_H ) && defined( SHA512_DIGEST_LENGTH )

static int (*hmac_test_real_SHA512_Init)(SHA512_CTX *)                                         = NULL;
static int (*hmac_test_real_SHA512_Update)(SHA512_CTX *, const void *, unsigned long)          = NULL;
static int (*hmac_test_real_SHA512_Final)(unsigned char *, SHA512_CTX *)                       = NULL;

int hmac_test_SHA512_Init_attempts_before_fail                                                 = -1;
int hmac_test_SHA512_Update_attempts_before_fail                                               = -1;
int hmac_test_SHA512_Final_attempts_before_fail                                                = -1;

#elif defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_SHA512 )

#if !defined( HAVE_EVP_MD_CTX_INIT )
static EVP_MD_CTX *(*hmac_test_real_EVP_MD_CTX_new)(void)                                          = NULL;
#endif
#if defined( HAVE_EVP_DIGESTINIT_EX2 )
static int (*hmac_test_real_EVP_DigestInit_ex2)(EVP_MD_CTX *, const EVP_MD *, const OSSL_PARAM *)  = NULL;
#else
static int (*hmac_test_real_EVP_DigestInit_ex)(EVP_MD_CTX *, const EVP_MD *, ENGINE *)             = NULL;
#endif
static int (*hmac_test_real_EVP_DigestUpdate)(EVP_MD_CTX *, const void *, size_t)                  = NULL;
static int (*hmac_test_real_EVP_DigestFinal_ex)(EVP_MD_CTX *, unsigned char *, unsigned int *)     = NULL;

#if !defined( HAVE_EVP_MD_CTX_INIT )
int hmac_test_EVP_MD_CTX_new_attempts_before_fail                                                  = -1;
#endif
#if defined( HAVE_EVP_DIGESTINIT_EX2 )
int hmac_test_EVP_DigestInit_ex2_attempts_before_fail                                              = -1;
#else
int hmac_test_EVP_DigestInit_ex_attempts_before_fail                                               = -1;
#endif
int hmac_test_EVP_DigestUpdate_attempts_before_fail                                                = -1;
int hmac_test_EVP_DigestFinal_ex_attempts_before_fail                                              = -1;

#endif /* defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_SHA_H ) && defined( SHA512_DIGEST_LENGTH ) */

#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_SHA_H ) && defined( SHA512_DIGEST_LENGTH )

/* Custom SHA512_Init for testing error cases
 * Returns 1 if successful or 0 otherwise
 */
int SHA512_Init(
     SHA512_CTX *c )
{
	int result = 0;

	if( hmac_test_real_SHA512_Init == NULL )
	{
		hmac_test_real_SHA512_Init = dlsym(
		                              RTLD_NEXT,
		                              "SHA512_Init" );
	}
	if( hmac_test_SHA512_Init_attempts_before_fail == 0 )
	{
		hmac_test_SHA512_Init_attempts_before_fail = -1;

		return( 0 );
	}
	else if( hmac_test_SHA512_Init_attempts_before_fail > 0 )
	{
		hmac_test_SHA512_Init_attempts_before_fail--;
	}
	result = hmac_test_real_SHA512_Init(
	          c );

	return( result );
}

/* Custom SHA512_Update for testing error cases
 * Returns 1 if successful or 0 otherwise
 */
int SHA512_Update(
     SHA512_CTX *c,
     const void *data,
     unsigned long len )
{
	int result = 0;

	if( hmac_test_real_SHA512_Update == NULL )
	{
		hmac_test_real_SHA512_Update = dlsym(
		                                RTLD_NEXT,
		                                "SHA512_Update" );
	}
	if( hmac_test_SHA512_Update_attempts_before_fail == 0 )
	{
		hmac_test_SHA512_Update_attempts_before_fail = -1;

		return( 0 );
	}
	else if( hmac_test_SHA512_Update_attempts_before_fail > 0 )
	{
		hmac_test_SHA512_Update_attempts_before_fail--;
	}
	result = hmac_test_real_SHA512_Update(
	          c,
	          data,
	          len );

	return( result );
}

/* Custom SHA512_Final for testing error cases
 * Returns 1 if successful or 0 otherwise
 */
int SHA512_Final(
     unsigned char *md,
     SHA512_CTX *c )
{
	int result = 0;

	if( hmac_test_real_SHA512_Final == NULL )
	{
		hmac_test_real_SHA512_Final = dlsym(
		                               RTLD_NEXT,
		                               "SHA512_Final" );
	}
	if( hmac_test_SHA512_Final_attempts_before_fail == 0 )
	{
		hmac_test_SHA512_Final_attempts_before_fail = -1;

		return( 0 );
	}
	else if( hmac_test_SHA512_Final_attempts_before_fail > 0 )
	{
		hmac_test_SHA512_Final_attempts_before_fail--;
	}
	result = hmac_test_real_SHA512_Final(
	          md,
	          c );

	return( result );
}

#elif defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_SHA512 )

#if !defined( HAVE_EVP_MD_CTX_INIT )

/* Custom EVP_MD_CTX_new for testing error cases
 * Returns a context if successful or NULL otherwise
 */
EVP_MD_CTX *EVP_MD_CTX_new(
             void )
{
	EVP_MD_CTX *context = NULL;

	if( hmac_test_real_EVP_MD_CTX_new == NULL )
	{
		hmac_test_real_EVP_MD_CTX_new = dlsym(
		                                 RTLD_NEXT,
		                                 "EVP_MD_CTX_new" );
	}
	if( hmac_test_EVP_MD_CTX_new_attempts_before_fail == 0 )
	{
		hmac_test_EVP_MD_CTX_new_attempts_before_fail = -1;

		return( NULL );
	}
	else if( hmac_test_EVP_MD_CTX_new_attempts_before_fail > 0 )
	{
		hmac_test_EVP_MD_CTX_new_attempts_before_fail--;
	}
	context = hmac_test_real_EVP_MD_CTX_new();

	return( context );
}

#endif /* !defined( HAVE_EVP_MD_CTX_INIT ) */

#if defined( HAVE_EVP_DIGESTINIT_EX2 )

/* Custom EVP_DigestInit_ex2 for testing error cases
 * Returns 1 if successful or 0 otherwise
 */
int EVP_DigestInit_ex2(
     EVP_MD_CTX *ctx,
     const EVP_MD *type,
     const OSSL_PARAM *params )
{
	int result = 0;

	if( hmac_test_real_EVP_DigestInit_ex2 == NULL )
	{
		hmac_test_real_EVP_DigestInit_ex2 = dlsym(
		                                     RTLD_NEXT,
		                                     "EVP_DigestInit_ex2" );
	}
	if( hmac_test_EVP_DigestInit_ex2_attempts_before_fail == 0 )
	{
		hmac_test_EVP_DigestInit_ex2_attempts_before_fail = -1;

		return( 0 );
	}
	else if( hmac_test_EVP_DigestInit_ex2_attempts_before_fail > 0 )
	{
		hmac_test_EVP_DigestInit_ex2_attempts_before_fail--;
	}
	result = hmac_test_real_EVP_DigestInit_ex2(
	          ctx,
	          type,
	          params );

	return( result );
}

#else

/* Custom EVP_DigestInit_ex for testing error cases
 * Returns 1 if successful or 0 otherwise
 */
int EVP_DigestInit_ex(
     EVP_MD_CTX *ctx,
     const EVP_MD *type,
     ENGINE *impl )
{
	int result = 0;

	if( hmac_test_real_EVP_DigestInit_ex == NULL )
	{
		hmac_test_real_EVP_DigestInit_ex = dlsym(
		                                    RTLD_NEXT,
		                                    "EVP_DigestInit_ex" );
	}
	if( hmac_test_EVP_DigestInit_ex_attempts_before_fail == 0 )
	{
		hmac_test_EVP_DigestInit_ex_attempts_before_fail = -1;

		return( 0 );
	}
	else if( hmac_test_EVP_DigestInit_ex_attempts_before_fail > 0 )
	{
		hmac_test_EVP_DigestInit_ex_attempts_before_fail--;
	}
	result = hmac_test_real_EVP_DigestInit_ex(
	          ctx,
	          type,
	          impl );

	return( result );
}

#endif /* defined( HAVE_EVP_DIGESTINIT_EX2 ) */

/* Custom EVP_DigestUpdate for testing error cases
 * Returns 1 if successful or 0 otherwise
 */
int EVP_DigestUpdate(
     EVP_MD_CTX *ctx,
     const void *d,
     size_t cnt )
{
	int result = 0;

	if( hmac_test_real_EVP_DigestUpdate == NULL )
	{
		hmac_test_real_EVP_DigestUpdate = dlsym(
		                                   RTLD_NEXT,
		                                   "EVP_DigestUpdate" );
	}
	if( hmac_test_EVP_DigestUpdate_attempts_before_fail == 0 )
	{
		hmac_test_EVP_DigestUpdate_attempts_before_fail = -1;

		return( 0 );
	}
	else if( hmac_test_EVP_DigestUpdate_attempts_before_fail > 0 )
	{
		hmac_test_EVP_DigestUpdate_attempts_before_fail--;
	}
	result = hmac_test_real_EVP_DigestUpdate(
	          ctx,
	          d,
	          cnt );

	return( result );
}

/* Custom EVP_DigestFinal_ex for testing error cases
 * Returns 1 if successful or 0 otherwise
 */
int EVP_DigestFinal_ex(
     EVP_MD_CTX *ctx,
     unsigned char *md,
     unsigned int *s )
{
	int result = 0;

	if( hmac_test_real_EVP_DigestFinal_ex == NULL )
	{
		hmac_test_real_EVP_DigestFinal_ex = dlsym(
		                                     RTLD_NEXT,
		                                     "EVP_DigestFinal_ex" );
	}
	if( hmac_test_EVP_DigestFinal_ex_attempts_before_fail == 0 )
	{
		hmac_test_EVP_DigestFinal_ex_attempts_before_fail = -1;

		return( 0 );
	}
	else if( hmac_test_EVP_DigestFinal_ex_attempts_before_fail > 0 )
	{
		hmac_test_EVP_DigestFinal_ex_attempts_before_fail--;
	}
	result = hmac_test_real_EVP_DigestFinal_ex(
	          ctx,
	          md,
	          s );

	return( result );
}

#endif /* defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_SHA_H ) && defined( SHA512_DIGEST_LENGTH ) */

#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

/* Tests the libhmac_sha512_context_initialize function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha512_context_initialize(
     void )
{
	libcerror_error_t *error          = NULL;
	libhmac_sha512_context_t *context = NULL;
	int result                        = 0;

#if defined( HAVE_HMAC_TEST_MEMORY )
	int number_of_malloc_fail_tests   = 1;
	int number_of_memset_fail_tests   = 1;
	int test_number                   = 0;
#endif

	/* Test libhmac_sha512_context_initialize without entries
	 */
	result = libhmac_sha512_context_initialize(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libhmac_sha512_context_free(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = libhmac_sha512_context_initialize(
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

	context = (libhmac_sha512_context_t *) 0x12345678UL;

	result = libhmac_sha512_context_initialize(
	          &context,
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

	context = NULL;

#if defined( HAVE_HMAC_TEST_MEMORY )

	/* 1 fail in memory_allocate_structure
	 */
	for( test_number = 0;
	     test_number < number_of_malloc_fail_tests;
	     test_number++ )
	{
		/* Test libhmac_sha512_context_initialize with malloc failing
		 */
		hmac_test_malloc_attempts_before_fail = test_number;

		result = libhmac_sha512_context_initialize(
		          &context,
		          &error );

		if( hmac_test_malloc_attempts_before_fail != -1 )
		{
			hmac_test_malloc_attempts_before_fail = -1;

			if( context != NULL )
			{
				libhmac_sha512_context_free(
				 &context,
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
			 "context",
			 context );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
	/* 1 fail in memset after memory_allocate_structure
	 */
	for( test_number = 0;
	     test_number < number_of_memset_fail_tests;
	     test_number++ )
	{
		/* Test libhmac_sha512_context_initialize with memset failing
		 */
		hmac_test_memset_attempts_before_fail = test_number;

		result = libhmac_sha512_context_initialize(
		          &context,
		          &error );

		if( hmac_test_memset_attempts_before_fail != -1 )
		{
			hmac_test_memset_attempts_before_fail = -1;

			if( context != NULL )
			{
				libhmac_sha512_context_free(
				 &context,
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
			 "context",
			 context );

			HMAC_TEST_ASSERT_IS_NOT_NULL(
			 "error",
			 error );

			libcerror_error_free(
			 &error );
		}
	}
#endif /* defined( HAVE_HMAC_TEST_MEMORY ) */

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_SHA_H ) && defined( SHA512_DIGEST_LENGTH )

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )

	/* Test libhmac_sha512_context_initialize with SHA512_Init failing
	 */
	hmac_test_SHA512_Init_attempts_before_fail = 0;

	result = libhmac_sha512_context_initialize(
	          &context,
	          &error );

	if( hmac_test_SHA512_Init_attempts_before_fail != -1 )
	{
		hmac_test_SHA512_Init_attempts_before_fail = -1;

		if( context != NULL )
		{
			libhmac_sha512_context_free(
			 &context,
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
		 "context",
		 context );

		HMAC_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

#elif defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_SHA512 )

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )

#if !defined( HAVE_EVP_MD_CTX_INIT )

	/* Test libhmac_sha512_context_initialize with EVP_MD_CTX_new failing
	 */
	hmac_test_EVP_MD_CTX_new_attempts_before_fail = 0;

	result = libhmac_sha512_context_initialize(
	          &context,
	          &error );

	if( hmac_test_EVP_MD_CTX_new_attempts_before_fail != -1 )
	{
		hmac_test_EVP_MD_CTX_new_attempts_before_fail = -1;

		if( context != NULL )
		{
			libhmac_sha512_context_free(
			 &context,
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
		 "context",
		 context );

		HMAC_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
#endif /* !defined( HAVE_EVP_MD_CTX_INIT ) */

#if defined( HAVE_EVP_DIGESTINIT_EX2 )

	/* Test libhmac_sha512_context_initialize with EVP_DigestInit_ex2 failing
	 */
	hmac_test_EVP_DigestInit_ex2_attempts_before_fail = 0;

	result = libhmac_sha512_context_initialize(
	          &context,
	          &error );

	if( hmac_test_EVP_DigestInit_ex2_attempts_before_fail != -1 )
	{
		hmac_test_EVP_DigestInit_ex2_attempts_before_fail = -1;

		if( context != NULL )
		{
			libhmac_sha512_context_free(
			 &context,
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
		 "context",
		 context );

		HMAC_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
#else

	/* Test libhmac_sha512_context_initialize with EVP_DigestInit_ex failing
	 */
	hmac_test_EVP_DigestInit_ex_attempts_before_fail = 0;

	result = libhmac_sha512_context_initialize(
	          &context,
	          &error );

	if( hmac_test_EVP_DigestInit_ex_attempts_before_fail != -1 )
	{
		hmac_test_EVP_DigestInit_ex_attempts_before_fail = -1;

		if( context != NULL )
		{
			libhmac_sha512_context_free(
			 &context,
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
		 "context",
		 context );

		HMAC_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
#endif /* defined( HAVE_EVP_DIGESTINIT_EX2 ) */
#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

#else
#if defined( HAVE_HMAC_TEST_MEMORY )

	/* Test libhmac_sha512_context_initialize with memcpy failing
	 */
	hmac_test_memcpy_attempts_before_fail = 0;

	result = libhmac_sha512_context_initialize(
	          &context,
	          &error );

	if( hmac_test_memcpy_attempts_before_fail != -1 )
	{
		hmac_test_memcpy_attempts_before_fail = -1;

		if( context != NULL )
		{
			libhmac_sha512_context_free(
			 &context,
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
		 "context",
		 context );

		HMAC_TEST_ASSERT_IS_NOT_NULL(
		 "error",
		 error );

		libcerror_error_free(
		 &error );
	}
#endif /* defined( HAVE_HMAC_TEST_MEMORY ) */

#endif /* defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_SHA_H ) && defined( SHA512_DIGEST_LENGTH ) */

	return( 1 );

on_error:
	if( error != NULL )
	{
		libcerror_error_free(
		 &error );
	}
	if( context != NULL )
	{
		libhmac_sha512_context_free(
		 &context,
		 NULL );
	}
	return( 0 );
}

/* Tests the libhmac_sha512_context_free function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha512_context_free(
     void )
{
	libcerror_error_t *error = NULL;
	int result               = 0;

	/* Test error cases
	 */
	result = libhmac_sha512_context_free(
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

/* Tests the libhmac_sha512_context_update function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha512_context_update(
     void )
{
	uint8_t data[ 208 ];

	libcerror_error_t *error          = NULL;
	libhmac_sha512_context_t *context = NULL;
	size_t maximum_size               = 0;
	int result                        = 0;

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_SHA_H ) && defined( SHA512_DIGEST_LENGTH )
#if ( SIZEOF_LONG < SIZEOF_SIZE_T )
	maximum_size = (size_t) ULONG_MAX;
#else
	maximum_size = (size_t) SSIZE_MAX;
#endif
#elif defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_SHA512 )
	maximum_size = (size_t) SSIZE_MAX;
#else
	maximum_size = (size_t) SSIZE_MAX;
#endif

	/* Initialize test
	 */
	result = libhmac_sha512_context_initialize(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libhmac_sha512_context_update(
	          context,
	          data,
	          208,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libhmac_sha512_context_update(
	          context,
	          data,
	          0,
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
	result = libhmac_sha512_context_update(
	          NULL,
	          data,
	          208,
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

	result = libhmac_sha512_context_update(
	          context,
	          NULL,
	          208,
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
		result = libhmac_sha512_context_update(
		          context,
		          data,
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
#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_SHA_H ) && defined( SHA512_DIGEST_LENGTH )

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )

	/* Test libhmac_sha512_context_update with SHA512_Update failing
	 */
	hmac_test_SHA512_Update_attempts_before_fail = 0;

	result = libhmac_sha512_context_update(
	          context,
	          data,
	          208,
	          &error );

	if( hmac_test_SHA512_Update_attempts_before_fail != -1 )
	{
		hmac_test_SHA512_Update_attempts_before_fail = -1;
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
#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

#elif defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_SHA512 )

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )

	/* Test libhmac_sha512_context_update with EVP_DigestUpdate failing
	 */
	hmac_test_EVP_DigestUpdate_attempts_before_fail = 0;

	result = libhmac_sha512_context_update(
	          context,
	          data,
	          208,
	          &error );

	if( hmac_test_EVP_DigestUpdate_attempts_before_fail != -1 )
	{
		hmac_test_EVP_DigestUpdate_attempts_before_fail = -1;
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
#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

#else
#if defined( HAVE_HMAC_TEST_MEMORY )

	/* Test libhmac_sha512_context_update with memcpy failing
	 */
	hmac_test_memcpy_attempts_before_fail = 0;

	result = libhmac_sha512_context_update(
	          context,
	          data,
	          208,
	          &error );

	if( hmac_test_memcpy_attempts_before_fail != -1 )
	{
		hmac_test_memcpy_attempts_before_fail = -1;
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
	/* Test libhmac_sha512_context_update with memcpy failing
	 */
	hmac_test_memcpy_attempts_before_fail = 1;

	result = libhmac_sha512_context_update(
	          context,
	          data,
	          208,
	          &error );

	if( hmac_test_memcpy_attempts_before_fail != -1 )
	{
		hmac_test_memcpy_attempts_before_fail = -1;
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
#endif /* defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_SHA_H ) && defined( SHA512_DIGEST_LENGTH ) */

#if !defined( LIBHMAC_HAVE_SHA512_SUPPORT )


	/* Test regular cases with partial block updates
	 */
	result = libhmac_sha512_context_free(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libhmac_sha512_context_initialize(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Update a partial block that does not complete the block
	 */
	result = libhmac_sha512_context_update(
	          context,
	          data,
	          30,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Update a partial block that still does not complete the block
	 */
	result = libhmac_sha512_context_update(
	          context,
	          data,
	          20,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Update a partial block that completes the block and has remaining data
	 */
	result = libhmac_sha512_context_update(
	          context,
	          data,
	          90,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Update a partial block that does not complete the block
	 */
	result = libhmac_sha512_context_update(
	          context,
	          data,
	          64,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Update a partial block that exactly completes the block
	 */
	result = libhmac_sha512_context_update(
	          context,
	          data,
	          52,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test a partially filled context block with memcpy failing
	 */
	( (libhmac_internal_sha512_context_t *) context )->block_offset = 30;

#if defined( HAVE_HMAC_TEST_MEMORY )

	hmac_test_memcpy_attempts_before_fail = 0;

	result = libhmac_sha512_context_update(
	          context,
	          data,
	          90,
	          &error );

	if( hmac_test_memcpy_attempts_before_fail != -1 )
	{
		hmac_test_memcpy_attempts_before_fail = -1;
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

	( (libhmac_internal_sha512_context_t *) context )->block_offset = 0;

	/* Test copying remaining data into context block with memcpy failing
	 */
	hmac_test_memcpy_attempts_before_fail = 0;

	result = libhmac_sha512_context_update(
	          context,
	          data,
	          16,
	          &error );

	if( hmac_test_memcpy_attempts_before_fail != -1 )
	{
		hmac_test_memcpy_attempts_before_fail = -1;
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

	/* Test an invalid block offset value
	 */
	( (libhmac_internal_sha512_context_t *) context )->block_offset = LIBHMAC_SHA512_BLOCK_SIZE;

	result = libhmac_sha512_context_update(
	          context,
	          data,
	          16,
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

#endif /* !defined( LIBHMAC_HAVE_SHA512_SUPPORT ) */


	/* Clean up
	 */
	result = libhmac_sha512_context_free(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "context",
	 context );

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
	if( context != NULL )
	{
		libhmac_sha512_context_free(
		 &context,
		 NULL );
	}
	return( 0 );
}

/* Tests the libhmac_sha512_context_finalize function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha512_context_finalize(
     void )
{
#if !defined( LIBHMAC_HAVE_SHA512_SUPPORT )
	uint8_t expected_hash_56[ LIBHMAC_SHA512_HASH_SIZE ] = {
		0x8b, 0x12, 0xb2, 0xf6, 0xfe, 0x40, 0x0a, 0x51,
		0xd2, 0x96, 0x56, 0xe2, 0xb8, 0xc4, 0x2a, 0x1b,
		0xbf, 0xe6, 0xfc, 0xf3, 0xe4, 0x25, 0xda, 0x43,
		0x0d, 0xb0, 0x5d, 0x1a, 0x2d, 0xda, 0x14, 0x79,
		0x0d, 0xee, 0x20, 0xfa, 0x8b, 0x22, 0xd8, 0x76,
		0x2a, 0xff, 0xfe, 0x49, 0x88, 0xa5, 0xc9, 0x8a,
		0x44, 0x30, 0xd2, 0x2a, 0x17, 0xe4, 0x1e, 0x23,
		0xd9, 0x0f, 0xa6, 0x1a, 0xb7, 0x56, 0x71, 0xa9 };

	uint8_t expected_hash_120[ LIBHMAC_SHA512_HASH_SIZE ] = {
		0x96, 0x36, 0x70, 0x89, 0x64, 0xc5, 0xff, 0x66,
		0x00, 0x51, 0x03, 0x19, 0xe0, 0x7b, 0xf3, 0xfc,
		0xfc, 0xb1, 0xf4, 0x05, 0x8f, 0xec, 0x27, 0x8e,
		0xfb, 0x67, 0x79, 0x64, 0xba, 0x1e, 0x14, 0x0c,
		0x16, 0x32, 0x50, 0x54, 0x52, 0xf8, 0x02, 0xe9,
		0x9b, 0xcf, 0x09, 0xda, 0x3d, 0x45, 0x6d, 0xc3,
		0x86, 0x8d, 0x14, 0x9a, 0x07, 0x88, 0xa7, 0x30,
		0xe4, 0x9d, 0x23, 0x9c, 0xe7, 0x41, 0x51, 0x45 };

	uint8_t expected_hash_abc[ LIBHMAC_SHA512_HASH_SIZE ] = {
		0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba,
		0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
		0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2,
		0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
		0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8,
		0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
		0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e,
		0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f };

	uint8_t data[ 120 ];
#endif /* !defined( LIBHMAC_HAVE_SHA512_SUPPORT ) */

	uint8_t hash[ LIBHMAC_SHA512_HASH_SIZE ];

	libcerror_error_t *error          = NULL;
	libhmac_sha512_context_t *context = NULL;
	size_t maximum_size               = 0;
	int result                        = 0;

#if !defined( LIBHMAC_HAVE_SHA512_SUPPORT )
	size_t data_value                 = 0;
#if defined( HAVE_HMAC_TEST_MEMORY )
	int test_number                   = 0;
#endif
#endif

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_SHA_H ) && defined( SHA512_DIGEST_LENGTH )
	maximum_size = (size_t) SSIZE_MAX;
#elif defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_SHA512 )
	maximum_size = (size_t) UINT_MAX;
#else
	maximum_size = (size_t) SSIZE_MAX;
#endif

	/* Initialize test
	 */
	result = libhmac_sha512_context_initialize(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test regular cases
	 */
	result = libhmac_sha512_context_finalize(
	          context,
	          hash,
	          LIBHMAC_SHA512_HASH_SIZE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

#if !defined( LIBHMAC_HAVE_SHA512_SUPPORT )

	/* Test regular cases with known SHA512 values
	 */
	for( data_value = 0;
	     data_value < 120;
	     data_value++ )
	{
		data[ data_value ] = (uint8_t) data_value;
	}
	/* The context was finalized above and the internal state cleared, initialize a new one
	 */
	result = libhmac_sha512_context_free(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libhmac_sha512_context_initialize(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* 56 bytes of data
	 */
	result = libhmac_sha512_context_update(
	          context,
	          data,
	          56,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libhmac_sha512_context_finalize(
	          context,
	          hash,
	          LIBHMAC_SHA512_HASH_SIZE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = memory_compare(
	          hash,
	          expected_hash_56,
	          LIBHMAC_SHA512_HASH_SIZE );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	/* The context was finalized above and the internal state cleared, initialize a new one
	 */
	result = libhmac_sha512_context_free(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libhmac_sha512_context_initialize(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* 120 bytes requires a second padding block
	 */
	result = libhmac_sha512_context_update(
	          context,
	          data,
	          120,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libhmac_sha512_context_finalize(
	          context,
	          hash,
	          LIBHMAC_SHA512_HASH_SIZE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = memory_compare(
	          hash,
	          expected_hash_120,
	          LIBHMAC_SHA512_HASH_SIZE );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

	/* SHA512 of "abc"
	 */
	result = libhmac_sha512_context_free(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libhmac_sha512_context_initialize(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	data[ 0 ] = (uint8_t) 'a';
	data[ 1 ] = (uint8_t) 'b';
	data[ 2 ] = (uint8_t) 'c';

	result = libhmac_sha512_context_update(
	          context,
	          data,
	          3,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = libhmac_sha512_context_finalize(
	          context,
	          hash,
	          LIBHMAC_SHA512_HASH_SIZE,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	result = memory_compare(
	          hash,
	          expected_hash_abc,
	          LIBHMAC_SHA512_HASH_SIZE );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 0 );

#endif /* !defined( LIBHMAC_HAVE_SHA512_SUPPORT ) */

	/* Test error cases
	 */
	result = libhmac_sha512_context_finalize(
	          NULL,
	          hash,
	          LIBHMAC_SHA512_HASH_SIZE,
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

	result = libhmac_sha512_context_finalize(
	          context,
	          NULL,
	          LIBHMAC_SHA512_HASH_SIZE,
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
		result = libhmac_sha512_context_finalize(
		          context,
		          hash,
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
	result = libhmac_sha512_context_finalize(
	          context,
	          hash,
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

#if defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_SHA_H ) && defined( SHA512_DIGEST_LENGTH )

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )

	/* Test libhmac_sha512_context_finalize with SHA512_Final failing
	 */
	hmac_test_SHA512_Final_attempts_before_fail = 0;

	result = libhmac_sha512_context_finalize(
	          context,
	          hash,
	          LIBHMAC_SHA512_HASH_SIZE,
	          &error );

	if( hmac_test_SHA512_Final_attempts_before_fail != -1 )
	{
		hmac_test_SHA512_Final_attempts_before_fail = -1;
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
#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

#elif defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_EVP_H ) && defined( HAVE_EVP_SHA512 )

#if defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ )

	/* Test libhmac_sha512_context_finalize with EVP_DigestFinal_ex failing
	 */
	hmac_test_EVP_DigestFinal_ex_attempts_before_fail = 0;

	result = libhmac_sha512_context_finalize(
	          context,
	          hash,
	          LIBHMAC_SHA512_HASH_SIZE,
	          &error );

	if( hmac_test_EVP_DigestFinal_ex_attempts_before_fail != -1 )
	{
		hmac_test_EVP_DigestFinal_ex_attempts_before_fail = -1;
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
#endif /* defined( HAVE_GNU_DL_DLSYM ) && defined( __GNUC__ ) && !defined( __clang__ ) && !defined( __CYGWIN__ ) */

#else
#if defined( HAVE_HMAC_TEST_MEMORY )

	/* Test libhmac_sha512_context_finalize with memset failing
	 */
	for( test_number = 0;
	     test_number < 4;
	     test_number++ )
	{
		hmac_test_memset_attempts_before_fail = test_number;

		result = libhmac_sha512_context_finalize(
		          context,
		          hash,
		          LIBHMAC_SHA512_HASH_SIZE,
		          &error );

		if( hmac_test_memset_attempts_before_fail != -1 )
		{
			hmac_test_memset_attempts_before_fail = -1;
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
#endif /* defined( HAVE_HMAC_TEST_MEMORY ) */
#endif /* defined( HAVE_LIBCRYPTO ) && defined( HAVE_OPENSSL_SHA_H ) && defined( SHA512_DIGEST_LENGTH ) */

	/* Clean up
	 */
	result = libhmac_sha512_context_free(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "context",
	 context );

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
	if( context != NULL )
	{
		libhmac_sha512_context_free(
		 &context,
		 NULL );
	}
	return( 0 );
}

#if !defined( LIBHMAC_HAVE_SHA512_SUPPORT )

#if defined( __GNUC__ ) && !defined( LIBHMAC_DLL_IMPORT )

/* Tests the libhmac_sha512_context_transform function
 * Returns 1 if successful or 0 if not
 */
int hmac_test_sha512_context_transform(
     void )
{
	uint8_t data[ 256 ];

	libcerror_error_t *error          = NULL;
	libhmac_sha512_context_t *context = NULL;
	size_t data_value                 = 0;
	size_t maximum_size               = 0;
	int result                        = 0;

#if defined( HAVE_HMAC_TEST_MEMORY )
	int number_of_memcpy_fail_tests   = 1;
	int number_of_memset_fail_tests   = 2;
	int test_number                   = 0;
#endif

	maximum_size = (size_t) SSIZE_MAX;

	/* Initialize test
	 */
	for( data_value = 0;
	     data_value < 256;
	     data_value++ )
	{
		data[ data_value ] = (uint8_t) data_value;
	}
	result = libhmac_sha512_context_initialize(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NOT_NULL(
	 "context",
	 context );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

	/* Test error cases
	 */
	result = (int) libhmac_sha512_context_transform(
	                NULL,
	                data,
	                256,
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

	result = (int) libhmac_sha512_context_transform(
	                (libhmac_internal_sha512_context_t *) context,
	                NULL,
	                256,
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

	result = (int) libhmac_sha512_context_transform(
	                (libhmac_internal_sha512_context_t *) context,
	                data,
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

	/* Test a regular case, 256 bytes is 2 full blocks
	 */
	result = (int) libhmac_sha512_context_transform(
	                (libhmac_internal_sha512_context_t *) context,
	                data,
	                256,
	                &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 256 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "error",
	 error );

#if defined( HAVE_HMAC_TEST_MEMORY )

	/* Test libhmac_sha512_context_transform with memcpy failing
	 */
	for( test_number = 0;
	     test_number < number_of_memcpy_fail_tests;
	     test_number++ )
	{
		hmac_test_memcpy_attempts_before_fail = test_number;

		result = (int) libhmac_sha512_context_transform(
		                (libhmac_internal_sha512_context_t *) context,
		                data,
		                256,
		                &error );

		if( hmac_test_memcpy_attempts_before_fail != -1 )
		{
			hmac_test_memcpy_attempts_before_fail = -1;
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
	/* Test libhmac_sha512_context_transform with memset failing
	 */
	for( test_number = 0;
	     test_number < number_of_memset_fail_tests;
	     test_number++ )
	{
		hmac_test_memset_attempts_before_fail = test_number;

		result = (int) libhmac_sha512_context_transform(
		                (libhmac_internal_sha512_context_t *) context,
		                data,
		                256,
		                &error );

		if( hmac_test_memset_attempts_before_fail != -1 )
		{
			hmac_test_memset_attempts_before_fail = -1;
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
#endif /* defined( HAVE_HMAC_TEST_MEMORY ) */

	/* Clean up
	 */
	result = libhmac_sha512_context_free(
	          &context,
	          &error );

	HMAC_TEST_ASSERT_EQUAL_INT(
	 "result",
	 result,
	 1 );

	HMAC_TEST_ASSERT_IS_NULL(
	 "context",
	 context );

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
	if( context != NULL )
	{
		libhmac_sha512_context_free(
		 &context,
		 NULL );
	}
	return( 0 );
}

#endif /* defined( __GNUC__ ) && !defined( LIBHMAC_DLL_IMPORT ) */

#endif /* !defined( LIBHMAC_HAVE_SHA512_SUPPORT ) */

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

#if !defined( LIBHMAC_HAVE_SHA512_SUPPORT )

#if defined( __GNUC__ ) && !defined( LIBHMAC_DLL_IMPORT )

	HMAC_TEST_RUN(
	 "libhmac_sha512_context_transform",
	 hmac_test_sha512_context_transform );

#endif /* defined( __GNUC__ ) && !defined( LIBHMAC_DLL_IMPORT ) */

#endif /* !defined( LIBHMAC_HAVE_SHA512_SUPPORT ) */

	HMAC_TEST_RUN(
	 "libhmac_sha512_context_initialize",
	 hmac_test_sha512_context_initialize );

	HMAC_TEST_RUN(
	 "libhmac_sha512_context_free",
	 hmac_test_sha512_context_free );

	HMAC_TEST_RUN(
	 "libhmac_sha512_context_update",
	 hmac_test_sha512_context_update );

	HMAC_TEST_RUN(
	 "libhmac_sha512_context_finalize",
	 hmac_test_sha512_context_finalize );

	return( EXIT_SUCCESS );

on_error:
	return( EXIT_FAILURE );
}

