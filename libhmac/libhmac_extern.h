/*
 * The internal extern definition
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

#if !defined( _LIBHMAC_INTERNAL_EXTERN_H )
#define _LIBHMAC_INTERNAL_EXTERN_H

#include <common.h>

#if !defined( __CYGWIN__ ) && !defined( _WIN32 ) && defined( __has_attribute )
#if __has_attribute( visibility )
#define LIBHMAC_INTERNAL			__attribute__((visibility("hidden"))) extern

#else
#define LIBHMAC_INTERNAL			extern

#endif /* __has_attribute( visibility ) */
#else
#define LIBHMAC_INTERNAL			extern

#endif /* !defined( __CYGWIN__ ) && !defined( _WIN32 ) && defined( __has_attribute ) */

/* Define HAVE_LOCAL_LIBHMAC for local use of libhmac
 */
#if !defined( HAVE_LOCAL_LIBHMAC )

#include <libhmac/extern.h>

#else
#define LIBHMAC_EXTERN			/* extern */
#define LIBHMAC_EXTERN_VARIABLE		LIBHMAC_INTERNAL

#endif /* !defined( HAVE_LOCAL_LIBHMAC ) */

#if defined( __clang__ ) && defined( __has_attribute )
#if __has_attribute( ownership_holds )
#define LIBHMAC_HOLDS_OWNERSHIP( index )	__attribute__((ownership_holds(malloc, index)))

#else
#define LIBHMAC_HOLDS_OWNERSHIP( index )

#endif /* __has_attribute( ownership_holds ) */
#else
#define LIBHMAC_HOLDS_OWNERSHIP( index )

#endif /* defined( __clang__ ) && defined( __has_attribute ) */

#endif /* !defined( _LIBHMAC_INTERNAL_EXTERN_H ) */

