/* -*- c-set-style: "K&R"; c-basic-offset: 8 -*-
 *
 * This file is part of PRoot.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation; either version 2 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301 USA.
 */

/*
 * The --prx-escape mode.
 *
 * Under this mode, PRoot traces only the system calls made from a
 * few instruction-pointer ranges, the other processes run untraced:
 *
 *  - [PRX_ESCAPE_LOW_BEGIN, PRX_ESCAPE_LOW_END): the code of static
 *    programs, which are loaded at low addresses (see the static-pie
 *    placement in compute_load_addresses()), and the launch stub.
 *
 *  - [LOADER_ADDRESS, LOADER_ADDRESS + PRX_ESCAPE_LOADER_SPAN): the
 *    code of PRoot's loader, which performs the system calls of the
 *    programs it loads.
 *
 * A dynamically linked program is not run under PRoot in this mode:
 * its execve(2) is rewritten into an execve(2) of the host loader
 * named by the PRX_ESC_LOADER environment variable, then PRoot lets
 * go of the process once that execve(2) succeeded (see
 * prx_escape_detach()).  Its descendants are then not traced at all.
 *
 * PRoot itself must be started with PRX_ESC_LOADER and PRX_ESC_TRAMP in
 * its environment, otherwise --prx-escape is ignored with a warning: a
 * dynamically linked program would run untraced in its libc otherwise.
 * The escape variables of a tracee's environment take precedence over
 * those of PRoot's, which stand in for the ones a tracee lacks.
 *
 * The environment variables of the escaping process are passed to the
 * host loader as follows, see prx_escape_translate_execve_enter():
 *
 *   PRX_ESC_LOADER   host path of the loader executed instead.
 *   PRX_ESC_LIBPATH  value of the loader's --library-path option.
 *   PRX_ESC_TRAMP    host path of the trampoline the loader runs.
 *   PRX_ESC__<NAME>  restored as <NAME> in the environment of the
 *                    trampoline; every other PRX_ESC_* is dropped.
 */

#ifndef PRX_ESCAPE_H
#define PRX_ESCAPE_H

#include <stdbool.h>
#include <stdint.h>

#include "tracee/tracee.h"
#include "arch.h"

/*
 * Version of the escape contract between prx's shim and PRoot, printed
 * by --prx-escape-version.  The contract covers: the --prx-escape
 * option; the PRX_ESC_LOADER, PRX_ESC_LIBPATH and PRX_ESC_TRAMP
 * variables and the PRX_ESC__<NAME> carriers; the trampoline, which
 * is run with --prx-esc and PRX_ESC_EXEC=1 in its environment.
 * Bump on any change to these, on either side.
 */
#define PRX_ESCAPE_CONTRACT 1

/* Instruction-pointer range of the code PRoot traces, see above.  */
#define PRX_ESCAPE_LOW_BEGIN 0x10000ULL
#define PRX_ESCAPE_LOW_END   0x100000000ULL

/* Size of the code of PRoot's loader, which is linked at
 * LOADER_ADDRESS.  The loader's executable segment is 1 KiB or so,
 * the test suite checks it stays within this span.  */
#define PRX_ESCAPE_LOADER_SPAN 0x10000ULL

/* Load address of static PIE programs under --prx-escape, it lies in
 * the low instruction-pointer range.  */
#define PRX_ESCAPE_STATIC_PIE_ADDRESS 0x20000000

/* Address of the page holding the launch stub, see
 * prx_escape_prepare_launch().  It lies in the low range too.  */
#define PRX_ESCAPE_STUB_ADDRESS PRX_ESCAPE_LOW_BEGIN

extern void prx_escape_enable(void);
extern bool prx_escape_is_enabled(void);

extern int prx_escape_prepare_launch(void);
extern int prx_escape_launch_execvp(const char *file, char *const argv[]);

extern word_t prx_escape_clone_flags(word_t flags, word_t stack);
extern int prx_escape_translate_execve_enter(Tracee *tracee, const char *user_path);
extern void prx_escape_detach(Tracee *tracee);

#endif /* PRX_ESCAPE_H */
