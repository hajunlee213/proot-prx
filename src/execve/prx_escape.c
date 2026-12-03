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

#include <sched.h>      /* CLONE_VM, CLONE_VFORK, */
#include <sys/mman.h>   /* mmap(2), mprotect(2), */
#include <sys/ptrace.h> /* ptrace(2), PTRACE_DETACH, */
#include <sys/syscall.h> /* __NR_execve, */
#include <sys/types.h> /* pid_t, */
#include <inttypes.h>   /* PRIu64, */
#include <fcntl.h>      /* open(2), O_RDONLY, */
#include <unistd.h>     /* getpid(2), read(2), close(2), */
#include <errno.h>      /* E*, */
#include <stdbool.h>    /* bool, true, false, */
#include <stdio.h>      /* snprintf(3), */
#include <stdlib.h>     /* getenv(3), */
#include <string.h>     /* strchr(3), strcspn(3), strncmp(3), */
#include <linux/limits.h> /* PATH_MAX, */
#include <talloc.h>     /* talloc_*, */

#include "execve/prx_escape.h"
#include "execve/execve.h"
#include "execve/elf.h"
#include "execve/aoxp.h"
#include "syscall/syscall.h"
#include "tracee/reg.h"
#include "tracee/tracee.h"
#include "cli/note.h"
#include "arch.h"

#include "attribute.h"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

extern char **environ;

static bool escape_enabled = false;

/* The escape variables PRoot itself was started with, a copy of them
 * (NULL-terminated), see prx_escape_enable().  */
static char **startup_env = NULL;
static size_t nb_startup_env = 0;

/**
 * Tell whether the --prx-escape mode is on.
 */
bool prx_escape_is_enabled(void)
{
	return escape_enabled;
}

/**
 * Under --prx-escape, a vfork(2)-like clone(2) without a stack of its
 * own (Go's syscall.forkExec does this) makes a child that runs on its
 * parent's stack and shares its memory.  The escape of a dynamic exec
 * writes the rewritten argv[] and envp[] just below the stack pointer
 * (see prx_escape_translate_execve_enter()): there, that is inside the
 * parent's memory, and far more than the free room below a small
 * goroutine stack.  So the child gets a copy of the memory instead,
 * that is @flags without CLONE_VM.  CLONE_VFORK is kept, the parent
 * still waits for the child's execve(2).  Returns @flags unchanged
 * otherwise.
 */
word_t prx_escape_clone_flags(word_t flags, word_t stack)
{
	if (!escape_enabled)
		return flags;

	if ((flags & CLONE_VM) != 0 && (flags & CLONE_VFORK) != 0 && stack == 0)
		flags &= ~(word_t) CLONE_VM;

	return flags;
}

/*
 * The launch stub.
 *
 * The first execve(2) of the tracee is made by PRoot's own code, which
 * is outside of the traced instruction-pointer ranges once the filter
 * is installed.  So it is made by this stub, mapped at a low address:
 *
 *     mov x8, x3
 *     svc #0
 *     ret
 *
 * The stub takes the system call arguments in x0..x2 and its number
 * in x3.  It returns the raw result of the system call, -errno on
 * failure.
 */
#if defined(ARCH_ARM64)

typedef long (*launch_stub_t)(long arg0, long arg1, long arg2, long number);

static const uint32_t launch_stub_code[] = {
	0xaa0303e8, /* mov x8, x3 */
	0xd4000001, /* svc #0 */
	0xd65f03c0, /* ret */
};

static launch_stub_t launch_stub = NULL;

/**
 * Map the launch stub.  This must be called before the seccomp filter
 * is installed by the launching child.  This function returns -errno
 * if an error occurred, otherwise 0.
 */
int prx_escape_prepare_launch(void)
{
	size_t page_size = 4096;
	void *page;

	if (launch_stub != NULL)
		return 0;

	page = mmap((void *) PRX_ESCAPE_STUB_ADDRESS, page_size, PROT_READ | PROT_WRITE,
			MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	if (page == MAP_FAILED)
		return -errno;

	if (page != (void *) PRX_ESCAPE_STUB_ADDRESS) {
		/* An old kernel ignores MAP_FIXED_NOREPLACE.  */
		munmap(page, page_size);
		return -EEXIST;
	}

	memcpy(page, launch_stub_code, sizeof(launch_stub_code));

	/* Write-xor-execute: the page is executable once written.  */
	if (mprotect(page, page_size, PROT_READ | PROT_EXEC) < 0)
		return -errno;

	__builtin___clear_cache((char *) page, (char *) page + sizeof(launch_stub_code));
	launch_stub = (launch_stub_t) page;
	return 0;
}

/**
 * execve(2) @path through the launch stub.  This function returns the
 * raw result of the system call, -errno if it failed.
 */
static long stub_execve(const char *path, char *const argv[], char *const envp[])
{
	return launch_stub((long) path, (long) argv, (long) envp, __NR_execve);
}

/**
 * Same as execvp(3), made with the launch stub.  It is called by the
 * launching child once the seccomp filter is installed.  This function
 * returns -errno if it failed, it doesn't return otherwise.
 */
int prx_escape_launch_execvp(const char *file, char *const argv[])
{
	const char *paths;
	bool saw_eacces = false;
	long status = -ENOENT;

	if (launch_stub == NULL)
		return -ENOSYS;

	if (strchr(file, '/') != NULL)
		return (int) stub_execve(file, argv, environ);

	paths = getenv("PATH");
	if (paths == NULL)
		paths = "/bin:/usr/bin";

	while (1) {
		char candidate[PATH_MAX];
		size_t length;
		const char *end;

		end = strchr(paths, ':');
		length = (end == NULL ? strlen(paths) : (size_t) (end - paths));

		/* An empty entry stands for the current directory.  */
		if (length == 0)
			snprintf(candidate, sizeof(candidate), "./%s", file);
		else
			snprintf(candidate, sizeof(candidate), "%.*s/%s", (int) length, paths, file);

		status = stub_execve(candidate, argv, environ);
		if (status == -EACCES)
			saw_eacces = true;
		else if (status != -ENOENT && status != -ENOTDIR)
			break;

		if (end == NULL) {
			if (saw_eacces)
				status = -EACCES;
			break;
		}
		paths = end + 1;
	}

	return (int) status;
}

#else /* !ARCH_ARM64 */

int prx_escape_prepare_launch(void)
{
	return -ENOSYS;
}

int prx_escape_launch_execvp(const char *file UNUSED, char *const argv[] UNUSED)
{
	return -ENOSYS;
}

#endif /* ARCH_ARM64 */

/**
 * Return true if @name is the name of the environment variable
 * @entry, ie. the part of "name=value" before the '='.
 */
static bool same_env_name(const char *name, const char *entry)
{
	size_t length = strcspn(name, "=");

	return strcspn(entry, "=") == length && strncmp(name, entry, length) == 0;
}

/**
 * Return true if the environment variable @entry starts with @prefix.
 */
static bool has_prefix(const char *entry, const char *prefix)
{
	return strncmp(entry, prefix, strlen(prefix)) == 0;
}

/**
 * Copy into @strings_ the strings of the NULL-terminated array @array,
 * which all are cached by @array.  This function returns -errno if an
 * error occured, otherwise 0.
 */
static int collect_strings(ArrayOfXPointers *array, char ***strings_, size_t *nb_strings_)
{
	char **strings;
	size_t i;

	strings = talloc_array(array, char *, array->length + 1);
	if (strings == NULL)
		return -ENOMEM;

	for (i = 0; i < array->length; i++) {
		int status;

		status = read_xpointee_as_string(array, i, &strings[i]);
		if (status < 0)
			return status;

		if (strings[i] == NULL)
			break;
	}

	*strings_ = strings;
	*nb_strings_ = i;
	return 0;
}

/**
 * Return the value of the environment variable @name in @strings, or
 * NULL if it is not set.
 */
static const char *find_env_value(char *const strings[], size_t nb_strings, const char *name)
{
	size_t i;

	for (i = 0; i < nb_strings; i++) {
		if (same_env_name(name, strings[i])) {
			const char *equal = strchr(strings[i], '=');

			return (equal != NULL ? equal + 1 : "");
		}
	}

	return NULL;
}

/**
 * Program header iterator: set @data to true if the program header is
 * PT_INTERP, ie. the ELF file is dynamically linked.
 */
static int find_interp_header(const ElfHeader *elf_header, const ProgramHeader *program_header,
			void *data)
{
	if (PROGRAM_FIELD(*elf_header, *program_header, type) == PT_INTERP)
		*((bool *) data) = true;

	return 0;
}

/**
 * Tell whether the program @host_path is one that is run through the
 * escape loader: a dynamically linked 64-bit ELF file, or a script.
 * This function returns true for such a program, false otherwise.
 */
static bool has_loader_escape(Tracee *tracee, const char *host_path)
{
	ElfHeader elf_header;
	bool has_interp = false;
	int fd;

	fd = open_elf(host_path, &elf_header);
	if (fd == -ENOEXEC) {
		char magic[2];
		int script;
		ssize_t size;

		script = open(host_path, O_RDONLY);
		if (script < 0)
			return false;

		size = read(script, magic, sizeof(magic));
		close(script);
		return size == (ssize_t) sizeof(magic) && magic[0] == '#' && magic[1] == '!';
	}

	if (fd < 0)
		return false;

	/* Only 64-bit programs are escaped, a 32-bit one goes through
	 * the regular path.  */
	if (IS_CLASS64(elf_header))
		(void) iterate_program_headers(tracee, fd, &elf_header, find_interp_header, &has_interp);

	close(fd);
	return has_interp;
}

/**
 * Return the "NAME=value" of the PRX_ESC__<NAME>=value variable
 * @entry, or NULL if @entry is not one (its NAME must not be empty).
 */
static const char *restored_entry(const char *entry)
{
	const char *restored;

	if (!has_prefix(entry, "PRX_ESC__"))
		return NULL;

	restored = entry + strlen("PRX_ESC__");
	if (restored[0] == '=' || strchr(restored, '=') == NULL)
		return NULL;

	return restored;
}

/**
 * Tell whether @entry is one of the escape variables PRoot keeps from
 * its own environment: LOADER, LIBPATH, TRAMP and the restored ones.
 */
static bool is_startup_var(const char *entry)
{
	return has_prefix(entry, "PRX_ESC_LOADER=") || has_prefix(entry, "PRX_ESC_LIBPATH=")
		|| has_prefix(entry, "PRX_ESC_TRAMP=") || restored_entry(entry) != NULL;
}

/**
 * Return the value of the escape variable @name that PRoot was started
 * with, or NULL if it was not set.
 */
static const char *startup_value(const char *name)
{
	return find_env_value(startup_env, nb_startup_env, name);
}

/**
 * Turn on the --prx-escape mode.  The escape variables PRoot is started
 * with are kept: they stand in for the ones a tracee's environment lacks,
 * for instance once a static program runs a command with an empty
 * environment.  Without PRX_ESC_LOADER and PRX_ESC_TRAMP, a dynamically
 * linked program would run untraced in its libc, so the mode is not
 * turned on: a warning is printed and PRoot works as without the option.
 */
void prx_escape_enable(void)
{
	bool has_loader = false;
	bool has_tramp = false;
	size_t nb_vars = 0;
	size_t i = 0;
	char **var;

	for (var = environ; *var != NULL; var++) {
		has_loader |= has_prefix(*var, "PRX_ESC_LOADER=");
		has_tramp |= has_prefix(*var, "PRX_ESC_TRAMP=");
		nb_vars += is_startup_var(*var);
	}

	if (!has_loader || !has_tramp) {
		note(NULL, WARNING, USER, "--prx-escape needs PRX_ESC_LOADER and PRX_ESC_TRAMP "
			"in the environment of PRoot, it is ignored");
		return;
	}

	startup_env = calloc(nb_vars + 1, sizeof(char *));
	if (startup_env == NULL) {
		note(NULL, ERROR, INTERNAL, "can't allocate memory for --prx-escape");
		return;
	}

	for (var = environ; *var != NULL; var++) {
		if (!is_startup_var(*var))
			continue;

		startup_env[i] = strdup(*var);
		if (startup_env[i] == NULL) {
			note(NULL, ERROR, INTERNAL, "can't allocate memory for --prx-escape");
			return;
		}
		i++;
	}
	nb_startup_env = i;

	escape_enabled = true;
}

/**
 * Translate the execve(2) @tracee is entering, if it runs a dynamically
 * linked program or a script.  @user_path is its guest path.  The
 * execve(2) is then rewritten into a direct execve(2) of PRX_ESC_LOADER:
 *
 *     PRX_ESC_LOADER --library-path PRX_ESC_LIBPATH PRX_ESC_TRAMP
 *         --prx-esc USER_PATH ARGV ...
 *
 * with the environment described in prx_escape.h.  The tracee is then
 * detached once this execve(2) succeeded, see prx_escape_detach().
 *
 * This function returns 1 if the execve(2) was rewritten, 0 if it
 * must be translated as usual, or -errno if an error occurred.
 */
int prx_escape_translate_execve_enter(Tracee *tracee, const char *user_path)
{
	ArrayOfXPointers *envp = NULL;
	ArrayOfXPointers *argv = NULL;
	char **env_strings = NULL;
	char **arg_strings = NULL;
	char **strings;
	char **restored_src;
	size_t nb_restored_src;
	size_t nb_env = 0;
	size_t nb_args = 0;
	const char *loader;
	const char *tramp;
	const char *libpath;
	char host_path[PATH_MAX];
	size_t nb_strings;
	size_t i, n;
	int status;

	/* A tracee traced by a guest tracer, or tracing a guest, needs
	 * the ptrace emulation of PRoot: it is left alone.  */
	if (tracee->as_ptracee.ptracer != NULL || tracee->as_ptracer.nb_ptracees != 0)
		return 0;

	/* A NULL envp[] is an empty environment, which holds no escape
	 * variables.  */
	if (peek_reg(tracee, CURRENT, SYSARG_3) == 0)
		return 0;

	status = fetch_array_of_xpointers(tracee, &envp, SYSARG_3, 0);
	if (status < 0)
		return status;

	status = collect_strings(envp, &env_strings, &nb_env);
	if (status < 0)
		return status;

	/* The escape variables of the tracee's environment, else those
	 * PRoot was started with: the tracee's environment may be empty.  */
	loader = find_env_value(env_strings, nb_env, "PRX_ESC_LOADER");
	if (loader == NULL)
		loader = startup_value("PRX_ESC_LOADER");
	tramp = find_env_value(env_strings, nb_env, "PRX_ESC_TRAMP");
	if (tramp == NULL)
		tramp = startup_value("PRX_ESC_TRAMP");
	if (loader == NULL || tramp == NULL)
		return 0;

	libpath = find_env_value(env_strings, nb_env, "PRX_ESC_LIBPATH");
	if (libpath == NULL)
		libpath = startup_value("PRX_ESC_LIBPATH");
	if (libpath == NULL)
		libpath = "";

	/* A program that doesn't exist, or can't be executed, keeps
	 * the error the regular path reports for it.  */
	status = translate_and_check_exec(tracee, host_path, user_path);
	if (status < 0)
		return 0;

	if (!has_loader_escape(tracee, host_path))
		return 0;

	if (strlen(loader) >= PATH_MAX)
		return -ENAMETOOLONG;

	/* argv: the loader's options, the guest path, then the original
	 * argv[] including argv[0] (a NULL argv[] is empty).  */
	if (peek_reg(tracee, CURRENT, SYSARG_2) != 0) {
		status = fetch_array_of_xpointers(tracee, &argv, SYSARG_2, 0);
		if (status < 0)
			return status;

		status = collect_strings(argv, &arg_strings, &nb_args);
		if (status < 0)
			return status;
	}

	strings = talloc_array(tracee->ctx, char *, 6 + nb_args);
	if (strings == NULL)
		return -ENOMEM;

	strings[0] = (char *) loader;
	strings[1] = (char *) "--library-path";
	strings[2] = (char *) libpath;
	strings[3] = (char *) tramp;
	strings[4] = (char *) "--prx-esc";
	strings[5] = (char *) user_path;
	for (i = 0; i < nb_args; i++)
		strings[6 + i] = arg_strings[i];

	status = new_array_of_xpointers_as_strings(tracee, &argv, 6 + nb_args, strings);
	if (status < 0)
		return status;

	/* envp: the escape variables are dropped, PRX_ESC__<NAME> is
	 * restored as <NAME> (it overrides a plain <NAME>), and the
	 * trampoline is told it was executed by the escape.  The restored
	 * variables are the tracee's, or those PRoot was started with when
	 * the tracee has none.  */
	restored_src = env_strings;
	nb_restored_src = nb_env;
	for (i = 0; i < nb_env; i++) {
		if (restored_entry(env_strings[i]) != NULL)
			break;
	}
	if (i == nb_env) {
		restored_src = startup_env;
		nb_restored_src = nb_startup_env;
	}

	strings = talloc_array(tracee->ctx, char *, nb_env + nb_restored_src + 1);
	if (strings == NULL)
		return -ENOMEM;

	n = 0;
	for (i = 0; i < nb_restored_src; i++) {
		const char *restored = restored_entry(restored_src[i]);

		if (restored != NULL)
			strings[n++] = (char *) restored;
	}
	nb_strings = n;

	for (i = 0; i < nb_env; i++) {
		size_t j;
		bool overridden = false;

		if (has_prefix(env_strings[i], "PRX_ESC_"))
			continue;

		for (j = 0; j < nb_strings; j++) {
			if (same_env_name(strings[j], env_strings[i])) {
				overridden = true;
				break;
			}
		}
		if (!overridden)
			strings[n++] = env_strings[i];
	}
	strings[n++] = (char *) "PRX_ESC_EXEC=1";

	status = new_array_of_xpointers_as_strings(tracee, &envp, n, strings);
	if (status < 0)
		return status;

	status = set_sysarg_path(tracee, loader, SYSARG_1);
	if (status < 0)
		return status;

	status = push_array_of_xpointers(argv, SYSARG_2);
	if (status < 0)
		return status;

	status = push_array_of_xpointers(envp, SYSARG_3);
	if (status < 0)
		return status;

	tracee->prx_escape_exec = true;
	return 1;
}

/**
 * Called at the PTRACE_EVENT_EXEC stop of the execve(2) rewritten by
 * prx_escape_translate_execve_enter(), once it succeeded: the tracee
 * runs natively from now on, so PRoot lets go of it and its filter
 * stops being traced (the filter returns SECCOMP_RET_ALLOW outside
 * the traced ranges).
 *
 * The tracee launched by PRoot is its real child, so it is kept in the
 * list of tracees: PRoot still waits for it and reports its exit
 * status.  Any other process is forgotten, since PRoot is not
 * its parent and won't hear of its exit.
 */
void prx_escape_detach(Tracee *tracee)
{
	pid_t tgid = 0;
	pid_t ppid = 0;
	pid_t tracer = 0;
	bool is_child;

	tracee->prx_escape_exec = false;

	is_child = (read_proc_status_ids(tracee->pid, &tgid, &ppid, &tracer) == 0
		    && ppid == getpid());

	if (ptrace(PTRACE_DETACH, tracee->pid, NULL, NULL) < 0) {
		note(tracee, WARNING, SYSTEM, "PTRACE_DETACH");
		return;
	}

	VERBOSE(tracee, 2, "vpid %" PRIu64 ": detached after --prx-escape execve(2)", tracee->vpid);

	tracee->escaped = true;

	/* Freed by the event loop, once this event is handled.  */
	if (!is_child)
		tracee->terminated = true;
}
