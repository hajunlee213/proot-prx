/* forker.c - static, no-libc aarch64 test body for run.sh.
 *
 *   forker PROG ARGS...
 *
 * Forks; the child execve(2)s PROG with ARGS and the environment, the
 * parent waits for it and exits with its exit status.  Under
 * --prx-escape the child is a non-root tracee, the one PRoot lets go.
 *
 * Built by run.sh: clang -static -nostdlib -fno-pie -Wl,--image-base=0x400000.
 */

static long sc(long n, long a, long b, long c, long d, long e)
{
	register long x8 __asm__("x8") = n;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	register long x3 __asm__("x3") = d;
	register long x4 __asm__("x4") = e;
	__asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory");
	return x0;
}

void fk_main(long *sp);

__asm__(".global _start\n"
	"_start:\n"
	" mov x29, #0\n"
	" mov x30, #0\n"
	" mov x0, sp\n"
	" bl fk_main\n"
	"1: b 1b\n");

void fk_main(long *sp)
{
	long argc = sp[0];
	char **argv = (char **) (sp + 1);
	char **envp = argv + argc + 1;
	int status = 0;
	long pid;

	if (argc < 2)
		sc(94, 2, 0, 0, 0, 0);

	/* clone(SIGCHLD, 0, 0, 0, 0): a fork, the child keeps the stack.  */
	pid = sc(220, 17, 0, 0, 0, 0);
	if (pid == 0) {
		sc(221, (long) argv[1], (long) (argv + 1), (long) envp, 0, 0);
		sc(94, 127, 0, 0, 0, 0);
	}
	if (pid < 0)
		sc(94, 3, 0, 0, 0, 0);

	/* wait4(pid, &status, 0, NULL).  */
	sc(260, pid, (long) &status, 0, 0, 0);
	sc(94, (status >> 8) & 0xff, 0, 0, 0, 0);
}
