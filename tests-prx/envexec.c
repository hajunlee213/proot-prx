/* envexec.c - static, no-libc aarch64 test body for run.sh.
 *
 *   envexec VAR PROG ARGS...
 *
 * execve(2)s PROG with ARGS and an environment holding only VAR, or an
 * empty environment when VAR is "-" (what "env -i" leaves a program).
 * Under --prx-escape, the escape variables of PRoot's own environment
 * then stand in for the ones the environment lacks.
 */

static long sc(long n, long a, long b, long c)
{
	register long x8 __asm__("x8") = n;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	__asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
	return x0;
}

void ee_main(long *sp);

__asm__(".global _start\n"
	"_start:\n"
	" mov x29, #0\n"
	" mov x30, #0\n"
	" mov x0, sp\n"
	" bl ee_main\n"
	"1: b 1b\n");

void ee_main(long *sp)
{
	long argc = sp[0];
	char **argv = (char **) (sp + 1);
	char *env[2];
	char **envp = env;
	int empty;

	if (argc < 3)
		sc(94, 2, 0, 0);

	empty = argv[1][0] == '-' && argv[1][1] == '\0';
	env[0] = argv[1];
	env[1] = 0;
	if (empty)
		envp = env + 1;   /* the NULL terminator alone */

	sc(221, (long) argv[2], (long) (argv + 2), (long) envp);
	sc(94, 127, 0, 0);
}
