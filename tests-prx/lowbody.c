/* lowbody.c - static, no-libc aarch64 test body for run.sh.
 *
 *   lowbody N PATH -- PROG ARGS...
 *
 * Makes N raw openat(PATH) + close, prints one summary line with the
 * address of its own code, then raw execve(PROG, ARGS, environ).  If
 * the execve(2) fails, it reports that, makes one more openat(PATH) to
 * show it is still traced, and exits with 127.
 *
 * Built by run.sh at different link addresses (see there).
 */

static long sc3(long n, long a, long b, long c)
{
	register long x8 __asm__("x8") = n;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	__asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
	return x0;
}

static long sc4(long n, long a, long b, long c, long d)
{
	register long x8 __asm__("x8") = n;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	register long x3 __asm__("x3") = d;
	__asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
	return x0;
}

static long slen(const char *s)
{
	long n = 0;

	while (s[n])
		n++;
	return n;
}

static void out(const char *s)
{
	sc3(64, 1, (long) s, slen(s));
}

static void outnum(long v)
{
	char t[24];
	char b[32];
	int n = 0, m = 0;
	int neg = v < 0;
	unsigned long u = neg ? (unsigned long) (-v) : (unsigned long) v;

	do {
		t[m++] = (char) ('0' + u % 10);
		u /= 10;
	} while (u);
	if (neg)
		b[n++] = '-';
	while (m)
		b[n++] = t[--m];
	b[n] = 0;
	out(b);
}

static void outhex(unsigned long v)
{
	char t[20];
	char b[24];
	int n = 0, m = 0;

	do {
		int d = (int) (v & 15);
		t[m++] = (char) (d < 10 ? '0' + d : 'a' + d - 10);
		v >>= 4;
	} while (v);
	out("0x");
	while (m)
		b[n++] = t[--m];
	b[n] = 0;
	out(b);
}

static int streq(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return *a == *b;
}

static long atol_(const char *s)
{
	long v = 0;

	while (*s >= '0' && *s <= '9')
		v = v * 10 + (*s++ - '0');
	return v;
}

void lb_main(long *sp);

__asm__(".global _start\n"
	"_start:\n"
	" mov x29, #0\n"
	" mov x30, #0\n"
	" mov x0, sp\n"
	" bl lb_main\n"
	"1: b 1b\n");

void lb_main(long *sp)
{
	long argc = sp[0];
	char **argv = (char **) (sp + 1);
	char **envp = argv + argc + 1;
	long n, first = 0, errs = 0, fd;
	const char *path;
	long i;

	if (argc < 5 || !streq(argv[3], "--")) {
		out("usage: lowbody N PATH -- PROG ARGS...\n");
		sc3(94, 2, 0, 0);
	}

	n = atol_(argv[1]);
	path = argv[2];
	for (i = 0; i < n; i++) {
		fd = sc4(56, -100 /* AT_FDCWD */, (long) path, 0 /* O_RDONLY */, 0);
		if (i == 0)
			first = fd;
		if (fd >= 0)
			sc3(57, fd, 0, 0);
		else
			errs++;
	}

	out("lowbody: self=");
	outhex((unsigned long) lb_main);
	out(" n=");
	outnum(n);
	out(" first_rc=");
	outnum(first);
	out(" errs=");
	outnum(errs);
	out("\n");

	sc3(221, (long) argv[4], (long) (argv + 4), (long) envp); /* execve(PROG, ARGS, envp) */

	out("lowbody: execve failed\n");
	fd = sc4(56, -100, (long) path, 0, 0);
	if (fd >= 0)
		sc3(57, fd, 0, 0);
	out("lowbody: after failure rc=");
	outnum(fd);
	out("\n");
	sc3(94, 127, 0, 0);
}
