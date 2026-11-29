/* exit7.c - static, no-libc aarch64 program that exits with status 7.  */
__asm__(".global _start\n"
	"_start:\n"
	" mov x0, #7\n"
	" mov x8, #94\n"
	" svc 0\n");
