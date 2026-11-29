/* fake-loader.c - stands in for the host loader of --prx-escape.
 *
 *   fake-loader --library-path LIBPATH TRAMP --prx-esc GUEST ARGV0 ARGS...
 *
 * Prints its arguments, its environment and its own TracerPid, then runs
 * GUEST with ARGV0 ARGS... the way the trampoline would: this is a host
 * path in the tests.  Exits with status 127 on bad arguments.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern char **environ;

int main(int argc, char **argv)
{
	FILE *status;
	char line[256];
	int i;

	printf("fake-loader argc=%d\n", argc);
	for (i = 0; i < argc; i++)
		printf("fake-loader argv[%d]=%s\n", i, argv[i]);
	for (i = 0; environ[i] != NULL; i++)
		printf("fake-loader env: %s\n", environ[i]);

	status = fopen("/proc/self/status", "r");
	while (status != NULL && fgets(line, sizeof(line), status) != NULL) {
		if (strncmp(line, "TracerPid:", 10) == 0)
			printf("fake-loader %s", line);
	}
	if (status != NULL)
		fclose(status);
	fflush(stdout);

	if (argc < 7 || strcmp(argv[1], "--library-path") != 0 || strcmp(argv[4], "--prx-esc") != 0)
		return 127;

	execv(argv[5], argv + 6);
	perror("fake-loader: execv");
	return 126;
}
