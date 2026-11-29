/* dyn-target.c - dynamically linked program for run.sh.
 *
 *   dyn-target [sleep SECONDS] [exit STATUS]
 *
 * Prints its arguments and its TracerPid, sleeps, then exits with STATUS
 * (0 by default).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	FILE *status;
	char line[256];
	int code = 0;
	int i;

	printf("dyn-target argc=%d\n", argc);
	for (i = 0; i < argc; i++)
		printf("dyn-target argv[%d]=%s\n", i, argv[i]);

	status = fopen("/proc/self/status", "r");
	while (status != NULL && fgets(line, sizeof(line), status) != NULL) {
		if (strncmp(line, "TracerPid:", 10) == 0)
			printf("dyn-target %s", line);
	}
	if (status != NULL)
		fclose(status);
	fflush(stdout);

	for (i = 1; i + 1 < argc; i++) {
		if (strcmp(argv[i], "sleep") == 0)
			sleep((unsigned) atoi(argv[i + 1]));
		else if (strcmp(argv[i], "exit") == 0)
			code = atoi(argv[i + 1]);
	}
	return code;
}
