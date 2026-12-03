#!/bin/bash
# run.sh - tests of --prx-escape, without prx.
#
#   tests-prx/run.sh
#
# Environment:
#   PROOT         proot to test (default: ../src/proot)
#   PROOT_LOADER  loader of that proot (default: ../src/loader/loader)
#   STOCK_PROOT   stock proot to compare with (default: $PREFIX/bin/proot)
#   CC            C compiler for the fixtures (default: clang)
#
# The fixtures are built in a temporary directory, removed on exit.  Every
# proot run is under timeout(1).  The "host loader" of the escape is
# fake-loader, it records what it got and runs the program the way the
# trampoline would.

set -u

DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$DIR/.." && pwd)
PROOT=${PROOT:-$ROOT/src/proot}
LOADER=${PROOT_LOADER:-$ROOT/src/loader/loader}
STOCK=${STOCK_PROOT:-${PREFIX:-/usr}/bin/proot}
CC=${CC:-clang}

WORK=$(mktemp -d "${TMPDIR:-/tmp}/proot-prx-test.XXXXXX") || exit 2
trap 'rm -rf "$WORK"' EXIT

BIN=$WORK/bin
FAKE=$BIN/fake-loader
DYN=$BIN/dyn-target
LOWBODY=$BIN/lowbody
SPIE=$BIN/lowbody-spie
GO=$BIN/lowbody-go
BELOW=$BIN/lowbody-below
TOP=$BIN/lowbody-top
FOURG=$BIN/lowbody-4g
ENVEXEC=$BIN/envexec
EXIT7=$BIN/exit7
FORKER=$BIN/forker
mkdir -p "$BIN" "$WORK/dir"
echo hello > "$WORK/dir/file"
: > "$WORK/tramp"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1: $2"; }

# Each fixture below is built once; a failure to build stops the suite.
build() {
	local name=$1
	shift
	timeout 120 "$CC" "$@" -o "$BIN/$name" || { echo "FAIL build $name"; exit 2; }
}
CFLAGS_NOLIBC="-static -nostdlib -ffreestanding -fno-builtin -fno-stack-protector -fno-pie -O2"
build lowbody $CFLAGS_NOLIBC -Wl,--image-base=0x400000 "$DIR/lowbody.c"
build lowbody-go $CFLAGS_NOLIBC -Wl,--image-base=0x10000 "$DIR/lowbody.c"
build lowbody-spie -static-pie -nostdlib -ffreestanding -fno-builtin -fno-stack-protector -fPIE -O2 "$DIR/lowbody.c"
build lowbody-below $CFLAGS_NOLIBC -Wl,--image-base=0xf000 -Wl,-z,max-page-size=4096 "$DIR/lowbody.c"
build lowbody-top $CFLAGS_NOLIBC -Wl,--image-base=0xffff0000 "$DIR/lowbody.c"
build lowbody-4g $CFLAGS_NOLIBC -Wl,--image-base=0x100000000 "$DIR/lowbody.c"
build exit7 -static -nostdlib -fno-pie -Wl,--image-base=0x400000 "$DIR/exit7.c"
build envexec $CFLAGS_NOLIBC -Wl,--image-base=0x400000 "$DIR/envexec.c"
build forker $CFLAGS_NOLIBC -Wl,--image-base=0x400000 "$DIR/forker.c"
build fake-loader -O2 "$DIR/fake-loader.c"
build dyn-target -O2 "$DIR/dyn-target.c"

# Environment of the escape tests: what the prx shim would pass.  The
# loader and the temporary directory are given to proot explicitly.
penv() {
	env -i PROOT_LOADER="$LOADER" TMPDIR="$WORK" PROOT_TMP_DIR="$WORK" \
		PATH="$PATH" HOME="$WORK" \
		PRX_ESC_LOADER="$FAKE" PRX_ESC_TRAMP="$WORK/tramp" PRX_ESC_LIBPATH=/lib/test \
		PRX_ESC__PRX_TEST_RESTORED=yes PRX_ESC__LD_PRELOAD= PRX_ESC_DROP=x PRX_KEEP=1 \
		"$@"
}

# run NAME ENV-COMMAND... : runs the command, sets $out and $rc, and
# $secs to the elapsed seconds.
run() {
	local start end
	start=$(date +%s%N)
	out=$("$@" 2>&1)
	rc=$?
	end=$(date +%s%N)
	secs=$(( (end - start) / 1000000000 ))
}

has() { printf '%s\n' "$out" | grep -qF -- "$1"; }
hasnt() { ! printf '%s\n' "$out" | grep -qF -- "$1"; }

# The loader's code must stay in the span the filter traces, see
# PRX_ESCAPE_LOADER_SPAN in src/execve/prx_escape.h.
loader_base=$((0x5400000000))
read -r loader_vaddr loader_memsz <<< "$(readelf -lW "$LOADER" | awk '$1 == "LOAD" && $7 == "R" && $8 == "E" {print $3, $6}')"
if [ -n "${loader_vaddr:-}" ] && (( loader_vaddr == loader_base )) \
	&& (( loader_vaddr + loader_memsz <= loader_base + 0x10000 )); then
	ok "loader: code within the traced span"
else
	bad "loader: code within the traced span" "vaddr=${loader_vaddr:-none} memsz=${loader_memsz:-none}"
fi

# Help lists the option.
out=$("$PROOT" --help 2>&1)
if has "--prx-escape"; then ok "help: --prx-escape listed"; else bad "help: --prx-escape listed" "$out"; fi

# The contract version: the number in prx_escape.h, alone on stdout, exit 0.
contract=$(sed -n 's/^#define PRX_ESCAPE_CONTRACT \([0-9][0-9]*\)$/\1/p' "$ROOT/src/execve/prx_escape.h")
out=$("$PROOT" --prx-escape-version 2>&1)
rc=$?
if [ "$rc" = 0 ] && [ -n "$contract" ] && [ "$out" = "$contract" ]; then
	ok "version: --prx-escape-version prints the contract, exit 0"
else
	bad "version: --prx-escape-version prints the contract, exit 0" "rc=$rc out=$out contract=$contract"
fi

# (a) Without --prx-escape the behaviour is the stock one.
run penv timeout 60 "$PROOT" -b "$WORK/dir:/xyz" "$LOWBODY" 1 /xyz/file -- "$EXIT7"
if [ "$rc" = 7 ] && has "first_rc=3 errs=0"; then ok "stock: static body traced and translated"; else bad "stock: static body traced and translated" "rc=$rc out=$out"; fi

run penv timeout 60 "$PROOT" -b "$WORK/dir:/xyz" "$DYN" exit 4
if [ "$rc" = 4 ] && has "dyn-target TracerPid:" && hasnt "fake-loader" && hasnt "dyn-target TracerPid:	0"; then
	ok "stock: escape variables ignored, dynamic program stays traced"
else
	bad "stock: escape variables ignored, dynamic program stays traced" "rc=$rc out=$out"
fi

if [ -x "$STOCK" ] && [ "$(readlink -f "$STOCK")" != "$(readlink -f "$PROOT")" ]; then
	run timeout 60 "$STOCK" -b "$WORK/dir:/xyz" "$LOWBODY" 1 /xyz/file -- "$EXIT7"
	stock_out=$out; stock_rc=$rc
	run env PROOT_LOADER="$LOADER" timeout 60 "$PROOT" -b "$WORK/dir:/xyz" "$LOWBODY" 1 /xyz/file -- "$EXIT7"
	norm() { sed -e 's/self=0x[0-9a-f]*/self=X/' -e 's/first_rc=[-0-9]*/first_rc=F/'; }
	if [ "$stock_rc" = "$rc" ] && [ "$(printf '%s' "$stock_out" | norm)" = "$(printf '%s' "$out" | norm)" ]; then
		ok "stock: same output as the stock proot $STOCK"
	else
		bad "stock: same output as the stock proot $STOCK" "stock=[$stock_out] ours=[$out]"
	fi
fi

# (b) Static body under --prx-escape: its raw openat(2) is traced.
run penv timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$LOWBODY" 1 /xyz/file -- "$EXIT7"
if [ "$rc" = 7 ] && has "self=0x4" && has "first_rc=3 errs=0"; then
	ok "escape: static body at low address traced, openat translated"
else
	bad "escape: static body at low address traced, openat translated" "rc=$rc out=$out"
fi

# Without the binding the path is the host one: the call is translated
# or it is not, and only the translated one finds the file.
run penv timeout 60 "$PROOT" --prx-escape "$LOWBODY" 1 /xyz/file -- "$EXIT7"
if [ "$rc" = 7 ] && has "errs=1"; then ok "escape: untranslated path is ENOENT"; else bad "escape: untranslated path is ENOENT" "rc=$rc out=$out"; fi

# (c) Dynamic target: the execve(2) runs the escape loader, natively.
run penv timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$LOWBODY" 0 /x -- "$DYN" exit 5
c_out=$out
if [ "$rc" = 5 ] \
	&& has "fake-loader argc=9" \
	&& has "fake-loader argv[1]=--library-path" \
	&& has "fake-loader argv[2]=/lib/test" \
	&& has "fake-loader argv[3]=$WORK/tramp" \
	&& has "fake-loader argv[4]=--prx-esc" \
	&& has "fake-loader argv[5]=$DYN" \
	&& has "fake-loader argv[6]=$DYN" \
	&& has "fake-loader argv[7]=exit" \
	&& has "fake-loader argv[8]=5" \
	&& has "fake-loader env: PRX_TEST_RESTORED=yes" \
	&& has "fake-loader env: LD_PRELOAD=" \
	&& has "fake-loader env: PRX_ESC_EXEC=1" \
	&& has "fake-loader env: PRX_KEEP=1" \
	&& hasnt "PRX_ESC_LOADER" && hasnt "PRX_ESC_TRAMP" && hasnt "PRX_ESC_LIBPATH" \
	&& hasnt "PRX_ESC_DROP" && hasnt "PRX_ESC__" \
	&& has "fake-loader TracerPid:	0" && has "dyn-target TracerPid:	0"; then
	ok "escape: dynamic target run by the loader, argv/env as specified, TracerPid 0"
else
	bad "escape: dynamic target run by the loader, argv/env as specified, TracerPid 0" "rc=$rc out=$c_out"
fi

# A script is escaped too; the loader gets the script path.
printf '#!%s\necho script-ran\n' "$(command -v sh)" > "$WORK/script.sh"
chmod 700 "$WORK/script.sh"
run penv timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$LOWBODY" 0 /x -- "$WORK/script.sh"
if [ "$rc" = 0 ] && has "fake-loader argv[5]=$WORK/script.sh" && has "script-ran"; then
	ok "escape: script handed to the loader"
else
	bad "escape: script handed to the loader" "rc=$rc out=$out"
fi

# PRoot started without PRX_ESC_LOADER and PRX_ESC_TRAMP: --prx-escape
# warns and works as without it, with the full filter, so that even the
# code of the low-address static body below 0x10000 is traced.
noenv() {
	env -i PROOT_LOADER="$LOADER" TMPDIR="$WORK" PROOT_TMP_DIR="$WORK" PATH="$PATH" HOME="$WORK" "$@"
}
run noenv timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$LOWBODY" 0 /x -- "$DYN" exit 6
if [ "$rc" = 6 ] && hasnt "fake-loader" && has "dyn-target TracerPid:" && has "PRX_ESC_LOADER and PRX_ESC_TRAMP"; then
	ok "escape: no vars in PRoot's environment, warned, stock filter"
else
	bad "escape: no vars in PRoot's environment, warned, stock filter" "rc=$rc out=$out"
fi

run noenv timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$BELOW" 1 /xyz/file -- "$EXIT7"
if [ "$rc" = 7 ] && has "first_rc=3 errs=0" && has "PRX_ESC_LOADER and PRX_ESC_TRAMP"; then
	ok "escape: no vars, below 0x10000 still traced (stock filter)"
else
	bad "escape: no vars, below 0x10000 still traced (stock filter)" "rc=$rc out=$out"
fi

# Only PRX_ESC_LOADER: TRAMP is missing too, so the same fallback.
run env -i PROOT_LOADER="$LOADER" TMPDIR="$WORK" PROOT_TMP_DIR="$WORK" PATH="$PATH" HOME="$WORK" \
	PRX_ESC_LOADER="$FAKE" timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$BELOW" 1 /xyz/file -- "$EXIT7"
if [ "$rc" = 7 ] && has "first_rc=3 errs=0" && has "PRX_ESC_LOADER and PRX_ESC_TRAMP"; then
	ok "escape: PRX_ESC_LOADER alone, warned, stock filter"
else
	bad "escape: PRX_ESC_LOADER alone, warned, stock filter" "rc=$rc out=$out"
fi

# A tracee whose environment is empty (what env -i leaves a static
# program) still escapes: the escape variables of PRoot stand in.
run penv timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$ENVEXEC" - "$DYN" exit 5
if [ "$rc" = 5 ] \
	&& has "fake-loader argc=9" \
	&& has "fake-loader argv[2]=/lib/test" \
	&& has "fake-loader argv[5]=$DYN" \
	&& has "fake-loader env: PRX_TEST_RESTORED=yes" \
	&& has "fake-loader env: PRX_ESC_EXEC=1" \
	&& hasnt "fake-loader env: PRX_ESC_LOADER" \
	&& has "fake-loader TracerPid:	0" && has "dyn-target TracerPid:	0"; then
	ok "escape: empty tracee environment, PRoot's escape variables used"
else
	bad "escape: empty tracee environment, PRoot's escape variables used" "rc=$rc out=$out"
fi

# The tracee's own escape variables take precedence over PRoot's.
run penv timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$ENVEXEC" PRX_ESC_LIBPATH=/lib/tracee "$DYN" exit 5
if [ "$rc" = 5 ] \
	&& has "fake-loader argv[2]=/lib/tracee" \
	&& hasnt "fake-loader argv[2]=/lib/test" \
	&& has "fake-loader env: PRX_TEST_RESTORED=yes" \
	&& has "dyn-target TracerPid:	0"; then
	ok "escape: tracee's PRX_ESC_LIBPATH wins over PRoot's, the rest falls back"
else
	bad "escape: tracee's PRX_ESC_LIBPATH wins over PRoot's, the rest falls back" "rc=$rc out=$out"
fi

# (d) A missing program keeps the regular error, the process stays traced.
run penv timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$LOWBODY" 1 /xyz/file -- "$WORK/missing"
if [ "$rc" = 127 ] && has "lowbody: execve failed" && has "lowbody: after failure rc=3"; then
	ok "escape: missing program, ENOENT, still traced"
else
	bad "escape: missing program, ENOENT, still traced" "rc=$rc out=$out"
fi

# A rewritten execve(2) that fails returns its error to the tracee.
run env -i PROOT_LOADER="$LOADER" TMPDIR="$WORK" PROOT_TMP_DIR="$WORK" PATH="$PATH" HOME="$WORK" \
	PRX_ESC_LOADER="$WORK/no-such-loader" PRX_ESC_TRAMP="$WORK/tramp" \
	timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$LOWBODY" 1 /xyz/file -- "$DYN" exit 7
if [ "$rc" = 127 ] && has "lowbody: execve failed" && has "lowbody: after failure rc=3" && hasnt "dyn-target"; then
	ok "escape: failed rewritten execve, error returned, still traced"
else
	bad "escape: failed rewritten execve, error returned, still traced" "rc=$rc out=$out"
fi

# (e) Static PIE: loaded at a low address, traced.
run penv timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$SPIE" 1 /xyz/file -- "$EXIT7"
if [ "$rc" = 7 ] && has "self=0x2000" && has "first_rc=3 errs=0"; then
	ok "escape: static PIE at low address, traced"
else
	bad "escape: static PIE at low address, traced" "rc=$rc out=$out"
fi

# (f) The detached root: PRoot waits for it and exits with its status.
run penv timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$LOWBODY" 0 /x -- "$DYN" exit 5
if [ "$rc" = 5 ]; then ok "detach: root exit status"; else bad "detach: root exit status" "rc=$rc out=$out"; fi

run penv timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$LOWBODY" 0 /x -- "$DYN" sleep 2 exit 3
if [ "$rc" = 3 ] && [ "$secs" -ge 2 ]; then
	ok "detach: long-running root keeps PRoot waiting"
else
	bad "detach: long-running root keeps PRoot waiting" "rc=$rc secs=$secs out=$out"
fi

# A detached non-root child: its parent, still traced, gets its status.
run penv timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$FORKER" "$DYN" exit 6
if [ "$rc" = 6 ] && has "fake-loader argv[5]=$DYN" && has "dyn-target TracerPid:	0"; then
	ok "detach: non-root child escaped, parent gets its status"
else
	bad "detach: non-root child escaped, parent gets its status" "rc=$rc out=$out"
fi

# (g) Go-like static ET_EXEC at 0x10000.
run penv timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$GO" 1 /xyz/file -- "$EXIT7"
if [ "$rc" = 7 ] && has "self=0x1" && has "first_rc=3 errs=0"; then
	ok "escape: static ET_EXEC at 0x10000, traced"
else
	bad "escape: static ET_EXEC at 0x10000, traced" "rc=$rc out=$out"
fi

# The bounds of the traced range: [0x10000, 4 GiB).
run penv timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$BELOW" 1 /xyz/file -- "$EXIT7"
if [ "$rc" = 7 ] && has "errs=1"; then ok "escape: code below 0x10000 is not traced"; else bad "escape: code below 0x10000 is not traced" "rc=$rc out=$out"; fi

run penv timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$TOP" 1 /xyz/file -- "$EXIT7"
if [ "$rc" = 7 ] && has "self=0xffff" && has "errs=0"; then ok "escape: code just below 4 GiB is traced"; else bad "escape: code just below 4 GiB is traced" "rc=$rc out=$out"; fi

run penv timeout 60 "$PROOT" --prx-escape -b "$WORK/dir:/xyz" "$FOURG" 1 /xyz/file -- "$EXIT7"
if [ "$rc" = 7 ] && has "self=0x100000" && has "errs=1"; then ok "escape: code at 4 GiB is not traced"; else bad "escape: code at 4 GiB is not traced" "rc=$rc out=$out"; fi

echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
