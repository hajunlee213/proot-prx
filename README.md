proot-prx
=========

> **This is a component, not a standalone runtime.** proot-prx is the static-program
> fallback of [prx-hybrid](https://github.com/hajunlee213/prx-hybrid). It is not meant to
> replace [termux/proot](https://github.com/termux/proot) or to be used on its own. If you
> want a general-purpose PRoot for Termux, use `pkg install proot` instead.

proot-prx is a fork of [termux/proot](https://github.com/termux/proot) (itself a copy of
[the PRoot project](https://github.com/proot-me/PRoot/) with patches for
[Termux](https://termux.com)). The default branch `prx-escape` adds one option,
`--prx-escape`, on top of termux/proot commit `c0b2d09`.

## What `--prx-escape` does

prx runs dynamic glibc programs natively with an `LD_PRELOAD` shim. Static programs
(static Go binaries, for example) cannot load the shim, so prx starts them under PRoot.
With `--prx-escape`, when such a traced program executes a *dynamic* program, PRoot hands
that child back to the prx shim and detaches it, so only the static program itself stays
under ptrace. Without the option, proot-prx behaves like termux/proot.

`--prx-escape` reads its settings from `PRX_ESC_*` variables that prx sets. Outside prx the
option has nothing to do. `proot-prx --prx-escape-version` prints the version of the escape
contract (currently `1`); prx turns the escape off when the number does not match.

The escape is implemented for aarch64 only.

## Build and install

The usual way is from the prx-hybrid repository, which clones, builds and checks this repo:

    make install-proot-prx PREFIX=$HOME/.local

Manual build on Termux:

    pkg install git clang make libtalloc
    git clone https://github.com/hajunlee213/proot-prx
    cd proot-prx
    make -C src -j4 PROOT_WITH_LIBANDROID_SHMEM=true \
        PROOT_UNBUNDLE_LOADER=$HOME/.local/libexec/proot-prx
    install -Dm755 src/proot $HOME/.local/bin/proot-prx
    install -Dm755 src/loader/loader $HOME/.local/libexec/proot-prx/loader
    proot-prx --prx-escape-version    # prints 1

On Debian or Ubuntu, install `git build-essential libtalloc-dev` and drop
`PROOT_WITH_LIBANDROID_SHMEM=true`. The binary must be named `proot-prx`: prx looks for that
name in `PATH`, then next to the `prx` script.

Tests for the escape: `bash tests-prx/run.sh`.

## License and changes

proot-prx is licensed under the GNU General Public License, version 2 or (at your option)
any later version, like PRoot. See [COPYING](COPYING).

prx-hybrid (Apache-2.0) does not contain or link any code from this repository. It runs
`proot-prx` only as a separate program.

Changes from termux/proot (by Hajun Lee, 2026-11-29 to 2026-12-03; see `git log c0b2d09..`):

- Added `src/execve/prx_escape.c`, `src/execve/prx_escape.h` and the `tests-prx/` suite.
- Modified `src/cli/proot.c`, `src/cli/proot.h` (`--prx-escape`, `--prx-escape-version`),
  `src/execve/{aoxp.c,aoxp.h,enter.c,exit.c}`, `src/syscall/{enter.c,exit.c,seccomp.c}`,
  `src/tracee/{event.c,tracee.c,tracee.h}` and `src/GNUmakefile`.
