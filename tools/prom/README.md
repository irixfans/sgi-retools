# promkit

Design and commands are in `docs/designs/prom-toolkit.md`.

A block several 8-byte entries branch to, such as a shared epilogue, stays part of the routine whose frame it runs
in; it gets no row of its own. A checker or recompiler follows the branch.
