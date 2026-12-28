# Low-Level Designs (LLDs)

Low-level designs are written **just in time** when their milestone begins, per [the roadmap](../roadmap.md#low-level-designs-llds).

Each LLD lives here as `docs/lld/<name>.md` and covers:
- C23 types, tagged state enums, and capability annotations
- Public header interface and module dependencies
- Ownership, lifetimes, and lock-rank ordering
- Failure paths and rollback behaviour
- Verification plan (host ASan/UBSan tests, fuzzers, `check/` models with planted bugs, and differential tests)
- Explicit non-goals

## Index

*M0 LLDs (`abi-import`, `foundation`) will be added as M0 Steps 5 and 6 begin.*
