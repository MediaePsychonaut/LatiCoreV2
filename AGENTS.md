---
id: laticore_repo_agents_contract
type: governance_contract
version: 1.0
status: active
owner: der_tab
visibility: private
tags: [laticore_v2, zig_017, sqlite_wal, fts5, sqlite_vec, mcp, fail_closed]
last_update: 2026-12-30
---

# Repository Agent Contract (`./AGENTS.md`) — LatiCore v2

## 1. Precedence & System Scope

1. **Global Contract (`~/.gemini/config/AGENTS.md` / `C:\LatiCore\99_Global_Specs\AGENTS.md`):** Universal invariants (Fail-Closed privacy, Three-Plane IP Firewall, 100% Defensibility Gate, Zig `0.17.1+` baseline). Never overridden by this file.
2. **Repository Contract (`./AGENTS.md`):** Governs `C:\NeuroField\active_projects\laticore\` (Plane 2 greenfield execution root for **LatiCore v2**).
3. **Orchestration & Skills (`C:\LatiCore\01_Projects\lati_core\directives\00_ORCHESTRATION_INDEX.md`, `zig-017-systems`):** Authoritative module DAG, frozen shared types, SQL schema ledger, and Zig `0.17.1+` idioms.

---

## 2. Plane Isolation & Filesystem Boundaries

* **Plane 1 Vault (`C:\LatiCore\` — Strictly Read-Only Input):** `laticore` binaries and test suites MUST NEVER create, modify, rename, or delete files inside `C:\LatiCore\`.
* **Plane 2 Source Repository (`C:\NeuroField\active_projects\laticore\`):** Pure Zig `0.17.1+` source tree, `build.zig` / `build.zig.zon`, `tests/`, and clean C amalgamations under `vendor/` (`sqlite3` `3.53.4` and `sqlite-vec` `v0.1.9`).
  * **Zero Python / Legacy Ban:** No `.py`, `.bat`, `.sh`, or Zig `<=0.16` source files are permitted in this repository.
  * **Zero In-Tree Live State:** Live `.db`, `.db-wal`, `.db-shm`, and `.env*` files are prohibited inside the Git working tree.
* **Plane 2 Runtime Root (`%LOCALAPPDATA%\laticore\`):**
  * Primary WAL Database: `%LOCALAPPDATA%\laticore\data\laticore.db` (override via `--db <path>` or `LATICORE_DB_PATH`).
  * Public Projection Output: `%LOCALAPPDATA%\laticore\data\public_lattice.db` and `%LOCALAPPDATA%\laticore\data\public_graph.json`.
  * Lock-Free Promoted Binary: `%LOCALAPPDATA%\laticore\bin\laticore.exe` (`zig build -Doptimize=safe --prefix %LOCALAPPDATA%\laticore`).

---

## 3. Architecture & Zig `0.17.1+` Standards

* **Toolchain Baseline:** Zig `0.17.1+` (`C:\ZIG_0171`), static SQLite `3.53.4` (`WAL` + `FTS5`), static `sqlite-vec` `v0.1.9` (`-DSQLITE_VEC_STATIC=1`).
* **Single-Module File Ownership:** Every `.zig` file belongs exclusively to one `*std.Build.Module` (`common`, `c_bindings`, `storage`, `parser`, `indexer`, `mcp`, `exporter`, `laticore`, `exe`). Cross-module imports MUST use `@import("<module_name>")`.
* **Zig `0.17.1+` Idioms:**
  * Entry point: `pub fn main(init: std.process.Init) !void` with `init.minimal.args.toSlice(init.arena.allocator())`.
  * I/O: `std.Io` (`std.Io.Dir`, `std.Io.File`, `std.Io.Reader`, `std.Io.Writer`); zero `std.fs`.
  * C-ABI: Hand-written `opaque {}` + `extern "c" fn` in `src/c/sqlite3.zig`; zero `@cImport`.
  * Allocators: Explicit `std.mem.Allocator` parameters, `std.heap.BufferFirstAllocator`, `std.heap.ArenaAllocator`, `std.heap.SafeAllocator`, and `std.testing.allocator` (`0` leaked bytes).
  * AST Metadata & Doc-Comments: Mandatory 7-line AST header on every `.zig` module in `src/` and structured `/// [INTENT]`, `/// [ASSUMES]`, `/// [ASSERTS]`, `/// [RETURNS]` doc-comments on every `pub fn`.

---

## 4. SQLite Hygiene & Fail-Closed Privacy Invariants

* **Fail-Closed Visibility:** Every node, chunk, and decision trace defaults to `visibility = 'private'`. Only exact `"public"` resolves to `.public`; any normalized path under `02_Areas/` is forced to `.private` (Three-Plane IP Firewall).
* **Connection PRAGMAs:**
  * Read-Write: `PRAGMA foreign_keys = ON;`, `PRAGMA journal_mode = WAL;`, `PRAGMA synchronous = NORMAL;`, `PRAGMA busy_timeout = 5000;`.
  * Read-Only (`laticore mcp`): `SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX` + `PRAGMA foreign_keys = ON;`, `PRAGMA busy_timeout = 5000;` (never emit `PRAGMA journal_mode = WAL` on a read-only handle).
* **Parameterized SQL & External-Content FTS5:** Zero SQL string interpolation; pair every `sqlite3_prepare_v2` with `defer _ = c.sqlite3_finalize(stmt);`. Keep `chunks_fts` synchronized via `trg_chunks_ai`, `trg_chunks_ad`, and `trg_chunks_au`.

---

## 5. Mandatory 5-Gate Verification Commands

Run inside `C:\NeuroField\active_projects\laticore\` before closing any cycle:

1. `zig version` — confirms `0.17.1+`.
2. `zig fmt --check src/ tests/ build.zig` (or `zig build fmt-check`) — `0` formatting diffs.
3. `zig build` — `0` warnings, `0` errors; single static `zig-out/bin/laticore.exe`.
4. `zig build test` — 100% pass across all registered module test suites with `std.testing.allocator` (`0` leaked bytes) and `std.testing.io`.
5. `zig build -Doptimize=safe` — clean release-safe compilation (plus `-Dsimd=sse42|avx2|native` option support).
