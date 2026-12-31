// =============================================================================
// [MODULE_NAME]: mod.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Storage Engine
// [INTENT]: Barrel root for the `storage` module re-exporting SQLite database lifecycle and schema bootstrap.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

pub const db = @import("db.zig");

test {
    _ = db;
}
