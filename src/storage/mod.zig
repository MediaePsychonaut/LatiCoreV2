// =============================================================================
// [MODULE_NAME]: mod.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Storage Engine
// [INTENT]: Barrel root for the `storage` module re-exporting SQLite database lifecycle, graph repository, and hybrid search repository.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

pub const db = @import("db.zig");
pub const graph_repo = @import("graph_repo.zig");
pub const search_repo = @import("search_repo.zig");

test {
    _ = db;
    _ = graph_repo;
    _ = search_repo;
}
