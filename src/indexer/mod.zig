// =============================================================================
// [MODULE_NAME]: mod.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Incremental Vault Indexer
// [INTENT]: Barrel root for the `indexer` module re-exporting incremental vault synchronization, local embeddings, and Windows NT directory watchdog primitives.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

pub const sync = @import("sync.zig");
pub const embeddings = @import("embeddings.zig");
pub const watch_win = @import("watch_win.zig");

test {
    _ = sync;
    _ = embeddings;
    _ = watch_win;
}
