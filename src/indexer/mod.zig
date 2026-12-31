// =============================================================================
// [MODULE_NAME]: mod.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Incremental Vault Indexer
// [INTENT]: Barrel root for the `indexer` module re-exporting incremental vault synchronization primitives.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

pub const sync = @import("sync.zig");

test {
    _ = sync;
}
