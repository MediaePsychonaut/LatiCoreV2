// =============================================================================
// [MODULE_NAME]: mod.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Shared Domain Contract
// [INTENT]: Barrel root for the `common` module re-exporting shared domain types and hash helpers.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

pub const types = @import("types.zig");
pub const hash = @import("hash.zig");

test {
    _ = types;
    _ = hash;
}
