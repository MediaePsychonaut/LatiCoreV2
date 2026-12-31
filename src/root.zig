// =============================================================================
// [MODULE_NAME]: root.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Public Library Root
// [INTENT]: Umbrella library root re-exporting active LatiCore v2 domain modules.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

pub const common = @import("common");
pub const c_bindings = @import("c_bindings");
pub const storage = @import("storage");
pub const parser = @import("parser");

test {
    _ = common;
    _ = c_bindings;
    _ = storage;
    _ = parser;
}
