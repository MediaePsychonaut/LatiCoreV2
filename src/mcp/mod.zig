// =============================================================================
// [MODULE_NAME]: mod.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / MCP Stdio Server
// [INTENT]: Barrel root for the `mcp` module exporting JSON-RPC 2.0 stdio transport and read-only MCP server.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

pub const jsonrpc = @import("jsonrpc.zig");
pub const server = @import("server.zig");

test {
    _ = jsonrpc;
    _ = server;
}
