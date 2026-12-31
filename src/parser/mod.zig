// =============================================================================
// [MODULE_NAME]: mod.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Zero-Copy Markdown & YAML Parser
// [INTENT]: Barrel root for the `parser` module re-exporting frontmatter, link, and AST chunker primitives.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

pub const frontmatter = @import("frontmatter.zig");
pub const links = @import("links.zig");
pub const markdown_ast = @import("markdown_ast.zig");

test {
    _ = frontmatter;
    _ = links;
    _ = markdown_ast;
}
