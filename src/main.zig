// =============================================================================
// [MODULE_NAME]: main.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / CLI Entrypoint
// [INTENT]: Minimal Zig 0.17.1+ CLI router supporting `version` and `help`.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");
const common = @import("common");
const c = @import("c_bindings");
const storage = @import("storage");
const types = common.types;

pub const APP_VERSION: []const u8 = "2.0.0";

/// [INTENT]: Dispatches CLI invocations for `laticore` (`version` and `help` in Cycle 4.1).
/// [ASSUMES]: Invoked by the Zig `0.17.1+` process entry runtime with initialized `std.process.Init`.
/// [ASSERTS]: Flushes buffered `std.Io` streams deterministically before returning.
/// [RETURNS]: `void` on valid `version`/`help` invocation, or `LaticoreError.InvalidCliUsage` on unknown arguments.
pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);

    var out_buf: [1024]u8 = undefined;
    var stdout_writer: std.Io.File.Writer = .initStreaming(.stdout(), io, &out_buf);
    const out: *std.Io.Writer = &stdout_writer.interface;

    const cmd: []const u8 = if (args.len >= 2) args[1] else "help";

    if (std.mem.eql(u8, cmd, "version") or std.mem.eql(u8, cmd, "--version") or std.mem.eql(u8, cmd, "-v")) {
        const sqlite_ver = std.mem.span(c.sqlite3_libversion());
        var mem_db = try storage.db.Database.open(arena, ":memory:", .in_memory);
        defer mem_db.close();
        const vec_ver = try mem_db.queryVecVersionAlloc(arena);

        try out.print(
            "laticore {s} (schema_version={s}, sqlite={s}, sqlite_vec={s})\n",
            .{ APP_VERSION, types.SCHEMA_VERSION, sqlite_ver, vec_ver },
        );
        try out.flush();
        return;
    }

    if (std.mem.eql(u8, cmd, "help") or std.mem.eql(u8, cmd, "--help") or std.mem.eql(u8, cmd, "-h")) {
        try writeUsage(out);
        try out.flush();
        return;
    }

    var err_buf: [1024]u8 = undefined;
    var stderr_writer: std.Io.File.Writer = .initStreaming(.stderr(), io, &err_buf);
    const err_out: *std.Io.Writer = &stderr_writer.interface;
    try err_out.print("error: unknown command '{s}'\n\n", .{cmd});
    try writeUsage(err_out);
    try err_out.flush();
    return types.LaticoreError.InvalidCliUsage;
}

fn writeUsage(w: *std.Io.Writer) !void {
    try w.writeAll(
        "LatiCore v2 — Sovereign Context Engine & Decision System of Record\n" ++
            "Usage:\n" ++
            "  laticore version    Print LatiCore binary, SQLite, and sqlite-vec versions\n" ++
            "  laticore help       Show this command reference\n",
    );
}
