// =============================================================================
// [MODULE_NAME]: main.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / CLI Entrypoint
// [INTENT]: Production Zig 0.17.1+ CLI router for sync, search, status/stats, version, and help with runtime path isolation.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");
const common = @import("common");
const c = @import("c_bindings");
const storage = @import("storage");
const indexer = @import("indexer");
const types = common.types;

pub const APP_VERSION: []const u8 = "2.0.0";
pub const DEFAULT_VAULT_PATH: []const u8 = "C:\\LatiCore";

const SyncCliArgs = struct {
    vault_override: ?[]const u8 = null,
    db_override: ?[]const u8 = null,
    dry_run: bool = false,
    force_rehash: bool = false,
};

const SearchCliArgs = struct {
    query_text: []const u8 = "",
    db_override: ?[]const u8 = null,
    project_id: ?[]const u8 = null,
    limit: u32 = 10,
    only_public: bool = false,
};

const StatusCliArgs = struct {
    db_override: ?[]const u8 = null,
};

/// [INTENT]: Dispatches CLI invocations for `laticore` (`sync`, `search`, `status`/`stats`, `version`, `help`).
/// [ASSUMES]: Invoked by the Zig `0.17.1+` process entry runtime with initialized `std.process.Init`.
/// [ASSERTS]: Enforces read-only DB handles for `search` and `status`, isolates default DB under `%LOCALAPPDATA%\laticore\data\laticore.db`, and flushes buffered `std.Io` streams deterministically before returning.
/// [RETURNS]: `void` on valid execution, or `LaticoreError` / `std.Io` error on failure.
pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);

    var out_buf: [4096]u8 = undefined;
    var stdout_writer: std.Io.File.Writer = .initStreaming(.stdout(), io, &out_buf);
    const out: *std.Io.Writer = &stdout_writer.interface;

    var err_buf: [1024]u8 = undefined;
    var stderr_writer: std.Io.File.Writer = .initStreaming(.stderr(), io, &err_buf);
    const err_out: *std.Io.Writer = &stderr_writer.interface;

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

    if (std.mem.eql(u8, cmd, "sync")) {
        try runSyncCommand(gpa, arena, io, init.environ_map, args[2..], out, err_out);
        return;
    }

    if (std.mem.eql(u8, cmd, "search")) {
        try runSearchCommand(gpa, arena, init.environ_map, args[2..], out, err_out);
        return;
    }

    if (std.mem.eql(u8, cmd, "status") or std.mem.eql(u8, cmd, "stats")) {
        try runStatusCommand(gpa, arena, init.environ_map, args[2..], out, err_out);
        return;
    }

    try err_out.print("error: unknown command '{s}'\n\n", .{cmd});
    try writeUsage(err_out);
    try err_out.flush();
    return types.LaticoreError.InvalidCliUsage;
}

/// [INTENT]: Resolves the SQLite database path following canonical precedence (`--db` > `LATICORE_DB_PATH` > `%LOCALAPPDATA%\laticore\data\laticore.db`).
/// [ASSUMES]: `allocator` owns the returned slice; `env_db_path`, `local_app_data`, and `home_dir` come from process environment variables.
/// [ASSERTS]: Ignores empty overrides and never constructs a database path inside the Plane 1 vault.
/// [RETURNS]: Caller-owned path slice, or `LaticoreError.InvalidCliUsage` if no base runtime directory is available.
pub fn resolveDbPathAlloc(
    allocator: std.mem.Allocator,
    cli_override: ?[]const u8,
    env_db_path: ?[]const u8,
    local_app_data: ?[]const u8,
    home_dir: ?[]const u8,
) ![]u8 {
    if (nonEmpty(cli_override)) |path| {
        return try allocator.dupe(u8, path);
    }
    if (nonEmpty(env_db_path)) |path| {
        return try allocator.dupe(u8, path);
    }
    if (nonEmpty(local_app_data)) |base| {
        return try std.Io.Dir.path.join(allocator, &.{ base, "laticore", "data", "laticore.db" });
    }
    if (nonEmpty(home_dir)) |home| {
        return try std.Io.Dir.path.join(allocator, &.{ home, ".local", "share", "laticore", "data", "laticore.db" });
    }
    return types.LaticoreError.InvalidCliUsage;
}

/// [INTENT]: Resolves the read-only vault path following canonical precedence (`--vault` > `LATICORE_VAULT_PATH` > `C:\LatiCore`).
/// [ASSUMES]: `allocator` owns the returned slice.
/// [ASSERTS]: Ignores empty overrides and falls back deterministically to `DEFAULT_VAULT_PATH`.
/// [RETURNS]: Caller-owned vault path slice.
pub fn resolveVaultPathAlloc(
    allocator: std.mem.Allocator,
    cli_override: ?[]const u8,
    env_vault_path: ?[]const u8,
) ![]u8 {
    if (nonEmpty(cli_override)) |path| {
        return try allocator.dupe(u8, path);
    }
    if (nonEmpty(env_vault_path)) |path| {
        return try allocator.dupe(u8, path);
    }
    return try allocator.dupe(u8, DEFAULT_VAULT_PATH);
}

fn runSyncCommand(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    env_map: *const std.process.Environ.Map,
    cmd_args: []const []const u8,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) !void {
    const parsed = parseSyncArgs(cmd_args) catch |err| {
        try err_out.print("error: invalid `sync` arguments ({t})\n\n", .{err});
        try writeUsage(err_out);
        try err_out.flush();
        return err;
    };

    const vault_path = try resolveVaultPathAlloc(
        arena,
        parsed.vault_override,
        env_map.get("LATICORE_VAULT_PATH"),
    );
    const db_path = resolveDbPathAlloc(
        arena,
        parsed.db_override,
        env_map.get("LATICORE_DB_PATH"),
        env_map.get("LOCALAPPDATA"),
        env_map.get("HOME"),
    ) catch |err| {
        try err_out.writeAll("error: unable to resolve database path; specify --db <path> or LATICORE_DB_PATH\n");
        try err_out.flush();
        return err;
    };

    var database: storage.db.Database = if (parsed.dry_run)
        storage.db.Database.open(gpa, db_path, .read_only) catch try storage.db.Database.openInMemoryInitialized()
    else blk: {
        try ensureParentDirExists(io, db_path);
        var rw = try storage.db.Database.open(gpa, db_path, .read_write_create);
        errdefer rw.close();
        try rw.initSchema();
        break :blk rw;
    };
    defer database.close();

    const report = try indexer.sync.syncVault(&database, gpa, io, .{
        .vault_path = vault_path,
        .dry_run = parsed.dry_run,
        .force_rehash = parsed.force_rehash,
    });

    try out.print(
        "sync: ok (dry_run={}, force_rehash={}, vault={s}, db={s})\n" ++
            "files: scanned={d}, unchanged_fast={d}, unchanged_hash={d}, upserted={d}, deleted={d}\n" ++
            "writes: chunks={d}, vectors={d}, edges={d}, traces={d}, sqlite_changes_delta={d}\n" ++
            "elapsed_ms: {d}\n",
        .{
            parsed.dry_run,
            parsed.force_rehash,
            vault_path,
            db_path,
            report.files_scanned,
            report.files_unchanged_fast,
            report.files_unchanged_hash,
            report.files_upserted,
            report.files_deleted,
            report.chunks_written,
            report.vectors_written,
            report.edges_written,
            report.traces_written,
            report.sqlite_total_changes_delta,
            report.elapsed_ms,
        },
    );
    try out.flush();
}

fn runSearchCommand(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    env_map: *const std.process.Environ.Map,
    cmd_args: []const []const u8,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) !void {
    const parsed = parseSearchArgs(arena, cmd_args) catch |err| {
        try err_out.print("error: invalid `search` arguments ({t})\n\n", .{err});
        try writeUsage(err_out);
        try err_out.flush();
        return err;
    };

    const db_path = resolveDbPathAlloc(
        arena,
        parsed.db_override,
        env_map.get("LATICORE_DB_PATH"),
        env_map.get("LOCALAPPDATA"),
        env_map.get("HOME"),
    ) catch |err| {
        try err_out.writeAll("error: unable to resolve database path; specify --db <path> or LATICORE_DB_PATH\n");
        try err_out.flush();
        return err;
    };

    var database = try storage.db.Database.open(gpa, db_path, .read_only);
    defer database.close();

    const hits = try storage.search_repo.searchHybridAlloc(&database, gpa, .{
        .query_text = parsed.query_text,
        .project_id = parsed.project_id,
        .limit = parsed.limit,
        .mode = .lexical,
        .only_public = parsed.only_public,
    });
    defer storage.search_repo.freeSearchHits(gpa, hits);

    try out.print(
        "search: query={q} mode=lexical public_only={} limit={d} hits={d}\n",
        .{ parsed.query_text, parsed.only_public, parsed.limit, hits.len },
    );

    for (hits, 0..) |hit, idx| {
        const snippet = try makeCompactSnippetAlloc(arena, hit.content, 160);
        try out.print(
            "[{d}] score={d:.6} fts_rank={?d} vis={s} node={s} path={s} section={q}\n    {s}\n",
            .{
                idx + 1,
                hit.rrf_score,
                hit.fts_rank,
                hit.visibility.asText(),
                hit.node_id,
                hit.rel_path,
                hit.heading_path,
                snippet,
            },
        );
    }
    try out.flush();
}

fn runStatusCommand(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    env_map: *const std.process.Environ.Map,
    cmd_args: []const []const u8,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) !void {
    const parsed = parseStatusArgs(cmd_args) catch |err| {
        try err_out.print("error: invalid `status` arguments ({t})\n\n", .{err});
        try writeUsage(err_out);
        try err_out.flush();
        return err;
    };

    const db_path = resolveDbPathAlloc(
        arena,
        parsed.db_override,
        env_map.get("LATICORE_DB_PATH"),
        env_map.get("LOCALAPPDATA"),
        env_map.get("HOME"),
    ) catch |err| {
        try err_out.writeAll("error: unable to resolve database path; specify --db <path> or LATICORE_DB_PATH\n");
        try err_out.flush();
        return err;
    };

    var database = try storage.db.Database.open(gpa, db_path, .read_only);
    defer database.close();

    const counts = try storage.graph_repo.getLatticeCounts(&database);
    const schema_ver = (try database.getMetaAlloc(arena, "schema_version")) orelse "unknown";
    const emb_model = (try database.getMetaAlloc(arena, "embedding_model")) orelse "none";
    const emb_dim = (try database.getMetaAlloc(arena, "embedding_dim")) orelse "512";
    const nodes_private = counts.nodes_total - counts.nodes_public;

    try out.print(
        "db: {s}\n" ++
            "schema_version: {s}\n" ++
            "embedding_model: {s} (dim={s})\n" ++
            "nodes: total={d}, public={d}, private={d}\n" ++
            "chunks: total={d}, vectors={d}\n" ++
            "edges: total={d}, unresolved={d}\n" ++
            "decision_traces: total={d}\n",
        .{
            db_path,
            schema_ver,
            emb_model,
            emb_dim,
            counts.nodes_total,
            counts.nodes_public,
            nodes_private,
            counts.chunks_total,
            counts.chunks_vec_total,
            counts.edges_total,
            counts.edges_unresolved,
            counts.traces_total,
        },
    );
    try out.flush();
}

fn parseSyncArgs(cmd_args: []const []const u8) types.LaticoreError!SyncCliArgs {
    var out: SyncCliArgs = .{};
    var i: usize = 0;
    while (i < cmd_args.len) : (i += 1) {
        const arg = cmd_args[i];
        if (std.mem.eql(u8, arg, "--vault")) {
            i += 1;
            if (i >= cmd_args.len or cmd_args[i].len == 0) return types.LaticoreError.InvalidCliUsage;
            out.vault_override = cmd_args[i];
        } else if (std.mem.eql(u8, arg, "--db")) {
            i += 1;
            if (i >= cmd_args.len or cmd_args[i].len == 0) return types.LaticoreError.InvalidCliUsage;
            out.db_override = cmd_args[i];
        } else if (std.mem.eql(u8, arg, "--dry-run")) {
            out.dry_run = true;
        } else if (std.mem.eql(u8, arg, "--force-rehash")) {
            out.force_rehash = true;
        } else {
            return types.LaticoreError.InvalidCliUsage;
        }
    }
    return out;
}

fn parseSearchArgs(allocator: std.mem.Allocator, cmd_args: []const []const u8) !SearchCliArgs {
    var out: SearchCliArgs = .{};
    var terms: std.ArrayList([]const u8) = .empty;
    defer terms.deinit(allocator);

    var accept_flags = true;
    var i: usize = 0;
    while (i < cmd_args.len) : (i += 1) {
        const arg = cmd_args[i];
        if (accept_flags and std.mem.eql(u8, arg, "--")) {
            accept_flags = false;
            continue;
        }
        if (accept_flags and std.mem.eql(u8, arg, "--db")) {
            i += 1;
            if (i >= cmd_args.len or cmd_args[i].len == 0) return types.LaticoreError.InvalidCliUsage;
            out.db_override = cmd_args[i];
        } else if (accept_flags and std.mem.eql(u8, arg, "--project")) {
            i += 1;
            if (i >= cmd_args.len or cmd_args[i].len == 0) return types.LaticoreError.InvalidCliUsage;
            out.project_id = cmd_args[i];
        } else if (accept_flags and std.mem.eql(u8, arg, "--limit")) {
            i += 1;
            if (i >= cmd_args.len) return types.LaticoreError.InvalidCliUsage;
            out.limit = std.fmt.parseInt(u32, cmd_args[i], 10) catch return types.LaticoreError.InvalidCliUsage;
        } else if (accept_flags and std.mem.eql(u8, arg, "--public-only")) {
            out.only_public = true;
        } else if (accept_flags and std.mem.startsWith(u8, arg, "-")) {
            return types.LaticoreError.InvalidCliUsage;
        } else {
            try terms.append(allocator, arg);
        }
    }

    if (terms.items.len == 0) {
        return types.LaticoreError.InvalidCliUsage;
    }

    if (terms.items.len == 1) {
        out.query_text = terms.items[0];
    } else {
        out.query_text = try std.mem.join(allocator, " ", terms.items);
    }

    if (std.mem.trim(u8, out.query_text, " \t\r\n").len == 0) {
        return types.LaticoreError.InvalidCliUsage;
    }
    return out;
}

fn parseStatusArgs(cmd_args: []const []const u8) types.LaticoreError!StatusCliArgs {
    var out: StatusCliArgs = .{};
    var i: usize = 0;
    while (i < cmd_args.len) : (i += 1) {
        const arg = cmd_args[i];
        if (std.mem.eql(u8, arg, "--db")) {
            i += 1;
            if (i >= cmd_args.len or cmd_args[i].len == 0) return types.LaticoreError.InvalidCliUsage;
            out.db_override = cmd_args[i];
        } else {
            return types.LaticoreError.InvalidCliUsage;
        }
    }
    return out;
}

fn ensureParentDirExists(io: std.Io, db_path: []const u8) !void {
    if (std.mem.eql(u8, db_path, ":memory:")) return;
    const parent = std.Io.Dir.path.dirname(db_path) orelse return;
    if (parent.len == 0) return;

    var comp_it = std.Io.Dir.path.componentIterator(parent);
    if (comp_it.last() == null) return;

    try std.Io.Dir.cwd().createDirPath(io, parent);
}

fn makeCompactSnippetAlloc(allocator: std.mem.Allocator, content: []const u8, max_bytes: usize) ![]u8 {
    // Skip leading breadcrumb line `[doc: ...]` when body follows `\n\n`.
    var body = content;
    if (std.mem.startsWith(u8, body, "[doc:")) {
        if (std.mem.find(u8, body, "\n\n")) |sep_idx| {
            body = body[sep_idx + 2 ..];
        }
    }

    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    var prev_space = true;
    var truncated = false;
    var i: usize = 0;
    while (i < body.len) {
        const ch = body[i];
        if (ch == '\r' or ch == '\n' or ch == '\t' or ch == ' ') {
            if (!prev_space and buf.items.len < max_bytes) {
                try buf.append(allocator, ' ');
                prev_space = true;
            }
            i += 1;
            continue;
        }

        const cp_len: usize = std.unicode.utf8ByteSequenceLength(ch) catch 1;
        const step = if (i + cp_len <= body.len) cp_len else 1;
        if (buf.items.len + step > max_bytes) {
            truncated = true;
            break;
        }
        try buf.appendSlice(allocator, body[i .. i + step]);
        prev_space = false;
        i += step;
    }

    while (buf.items.len > 0 and buf.items[buf.items.len - 1] == ' ') {
        _ = buf.pop();
    }
    if (truncated) {
        try buf.appendSlice(allocator, "...");
    }

    return try buf.toOwnedSlice(allocator);
}

fn nonEmpty(opt: ?[]const u8) ?[]const u8 {
    const s = opt orelse return null;
    const trimmed = std.mem.trim(u8, s, " \t\r\n");
    if (trimmed.len == 0) return null;
    return trimmed;
}

fn writeUsage(w: *std.Io.Writer) !void {
    try w.writeAll(
        "LatiCore v2 — Sovereign Context Engine & Decision System of Record\n" ++
            "Usage:\n" ++
            "  laticore sync [--vault <path>] [--db <path>] [--dry-run] [--force-rehash]\n" ++
            "  laticore search <query> [--db <path>] [--project <id>] [--limit <n>] [--public-only]\n" ++
            "  laticore status [--db <path>]    (alias: stats)\n" ++
            "  laticore version                 Print LatiCore, SQLite, and sqlite-vec versions\n" ++
            "  laticore help                    Show this command reference\n",
    );
}

test "runtime DB and vault path resolution precedence" {
    const allocator = std.testing.allocator;

    const db_cli = try resolveDbPathAlloc(allocator, "D:\\custom.db", "E:\\env.db", "C:\\Local", null);
    defer allocator.free(db_cli);
    try std.testing.expectEqualStrings("D:\\custom.db", db_cli);

    const db_env = try resolveDbPathAlloc(allocator, null, "E:\\env.db", "C:\\Local", null);
    defer allocator.free(db_env);
    try std.testing.expectEqualStrings("E:\\env.db", db_env);

    const db_local = try resolveDbPathAlloc(allocator, null, "", "C:\\Users\\test\\AppData\\Local", null);
    defer allocator.free(db_local);
    try std.testing.expect(std.mem.endsWith(u8, db_local, "laticore.db"));
    try std.testing.expect(std.mem.find(u8, db_local, "laticore") != null);

    try std.testing.expectError(
        types.LaticoreError.InvalidCliUsage,
        resolveDbPathAlloc(allocator, null, null, null, null),
    );

    const v_cli = try resolveVaultPathAlloc(allocator, "D:\\Vault", "E:\\EnvVault");
    defer allocator.free(v_cli);
    try std.testing.expectEqualStrings("D:\\Vault", v_cli);

    const v_env = try resolveVaultPathAlloc(allocator, null, "E:\\EnvVault");
    defer allocator.free(v_env);
    try std.testing.expectEqualStrings("E:\\EnvVault", v_env);

    const v_def = try resolveVaultPathAlloc(allocator, null, "   ");
    defer allocator.free(v_def);
    try std.testing.expectEqualStrings(DEFAULT_VAULT_PATH, v_def);
}

test "CLI argument parsers validate flags and reject invalid usage" {
    const allocator = std.testing.allocator;

    const s_ok = try parseSyncArgs(&.{ "--vault", "C:\\V", "--db", "C:\\d.db", "--dry-run", "--force-rehash" });
    try std.testing.expectEqualStrings("C:\\V", s_ok.vault_override.?);
    try std.testing.expectEqualStrings("C:\\d.db", s_ok.db_override.?);
    try std.testing.expect(s_ok.dry_run);
    try std.testing.expect(s_ok.force_rehash);
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseSyncArgs(&.{"--unknown"}));

    const q_ok = try parseSearchArgs(allocator, &.{ "--db", "C:\\d.db", "--project", "lati_core", "--limit", "5", "--public-only", "sqlite-vec" });
    try std.testing.expectEqualStrings("sqlite-vec", q_ok.query_text);
    try std.testing.expectEqualStrings("lati_core", q_ok.project_id.?);
    try std.testing.expectEqual(@as(u32, 5), q_ok.limit);
    try std.testing.expect(q_ok.only_public);
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseSearchArgs(allocator, &.{"--public-only"}));

    const st_ok = try parseStatusArgs(&.{ "--db", "C:\\d.db" });
    try std.testing.expectEqualStrings("C:\\d.db", st_ok.db_override.?);
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseStatusArgs(&.{"--bad"}));
}
