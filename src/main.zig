// =============================================================================
// [MODULE_NAME]: main.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / CLI Entrypoint
// [INTENT]: Production Zig 0.17.1+ CLI router for sync, search, mcp, export-public, watch, status/stats, version, and help with runtime path isolation.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");
const common = @import("common");
const c = @import("c_bindings");
const storage = @import("storage");
const indexer = @import("indexer");
const mcp = @import("mcp");
const exporter = @import("exporter");
const types = common.types;

pub const APP_VERSION: []const u8 = "2.0.0";
pub const DEFAULT_VAULT_PATH: []const u8 = "C:\\LatiCore";

const SyncCliArgs = struct {
    vault_override: ?[]const u8 = null,
    db_override: ?[]const u8 = null,
    dry_run: bool = false,
    force_rehash: bool = false,
    embed: bool = false,
    lexical_only: bool = false,
    embed_url: ?[]const u8 = null,
    embed_model: ?[]const u8 = null,
    reindex_vectors: bool = false,
};

const SearchCliArgs = struct {
    query_text: []const u8 = "",
    db_override: ?[]const u8 = null,
    project_id: ?[]const u8 = null,
    limit: u32 = 10,
    only_public: bool = false,
    include_archived: bool = false,
    embed: bool = false,
    lexical_only: bool = false,
    embed_url: ?[]const u8 = null,
    embed_model: ?[]const u8 = null,
};

const StatusCliArgs = struct {
    db_override: ?[]const u8 = null,
};

const McpCliArgs = struct {
    db_override: ?[]const u8 = null,
    only_public: bool = false,
    embed: bool = false,
    embed_url: ?[]const u8 = null,
    embed_model: ?[]const u8 = null,
};

const ExportPublicCliArgs = struct {
    db_override: ?[]const u8 = null,
    out_override: ?[]const u8 = null,
};

const WatchCliArgs = struct {
    vault_override: ?[]const u8 = null,
    db_override: ?[]const u8 = null,
    debounce_ms: u32 = indexer.watch_win.DEFAULT_DEBOUNCE_MS,
    embed: bool = false,
    lexical_only: bool = false,
    embed_url: ?[]const u8 = null,
    embed_model: ?[]const u8 = null,
};

/// [INTENT]: Dispatches CLI invocations for `laticore` (`sync`, `search`, `mcp`, `export-public`, `watch`, `status`/`stats`, `version`, `help`).
/// [ASSUMES]: Invoked by the Zig `0.17.1+` process entry runtime with initialized `std.process.Init`.
/// [ASSERTS]: Enforces read-only DB handles for `search`, `mcp`, `export-public`, and `status`, isolates default DB under `%LOCALAPPDATA%\laticore\data\laticore.db`, preserves pure JSON-RPC `stdout` in `mcp` mode, and flushes buffered `std.Io` streams deterministically before returning.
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
        try runSearchCommand(gpa, arena, io, init.environ_map, args[2..], out, err_out);
        return;
    }

    if (std.mem.eql(u8, cmd, "mcp")) {
        try runMcpCommand(gpa, arena, io, init.environ_map, args[2..], out, err_out);
        return;
    }

    if (std.mem.eql(u8, cmd, "export-public")) {
        try runExportPublicCommand(gpa, arena, io, init.environ_map, args[2..], out, err_out);
        return;
    }

    if (std.mem.eql(u8, cmd, "watch")) {
        try runWatchCommand(gpa, arena, io, init.environ_map, args[2..], out, err_out);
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

/// [INTENT]: Resolves the public export output directory following canonical precedence (`--out` > `%LOCALAPPDATA%\laticore\data` > `$HOME/.local/share/laticore/data`).
/// [ASSUMES]: `allocator` owns the returned slice; `local_app_data` and `home_dir` come from process environment variables.
/// [ASSERTS]: Ignores empty overrides and never defaults inside the Plane 1 vault.
/// [RETURNS]: Caller-owned directory path slice, or `LaticoreError.InvalidCliUsage` if no runtime base directory exists.
pub fn resolveExportOutDirAlloc(
    allocator: std.mem.Allocator,
    cli_override: ?[]const u8,
    local_app_data: ?[]const u8,
    home_dir: ?[]const u8,
) ![]u8 {
    if (nonEmpty(cli_override)) |dir_path| {
        return try allocator.dupe(u8, dir_path);
    }
    if (nonEmpty(local_app_data)) |base| {
        return try std.Io.Dir.path.join(allocator, &.{ base, "laticore", "data" });
    }
    if (nonEmpty(home_dir)) |home| {
        return try std.Io.Dir.path.join(allocator, &.{ home, ".local", "share", "laticore", "data" });
    }
    return types.LaticoreError.InvalidCliUsage;
}

/// [INTENT]: Checks case-insensitively whether `candidate_path` equals or resides inside `root_path` across `/` and `\` separators.
/// [ASSUMES]: `candidate_path` and `root_path` are UTF-8 filesystem paths.
/// [ASSERTS]: Rejects prefix false-positives (e.g. `C:\LatiCore_Export` is NOT inside `C:\LatiCore`).
/// [RETURNS]: `true` if `candidate_path` targets `root_path` or a descendant thereof, else `false`.
pub fn isPathInsideRoot(candidate_path: []const u8, root_path: []const u8) bool {
    const cand = std.mem.trimEnd(u8, std.mem.trim(u8, candidate_path, " \t\r\n"), "/\\");
    const root = std.mem.trimEnd(u8, std.mem.trim(u8, root_path, " \t\r\n"), "/\\");
    if (cand.len == 0 or root.len == 0) return false;
    if (cand.len < root.len) return false;

    for (root, 0..) |rb, idx| {
        const cb = cand[idx];
        const r_sep = (rb == '/' or rb == '\\');
        const c_sep = (cb == '/' or cb == '\\');
        if (r_sep and c_sep) continue;
        if (std.ascii.toLower(rb) != std.ascii.toLower(cb)) return false;
    }

    if (cand.len == root.len) return true;
    const next = cand[root.len];
    return next == '/' or next == '\\';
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

/// [INTENT]: Resolves the local embeddings endpoint URL following canonical precedence (`--embed-url` > `LATICORE_EMBED_URL` > `DEFAULT_EMBED_URL`).
/// [ASSUMES]: `cli_override` and `env_embed_url` are optional UTF-8 slices.
/// [ASSERTS]: Ignores empty/whitespace overrides and defaults to the loopback `DEFAULT_EMBED_URL`.
/// [RETURNS]: Resolved endpoint URL slice borrowing from input or static default.
pub fn resolveEmbedUrl(cli_override: ?[]const u8, env_embed_url: ?[]const u8) []const u8 {
    if (nonEmpty(cli_override)) |url| return url;
    if (nonEmpty(env_embed_url)) |url| return url;
    return indexer.embeddings.DEFAULT_EMBED_URL;
}

/// [INTENT]: Resolves the embeddings model name following canonical precedence (`--embed-model` > `LATICORE_EMBED_MODEL` > `DEFAULT_EMBED_MODEL`).
/// [ASSUMES]: `cli_override` and `env_embed_model` are optional UTF-8 slices.
/// [ASSERTS]: Ignores empty/whitespace overrides and defaults to `DEFAULT_EMBED_MODEL`.
/// [RETURNS]: Resolved model name slice borrowing from input or static default.
pub fn resolveEmbedModel(cli_override: ?[]const u8, env_embed_model: ?[]const u8) []const u8 {
    if (nonEmpty(cli_override)) |model| return model;
    if (nonEmpty(env_embed_model)) |model| return model;
    return indexer.embeddings.DEFAULT_EMBED_MODEL;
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

    var embed_adapter: ?indexer.embeddings.EmbeddingAdapter = null;
    if (parsed.embed) {
        const embed_url = resolveEmbedUrl(parsed.embed_url, env_map.get("LATICORE_EMBED_URL"));
        const embed_model = resolveEmbedModel(parsed.embed_model, env_map.get("LATICORE_EMBED_MODEL"));
        var adapter = indexer.embeddings.EmbeddingAdapter.init(.{
            .endpoint_url = embed_url,
            .model_name = embed_model,
            .allow_offline_fallback = true,
            .require_loopback = true,
        }) catch |err| {
            try err_out.print("error: invalid embeddings configuration ({t})\n", .{err});
            try err_out.flush();
            return err;
        };
        adapter.reset_existing = parsed.reindex_vectors;
        embed_adapter = adapter;
    }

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

    const changes_before: i32 = c.sqlite3_total_changes(database.handle);

    var sync_opts: indexer.sync.SyncOptions = .{
        .vault_path = vault_path,
        .dry_run = parsed.dry_run,
        .force_rehash = parsed.force_rehash,
    };
    if (embed_adapter != null and !parsed.dry_run) {
        sync_opts.embed_ctx = &embed_adapter.?;
        sync_opts.embed_hook = indexer.embeddings.EmbeddingAdapter.syncHook;
    }

    var report = try indexer.sync.syncVault(&database, gpa, io, sync_opts);

    if (embed_adapter) |*adapter| {
        if (!parsed.dry_run and !adapter.offline_tripped) {
            const backfilled = try adapter.embedMissingChunks(&database, gpa, io);
            report.vectors_written += backfilled;
            report.sqlite_total_changes_delta = c.sqlite3_total_changes(database.handle) - changes_before;
        }
    }

    try out.print(
        "sync: ok (dry_run={}, force_rehash={}, embed={}, vault={s}, db={s})\n" ++
            "files: scanned={d}, unchanged_fast={d}, unchanged_hash={d}, upserted={d}, deleted={d}\n" ++
            "writes: chunks={d}, vectors={d}, edges={d}, traces={d}, sqlite_changes_delta={d}\n" ++
            "elapsed_ms: {d}\n",
        .{
            parsed.dry_run,
            parsed.force_rehash,
            parsed.embed,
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
    io: std.Io,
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

    var query_vec: [types.EMBEDDING_DIM]f32 = undefined;
    var active_mode: types.SearchMode = .lexical;
    var query_embedding_ptr: ?*const [types.EMBEDDING_DIM]f32 = null;

    if (parsed.embed) {
        const embed_url = resolveEmbedUrl(parsed.embed_url, env_map.get("LATICORE_EMBED_URL"));
        const explicit_model = nonEmpty(parsed.embed_model) orelse nonEmpty(env_map.get("LATICORE_EMBED_MODEL"));
        const resolved_model = try indexer.embeddings.resolveReadOnlyEmbeddingModelAlloc(
            &database,
            arena,
            explicit_model,
        );
        var adapter = try indexer.embeddings.EmbeddingAdapter.init(.{
            .endpoint_url = embed_url,
            .model_name = resolved_model,
            .allow_offline_fallback = true,
            .require_loopback = true,
        });
        if (try adapter.embedQuery(gpa, io, parsed.query_text, &query_vec)) {
            active_mode = .hybrid;
            query_embedding_ptr = &query_vec;
        }
    }

    const hits = try storage.search_repo.searchHybridAlloc(&database, gpa, .{
        .query_text = parsed.query_text,
        .project_id = parsed.project_id,
        .limit = parsed.limit,
        .mode = active_mode,
        .only_public = parsed.only_public,
        .include_archived = parsed.include_archived,
        .query_embedding = query_embedding_ptr,
    });
    defer storage.search_repo.freeSearchHits(gpa, hits);

    const mode_label: []const u8 = if (active_mode == .hybrid) "hybrid" else "lexical";
    try out.print(
        "search: query={q} mode={s} public_only={} include_archived={} limit={d} hits={d}\n",
        .{ parsed.query_text, mode_label, parsed.only_public, parsed.include_archived, parsed.limit, hits.len },
    );

    for (hits, 0..) |hit, idx| {
        const snippet = try makeCompactSnippetAlloc(arena, hit.content, 160);
        try out.print(
            "[{d}] score={d:.6} fts_rank={?d} vec_rank={?d} vis={s} node={s} path={s} section={q}\n    {s}\n",
            .{
                idx + 1,
                hit.rrf_score,
                hit.fts_rank,
                hit.vec_rank,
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

fn runMcpCommand(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    env_map: *const std.process.Environ.Map,
    cmd_args: []const []const u8,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) !void {
    const parsed = parseMcpArgs(cmd_args) catch |err| {
        try err_out.print("error: invalid `mcp` arguments ({t})\n\n", .{err});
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

    var database = storage.db.Database.open(gpa, db_path, .read_only) catch |err| {
        try err_out.print("error: failed to open read-only database '{s}' ({t})\n", .{ db_path, err });
        try err_out.flush();
        return err;
    };
    defer database.close();

    var server_cfg: mcp.server.ServerConfig = .{
        .force_public_only = parsed.only_public,
        .enable_query_embeddings = parsed.embed,
    };

    if (parsed.embed) {
        const embed_url = resolveEmbedUrl(parsed.embed_url, env_map.get("LATICORE_EMBED_URL"));
        const explicit_model = nonEmpty(parsed.embed_model) orelse nonEmpty(env_map.get("LATICORE_EMBED_MODEL"));
        const resolved_model = indexer.embeddings.resolveReadOnlyEmbeddingModelAlloc(
            &database,
            arena,
            explicit_model,
        ) catch |err| {
            try err_out.print("error: invalid embeddings metadata/model configuration ({t})\n", .{err});
            try err_out.flush();
            return err;
        };
        server_cfg.embedding_config = .{
            .endpoint_url = embed_url,
            .model_name = resolved_model,
            .allow_offline_fallback = true,
            .require_loopback = true,
        };
    }

    var server = mcp.server.McpServer.init(&database, server_cfg) catch |err| {
        try err_out.print("error: failed to initialize MCP server ({t})\n", .{err});
        try err_out.flush();
        return err;
    };

    var in_buf: [4096]u8 = undefined;
    var stdin_reader: std.Io.File.Reader = .initStreaming(.stdin(), io, &in_buf);
    try server.serveStream(gpa, io, &stdin_reader.interface, out);
}

fn runExportPublicCommand(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    env_map: *const std.process.Environ.Map,
    cmd_args: []const []const u8,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) !void {
    const parsed = parseExportPublicArgs(cmd_args) catch |err| {
        try err_out.print("error: invalid `export-public` arguments ({t})\n\n", .{err});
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

    const out_dir = resolveExportOutDirAlloc(
        arena,
        parsed.out_override,
        env_map.get("LOCALAPPDATA"),
        env_map.get("HOME"),
    ) catch |err| {
        try err_out.writeAll("error: unable to resolve export output directory; specify --out <dir>\n");
        try err_out.flush();
        return err;
    };

    const vault_path = try resolveVaultPathAlloc(arena, null, env_map.get("LATICORE_VAULT_PATH"));
    if (isPathInsideRoot(out_dir, vault_path) or isPathInsideRoot(out_dir, DEFAULT_VAULT_PATH)) {
        try err_out.print("error: export output directory '{s}' cannot target read-only Plane 1 vault\n", .{out_dir});
        try err_out.flush();
        return types.LaticoreError.VaultMutationForbidden;
    }

    const out_db_path = try std.Io.Dir.path.join(arena, &.{ out_dir, "public_lattice.db" });
    const out_json_path = try std.Io.Dir.path.join(arena, &.{ out_dir, "public_graph.json" });
    if (std.ascii.eqlIgnoreCase(db_path, out_db_path)) {
        try err_out.writeAll("error: target public_lattice.db path must not collide with source --db path\n");
        try err_out.flush();
        return types.LaticoreError.InvalidCliUsage;
    }

    var database = storage.db.Database.open(gpa, db_path, .read_only) catch |err| {
        try err_out.print("error: failed to open read-only database '{s}' ({t})\n", .{ db_path, err });
        try err_out.flush();
        return err;
    };
    defer database.close();

    const report = exporter.exportPublicArtifacts(&database, gpa, io, .{
        .out_dir = out_dir,
    }) catch |err| {
        try err_out.print("error: public export failed closed ({t})\n", .{err});
        try err_out.flush();
        return err;
    };

    try out.print(
        "export-public: ok (db={s}, out={s})\n" ++
            "exported: nodes={d}, chunks={d}, vectors={d}, edges={d}, traces={d}\n" ++
            "artifacts: db={s}, json={s}\n",
        .{
            db_path,
            out_dir,
            report.public_nodes,
            report.public_chunks,
            report.public_vectors,
            report.public_edges,
            report.public_traces,
            out_db_path,
            out_json_path,
        },
    );
    try out.flush();
}

fn runWatchCommand(
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    env_map: *const std.process.Environ.Map,
    cmd_args: []const []const u8,
    out: *std.Io.Writer,
    err_out: *std.Io.Writer,
) !void {
    const parsed = parseWatchArgs(cmd_args) catch |err| {
        try err_out.print("error: invalid `watch` arguments ({t})\n\n", .{err});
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

    if (isPathInsideRoot(db_path, vault_path) or isPathInsideRoot(db_path, DEFAULT_VAULT_PATH)) {
        try err_out.print("error: database path '{s}' cannot target read-only Plane 1 vault\n", .{db_path});
        try err_out.flush();
        return types.LaticoreError.VaultMutationForbidden;
    }

    var embed_adapter: ?indexer.embeddings.EmbeddingAdapter = null;
    if (parsed.embed) {
        const embed_url = resolveEmbedUrl(parsed.embed_url, env_map.get("LATICORE_EMBED_URL"));
        const embed_model = resolveEmbedModel(parsed.embed_model, env_map.get("LATICORE_EMBED_MODEL"));
        embed_adapter = indexer.embeddings.EmbeddingAdapter.init(.{
            .endpoint_url = embed_url,
            .model_name = embed_model,
            .allow_offline_fallback = true,
            .require_loopback = true,
        }) catch |err| {
            try err_out.print("error: invalid embeddings configuration ({t})\n", .{err});
            try err_out.flush();
            return err;
        };
    }

    try ensureParentDirExists(io, db_path);
    var database = try storage.db.Database.open(gpa, db_path, .read_write_create);
    defer database.close();
    try database.initSchema();

    var sync_opts: indexer.sync.SyncOptions = .{
        .vault_path = vault_path,
    };
    if (embed_adapter != null) {
        sync_opts.embed_ctx = &embed_adapter.?;
        sync_opts.embed_hook = indexer.embeddings.EmbeddingAdapter.syncHook;
    }

    const WatchCallbackCtx = struct {
        database: *storage.db.Database,
        gpa: std.mem.Allocator,
        io: std.Io,
        out: *std.Io.Writer,
        embed_adapter: ?*indexer.embeddings.EmbeddingAdapter,

        fn onSync(raw_ctx: *anyopaque, report: indexer.sync.SyncReport, is_initial: bool) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(raw_ctx));
            var vectors_written = report.vectors_written;
            if (self.embed_adapter) |adapter| {
                if (!adapter.offline_tripped) {
                    vectors_written += try adapter.embedMissingChunks(self.database, self.gpa, self.io);
                }
            }
            const phase: []const u8 = if (is_initial) "initial" else "incremental";
            try self.out.print(
                "watch: sync (phase={s}, scanned={d}, upserted={d}, deleted={d}, chunks={d}, vectors={d}, elapsed_ms={d})\n",
                .{
                    phase,
                    report.files_scanned,
                    report.files_upserted,
                    report.files_deleted,
                    report.chunks_written,
                    vectors_written,
                    report.elapsed_ms,
                },
            );
            try self.out.flush();
        }
    };

    var cb_ctx: WatchCallbackCtx = .{
        .database = &database,
        .gpa = gpa,
        .io = io,
        .out = out,
        .embed_adapter = if (embed_adapter != null) &embed_adapter.? else null,
    };

    try out.print(
        "watch: active (vault={s}, db={s}, debounce_ms={d}, embed={})\n",
        .{ vault_path, db_path, parsed.debounce_ms, parsed.embed },
    );
    try out.flush();

    _ = try indexer.watch_win.watchVault(&database, gpa, io, .{
        .sync_options = sync_opts,
        .debounce_ms = parsed.debounce_ms,
        .run_initial_sync = true,
        .on_sync_ctx = &cb_ctx,
        .on_sync_callback = WatchCallbackCtx.onSync,
    });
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
        } else if (std.mem.eql(u8, arg, "--embed")) {
            out.embed = true;
        } else if (std.mem.eql(u8, arg, "--lexical-only")) {
            out.lexical_only = true;
        } else if (std.mem.eql(u8, arg, "--embed-url")) {
            i += 1;
            if (i >= cmd_args.len or cmd_args[i].len == 0) return types.LaticoreError.InvalidCliUsage;
            out.embed_url = cmd_args[i];
        } else if (std.mem.eql(u8, arg, "--embed-model")) {
            i += 1;
            if (i >= cmd_args.len or cmd_args[i].len == 0) return types.LaticoreError.InvalidCliUsage;
            out.embed_model = cmd_args[i];
        } else if (std.mem.eql(u8, arg, "--reindex-vectors")) {
            out.reindex_vectors = true;
        } else {
            return types.LaticoreError.InvalidCliUsage;
        }
    }
    if (out.embed and out.lexical_only) {
        return types.LaticoreError.InvalidCliUsage;
    }
    if (out.reindex_vectors and !out.embed) {
        return types.LaticoreError.InvalidCliUsage;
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
        } else if (accept_flags and std.mem.eql(u8, arg, "--include-archived")) {
            out.include_archived = true;
        } else if (accept_flags and std.mem.eql(u8, arg, "--embed")) {
            out.embed = true;
        } else if (accept_flags and std.mem.eql(u8, arg, "--lexical-only")) {
            out.lexical_only = true;
        } else if (accept_flags and std.mem.eql(u8, arg, "--embed-url")) {
            i += 1;
            if (i >= cmd_args.len or cmd_args[i].len == 0) return types.LaticoreError.InvalidCliUsage;
            out.embed_url = cmd_args[i];
        } else if (accept_flags and std.mem.eql(u8, arg, "--embed-model")) {
            i += 1;
            if (i >= cmd_args.len or cmd_args[i].len == 0) return types.LaticoreError.InvalidCliUsage;
            out.embed_model = cmd_args[i];
        } else if (accept_flags and std.mem.startsWith(u8, arg, "-")) {
            return types.LaticoreError.InvalidCliUsage;
        } else {
            try terms.append(allocator, arg);
        }
    }

    if (out.embed and out.lexical_only) {
        return types.LaticoreError.InvalidCliUsage;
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

fn parseMcpArgs(cmd_args: []const []const u8) types.LaticoreError!McpCliArgs {
    var out: McpCliArgs = .{};
    var i: usize = 0;
    while (i < cmd_args.len) : (i += 1) {
        const arg = cmd_args[i];
        if (std.mem.eql(u8, arg, "--db")) {
            i += 1;
            if (i >= cmd_args.len or cmd_args[i].len == 0) return types.LaticoreError.InvalidCliUsage;
            out.db_override = cmd_args[i];
        } else if (std.mem.eql(u8, arg, "--public-only")) {
            out.only_public = true;
        } else if (std.mem.eql(u8, arg, "--embed")) {
            out.embed = true;
        } else if (std.mem.eql(u8, arg, "--embed-url")) {
            i += 1;
            if (i >= cmd_args.len or cmd_args[i].len == 0) return types.LaticoreError.InvalidCliUsage;
            out.embed_url = cmd_args[i];
        } else if (std.mem.eql(u8, arg, "--embed-model")) {
            i += 1;
            if (i >= cmd_args.len or cmd_args[i].len == 0) return types.LaticoreError.InvalidCliUsage;
            out.embed_model = cmd_args[i];
        } else {
            return types.LaticoreError.InvalidCliUsage;
        }
    }
    return out;
}

fn parseExportPublicArgs(cmd_args: []const []const u8) types.LaticoreError!ExportPublicCliArgs {
    var out: ExportPublicCliArgs = .{};
    var i: usize = 0;
    while (i < cmd_args.len) : (i += 1) {
        const arg = cmd_args[i];
        if (std.mem.eql(u8, arg, "--db")) {
            i += 1;
            if (i >= cmd_args.len or cmd_args[i].len == 0) return types.LaticoreError.InvalidCliUsage;
            out.db_override = cmd_args[i];
        } else if (std.mem.eql(u8, arg, "--out")) {
            i += 1;
            if (i >= cmd_args.len or cmd_args[i].len == 0) return types.LaticoreError.InvalidCliUsage;
            out.out_override = cmd_args[i];
        } else {
            return types.LaticoreError.InvalidCliUsage;
        }
    }
    return out;
}

fn parseWatchArgs(cmd_args: []const []const u8) types.LaticoreError!WatchCliArgs {
    var out: WatchCliArgs = .{};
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
        } else if (std.mem.eql(u8, arg, "--debounce-ms")) {
            i += 1;
            if (i >= cmd_args.len or cmd_args[i].len == 0) return types.LaticoreError.InvalidCliUsage;
            const ms = std.fmt.parseInt(u32, cmd_args[i], 10) catch return types.LaticoreError.InvalidCliUsage;
            if (ms < indexer.watch_win.MIN_CLI_DEBOUNCE_MS or ms > indexer.watch_win.MAX_CLI_DEBOUNCE_MS) {
                return types.LaticoreError.InvalidCliUsage;
            }
            out.debounce_ms = ms;
        } else if (std.mem.eql(u8, arg, "--embed")) {
            out.embed = true;
        } else if (std.mem.eql(u8, arg, "--lexical-only")) {
            out.lexical_only = true;
        } else if (std.mem.eql(u8, arg, "--embed-url")) {
            i += 1;
            if (i >= cmd_args.len or cmd_args[i].len == 0) return types.LaticoreError.InvalidCliUsage;
            out.embed_url = cmd_args[i];
        } else if (std.mem.eql(u8, arg, "--embed-model")) {
            i += 1;
            if (i >= cmd_args.len or cmd_args[i].len == 0) return types.LaticoreError.InvalidCliUsage;
            out.embed_model = cmd_args[i];
        } else {
            return types.LaticoreError.InvalidCliUsage;
        }
    }
    if (out.embed and out.lexical_only) {
        return types.LaticoreError.InvalidCliUsage;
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
            "                [--lexical-only | --embed [--embed-url <url>] [--embed-model <name>] [--reindex-vectors]]\n" ++
            "  laticore search <query> [--db <path>] [--project <id>] [--limit <n>] [--public-only] [--include-archived]\n" ++
            "                  [--lexical-only | --embed [--embed-url <url>] [--embed-model <name>]]\n" ++
            "  laticore mcp [--db <path>] [--public-only] [--embed [--embed-url <url>] [--embed-model <name>]]\n" ++
            "  laticore export-public [--db <path>] [--out <dir>]\n" ++
            "  laticore watch [--vault <path>] [--db <path>] [--debounce-ms <2000..5000>]\n" ++
            "                 [--lexical-only | --embed [--embed-url <url>] [--embed-model <name>]]\n" ++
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

    const s_ok = try parseSyncArgs(&.{
        "--vault",
        "C:\\V",
        "--db",
        "C:\\d.db",
        "--dry-run",
        "--force-rehash",
        "--embed",
        "--embed-url",
        "http://127.0.0.1:11434/v1/embeddings",
        "--embed-model",
        "embeddinggemma",
        "--reindex-vectors",
    });
    try std.testing.expectEqualStrings("C:\\V", s_ok.vault_override.?);
    try std.testing.expectEqualStrings("C:\\d.db", s_ok.db_override.?);
    try std.testing.expect(s_ok.dry_run);
    try std.testing.expect(s_ok.force_rehash);
    try std.testing.expect(s_ok.embed);
    try std.testing.expect(s_ok.reindex_vectors);
    try std.testing.expectEqualStrings("http://127.0.0.1:11434/v1/embeddings", s_ok.embed_url.?);
    try std.testing.expectEqualStrings("embeddinggemma", s_ok.embed_model.?);
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseSyncArgs(&.{"--unknown"}));
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseSyncArgs(&.{ "--embed", "--lexical-only" }));
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseSyncArgs(&.{"--reindex-vectors"}));

    const q_ok = try parseSearchArgs(allocator, &.{
        "--db",
        "C:\\d.db",
        "--project",
        "lati_core",
        "--limit",
        "5",
        "--public-only",
        "--embed",
        "--embed-url",
        "http://localhost:8080/v1/embeddings",
        "--embed-model",
        "qwen3-embedding:0.6b",
        "sqlite-vec",
    });
    try std.testing.expectEqualStrings("sqlite-vec", q_ok.query_text);
    try std.testing.expectEqualStrings("lati_core", q_ok.project_id.?);
    try std.testing.expectEqual(@as(u32, 5), q_ok.limit);
    try std.testing.expect(q_ok.only_public);
    try std.testing.expect(!q_ok.include_archived);
    try std.testing.expect(q_ok.embed);
    try std.testing.expectEqualStrings("http://localhost:8080/v1/embeddings", q_ok.embed_url.?);
    try std.testing.expectEqualStrings("qwen3-embedding:0.6b", q_ok.embed_model.?);

    const q_arch = try parseSearchArgs(allocator, &.{ "00_HAND_SHAKE_202603", "--include-archived" });
    try std.testing.expectEqualStrings("00_HAND_SHAKE_202603", q_arch.query_text);
    try std.testing.expect(q_arch.include_archived);
    try std.testing.expect(!q_arch.only_public);
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseSearchArgs(allocator, &.{"--public-only"}));
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseSearchArgs(allocator, &.{ "--embed", "--lexical-only", "query" }));
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseSearchArgs(allocator, &.{ "--reindex-vectors", "query" }));

    try std.testing.expectEqualStrings("http://localhost:9000/v1/embeddings", resolveEmbedUrl("http://localhost:9000/v1/embeddings", "http://127.0.0.1:11434/v1/embeddings"));
    try std.testing.expectEqualStrings("http://127.0.0.1:8080/v1/embeddings", resolveEmbedUrl(null, "http://127.0.0.1:8080/v1/embeddings"));
    try std.testing.expectEqualStrings(indexer.embeddings.DEFAULT_EMBED_URL, resolveEmbedUrl(null, "   "));

    try std.testing.expectEqualStrings("model-cli", resolveEmbedModel("model-cli", "model-env"));
    try std.testing.expectEqualStrings("model-env", resolveEmbedModel(null, "model-env"));
    try std.testing.expectEqualStrings(indexer.embeddings.DEFAULT_EMBED_MODEL, resolveEmbedModel(null, ""));

    const st_ok = try parseStatusArgs(&.{ "--db", "C:\\d.db" });
    try std.testing.expectEqualStrings("C:\\d.db", st_ok.db_override.?);
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseStatusArgs(&.{"--bad"}));

    const mcp_ok = try parseMcpArgs(&.{
        "--db",
        "C:\\d.db",
        "--public-only",
        "--embed",
        "--embed-url",
        "http://127.0.0.1:11434/v1/embeddings",
        "--embed-model",
        "qwen3-embedding:0.6b",
    });
    try std.testing.expectEqualStrings("C:\\d.db", mcp_ok.db_override.?);
    try std.testing.expect(mcp_ok.only_public);
    try std.testing.expect(mcp_ok.embed);
    try std.testing.expectEqualStrings("http://127.0.0.1:11434/v1/embeddings", mcp_ok.embed_url.?);
    try std.testing.expectEqualStrings("qwen3-embedding:0.6b", mcp_ok.embed_model.?);
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseMcpArgs(&.{"--bad"}));
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseMcpArgs(&.{"--db"}));

    const exp_ok = try parseExportPublicArgs(&.{ "--db", "C:\\d.db", "--out", "C:\\out" });
    try std.testing.expectEqualStrings("C:\\d.db", exp_ok.db_override.?);
    try std.testing.expectEqualStrings("C:\\out", exp_ok.out_override.?);
    const exp_empty = try parseExportPublicArgs(&.{});
    try std.testing.expectEqual(@as(?[]const u8, null), exp_empty.db_override);
    try std.testing.expectEqual(@as(?[]const u8, null), exp_empty.out_override);
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseExportPublicArgs(&.{"--out"}));
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseExportPublicArgs(&.{"--db"}));
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseExportPublicArgs(&.{"--unknown"}));

    const out_cli = try resolveExportOutDirAlloc(allocator, "D:\\pub_out", "C:\\Local", null);
    defer allocator.free(out_cli);
    try std.testing.expectEqualStrings("D:\\pub_out", out_cli);

    const out_local = try resolveExportOutDirAlloc(allocator, "  ", "C:\\Users\\test\\AppData\\Local", null);
    defer allocator.free(out_local);
    try std.testing.expect(std.mem.endsWith(u8, out_local, "data"));

    try std.testing.expectError(
        types.LaticoreError.InvalidCliUsage,
        resolveExportOutDirAlloc(allocator, null, null, null),
    );

    try std.testing.expect(isPathInsideRoot("C:\\LatiCore", "C:\\LatiCore"));
    try std.testing.expect(isPathInsideRoot("c:/laticore/01_Projects", "C:\\LatiCore\\"));
    try std.testing.expect(!isPathInsideRoot("C:\\LatiCore_Public", "C:\\LatiCore"));
    try std.testing.expect(!isPathInsideRoot("C:\\Temp\\export", "C:\\LatiCore"));

    const w_def = try parseWatchArgs(&.{});
    try std.testing.expectEqual(@as(?[]const u8, null), w_def.vault_override);
    try std.testing.expectEqual(@as(?[]const u8, null), w_def.db_override);
    try std.testing.expectEqual(indexer.watch_win.DEFAULT_DEBOUNCE_MS, w_def.debounce_ms);
    try std.testing.expect(!w_def.embed);

    const w_ok = try parseWatchArgs(&.{
        "--vault",
        "C:\\Vault",
        "--db",
        "C:\\Runtime\\laticore.db",
        "--debounce-ms",
        "3500",
        "--embed",
        "--embed-url",
        "http://127.0.0.1:11434/v1/embeddings",
        "--embed-model",
        "qwen3-embedding:0.6b",
    });
    try std.testing.expectEqualStrings("C:\\Vault", w_ok.vault_override.?);
    try std.testing.expectEqualStrings("C:\\Runtime\\laticore.db", w_ok.db_override.?);
    try std.testing.expectEqual(@as(u32, 3500), w_ok.debounce_ms);
    try std.testing.expect(w_ok.embed);
    try std.testing.expectEqualStrings("http://127.0.0.1:11434/v1/embeddings", w_ok.embed_url.?);
    try std.testing.expectEqualStrings("qwen3-embedding:0.6b", w_ok.embed_model.?);

    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseWatchArgs(&.{ "--debounce-ms", "500" }));
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseWatchArgs(&.{ "--debounce-ms", "6000" }));
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseWatchArgs(&.{ "--debounce-ms", "abc" }));
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseWatchArgs(&.{ "--embed", "--lexical-only" }));
    try std.testing.expectError(types.LaticoreError.InvalidCliUsage, parseWatchArgs(&.{"--unknown"}));
}
