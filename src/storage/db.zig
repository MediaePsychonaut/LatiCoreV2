// =============================================================================
// [MODULE_NAME]: db.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Storage Engine
// [INTENT]: SQLite 3 (WAL + FTS5 + sqlite-vec) connection lifecycle, PRAGMAs, and unified schema DDL bootstrap.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");
const common = @import("common");
const c = @import("c_bindings");
const types = common.types;

pub const OpenMode = enum {
    read_write_create,
    read_only,
    in_memory,
};

pub const SCHEMA_DDL: [:0]const u8 =
    \\CREATE TABLE IF NOT EXISTS lattice_meta (
    \\    key   TEXT PRIMARY KEY,
    \\    value TEXT NOT NULL
    \\);
    \\
    \\CREATE TABLE IF NOT EXISTS lattice_nodes (
    \\    node_id      TEXT PRIMARY KEY,
    \\    rel_path     TEXT NOT NULL UNIQUE,
    \\    title        TEXT NOT NULL,
    \\    doc_type     TEXT NOT NULL DEFAULT 'note',
    \\    project_id   TEXT,
    \\    para_bucket  TEXT NOT NULL,
    \\    visibility   TEXT NOT NULL DEFAULT 'private' CHECK(visibility IN ('private', 'public')),
    \\    tags_json    TEXT NOT NULL DEFAULT '[]',
    \\    sha256_hash  TEXT NOT NULL,
    \\    file_size    INTEGER NOT NULL,
    \\    mtime_epoch  INTEGER NOT NULL,
    \\    raw_content  TEXT NOT NULL,
    \\    indexed_at   INTEGER NOT NULL
    \\);
    \\
    \\CREATE INDEX IF NOT EXISTS idx_nodes_visibility ON lattice_nodes(visibility);
    \\CREATE INDEX IF NOT EXISTS idx_nodes_project    ON lattice_nodes(project_id);
    \\CREATE INDEX IF NOT EXISTS idx_nodes_rel_path   ON lattice_nodes(rel_path);
    \\
    \\CREATE TABLE IF NOT EXISTS lattice_edges (
    \\    edge_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    \\    source_node_id TEXT NOT NULL,
    \\    target_node_id TEXT NOT NULL,
    \\    relation_type  TEXT NOT NULL CHECK(relation_type IN ('REFERENCES', 'BELONGS_TO', 'DEPENDS_ON', 'SUPERSEDES')),
    \\    is_resolved    INTEGER NOT NULL DEFAULT 0 CHECK(is_resolved IN (0, 1)),
    \\    UNIQUE(source_node_id, target_node_id, relation_type),
    \\    FOREIGN KEY(source_node_id) REFERENCES lattice_nodes(node_id) ON DELETE CASCADE
    \\);
    \\
    \\CREATE INDEX IF NOT EXISTS idx_edges_source ON lattice_edges(source_node_id);
    \\CREATE INDEX IF NOT EXISTS idx_edges_target ON lattice_edges(target_node_id);
    \\
    \\CREATE TABLE IF NOT EXISTS lattice_chunks (
    \\    rowid         INTEGER PRIMARY KEY AUTOINCREMENT,
    \\    chunk_id      TEXT NOT NULL UNIQUE,
    \\    node_id       TEXT NOT NULL,
    \\    chunk_index   INTEGER NOT NULL,
    \\    title         TEXT NOT NULL,
    \\    heading_path  TEXT NOT NULL,
    \\    tags_text     TEXT NOT NULL,
    \\    breadcrumb    TEXT NOT NULL,
    \\    content       TEXT NOT NULL,
    \\    visibility    TEXT NOT NULL DEFAULT 'private' CHECK(visibility IN ('private', 'public')),
    \\    FOREIGN KEY(node_id) REFERENCES lattice_nodes(node_id) ON DELETE CASCADE
    \\);
    \\
    \\CREATE INDEX IF NOT EXISTS idx_chunks_node       ON lattice_chunks(node_id);
    \\CREATE INDEX IF NOT EXISTS idx_chunks_visibility ON lattice_chunks(visibility);
    \\
    \\CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
    \\    title,
    \\    heading_path,
    \\    tags_text,
    \\    content,
    \\    content='lattice_chunks',
    \\    content_rowid='rowid',
    \\    tokenize='unicode61 remove_diacritics 2',
    \\    prefix='2 3'
    \\);
    \\
    \\CREATE TRIGGER IF NOT EXISTS trg_chunks_ai AFTER INSERT ON lattice_chunks BEGIN
    \\    INSERT INTO chunks_fts(rowid, title, heading_path, tags_text, content)
    \\    VALUES (new.rowid, new.title, new.heading_path, new.tags_text, new.content);
    \\END;
    \\
    \\CREATE TRIGGER IF NOT EXISTS trg_chunks_ad AFTER DELETE ON lattice_chunks BEGIN
    \\    INSERT INTO chunks_fts(chunks_fts, rowid, title, heading_path, tags_text, content)
    \\    VALUES ('delete', old.rowid, old.title, old.heading_path, old.tags_text, old.content);
    \\END;
    \\
    \\CREATE TRIGGER IF NOT EXISTS trg_chunks_au AFTER UPDATE ON lattice_chunks BEGIN
    \\    INSERT INTO chunks_fts(chunks_fts, rowid, title, heading_path, tags_text, content)
    \\    VALUES ('delete', old.rowid, old.title, old.heading_path, old.tags_text, old.content);
    \\    INSERT INTO chunks_fts(rowid, title, heading_path, tags_text, content)
    \\    VALUES (new.rowid, new.title, new.heading_path, new.tags_text, new.content);
    \\END;
    \\
    \\CREATE VIRTUAL TABLE IF NOT EXISTS chunks_vec USING vec0(
    \\    chunk_rowid INTEGER PRIMARY KEY,
    \\    embedding   float[512] distance_metric=cosine
    \\);
    \\
    \\CREATE TABLE IF NOT EXISTS decision_traces (
    \\    trace_id        TEXT PRIMARY KEY,
    \\    node_id         TEXT NOT NULL UNIQUE,
    \\    project_id      TEXT,
    \\    input_snapshot  TEXT NOT NULL,
    \\    agent_proposal  TEXT NOT NULL,
    \\    verdict         TEXT NOT NULL CHECK(verdict IN ('APPROVED', 'REJECTED', 'MODIFIED')),
    \\    rationale       TEXT NOT NULL,
    \\    error_weight    REAL NOT NULL DEFAULT 1.0 CHECK(error_weight > 0.0),
    \\    status          TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'superseded')),
    \\    superseded_by   TEXT,
    \\    visibility      TEXT NOT NULL DEFAULT 'private' CHECK(visibility IN ('private', 'public')),
    \\    created_at      INTEGER NOT NULL,
    \\    FOREIGN KEY(node_id) REFERENCES lattice_nodes(node_id) ON DELETE CASCADE
    \\);
    \\
    \\CREATE INDEX IF NOT EXISTS idx_traces_project ON decision_traces(project_id, status);
;

const SEED_META_SQL: [:0]const u8 =
    \\INSERT OR IGNORE INTO lattice_meta (key, value) VALUES
    \\    ('schema_version', '2'),
    \\    ('embedding_model', 'none'),
    \\    ('embedding_dim', '512');
;

const PRAGMA_BASE_SQL: [:0]const u8 =
    "PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;";

const PRAGMA_RW_SQL: [:0]const u8 =
    "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;";

var vec_extension_registered: std.atomic.Value(bool) = .init(false);

/// [INTENT]: Registers `sqlite3_vec_init` idempotently via `sqlite3_auto_extension` for all future connections.
/// [ASSUMES]: Static `sqlite3` (`SQLITE_THREADSAFE=2`) and `sqlite_vec` (`SQLITE_VEC_STATIC=1`) are linked.
/// [ASSERTS]: `sqlite3_auto_extension` succeeds with `SQLITE_OK` before marking registration complete.
/// [RETURNS]: `void` on success, or `LaticoreError.VecExtensionInitFailed` if registration fails.
pub fn registerVecExtensionOnce() types.LaticoreError!void {
    if (vec_extension_registered.load(.acquire)) return;
    const rc = c.sqlite3_auto_extension(@ptrCast(&c.sqlite3_vec_init));
    if (rc != c.SQLITE_OK) {
        return types.LaticoreError.VecExtensionInitFailed;
    }
    vec_extension_registered.store(true, .release);
}

pub const Database = struct {
    handle: *c.sqlite3,
    mode: OpenMode,

    /// [INTENT]: Opens a SQLite 3 database handle with static `sqlite-vec` auto-extension and mandatory PRAGMAs.
    /// [ASSUMES]: `path` is a valid UTF-8 filesystem path (or `":memory:"`); parent directory exists for disk paths.
    /// [ASSERTS]: Uses a `[1024]u8` `BufferFirstAllocator` for path sentinel conversion, cleans up error handles on failed `sqlite3_open_v2`, and never emits `PRAGMA journal_mode = WAL` on `.read_only` handles.
    /// [RETURNS]: Initialized `Database` struct owned by caller (`defer db.close()`).
    pub fn open(allocator: std.mem.Allocator, path: []const u8, mode: OpenMode) !Database {
        try registerVecExtensionOnce();

        var path_stack_buf: [1024]u8 = undefined;
        var bfa = std.heap.BufferFirstAllocator.init(&path_stack_buf, allocator);
        const bfa_alloc = bfa.allocator();

        const effective_path: []const u8 = if (mode == .in_memory and path.len == 0) ":memory:" else path;
        const path_z = try bfa_alloc.dupeSentinel(u8, effective_path, 0);
        defer bfa_alloc.free(path_z);

        const flags: c_int = switch (mode) {
            .read_write_create => c.SQLITE_OPEN_READWRITE | c.SQLITE_OPEN_CREATE | c.SQLITE_OPEN_NOMUTEX,
            .read_only => c.SQLITE_OPEN_READONLY | c.SQLITE_OPEN_NOMUTEX,
            .in_memory => c.SQLITE_OPEN_READWRITE | c.SQLITE_OPEN_CREATE | c.SQLITE_OPEN_MEMORY | c.SQLITE_OPEN_NOMUTEX,
        };

        var raw_db: ?*c.sqlite3 = null;
        const rc = c.sqlite3_open_v2(path_z.ptr, &raw_db, flags, null);
        if (rc != c.SQLITE_OK or raw_db == null) {
            if (raw_db) |err_handle| {
                _ = c.sqlite3_close_v2(err_handle);
            }
            return types.LaticoreError.SqliteOpenFailed;
        }

        var self: Database = .{
            .handle = raw_db.?,
            .mode = mode,
        };
        errdefer self.close();

        try self.execSql(PRAGMA_BASE_SQL);
        if (mode != .read_only) {
            try self.execSql(PRAGMA_RW_SQL);
        }

        return self;
    }

    /// [INTENT]: Opens an isolated `:memory:` database in read-write mode and bootstraps the full v2 schema.
    /// [ASSUMES]: Static SQLite 3 and `sqlite-vec` are linked into the binary.
    /// [ASSERTS]: Performs zero Zig heap allocations during path sentinel conversion and seeds `lattice_meta`.
    /// [RETURNS]: Schema-initialized in-memory `Database` owned by caller (`defer db.close()`).
    pub fn openInMemoryInitialized() !Database {
        var fallback_buf: [16]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&fallback_buf);
        var db = try Database.open(fba.allocator(), ":memory:", .in_memory);
        errdefer db.close();
        try db.initSchema();
        return db;
    }

    /// [INTENT]: Closes the underlying SQLite 3 connection handle via `sqlite3_close_v2`.
    /// [ASSUMES]: `self.handle` is an open handle that has not yet been closed.
    /// [ASSERTS]: Releases connection resources to SQLite cleanly.
    /// [RETURNS]: `void`.
    pub fn close(self: *Database) void {
        _ = c.sqlite3_close_v2(self.handle);
    }

    /// [INTENT]: Executes the full unified v2 DDL (7 tables/virtual tables, indexes, FTS5 sync triggers) and seeds `lattice_meta`.
    /// [ASSUMES]: `self` is opened in `.read_write_create` or `.in_memory` mode.
    /// [ASSERTS]: Idempotent (`IF NOT EXISTS` + `INSERT OR IGNORE`); seeds `schema_version='2'`, `embedding_model='none'`, `embedding_dim='512'`.
    /// [RETURNS]: `void` on success, or `LaticoreError.SqliteExecFailed` if DDL execution fails.
    pub fn initSchema(self: *Database) !void {
        try self.execSql(SCHEMA_DDL);
        try self.execSql(SEED_META_SQL);
    }

    /// [INTENT]: Executes a static null-terminated SQL batch via `sqlite3_exec`.
    /// [ASSUMES]: `sql_z` is a trusted static NUL-terminated SQL command batch (zero user string interpolation).
    /// [ASSERTS]: Frees any SQLite-allocated error string via `sqlite3_free` before returning an error.
    /// [RETURNS]: `void` on `SQLITE_OK`, or `LaticoreError.SqliteExecFailed`.
    pub fn execSql(self: *Database, sql_z: [*:0]const u8) !void {
        var errmsg: ?[*:0]u8 = null;
        const rc = c.sqlite3_exec(self.handle, sql_z, null, null, &errmsg);
        if (errmsg) |msg| {
            c.sqlite3_free(@ptrCast(msg));
        }
        if (rc != c.SQLITE_OK) {
            return types.LaticoreError.SqliteExecFailed;
        }
    }

    /// [INTENT]: Reads a metadata value from `lattice_meta` by key into caller-owned memory.
    /// [ASSUMES]: `lattice_meta` table exists on `self.handle`.
    /// [ASSERTS]: Uses a parameterized prepared statement (`?1`), finalizes on all exit paths, and duplicates transient SQLite column bytes into `allocator`.
    /// [RETURNS]: Caller-owned `?[]u8` (`null` when `key` is absent).
    pub fn getMetaAlloc(self: *Database, allocator: std.mem.Allocator, key: []const u8) !?[]u8 {
        const sql = "SELECT value FROM lattice_meta WHERE key = ?1;";
        var raw_stmt: ?*c.sqlite3_stmt = null;
        if (c.sqlite3_prepare_v2(self.handle, sql.ptr, @intCast(sql.len), &raw_stmt, null) != c.SQLITE_OK or raw_stmt == null) {
            return types.LaticoreError.SqlitePrepareFailed;
        }
        const stmt = raw_stmt.?;
        defer _ = c.sqlite3_finalize(stmt);

        try c.bindText(stmt, 1, key);

        const step_rc = c.sqlite3_step(stmt);
        if (step_rc == c.SQLITE_DONE) return null;
        if (step_rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

        const slice = c.columnTextSlice(stmt, 0) orelse return null;
        return try allocator.dupe(u8, slice);
    }

    /// [INTENT]: Upserts a key/value pair into `lattice_meta` via a parameterized prepared statement.
    /// [ASSUMES]: `self` is writable and `lattice_meta` table exists.
    /// [ASSERTS]: Zero SQL string interpolation; statement finalized deterministically via `defer`.
    /// [RETURNS]: `void` on `SQLITE_DONE`, or `LaticoreError` on prepare/bind/step/constraint failure.
    pub fn setMeta(self: *Database, key: []const u8, value: []const u8) !void {
        const sql =
            "INSERT INTO lattice_meta (key, value) VALUES (?1, ?2) " ++
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value;";
        var raw_stmt: ?*c.sqlite3_stmt = null;
        if (c.sqlite3_prepare_v2(self.handle, sql.ptr, @intCast(sql.len), &raw_stmt, null) != c.SQLITE_OK or raw_stmt == null) {
            return types.LaticoreError.SqlitePrepareFailed;
        }
        const stmt = raw_stmt.?;
        defer _ = c.sqlite3_finalize(stmt);

        try c.bindText(stmt, 1, key);
        try c.bindText(stmt, 2, value);

        const step_rc = c.sqlite3_step(stmt);
        if (step_rc == c.SQLITE_CONSTRAINT) return types.LaticoreError.SqliteConstraintViolation;
        if (step_rc != c.SQLITE_DONE) return types.LaticoreError.SqliteStepFailed;
    }

    /// [INTENT]: Queries `SELECT vec_version();` to verify static `sqlite-vec` initialization.
    /// [ASSUMES]: `self` was opened after `registerVecExtensionOnce()`.
    /// [ASSERTS]: Duplicates the transient SQLite version text into `allocator` before finalizing `stmt`.
    /// [RETURNS]: Caller-owned version slice (e.g., `"v0.1.9"`).
    pub fn queryVecVersionAlloc(self: *Database, allocator: std.mem.Allocator) ![]u8 {
        const sql = "SELECT vec_version();";
        var raw_stmt: ?*c.sqlite3_stmt = null;
        if (c.sqlite3_prepare_v2(self.handle, sql.ptr, @intCast(sql.len), &raw_stmt, null) != c.SQLITE_OK or raw_stmt == null) {
            return types.LaticoreError.SqlitePrepareFailed;
        }
        const stmt = raw_stmt.?;
        defer _ = c.sqlite3_finalize(stmt);

        const step_rc = c.sqlite3_step(stmt);
        if (step_rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

        const ver_slice = c.columnTextSlice(stmt, 0) orelse return types.LaticoreError.VecExtensionInitFailed;
        return try allocator.dupe(u8, ver_slice);
    }
};

fn querySingleTextAlloc(db: *Database, allocator: std.mem.Allocator, sql: []const u8) ![]u8 {
    var raw_stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db.handle, sql.ptr, @intCast(sql.len), &raw_stmt, null) != c.SQLITE_OK or raw_stmt == null) {
        return types.LaticoreError.SqlitePrepareFailed;
    }
    const stmt = raw_stmt.?;
    defer _ = c.sqlite3_finalize(stmt);

    if (c.sqlite3_step(stmt) != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;
    const text = c.columnTextSlice(stmt, 0) orelse return types.LaticoreError.SqliteStepFailed;
    return try allocator.dupe(u8, text);
}

fn querySingleInt(db: *Database, sql: []const u8) !c_int {
    var raw_stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db.handle, sql.ptr, @intCast(sql.len), &raw_stmt, null) != c.SQLITE_OK or raw_stmt == null) {
        return types.LaticoreError.SqlitePrepareFailed;
    }
    const stmt = raw_stmt.?;
    defer _ = c.sqlite3_finalize(stmt);

    if (c.sqlite3_step(stmt) != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;
    return c.sqlite3_column_int(stmt, 0);
}

test "SQLite 3.53.4, sqlite-vec v0.1.9, 7 DDL tables, and default private visibility smoke test" {
    const allocator = std.testing.allocator;
    var db = try Database.openInMemoryInitialized();
    defer db.close();

    const sqlite_ver = try querySingleTextAlloc(&db, allocator, "SELECT sqlite_version();");
    defer allocator.free(sqlite_ver);
    try std.testing.expectEqualStrings("3.53.4", sqlite_ver);

    const vec_ver = try db.queryVecVersionAlloc(allocator);
    defer allocator.free(vec_ver);
    try std.testing.expectEqualStrings("v0.1.9", vec_ver);

    try std.testing.expectEqual(@as(c_int, 1), try querySingleInt(&db, "PRAGMA foreign_keys;"));

    const expected_tables = [_][]const u8{
        "lattice_meta",
        "lattice_nodes",
        "lattice_edges",
        "lattice_chunks",
        "chunks_fts",
        "chunks_vec",
        "decision_traces",
    };
    for (expected_tables) |tbl_name| {
        const check_sql = "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1;";
        var raw_stmt: ?*c.sqlite3_stmt = null;
        try std.testing.expectEqual(
            c.SQLITE_OK,
            c.sqlite3_prepare_v2(db.handle, check_sql.ptr, @intCast(check_sql.len), &raw_stmt, null),
        );
        const stmt = raw_stmt.?;
        defer _ = c.sqlite3_finalize(stmt);
        try c.bindText(stmt, 1, tbl_name);
        try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(stmt));
        try std.testing.expectEqual(@as(c_int, 1), c.sqlite3_column_int(stmt, 0));
    }

    const schema_ver = (try db.getMetaAlloc(allocator, "schema_version")).?;
    defer allocator.free(schema_ver);
    try std.testing.expectEqualStrings("2", schema_ver);

    const emb_model = (try db.getMetaAlloc(allocator, "embedding_model")).?;
    defer allocator.free(emb_model);
    try std.testing.expectEqualStrings("none", emb_model);

    const emb_dim = (try db.getMetaAlloc(allocator, "embedding_dim")).?;
    defer allocator.free(emb_dim);
    try std.testing.expectEqualStrings("512", emb_dim);

    try std.testing.expectEqual(@as(?[]u8, null), try db.getMetaAlloc(allocator, "nonexistent_key"));

    try db.setMeta("embedding_model", "qwen3-embedding:0.6b");
    const updated_model = (try db.getMetaAlloc(allocator, "embedding_model")).?;
    defer allocator.free(updated_model);
    try std.testing.expectEqualStrings("qwen3-embedding:0.6b", updated_model);

    // Verify DEFAULT 'private' on lattice_nodes, lattice_chunks, and decision_traces when visibility is omitted.
    try db.execSql(
        \\INSERT INTO lattice_nodes (node_id, rel_path, title, para_bucket, sha256_hash, file_size, mtime_epoch, raw_content, indexed_at)
        \\VALUES ('n_default', '01_Projects/lati_core/default.md', 'Default Note', 'projects', '0000', 10, 1000, 'body', 1000);
        \\INSERT INTO lattice_chunks (chunk_id, node_id, chunk_index, title, heading_path, tags_text, breadcrumb, content)
        \\VALUES ('n_default#0', 'n_default', 0, 'Default Note', 'root', '', '[doc: n_default]', 'body');
        \\INSERT INTO decision_traces (trace_id, node_id, input_snapshot, agent_proposal, verdict, rationale, created_at)
        \\VALUES ('t_default', 'n_default', 'snap', 'prop', 'APPROVED', 'rationale', 1000);
    );

    const node_vis = try querySingleTextAlloc(&db, allocator, "SELECT visibility FROM lattice_nodes WHERE node_id = 'n_default';");
    defer allocator.free(node_vis);
    try std.testing.expectEqualStrings("private", node_vis);

    const chunk_vis = try querySingleTextAlloc(&db, allocator, "SELECT visibility FROM lattice_chunks WHERE chunk_id = 'n_default#0';");
    defer allocator.free(chunk_vis);
    try std.testing.expectEqualStrings("private", chunk_vis);

    const trace_vis = try querySingleTextAlloc(&db, allocator, "SELECT visibility FROM decision_traces WHERE trace_id = 't_default';");
    defer allocator.free(trace_vis);
    try std.testing.expectEqualStrings("private", trace_vis);
}

test "external-content FTS5 triggers (ai/au/ad) and ON DELETE CASCADE integrity check" {
    var db = try Database.openInMemoryInitialized();
    defer db.close();

    try db.execSql(
        \\INSERT INTO lattice_nodes (node_id, rel_path, title, para_bucket, visibility, sha256_hash, file_size, mtime_epoch, raw_content, indexed_at)
        \\VALUES ('spec_v2', '01_Projects/lati_core/SPEC.md', 'LatiCore Spec', 'projects', 'private', 'abcd', 128, 2000, '# Spec', 2000);
        \\INSERT INTO lattice_chunks (chunk_id, node_id, chunk_index, title, heading_path, tags_text, breadcrumb, content, visibility)
        \\VALUES ('spec_v2#0', 'spec_v2', 0, 'LatiCore Spec', 'Primitive 1', 'laticore_v2 zig_017', '[doc: spec_v2]', 'Sovereign local-first context lattice engine.', 'private');
        \\INSERT INTO lattice_chunks (chunk_id, node_id, chunk_index, title, heading_path, tags_text, breadcrumb, content, visibility)
        \\VALUES ('spec_v2#1', 'spec_v2', 1, 'LatiCore Spec', 'Primitive 2', 'laticore_v2 sqlite_wal', '[doc: spec_v2]', 'Deterministic zero-leak allocator verification.', 'private');
    );

    try std.testing.expectEqual(
        @as(c_int, 1),
        try querySingleInt(&db, "SELECT COUNT(*) FROM chunks_fts WHERE chunks_fts MATCH 'sovereign';"),
    );

    // Exercise trg_chunks_au (AFTER UPDATE)
    try db.execSql("UPDATE lattice_chunks SET content = 'Updated sovereign storage kernel.' WHERE chunk_id = 'spec_v2#0';");
    try std.testing.expectEqual(
        @as(c_int, 0),
        try querySingleInt(&db, "SELECT COUNT(*) FROM chunks_fts WHERE chunks_fts MATCH 'lattice';"),
    );
    try std.testing.expectEqual(
        @as(c_int, 1),
        try querySingleInt(&db, "SELECT COUNT(*) FROM chunks_fts WHERE chunks_fts MATCH 'sovereign AND kernel';"),
    );

    // Delete parent node using parameterized statement -> cascades to lattice_chunks -> fires trg_chunks_ad
    const del_sql = "DELETE FROM lattice_nodes WHERE node_id = ?1;";
    var raw_del: ?*c.sqlite3_stmt = null;
    try std.testing.expectEqual(
        c.SQLITE_OK,
        c.sqlite3_prepare_v2(db.handle, del_sql.ptr, @intCast(del_sql.len), &raw_del, null),
    );
    const del_stmt = raw_del.?;
    defer _ = c.sqlite3_finalize(del_stmt);
    try c.bindText(del_stmt, 1, "spec_v2");
    try std.testing.expectEqual(c.SQLITE_DONE, c.sqlite3_step(del_stmt));

    try std.testing.expectEqual(@as(c_int, 0), try querySingleInt(&db, "SELECT COUNT(*) FROM lattice_chunks;"));
    try std.testing.expectEqual(
        @as(c_int, 0),
        try querySingleInt(&db, "SELECT COUNT(*) FROM chunks_fts WHERE chunks_fts MATCH 'sovereign';"),
    );

    // Mandatory FTS5 integrity-check command verifying zero external-content corruption
    try db.execSql("INSERT INTO chunks_fts(chunks_fts) VALUES('integrity-check');");
}

test "vec0 512-d cosine KNN smoke test" {
    var db = try Database.openInMemoryInitialized();
    defer db.close();

    var vec_a: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    vec_a[0] = 1.0;

    var vec_b: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    vec_b[1] = 1.0;

    const ins_sql = "INSERT INTO chunks_vec (chunk_rowid, embedding) VALUES (?1, ?2);";
    var raw_ins: ?*c.sqlite3_stmt = null;
    try std.testing.expectEqual(
        c.SQLITE_OK,
        c.sqlite3_prepare_v2(db.handle, ins_sql.ptr, @intCast(ins_sql.len), &raw_ins, null),
    );
    const ins_stmt = raw_ins.?;
    defer _ = c.sqlite3_finalize(ins_stmt);

    const vec_bytes_len: c_int = @intCast(@sizeOf([types.EMBEDDING_DIM]f32));

    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_bind_int64(ins_stmt, 1, 101));
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_bind_blob(ins_stmt, 2, &vec_a, vec_bytes_len, c.SQLITE_TRANSIENT));
    try std.testing.expectEqual(c.SQLITE_DONE, c.sqlite3_step(ins_stmt));

    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_reset(ins_stmt));
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_bind_int64(ins_stmt, 1, 202));
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_bind_blob(ins_stmt, 2, &vec_b, vec_bytes_len, c.SQLITE_TRANSIENT));
    try std.testing.expectEqual(c.SQLITE_DONE, c.sqlite3_step(ins_stmt));

    var query_vec: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    query_vec[0] = 0.95;
    query_vec[1] = 0.05;

    const knn_sql = "SELECT chunk_rowid, distance FROM chunks_vec WHERE embedding MATCH ?1 AND k = 2;";
    var raw_knn: ?*c.sqlite3_stmt = null;
    try std.testing.expectEqual(
        c.SQLITE_OK,
        c.sqlite3_prepare_v2(db.handle, knn_sql.ptr, @intCast(knn_sql.len), &raw_knn, null),
    );
    const knn_stmt = raw_knn.?;
    defer _ = c.sqlite3_finalize(knn_stmt);

    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_bind_blob(knn_stmt, 1, &query_vec, vec_bytes_len, c.SQLITE_TRANSIENT));

    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(knn_stmt));
    const hit1_rowid = c.sqlite3_column_int64(knn_stmt, 0);
    const hit1_dist = c.sqlite3_column_double(knn_stmt, 1);
    try std.testing.expectEqual(@as(i64, 101), hit1_rowid);

    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(knn_stmt));
    const hit2_rowid = c.sqlite3_column_int64(knn_stmt, 0);
    const hit2_dist = c.sqlite3_column_double(knn_stmt, 1);
    try std.testing.expectEqual(@as(i64, 202), hit2_rowid);
    try std.testing.expect(hit1_dist < hit2_dist);

    try std.testing.expectEqual(c.SQLITE_DONE, c.sqlite3_step(knn_stmt));
}

test "on-disk WAL journal mode and read-only handle isolation" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var dir_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buf);
    const db_path = try std.Io.Dir.path.join(allocator, &.{ dir_buf[0..dir_len], "wal_lifecycle.db" });
    defer allocator.free(db_path);

    var rw_db = try Database.open(allocator, db_path, .read_write_create);
    defer rw_db.close();

    const journal_mode = try querySingleTextAlloc(&rw_db, allocator, "PRAGMA journal_mode;");
    defer allocator.free(journal_mode);
    try std.testing.expectEqualStrings("wal", journal_mode);
    try std.testing.expectEqual(@as(c_int, 1), try querySingleInt(&rw_db, "PRAGMA foreign_keys;"));

    try rw_db.initSchema();

    var ro_db = try Database.open(allocator, db_path, .read_only);
    defer ro_db.close();

    try std.testing.expectEqual(@as(c_int, 1), try querySingleInt(&ro_db, "PRAGMA foreign_keys;"));

    const ro_schema_ver = (try ro_db.getMetaAlloc(allocator, "schema_version")).?;
    defer allocator.free(ro_schema_ver);
    try std.testing.expectEqualStrings("2", ro_schema_ver);

    // Attempted INSERT on read_only handle MUST fail
    try std.testing.expectError(
        types.LaticoreError.SqliteStepFailed,
        ro_db.setMeta("unauthorized_mutation", "blocked"),
    );
}

test "negative schema CHECK and FOREIGN KEY constraint rejections" {
    var db = try Database.openInMemoryInitialized();
    defer db.close();

    // 1. Reject invalid visibility = 'unlisted' on lattice_nodes
    {
        const bad_vis_sql =
            \\INSERT INTO lattice_nodes (node_id, rel_path, title, para_bucket, visibility, sha256_hash, file_size, mtime_epoch, raw_content, indexed_at)
            \\VALUES ('bad_node', '01_Projects/bad.md', 'Bad', 'projects', 'unlisted', '1111', 1, 1, '', 1);
        ;
        var raw_stmt: ?*c.sqlite3_stmt = null;
        try std.testing.expectEqual(
            c.SQLITE_OK,
            c.sqlite3_prepare_v2(db.handle, bad_vis_sql.ptr, @intCast(bad_vis_sql.len), &raw_stmt, null),
        );
        const stmt = raw_stmt.?;
        defer _ = c.sqlite3_finalize(stmt);
        try std.testing.expectEqual(c.SQLITE_CONSTRAINT, c.sqlite3_step(stmt));
    }

    // Seed valid parent node for child constraint tests
    try db.execSql(
        \\INSERT INTO lattice_nodes (node_id, rel_path, title, para_bucket, visibility, sha256_hash, file_size, mtime_epoch, raw_content, indexed_at)
        \\VALUES ('parent_node', '01_Projects/parent.md', 'Parent', 'projects', 'private', '2222', 1, 1, '', 1);
    );

    // 2. Reject invalid verdict = 'MAYBE' on decision_traces
    {
        const bad_verdict_sql =
            \\INSERT INTO decision_traces (trace_id, node_id, input_snapshot, agent_proposal, verdict, rationale, created_at)
            \\VALUES ('bad_trace', 'parent_node', 'in', 'out', 'MAYBE', 'invalid verdict', 1);
        ;
        var raw_stmt: ?*c.sqlite3_stmt = null;
        try std.testing.expectEqual(
            c.SQLITE_OK,
            c.sqlite3_prepare_v2(db.handle, bad_verdict_sql.ptr, @intCast(bad_verdict_sql.len), &raw_stmt, null),
        );
        const stmt = raw_stmt.?;
        defer _ = c.sqlite3_finalize(stmt);
        try std.testing.expectEqual(c.SQLITE_CONSTRAINT, c.sqlite3_step(stmt));
    }

    // 3. Reject FK violation on lattice_edges referencing non-existent source_node_id
    {
        const orphan_edge_sql =
            \\INSERT INTO lattice_edges (source_node_id, target_node_id, relation_type, is_resolved)
            \\VALUES ('missing_source', 'parent_node', 'REFERENCES', 0);
        ;
        var raw_stmt: ?*c.sqlite3_stmt = null;
        try std.testing.expectEqual(
            c.SQLITE_OK,
            c.sqlite3_prepare_v2(db.handle, orphan_edge_sql.ptr, @intCast(orphan_edge_sql.len), &raw_stmt, null),
        );
        const stmt = raw_stmt.?;
        defer _ = c.sqlite3_finalize(stmt);
        try std.testing.expectEqual(c.SQLITE_CONSTRAINT, c.sqlite3_step(stmt));
    }
}
