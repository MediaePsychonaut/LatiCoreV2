// =============================================================================
// [MODULE_NAME]: graph_repo.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Graph & Decision Trace Repository
// [INTENT]: ACID SQLite persistence for lattice nodes, chunks, edges, and decision traces with Fail-Closed public read gates.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");
const common = @import("common");
const c = @import("c_bindings");
const db = @import("db.zig");
const types = common.types;

pub const LatticeCounts = struct {
    nodes_total: u32,
    nodes_public: u32,
    chunks_total: u32,
    chunks_vec_total: u32,
    edges_total: u32,
    edges_unresolved: u32,
    traces_total: u32,
};

pub const UpsertedChunkId = struct {
    chunk_index: u32,
    rowid: i64,
};

/// [INTENT]: Starts a write-locked `BEGIN IMMEDIATE` transaction on `database`.
/// [ASSUMES]: `database` is an open writable SQLite handle with no active outer transaction.
/// [ASSERTS]: Acquires the SQLite RESERVED write lock immediately to prevent mid-transaction deadlocks.
/// [RETURNS]: `void` on success, or `LaticoreError.SqliteExecFailed`.
pub fn beginImmediate(database: *db.Database) !void {
    try database.execSql("BEGIN IMMEDIATE;");
}

/// [INTENT]: Commits the active SQLite transaction on `database`.
/// [ASSUMES]: A transaction was previously started via `beginImmediate`.
/// [ASSERTS]: Flushes all staged mutations atomically under WAL durability semantics.
/// [RETURNS]: `void` on success, or `LaticoreError.SqliteExecFailed`.
pub fn commit(database: *db.Database) !void {
    try database.execSql("COMMIT;");
}

/// [INTENT]: Rolls back an active transaction without propagating errors during error-path cleanup.
/// [ASSUMES]: Intended for `errdefer` rollback handlers after `beginImmediate`.
/// [ASSERTS]: Never fails or panics even if SQLite already auto-rolled back the transaction.
/// [RETURNS]: `void`.
pub fn rollbackNoError(database: *db.Database) void {
    database.execSql("ROLLBACK;") catch {};
}

/// [INTENT]: Loads all `(rel_path -> NodeStamp)` mappings from `lattice_nodes` for O(1) incremental sync diffing.
/// [ASSUMES]: `database` is initialized with the v2 schema and `allocator` is valid.
/// [ASSERTS]: Duplicates all SQLite column slices into `allocator` and rolls back partial allocations on OOM.
/// [RETURNS]: Caller-owned `std.StringHashMapUnmanaged(types.NodeStamp)` (release with `freeNodeStamps`).
pub fn loadAllNodeStamps(
    database: *db.Database,
    allocator: std.mem.Allocator,
) !std.StringHashMapUnmanaged(types.NodeStamp) {
    const sql =
        "SELECT rel_path, node_id, sha256_hash, file_size, mtime_epoch " ++
        "FROM lattice_nodes;";
    const stmt = try prepareStmt(database, sql);
    defer _ = c.sqlite3_finalize(stmt);

    var stamps: std.StringHashMapUnmanaged(types.NodeStamp) = .empty;
    errdefer freeNodeStamps(allocator, &stamps);

    while (true) {
        const rc = c.sqlite3_step(stmt);
        if (rc == c.SQLITE_DONE) break;
        if (rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

        const rel_path_raw = c.columnTextSlice(stmt, 0) orelse return types.LaticoreError.SqliteStepFailed;
        const node_id_raw = c.columnTextSlice(stmt, 1) orelse return types.LaticoreError.SqliteStepFailed;
        const sha_raw = c.columnTextSlice(stmt, 2) orelse "";
        const file_size = c.sqlite3_column_int64(stmt, 3);
        const mtime_epoch = c.sqlite3_column_int64(stmt, 4);

        var sha_buf: [64]u8 = @splat(0);
        const copy_len = @min(sha_raw.len, sha_buf.len);
        @memcpy(sha_buf[0..copy_len], sha_raw[0..copy_len]);

        const rel_path_owned = try allocator.dupe(u8, rel_path_raw);
        errdefer allocator.free(rel_path_owned);
        const node_id_owned = try allocator.dupe(u8, node_id_raw);
        errdefer allocator.free(node_id_owned);

        const gop = try stamps.getOrPut(allocator, rel_path_owned);
        if (gop.found_existing) {
            allocator.free(rel_path_owned);
            allocator.free(gop.value_ptr.node_id);
        }
        gop.value_ptr.* = .{
            .node_id = node_id_owned,
            .sha256_hash = sha_buf,
            .file_size = file_size,
            .mtime_epoch = mtime_epoch,
        };
    }

    return stamps;
}

/// [INTENT]: Releases all duplicated `rel_path` keys, `node_id` slices, and map storage owned by `stamps`.
/// [ASSUMES]: `stamps` was returned by `loadAllNodeStamps` using the same `allocator`.
/// [ASSERTS]: Resets `stamps.* = .empty` after freeing so accidental double-free is impossible.
/// [RETURNS]: `void`.
pub fn freeNodeStamps(
    allocator: std.mem.Allocator,
    stamps: *std.StringHashMapUnmanaged(types.NodeStamp),
) void {
    var it = stamps.iterator();
    while (it.next()) |entry| {
        allocator.free(entry.key_ptr.*);
        allocator.free(entry.value_ptr.node_id);
    }
    stamps.deinit(allocator);
    stamps.* = .empty;
}

/// [INTENT]: Atomically upserts one document's node, chunks, outgoing edges, and optional decision trace.
/// [ASSUMES]: `database` is writable and schema-initialized; may be invoked standalone or inside an outer transaction.
/// [ASSERTS]: Cleans prior `chunks_vec`, `lattice_chunks`, `lattice_edges`, and `decision_traces` for `node.node_id`, enforces child visibility inheritance from `node.visibility`, and wraps all mutations in a SQLite `SAVEPOINT`.
/// [RETURNS]: Caller-owned slice of `UpsertedChunkId` (`(chunk_index, rowid)`) allocated with `allocator`.
pub fn upsertNodeBundle(
    database: *db.Database,
    allocator: std.mem.Allocator,
    node: types.NodeRecord,
    chunks: []const types.ChunkDraft,
    edges: []const types.EdgeRecord,
    trace_draft: ?types.DecisionTraceDraft,
) ![]UpsertedChunkId {
    const out_ids: []UpsertedChunkId = if (chunks.len == 0)
        &.{}
    else
        try allocator.alloc(UpsertedChunkId, chunks.len);
    errdefer if (out_ids.len > 0) allocator.free(out_ids);

    try database.execSql("SAVEPOINT laticore_upsert_bundle;");
    errdefer {
        database.execSql("ROLLBACK TO SAVEPOINT laticore_upsert_bundle;") catch {};
        database.execSql("RELEASE SAVEPOINT laticore_upsert_bundle;") catch {};
    }

    // 1. Clean prior child rows for this node_id so FTS5 triggers and vec0 stay 100% drift-free.
    try execSingleTextParam(
        database,
        "DELETE FROM chunks_vec WHERE chunk_rowid IN (SELECT rowid FROM lattice_chunks WHERE node_id = ?1);",
        node.node_id,
    );
    try execSingleTextParam(database, "DELETE FROM lattice_chunks WHERE node_id = ?1;", node.node_id);
    try execSingleTextParam(database, "DELETE FROM lattice_edges WHERE source_node_id = ?1;", node.node_id);
    try execSingleTextParam(database, "DELETE FROM decision_traces WHERE node_id = ?1;", node.node_id);

    const vis_text = node.visibility.asText();

    // 2. Upsert parent lattice_nodes row in-place (preserving any incoming edges).
    {
        const sql =
            \\INSERT INTO lattice_nodes (
            \\    node_id, rel_path, title, doc_type, project_id, para_bucket,
            \\    visibility, tags_json, sha256_hash, file_size, mtime_epoch,
            \\    raw_content, indexed_at
            \\) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            \\ON CONFLICT(node_id) DO UPDATE SET
            \\    rel_path = excluded.rel_path,
            \\    title = excluded.title,
            \\    doc_type = excluded.doc_type,
            \\    project_id = excluded.project_id,
            \\    para_bucket = excluded.para_bucket,
            \\    visibility = excluded.visibility,
            \\    tags_json = excluded.tags_json,
            \\    sha256_hash = excluded.sha256_hash,
            \\    file_size = excluded.file_size,
            \\    mtime_epoch = excluded.mtime_epoch,
            \\    raw_content = excluded.raw_content,
            \\    indexed_at = excluded.indexed_at;
        ;
        const stmt = try prepareStmt(database, sql);
        defer _ = c.sqlite3_finalize(stmt);

        try c.bindText(stmt, 1, node.node_id);
        try c.bindText(stmt, 2, node.rel_path);
        try c.bindText(stmt, 3, node.title);
        try c.bindText(stmt, 4, node.doc_type);
        try c.bindOptionalText(stmt, 5, node.project_id);
        try c.bindText(stmt, 6, node.para_bucket);
        try c.bindText(stmt, 7, vis_text);
        try c.bindText(stmt, 8, node.tags_json);
        try c.bindText(stmt, 9, node.sha256_hash);
        try bindInt64(stmt, 10, node.file_size);
        try bindInt64(stmt, 11, node.mtime_epoch);
        try c.bindText(stmt, 12, node.raw_content);
        try bindInt64(stmt, 13, node.indexed_at);

        try stepDone(stmt);
    }

    // 3. Insert chunks (inheriting parent node.visibility; trg_chunks_ai populates chunks_fts).
    if (chunks.len > 0) {
        const sql =
            \\INSERT INTO lattice_chunks (
            \\    chunk_id, node_id, chunk_index, title, heading_path,
            \\    tags_text, breadcrumb, content, visibility
            \\) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);
        ;
        const stmt = try prepareStmt(database, sql);
        defer _ = c.sqlite3_finalize(stmt);

        var id_buf: [512]u8 = undefined;
        var bfa = std.heap.BufferFirstAllocator.init(&id_buf, allocator);
        const bfa_alloc = bfa.allocator();

        for (chunks, 0..) |chunk, idx| {
            _ = c.sqlite3_reset(stmt);
            _ = c.sqlite3_clear_bindings(stmt);

            const chunk_id = try bfa_alloc.print("{s}#{d}", .{ node.node_id, chunk.chunk_index });
            defer bfa_alloc.free(chunk_id);

            try c.bindText(stmt, 1, chunk_id);
            try c.bindText(stmt, 2, node.node_id);
            try bindInt64(stmt, 3, @intCast(chunk.chunk_index));
            try c.bindText(stmt, 4, chunk.title);
            try c.bindText(stmt, 5, chunk.heading_path);
            try c.bindText(stmt, 6, chunk.tags_text);
            try c.bindText(stmt, 7, chunk.breadcrumb);
            try c.bindText(stmt, 8, chunk.content);
            try c.bindText(stmt, 9, vis_text);

            try stepDone(stmt);
            out_ids[idx] = .{
                .chunk_index = chunk.chunk_index,
                .rowid = c.sqlite3_last_insert_rowid(database.handle),
            };
        }
    }

    // 4. Insert edges (deduplicating via ON CONFLICT and guarding source FK existence for inverse edges).
    if (edges.len > 0) {
        const sql =
            \\INSERT INTO lattice_edges (source_node_id, target_node_id, relation_type, is_resolved)
            \\SELECT ?1, ?2, ?3, ?4
            \\WHERE EXISTS (SELECT 1 FROM lattice_nodes WHERE node_id = ?1)
            \\ON CONFLICT(source_node_id, target_node_id, relation_type)
            \\DO UPDATE SET is_resolved = excluded.is_resolved;
        ;
        const stmt = try prepareStmt(database, sql);
        defer _ = c.sqlite3_finalize(stmt);

        for (edges) |edge| {
            _ = c.sqlite3_reset(stmt);
            _ = c.sqlite3_clear_bindings(stmt);

            try c.bindText(stmt, 1, edge.source_node_id);
            try c.bindText(stmt, 2, edge.target_node_id);
            try c.bindText(stmt, 3, edge.relation_type.asSqlText());
            try bindInt(stmt, 4, if (edge.is_resolved) 1 else 0);

            try stepDone(stmt);
        }
    }

    // 5. Insert optional decision_trace inheriting node.visibility and node.project_id.
    if (trace_draft) |td| {
        const sql =
            \\INSERT INTO decision_traces (
            \\    trace_id, node_id, project_id, input_snapshot, agent_proposal,
            \\    verdict, rationale, error_weight, status, superseded_by,
            \\    visibility, created_at
            \\) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12);
        ;
        const stmt = try prepareStmt(database, sql);
        defer _ = c.sqlite3_finalize(stmt);

        try c.bindText(stmt, 1, td.trace_id);
        try c.bindText(stmt, 2, node.node_id);
        try c.bindOptionalText(stmt, 3, node.project_id);
        try c.bindText(stmt, 4, td.input_snapshot);
        try c.bindText(stmt, 5, td.agent_proposal);
        try c.bindText(stmt, 6, td.verdict.asSqlText());
        try c.bindText(stmt, 7, td.rationale);
        try bindDouble(stmt, 8, td.error_weight);
        try c.bindText(stmt, 9, td.status.asSqlText());
        try c.bindOptionalText(stmt, 10, td.superseded_by);
        try c.bindText(stmt, 11, vis_text);
        try bindInt64(stmt, 12, node.indexed_at);

        try stepDone(stmt);
    }

    try database.execSql("RELEASE SAVEPOINT laticore_upsert_bundle;");
    return out_ids;
}

/// [INTENT]: Deletes all `chunks_vec` embeddings for `node_id`, then removes the parent `lattice_nodes` row.
/// [ASSUMES]: `database` is writable with `PRAGMA foreign_keys = ON` and FTS5 triggers active.
/// [ASSERTS]: Removes `chunks_vec` entries before `ON DELETE CASCADE` deletes `lattice_chunks`, `chunks_fts`, `lattice_edges`, and `decision_traces`.
/// [RETURNS]: `void` on success, or `LaticoreError`.
pub fn deleteNodeById(database: *db.Database, node_id: []const u8) !void {
    try database.execSql("SAVEPOINT laticore_delete_node;");
    errdefer {
        database.execSql("ROLLBACK TO SAVEPOINT laticore_delete_node;") catch {};
        database.execSql("RELEASE SAVEPOINT laticore_delete_node;") catch {};
    }

    try execSingleTextParam(
        database,
        "DELETE FROM chunks_vec WHERE chunk_rowid IN (SELECT rowid FROM lattice_chunks WHERE node_id = ?1);",
        node_id,
    );
    try execSingleTextParam(database, "DELETE FROM lattice_nodes WHERE node_id = ?1;", node_id);

    try database.execSql("RELEASE SAVEPOINT laticore_delete_node;");
}

/// [INTENT]: Deletes all `chunks_vec` embeddings and the `lattice_nodes` row matching `rel_path`.
/// [ASSUMES]: `database` is writable with `PRAGMA foreign_keys = ON` and `rel_path` uses forward-slash normalization.
/// [ASSERTS]: Cleans `chunks_vec` before cascading deletion across `lattice_chunks`, `chunks_fts`, `lattice_edges`, and `decision_traces`.
/// [RETURNS]: `void` on success, or `LaticoreError`.
pub fn deleteNodeByRelPath(database: *db.Database, rel_path: []const u8) !void {
    try database.execSql("SAVEPOINT laticore_delete_node_path;");
    errdefer {
        database.execSql("ROLLBACK TO SAVEPOINT laticore_delete_node_path;") catch {};
        database.execSql("RELEASE SAVEPOINT laticore_delete_node_path;") catch {};
    }

    try execSingleTextParam(
        database,
        "DELETE FROM chunks_vec WHERE chunk_rowid IN (" ++
            "SELECT c.rowid FROM lattice_chunks c " ++
            "JOIN lattice_nodes n ON n.node_id = c.node_id " ++
            "WHERE n.rel_path = ?1);",
        rel_path,
    );
    try execSingleTextParam(database, "DELETE FROM lattice_nodes WHERE rel_path = ?1;", rel_path);

    try database.execSql("RELEASE SAVEPOINT laticore_delete_node_path;");
}

/// [INTENT]: Canonicalizes alias edge targets matching `rel_path` stems (or case-insensitive `node_id`) and updates `is_resolved` across all edges.
/// [ASSUMES]: `database` is writable and `lattice_nodes` / `lattice_edges` exist.
/// [ASSERTS]: Deduplicates colliding alias edges before canonicalizing `target_node_id`, removes canonicalized self-loops, and sets `is_resolved = 1` iff `target_node_id` exists in `lattice_nodes`.
/// [RETURNS]: `void` on success, or `LaticoreError`.
pub fn resolveAllEdges(database: *db.Database) !void {
    const resolve_sql: [:0]const u8 =
        \\SAVEPOINT laticore_resolve_edges;
        \\WITH node_stems AS (
        \\    SELECT
        \\        node_id,
        \\        CASE
        \\            WHEN LENGTH(rel_path) > 3 AND LOWER(SUBSTR(rel_path, LENGTH(rel_path) - 2)) = '.md'
        \\                THEN SUBSTR(rel_path, 1, LENGTH(rel_path) - 3)
        \\            WHEN LENGTH(rel_path) > 9 AND LOWER(SUBSTR(rel_path, LENGTH(rel_path) - 8)) = '.markdown'
        \\                THEN SUBSTR(rel_path, 1, LENGTH(rel_path) - 9)
        \\            ELSE rel_path
        \\        END AS path_stem
        \\    FROM lattice_nodes
        \\),
        \\resolved_aliases AS (
        \\    SELECT
        \\        e.edge_id,
        \\        e.source_node_id,
        \\        e.relation_type,
        \\        (
        \\            SELECT ns.node_id
        \\            FROM node_stems ns
        \\            WHERE LOWER(ns.node_id) = LOWER(e.target_node_id)
        \\               OR LOWER(ns.path_stem) = LOWER(e.target_node_id)
        \\               OR (
        \\                   LENGTH(ns.path_stem) > LENGTH(e.target_node_id)
        \\                   AND SUBSTR(ns.path_stem, LENGTH(ns.path_stem) - LENGTH(e.target_node_id), 1) = '/'
        \\                   AND LOWER(SUBSTR(ns.path_stem, LENGTH(ns.path_stem) - LENGTH(e.target_node_id) + 1)) = LOWER(e.target_node_id)
        \\               )
        \\            ORDER BY
        \\                CASE
        \\                    WHEN LOWER(ns.node_id) = LOWER(e.target_node_id) THEN 0
        \\                    WHEN LOWER(ns.path_stem) = LOWER(e.target_node_id) THEN 1
        \\                    ELSE 2
        \\                END ASC,
        \\                ns.node_id ASC
        \\            LIMIT 1
        \\        ) AS canon_id
        \\    FROM lattice_edges e
        \\    WHERE NOT EXISTS (SELECT 1 FROM lattice_nodes exact_n WHERE exact_n.node_id = e.target_node_id)
        \\)
        \\DELETE FROM lattice_edges
        \\WHERE edge_id IN (
        \\    SELECT ra.edge_id
        \\    FROM resolved_aliases ra
        \\    WHERE ra.canon_id IS NOT NULL
        \\      AND (
        \\          ra.canon_id = ra.source_node_id
        \\          OR EXISTS (
        \\              SELECT 1 FROM lattice_edges ex
        \\              WHERE ex.source_node_id = ra.source_node_id
        \\                AND ex.target_node_id = ra.canon_id
        \\                AND ex.relation_type = ra.relation_type
        \\          )
        \\          OR EXISTS (
        \\              SELECT 1 FROM resolved_aliases earlier
        \\              WHERE earlier.source_node_id = ra.source_node_id
        \\                AND earlier.canon_id = ra.canon_id
        \\                AND earlier.relation_type = ra.relation_type
        \\                AND earlier.edge_id < ra.edge_id
        \\          )
        \\      )
        \\);
        \\WITH node_stems AS (
        \\    SELECT
        \\        node_id,
        \\        CASE
        \\            WHEN LENGTH(rel_path) > 3 AND LOWER(SUBSTR(rel_path, LENGTH(rel_path) - 2)) = '.md'
        \\                THEN SUBSTR(rel_path, 1, LENGTH(rel_path) - 3)
        \\            WHEN LENGTH(rel_path) > 9 AND LOWER(SUBSTR(rel_path, LENGTH(rel_path) - 8)) = '.markdown'
        \\                THEN SUBSTR(rel_path, 1, LENGTH(rel_path) - 9)
        \\            ELSE rel_path
        \\        END AS path_stem
        \\    FROM lattice_nodes
        \\),
        \\resolved_aliases AS (
        \\    SELECT
        \\        e.edge_id,
        \\        (
        \\            SELECT ns.node_id
        \\            FROM node_stems ns
        \\            WHERE LOWER(ns.node_id) = LOWER(e.target_node_id)
        \\               OR LOWER(ns.path_stem) = LOWER(e.target_node_id)
        \\               OR (
        \\                   LENGTH(ns.path_stem) > LENGTH(e.target_node_id)
        \\                   AND SUBSTR(ns.path_stem, LENGTH(ns.path_stem) - LENGTH(e.target_node_id), 1) = '/'
        \\                   AND LOWER(SUBSTR(ns.path_stem, LENGTH(ns.path_stem) - LENGTH(e.target_node_id) + 1)) = LOWER(e.target_node_id)
        \\               )
        \\            ORDER BY
        \\                CASE
        \\                    WHEN LOWER(ns.node_id) = LOWER(e.target_node_id) THEN 0
        \\                    WHEN LOWER(ns.path_stem) = LOWER(e.target_node_id) THEN 1
        \\                    ELSE 2
        \\                END ASC,
        \\                ns.node_id ASC
        \\            LIMIT 1
        \\        ) AS canon_id
        \\    FROM lattice_edges e
        \\    WHERE NOT EXISTS (SELECT 1 FROM lattice_nodes exact_n WHERE exact_n.node_id = e.target_node_id)
        \\)
        \\UPDATE lattice_edges
        \\SET target_node_id = (
        \\    SELECT ra.canon_id FROM resolved_aliases ra WHERE ra.edge_id = lattice_edges.edge_id
        \\)
        \\WHERE edge_id IN (
        \\    SELECT ra.edge_id FROM resolved_aliases ra WHERE ra.canon_id IS NOT NULL
        \\);
        \\UPDATE lattice_edges
        \\SET is_resolved = CASE
        \\    WHEN EXISTS (SELECT 1 FROM lattice_nodes n WHERE n.node_id = lattice_edges.target_node_id)
        \\        THEN 1
        \\    ELSE 0
        \\END;
        \\RELEASE SAVEPOINT laticore_resolve_edges;
    ;

    database.execSql(resolve_sql) catch |err| {
        database.execSql("ROLLBACK TO SAVEPOINT laticore_resolve_edges;") catch {};
        database.execSql("RELEASE SAVEPOINT laticore_resolve_edges;") catch {};
        return err;
    };
}

/// [INTENT]: Fetches a single `NodeRecord` by `node_id` with Fail-Closed SQL visibility gating.
/// [ASSUMES]: `database` is open and initialized with the v2 schema.
/// [ASSERTS]: When `only_public == true`, enforces `AND visibility = 'public'` in SQL and returns `null` for private nodes.
/// [RETURNS]: Caller-owned `?types.NodeRecord` (release with `freeNodeRecord`), or `null` if not found/filtered.
pub fn getNodeByIdAlloc(
    database: *db.Database,
    allocator: std.mem.Allocator,
    node_id: []const u8,
    only_public: bool,
) !?types.NodeRecord {
    const sql =
        \\SELECT
        \\    node_id, rel_path, title, doc_type, project_id, para_bucket,
        \\    visibility, tags_json, sha256_hash, file_size, mtime_epoch,
        \\    raw_content, indexed_at
        \\FROM lattice_nodes
        \\WHERE node_id = ?1
        \\  AND (?2 = 0 OR visibility = 'public');
    ;
    const stmt = try prepareStmt(database, sql);
    defer _ = c.sqlite3_finalize(stmt);

    try c.bindText(stmt, 1, node_id);
    try bindInt(stmt, 2, if (only_public) 1 else 0);

    const rc = c.sqlite3_step(stmt);
    if (rc == c.SQLITE_DONE) return null;
    if (rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

    const col_node_id = try dupeRequiredColumn(allocator, stmt, 0);
    errdefer allocator.free(col_node_id);
    const col_rel_path = try dupeRequiredColumn(allocator, stmt, 1);
    errdefer allocator.free(col_rel_path);
    const col_title = try dupeRequiredColumn(allocator, stmt, 2);
    errdefer allocator.free(col_title);
    const col_doc_type = try dupeRequiredColumn(allocator, stmt, 3);
    errdefer allocator.free(col_doc_type);
    const col_project_id = try dupeOptionalColumn(allocator, stmt, 4);
    errdefer if (col_project_id) |p| allocator.free(p);
    const col_para_bucket = try dupeRequiredColumn(allocator, stmt, 5);
    errdefer allocator.free(col_para_bucket);

    const visibility = types.Visibility.parseFailClosed(c.columnTextSlice(stmt, 6));
    if (only_public and visibility != .public) {
        return types.LaticoreError.PrivacyGateViolation;
    }

    const col_tags_json = try dupeRequiredColumn(allocator, stmt, 7);
    errdefer allocator.free(col_tags_json);
    const col_sha256 = try dupeRequiredColumn(allocator, stmt, 8);
    errdefer allocator.free(col_sha256);
    const file_size = c.sqlite3_column_int64(stmt, 9);
    const mtime_epoch = c.sqlite3_column_int64(stmt, 10);
    const col_raw_content = try dupeRequiredColumn(allocator, stmt, 11);
    errdefer allocator.free(col_raw_content);
    const indexed_at = c.sqlite3_column_int64(stmt, 12);

    return .{
        .node_id = col_node_id,
        .rel_path = col_rel_path,
        .title = col_title,
        .doc_type = col_doc_type,
        .project_id = col_project_id,
        .para_bucket = col_para_bucket,
        .visibility = visibility,
        .tags_json = col_tags_json,
        .sha256_hash = col_sha256,
        .file_size = file_size,
        .mtime_epoch = mtime_epoch,
        .raw_content = col_raw_content,
        .indexed_at = indexed_at,
    };
}

/// [INTENT]: Frees every heap-allocated string slice owned by a `types.NodeRecord` returned by `getNodeByIdAlloc`.
/// [ASSUMES]: `record` was allocated by `getNodeByIdAlloc` with `allocator`.
/// [ASSERTS]: Zero leaked bytes under `std.testing.allocator`.
/// [RETURNS]: `void`.
pub fn freeNodeRecord(allocator: std.mem.Allocator, record: types.NodeRecord) void {
    allocator.free(record.node_id);
    allocator.free(record.rel_path);
    allocator.free(record.title);
    allocator.free(record.doc_type);
    if (record.project_id) |p| allocator.free(p);
    allocator.free(record.para_bucket);
    allocator.free(record.tags_json);
    allocator.free(record.sha256_hash);
    allocator.free(record.raw_content);
}

/// [INTENT]: Queries outgoing and incoming graph edges touching `node_id` with optional `relation_type` filter and double-gated public visibility enforcement.
/// [ASSUMES]: `database` is open and initialized with the v2 schema.
/// [ASSERTS]: When `only_public == true`, inner-joins `lattice_nodes` on BOTH `source_node_id` and `target_node_id` asserting `visibility = 'public'` so zero private or unresolved edges leak.
/// [RETURNS]: Caller-owned slice of `types.NeighborRecord` (release with `freeNeighborRecords`).
pub fn getNeighborsAlloc(
    database: *db.Database,
    allocator: std.mem.Allocator,
    node_id: []const u8,
    relation_filter: ?types.RelationType,
    only_public: bool,
) ![]types.NeighborRecord {
    const sql_all =
        \\SELECT source_node_id, target_node_id, relation_type, is_resolved, 0 AS dir
        \\FROM lattice_edges
        \\WHERE source_node_id = ?1
        \\  AND (?2 IS NULL OR relation_type = ?2)
        \\UNION ALL
        \\SELECT source_node_id, target_node_id, relation_type, is_resolved, 1 AS dir
        \\FROM lattice_edges
        \\WHERE target_node_id = ?1
        \\  AND (?2 IS NULL OR relation_type = ?2)
        \\ORDER BY dir ASC, relation_type ASC, source_node_id ASC, target_node_id ASC;
    ;

    const sql_public =
        \\SELECT e.source_node_id, e.target_node_id, e.relation_type, e.is_resolved, 0 AS dir
        \\FROM lattice_edges e
        \\JOIN lattice_nodes src ON src.node_id = e.source_node_id
        \\JOIN lattice_nodes dst ON dst.node_id = e.target_node_id
        \\WHERE e.source_node_id = ?1
        \\  AND src.visibility = 'public'
        \\  AND dst.visibility = 'public'
        \\  AND (?2 IS NULL OR e.relation_type = ?2)
        \\UNION ALL
        \\SELECT e.source_node_id, e.target_node_id, e.relation_type, e.is_resolved, 1 AS dir
        \\FROM lattice_edges e
        \\JOIN lattice_nodes src ON src.node_id = e.source_node_id
        \\JOIN lattice_nodes dst ON dst.node_id = e.target_node_id
        \\WHERE e.target_node_id = ?1
        \\  AND src.visibility = 'public'
        \\  AND dst.visibility = 'public'
        \\  AND (?2 IS NULL OR e.relation_type = ?2)
        \\ORDER BY dir ASC, relation_type ASC, source_node_id ASC, target_node_id ASC;
    ;

    const stmt = try prepareStmt(database, if (only_public) sql_public else sql_all);
    defer _ = c.sqlite3_finalize(stmt);

    try c.bindText(stmt, 1, node_id);
    try c.bindOptionalText(stmt, 2, if (relation_filter) |rf| rf.asSqlText() else null);

    var list: std.ArrayList(types.NeighborRecord) = .empty;
    errdefer {
        for (list.items) |item| {
            allocator.free(item.source_node_id);
            allocator.free(item.target_node_id);
        }
        list.deinit(allocator);
    }

    while (true) {
        const rc = c.sqlite3_step(stmt);
        if (rc == c.SQLITE_DONE) break;
        if (rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

        const rel_raw = c.columnTextSlice(stmt, 2) orelse return types.LaticoreError.SqliteStepFailed;
        const relation_type = types.RelationType.fromSqlText(rel_raw) orelse return types.LaticoreError.SqliteStepFailed;
        const is_resolved = c.sqlite3_column_int(stmt, 3) != 0;
        const dir_int = c.sqlite3_column_int(stmt, 4);
        const direction: types.NeighborDirection = if (dir_int == 0) .outgoing else .incoming;

        const src_owned = try dupeRequiredColumn(allocator, stmt, 0);
        errdefer allocator.free(src_owned);
        const dst_owned = try dupeRequiredColumn(allocator, stmt, 1);
        errdefer allocator.free(dst_owned);

        try list.append(allocator, .{
            .source_node_id = src_owned,
            .target_node_id = dst_owned,
            .relation_type = relation_type,
            .is_resolved = is_resolved,
            .direction = direction,
        });
    }

    if (list.items.len == 0) {
        list.deinit(allocator);
        list = .empty;
        return &.{};
    }
    return try list.toOwnedSlice(allocator);
}

/// [INTENT]: Frees a slice of `types.NeighborRecord` and its owned endpoint strings allocated by `getNeighborsAlloc`.
/// [ASSUMES]: `items` was returned by `getNeighborsAlloc` using `allocator`.
/// [ASSERTS]: Handles empty `&.{}` slices cleanly with zero leaks.
/// [RETURNS]: `void`.
pub fn freeNeighborRecords(allocator: std.mem.Allocator, items: []types.NeighborRecord) void {
    for (items) |item| {
        allocator.free(item.source_node_id);
        allocator.free(item.target_node_id);
    }
    if (items.len > 0) allocator.free(items);
}

/// [INTENT]: Queries `decision_traces` ordered by `created_at DESC, trace_id ASC` with optional `project_id`, `status`, and Fail-Closed `only_public` filters.
/// [ASSUMES]: `database` is open and initialized with the v2 schema.
/// [ASSERTS]: When `only_public == true`, enforces `AND visibility = 'public'` in SQL so zero private traces leak.
/// [RETURNS]: Caller-owned slice of `types.DecisionTraceRecord` (release with `freeDecisionTraceRecords`).
pub fn getDecisionTracesAlloc(
    database: *db.Database,
    allocator: std.mem.Allocator,
    project_id: ?[]const u8,
    status_filter: ?types.TraceStatus,
    only_public: bool,
) ![]types.DecisionTraceRecord {
    const sql =
        \\SELECT
        \\    trace_id, node_id, project_id, input_snapshot, agent_proposal,
        \\    verdict, rationale, error_weight, status, superseded_by,
        \\    visibility, created_at
        \\FROM decision_traces
        \\WHERE (?1 IS NULL OR project_id = ?1)
        \\  AND (?2 IS NULL OR status = ?2)
        \\  AND (?3 = 0 OR visibility = 'public')
        \\ORDER BY created_at DESC, trace_id ASC;
    ;
    const stmt = try prepareStmt(database, sql);
    defer _ = c.sqlite3_finalize(stmt);

    try c.bindOptionalText(stmt, 1, project_id);
    try c.bindOptionalText(stmt, 2, if (status_filter) |sf| sf.asSqlText() else null);
    try bindInt(stmt, 3, if (only_public) 1 else 0);

    var list: std.ArrayList(types.DecisionTraceRecord) = .empty;
    errdefer {
        for (list.items) |item| {
            freeDecisionTraceRecordFields(allocator, item);
        }
        list.deinit(allocator);
    }

    while (true) {
        const rc = c.sqlite3_step(stmt);
        if (rc == c.SQLITE_DONE) break;
        if (rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

        const verdict_raw = c.columnTextSlice(stmt, 5) orelse return types.LaticoreError.SqliteStepFailed;
        const verdict = types.Verdict.fromText(verdict_raw) orelse return types.LaticoreError.SqliteStepFailed;

        const status_raw = c.columnTextSlice(stmt, 8) orelse return types.LaticoreError.SqliteStepFailed;
        const status = types.TraceStatus.fromText(status_raw) orelse return types.LaticoreError.SqliteStepFailed;

        const visibility = types.Visibility.parseFailClosed(c.columnTextSlice(stmt, 10));
        if (only_public and visibility != .public) {
            return types.LaticoreError.PrivacyGateViolation;
        }

        const trace_id = try dupeRequiredColumn(allocator, stmt, 0);
        errdefer allocator.free(trace_id);
        const node_id = try dupeRequiredColumn(allocator, stmt, 1);
        errdefer allocator.free(node_id);
        const proj_id = try dupeOptionalColumn(allocator, stmt, 2);
        errdefer if (proj_id) |p| allocator.free(p);
        const input_snapshot = try dupeRequiredColumn(allocator, stmt, 3);
        errdefer allocator.free(input_snapshot);
        const agent_proposal = try dupeRequiredColumn(allocator, stmt, 4);
        errdefer allocator.free(agent_proposal);
        const rationale = try dupeRequiredColumn(allocator, stmt, 6);
        errdefer allocator.free(rationale);
        const error_weight = c.sqlite3_column_double(stmt, 7);
        const superseded_by = try dupeOptionalColumn(allocator, stmt, 9);
        errdefer if (superseded_by) |s| allocator.free(s);
        const created_at = c.sqlite3_column_int64(stmt, 11);

        try list.append(allocator, .{
            .trace_id = trace_id,
            .node_id = node_id,
            .project_id = proj_id,
            .input_snapshot = input_snapshot,
            .agent_proposal = agent_proposal,
            .verdict = verdict,
            .rationale = rationale,
            .error_weight = error_weight,
            .status = status,
            .superseded_by = superseded_by,
            .visibility = visibility,
            .created_at = created_at,
        });
    }

    if (list.items.len == 0) {
        list.deinit(allocator);
        list = .empty;
        return &.{};
    }
    return try list.toOwnedSlice(allocator);
}

/// [INTENT]: Frees a slice of `types.DecisionTraceRecord` and all owned string slices allocated by `getDecisionTracesAlloc`.
/// [ASSUMES]: `items` was returned by `getDecisionTracesAlloc` using `allocator`.
/// [ASSERTS]: Handles empty `&.{}` slices cleanly with zero leaks.
/// [RETURNS]: `void`.
pub fn freeDecisionTraceRecords(allocator: std.mem.Allocator, items: []types.DecisionTraceRecord) void {
    for (items) |item| {
        freeDecisionTraceRecordFields(allocator, item);
    }
    if (items.len > 0) allocator.free(items);
}

/// [INTENT]: Returns aggregate row counts across `lattice_nodes`, `lattice_chunks`, `chunks_vec`, `lattice_edges`, and `decision_traces`.
/// [ASSUMES]: `database` is open and initialized with the v2 schema.
/// [ASSERTS]: Executes in a single read query with zero heap allocations.
/// [RETURNS]: Populated `LatticeCounts` struct.
pub fn getLatticeCounts(database: *db.Database) !LatticeCounts {
    const sql =
        \\SELECT
        \\    (SELECT COUNT(*) FROM lattice_nodes),
        \\    (SELECT COUNT(*) FROM lattice_nodes WHERE visibility = 'public'),
        \\    (SELECT COUNT(*) FROM lattice_chunks),
        \\    (SELECT COUNT(*) FROM chunks_vec),
        \\    (SELECT COUNT(*) FROM lattice_edges),
        \\    (SELECT COUNT(*) FROM lattice_edges WHERE is_resolved = 0),
        \\    (SELECT COUNT(*) FROM decision_traces);
    ;
    const stmt = try prepareStmt(database, sql);
    defer _ = c.sqlite3_finalize(stmt);

    if (c.sqlite3_step(stmt) != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

    return .{
        .nodes_total = @intCast(c.sqlite3_column_int64(stmt, 0)),
        .nodes_public = @intCast(c.sqlite3_column_int64(stmt, 1)),
        .chunks_total = @intCast(c.sqlite3_column_int64(stmt, 2)),
        .chunks_vec_total = @intCast(c.sqlite3_column_int64(stmt, 3)),
        .edges_total = @intCast(c.sqlite3_column_int64(stmt, 4)),
        .edges_unresolved = @intCast(c.sqlite3_column_int64(stmt, 5)),
        .traces_total = @intCast(c.sqlite3_column_int64(stmt, 6)),
    };
}

fn freeDecisionTraceRecordFields(allocator: std.mem.Allocator, item: types.DecisionTraceRecord) void {
    allocator.free(item.trace_id);
    allocator.free(item.node_id);
    if (item.project_id) |p| allocator.free(p);
    allocator.free(item.input_snapshot);
    allocator.free(item.agent_proposal);
    allocator.free(item.rationale);
    if (item.superseded_by) |s| allocator.free(s);
}

fn prepareStmt(database: *db.Database, sql: []const u8) types.LaticoreError!*c.sqlite3_stmt {
    var raw_stmt: ?*c.sqlite3_stmt = null;
    const rc = c.sqlite3_prepare_v2(database.handle, sql.ptr, @intCast(sql.len), &raw_stmt, null);
    if (rc != c.SQLITE_OK or raw_stmt == null) {
        return types.LaticoreError.SqlitePrepareFailed;
    }
    return raw_stmt.?;
}

fn execSingleTextParam(database: *db.Database, sql: []const u8, param: []const u8) types.LaticoreError!void {
    const stmt = try prepareStmt(database, sql);
    defer _ = c.sqlite3_finalize(stmt);
    try c.bindText(stmt, 1, param);
    try stepDone(stmt);
}

fn bindInt(stmt: *c.sqlite3_stmt, index: c_int, value: c_int) types.LaticoreError!void {
    if (c.sqlite3_bind_int(stmt, index, value) != c.SQLITE_OK) {
        return types.LaticoreError.SqliteBindFailed;
    }
}

fn bindInt64(stmt: *c.sqlite3_stmt, index: c_int, value: i64) types.LaticoreError!void {
    if (c.sqlite3_bind_int64(stmt, index, value) != c.SQLITE_OK) {
        return types.LaticoreError.SqliteBindFailed;
    }
}

fn bindDouble(stmt: *c.sqlite3_stmt, index: c_int, value: f64) types.LaticoreError!void {
    if (c.sqlite3_bind_double(stmt, index, value) != c.SQLITE_OK) {
        return types.LaticoreError.SqliteBindFailed;
    }
}

fn stepDone(stmt: *c.sqlite3_stmt) types.LaticoreError!void {
    const rc = c.sqlite3_step(stmt);
    if (rc == c.SQLITE_CONSTRAINT) return types.LaticoreError.SqliteConstraintViolation;
    if (rc != c.SQLITE_DONE) return types.LaticoreError.SqliteStepFailed;
}

fn dupeRequiredColumn(allocator: std.mem.Allocator, stmt: *c.sqlite3_stmt, col: c_int) ![]u8 {
    const slice = c.columnTextSlice(stmt, col) orelse return types.LaticoreError.SqliteStepFailed;
    return try allocator.dupe(u8, slice);
}

fn dupeOptionalColumn(allocator: std.mem.Allocator, stmt: *c.sqlite3_stmt, col: c_int) !?[]u8 {
    const slice = c.columnTextSlice(stmt, col) orelse return null;
    return try allocator.dupe(u8, slice);
}

fn makeTestNode(
    node_id: []const u8,
    rel_path: []const u8,
    title: []const u8,
    project_id: ?[]const u8,
    visibility: types.Visibility,
    indexed_at: i64,
) types.NodeRecord {
    return .{
        .node_id = node_id,
        .rel_path = rel_path,
        .title = title,
        .doc_type = "spec",
        .project_id = project_id,
        .para_bucket = types.ParaBucket.fromRelPath(rel_path).asText(),
        .visibility = visibility,
        .tags_json = "[\"laticore_v2\",\"zig_017\"]",
        .sha256_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        .file_size = 256,
        .mtime_epoch = indexed_at,
        .raw_content = "# Test Content",
        .indexed_at = indexed_at,
    };
}

test "upsertNodeBundle atomicity, re-upsert idempotency, stamps, and cascade delete" {
    const allocator = std.testing.allocator;
    var database = try db.Database.openInMemoryInitialized();
    defer database.close();

    const now_epoch: i64 = std.Io.Clock.real.now(std.testing.io).toSeconds();
    const node = makeTestNode("spec_alpha", "01_Projects/lati_core/SPEC_ALPHA.md", "Spec Alpha", "lati_core", .public, now_epoch);
    const chunks = [_]types.ChunkDraft{
        .{
            .chunk_index = 0,
            .title = "Spec Alpha",
            .heading_path = "Overview",
            .tags_text = "laticore_v2 zig_017",
            .breadcrumb = "[doc: spec_alpha | section: Overview]",
            .content = "First chunk content for alpha.",
        },
        .{
            .chunk_index = 1,
            .title = "Spec Alpha",
            .heading_path = "Storage",
            .tags_text = "laticore_v2 sqlite_wal",
            .breadcrumb = "[doc: spec_alpha | section: Storage]",
            .content = "Second chunk content for alpha.",
        },
    };
    const edges = [_]types.EdgeRecord{
        .{ .source_node_id = "spec_alpha", .target_node_id = "lati_core", .relation_type = .belongs_to, .is_resolved = false },
        .{ .source_node_id = "spec_alpha", .target_node_id = "SPEC_BETA", .relation_type = .references, .is_resolved = false },
    };
    const trace: types.DecisionTraceDraft = .{
        .trace_id = "dt_alpha_01",
        .input_snapshot = "snapshot A",
        .agent_proposal = "proposal A",
        .verdict = .approved,
        .rationale = "verified zero-leak",
        .error_weight = 1.5,
        .status = .active,
        .superseded_by = null,
    };

    try beginImmediate(&database);
    errdefer rollbackNoError(&database);
    const ids_first = try upsertNodeBundle(&database, allocator, node, &chunks, &edges, trace);
    defer allocator.free(ids_first);
    try commit(&database);

    try std.testing.expectEqual(@as(usize, 2), ids_first.len);
    try std.testing.expectEqual(@as(u32, 0), ids_first[0].chunk_index);
    try std.testing.expectEqual(@as(u32, 1), ids_first[1].chunk_index);
    try std.testing.expect(ids_first[0].rowid > 0);
    try std.testing.expect(ids_first[1].rowid > ids_first[0].rowid);

    // Attach a dummy vector to verify re-upsert cleans chunks_vec.
    var vec: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    vec[0] = 1.0;
    {
        const ins_vec = try prepareStmt(&database, "INSERT INTO chunks_vec (chunk_rowid, embedding) VALUES (?1, ?2);");
        defer _ = c.sqlite3_finalize(ins_vec);
        try bindInt64(ins_vec, 1, ids_first[0].rowid);
        const bytes = std.mem.sliceAsBytes(vec[0..]);
        try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_bind_blob(ins_vec, 2, bytes.ptr, @intCast(bytes.len), c.SQLITE_TRANSIENT));
        try stepDone(ins_vec);
    }

    const c1 = try getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 1), c1.nodes_total);
    try std.testing.expectEqual(@as(u32, 1), c1.nodes_public);
    try std.testing.expectEqual(@as(u32, 2), c1.chunks_total);
    try std.testing.expectEqual(@as(u32, 1), c1.chunks_vec_total);
    try std.testing.expectEqual(@as(u32, 2), c1.edges_total);
    try std.testing.expectEqual(@as(u32, 2), c1.edges_unresolved);
    try std.testing.expectEqual(@as(u32, 1), c1.traces_total);

    // Load stamps and verify O(1) lookup by rel_path
    var stamps = try loadAllNodeStamps(&database, allocator);
    defer freeNodeStamps(allocator, &stamps);
    const stamp = stamps.get("01_Projects/lati_core/SPEC_ALPHA.md").?;
    try std.testing.expectEqualStrings("spec_alpha", stamp.node_id);
    try std.testing.expectEqual(@as(i64, 256), stamp.file_size);
    try std.testing.expectEqual(now_epoch, stamp.mtime_epoch);

    // Re-upsert same node_id with 1 chunk and private visibility -> verifies old chunks_vec & chunks purged + child visibility inherited
    const updated_node = makeTestNode("spec_alpha", "01_Projects/lati_core/SPEC_ALPHA.md", "Spec Alpha v2", "lati_core", .private, now_epoch + 10);
    const single_chunk = [_]types.ChunkDraft{
        .{
            .chunk_index = 0,
            .title = "Spec Alpha v2",
            .heading_path = "Revised",
            .tags_text = "laticore_v2",
            .breadcrumb = "[doc: spec_alpha | section: Revised]",
            .content = "Revised single chunk.",
        },
    };
    const ids_second = try upsertNodeBundle(&database, allocator, updated_node, &single_chunk, &edges, trace);
    defer allocator.free(ids_second);

    const c2 = try getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 1), c2.nodes_total);
    try std.testing.expectEqual(@as(u32, 0), c2.nodes_public);
    try std.testing.expectEqual(@as(u32, 1), c2.chunks_total);
    try std.testing.expectEqual(@as(u32, 0), c2.chunks_vec_total);
    try std.testing.expectEqual(@as(u32, 1), c2.traces_total);

    // Verify FTS5 integrity after re-upsert
    try database.execSql("INSERT INTO chunks_fts(chunks_fts) VALUES('integrity-check');");

    // Delete by rel_path and confirm zero residual rows
    try deleteNodeByRelPath(&database, "01_Projects/lati_core/SPEC_ALPHA.md");
    const c3 = try getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 0), c3.nodes_total);
    try std.testing.expectEqual(@as(u32, 0), c3.chunks_total);
    try std.testing.expectEqual(@as(u32, 0), c3.chunks_vec_total);
    try std.testing.expectEqual(@as(u32, 0), c3.edges_total);
    try std.testing.expectEqual(@as(u32, 0), c3.traces_total);
    try database.execSql("INSERT INTO chunks_fts(chunks_fts) VALUES('integrity-check');");
}

test "resolveAllEdges two-pass stem canonicalization, deduplication, and only_public read gates" {
    const allocator = std.testing.allocator;
    var database = try db.Database.openInMemoryInitialized();
    defer database.close();

    const n_pub_a = makeTestNode("pub_a", "01_Projects/lati_core/PUB_A.md", "Public A", "lati_core", .public, 100);
    const n_pub_b = makeTestNode("pub_b", "01_Projects/lati_core/SPEC_BETA_FILE.md", "Public B", "lati_core", .public, 200);
    const n_priv = makeTestNode("priv_secret", "02_Areas/employer/SECRET_NOTE.md", "Private Note", "employer", .private, 300);

    // pub_a references pub_b via TWO aliases (basename stem + full rel_path stem), plus private node, plus missing node
    const edges_a = [_]types.EdgeRecord{
        .{ .source_node_id = "pub_a", .target_node_id = "SPEC_BETA_FILE", .relation_type = .references, .is_resolved = false },
        .{ .source_node_id = "pub_a", .target_node_id = "01_Projects/lati_core/SPEC_BETA_FILE", .relation_type = .references, .is_resolved = false },
        .{ .source_node_id = "pub_a", .target_node_id = "priv_secret", .relation_type = .depends_on, .is_resolved = false },
        .{ .source_node_id = "pub_a", .target_node_id = "nonexistent_target", .relation_type = .references, .is_resolved = false },
    };
    const edges_priv = [_]types.EdgeRecord{
        .{ .source_node_id = "priv_secret", .target_node_id = "pub_a", .relation_type = .references, .is_resolved = false },
    };

    const trace_pub: types.DecisionTraceDraft = .{
        .trace_id = "trace_pub",
        .input_snapshot = "in_pub",
        .agent_proposal = "prop_pub",
        .verdict = .approved,
        .rationale = "public rationale",
        .status = .active,
    };
    const trace_priv: types.DecisionTraceDraft = .{
        .trace_id = "trace_priv",
        .input_snapshot = "in_priv",
        .agent_proposal = "prop_priv",
        .verdict = .rejected,
        .rationale = "private employer rationale",
        .status = .superseded,
        .superseded_by = "trace_pub",
    };

    const a_ids = try upsertNodeBundle(&database, allocator, n_pub_a, &.{}, &edges_a, trace_pub);
    defer allocator.free(a_ids);
    const b_ids = try upsertNodeBundle(&database, allocator, n_pub_b, &.{}, &.{}, null);
    defer allocator.free(b_ids);
    const p_ids = try upsertNodeBundle(&database, allocator, n_priv, &.{}, &edges_priv, trace_priv);
    defer allocator.free(p_ids);

    try resolveAllEdges(&database);

    // Duplicate alias edges to pub_b collapsed into one canonical resolved edge (pub_a -> pub_b).
    const counts = try getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 4), counts.edges_total); // pub_a->pub_b, pub_a->priv_secret, pub_a->nonexistent, priv_secret->pub_a
    try std.testing.expectEqual(@as(u32, 1), counts.edges_unresolved); // only nonexistent_target

    // Full-visibility getNeighborsAlloc on pub_a sees all 4 touching edges
    const all_neighbors = try getNeighborsAlloc(&database, allocator, "pub_a", null, false);
    defer freeNeighborRecords(allocator, all_neighbors);
    try std.testing.expectEqual(@as(usize, 4), all_neighbors.len);

    // Double-gated public getNeighborsAlloc on pub_a sees ONLY pub_a -> pub_b (omits priv_secret & unresolved!)
    const pub_neighbors = try getNeighborsAlloc(&database, allocator, "pub_a", null, true);
    defer freeNeighborRecords(allocator, pub_neighbors);
    try std.testing.expectEqual(@as(usize, 1), pub_neighbors.len);
    try std.testing.expectEqualStrings("pub_a", pub_neighbors[0].source_node_id);
    try std.testing.expectEqualStrings("pub_b", pub_neighbors[0].target_node_id);
    try std.testing.expectEqual(types.RelationType.references, pub_neighbors[0].relation_type);
    try std.testing.expect(pub_neighbors[0].is_resolved);
    try std.testing.expectEqual(types.NeighborDirection.outgoing, pub_neighbors[0].direction);

    // Relation filter works
    const dep_neighbors = try getNeighborsAlloc(&database, allocator, "pub_a", .depends_on, false);
    defer freeNeighborRecords(allocator, dep_neighbors);
    try std.testing.expectEqual(@as(usize, 1), dep_neighbors.len);
    try std.testing.expectEqualStrings("priv_secret", dep_neighbors[0].target_node_id);

    // Private node lookup blocked under only_public = true, allowed under false
    try std.testing.expectEqual(@as(?types.NodeRecord, null), try getNodeByIdAlloc(&database, allocator, "priv_secret", true));
    const priv_loaded = (try getNodeByIdAlloc(&database, allocator, "priv_secret", false)).?;
    defer freeNodeRecord(allocator, priv_loaded);
    try std.testing.expectEqual(types.Visibility.private, priv_loaded.visibility);
    try std.testing.expectEqualStrings("Private Note", priv_loaded.title);

    // Decision traces: all vs only_public vs status filter
    const all_traces = try getDecisionTracesAlloc(&database, allocator, null, null, false);
    defer freeDecisionTraceRecords(allocator, all_traces);
    try std.testing.expectEqual(@as(usize, 2), all_traces.len);
    // Ordered by created_at DESC -> trace_priv (300) before trace_pub (100)
    try std.testing.expectEqualStrings("trace_priv", all_traces[0].trace_id);
    try std.testing.expectEqualStrings("trace_pub", all_traces[1].trace_id);

    const pub_traces = try getDecisionTracesAlloc(&database, allocator, null, null, true);
    defer freeDecisionTraceRecords(allocator, pub_traces);
    try std.testing.expectEqual(@as(usize, 1), pub_traces.len);
    try std.testing.expectEqualStrings("trace_pub", pub_traces[0].trace_id);
    try std.testing.expectEqual(types.Visibility.public, pub_traces[0].visibility);

    // Delete pub_b and re-run resolveAllEdges -> pub_a->pub_b flips back to is_resolved = 0
    try deleteNodeById(&database, "pub_b");
    try resolveAllEdges(&database);
    const counts_after = try getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 2), counts_after.edges_unresolved);
}
