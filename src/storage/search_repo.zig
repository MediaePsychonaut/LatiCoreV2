// =============================================================================
// [MODULE_NAME]: search_repo.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Hybrid Search & Vector Store Repository
// [INTENT]: FTS5 query sanitization, vec0 512-d embedding persistence, FTS5 integrity tools, and Hybrid RRF (k=60) search engine.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");
const common = @import("common");
const c = @import("c_bindings");
const db = @import("db.zig");
const graph_repo = @import("graph_repo.zig");
const types = common.types;

const MAX_FTS_TOKENS: usize = 64;

const SQL_LEXICAL_ONLY: []const u8 =
    \\WITH fts_raw AS MATERIALIZED (
    \\    SELECT
    \\        c.rowid AS chunk_rowid,
    \\        bm25(chunks_fts, 5.0, 3.0, 4.0, 1.0) AS bm25_score
    \\    FROM chunks_fts
    \\    JOIN lattice_chunks c ON c.rowid = chunks_fts.rowid
    \\    JOIN lattice_nodes n  ON n.node_id = c.node_id
    \\    WHERE chunks_fts MATCH ?1
    \\      AND (?2 = 0 OR (c.visibility = 'public' AND n.visibility = 'public'))
    \\      AND (?3 IS NULL OR n.project_id = ?3)
    \\      AND (?7 = 1 OR n.para_bucket != 'archive')
    \\    ORDER BY bm25_score ASC, c.rowid ASC
    \\    LIMIT 50
    \\),
    \\fts_candidates AS (
    \\    SELECT
    \\        chunk_rowid,
    \\        ROW_NUMBER() OVER (ORDER BY bm25_score ASC, chunk_rowid ASC) AS fts_rank
    \\    FROM fts_raw
    \\),
    \\union_ids AS (
    \\    SELECT chunk_rowid FROM fts_candidates
    \\    UNION
    \\    SELECT c3.rowid AS chunk_rowid
    \\    FROM lattice_chunks c3
    \\    JOIN lattice_nodes n3 ON n3.node_id = c3.node_id
    \\    WHERE ?4 != ''
    \\      AND LOWER(c3.node_id) = LOWER(?4)
    \\      AND (?2 = 0 OR (c3.visibility = 'public' AND n3.visibility = 'public'))
    \\      AND (?3 IS NULL OR n3.project_id = ?3)
    \\      AND (?7 = 1 OR n3.para_bucket != 'archive')
    \\)
    \\SELECT
    \\    c.rowid,
    \\    c.chunk_id,
    \\    c.node_id,
    \\    n.rel_path,
    \\    c.title,
    \\    c.heading_path,
    \\    c.breadcrumb,
    \\    c.content,
    \\    c.visibility,
    \\    (
    \\        COALESCE(?5 / (60.0 + CAST(f.fts_rank AS REAL)), 0.0) +
    \\        CASE WHEN ?4 != '' AND LOWER(c.node_id) = LOWER(?4) THEN 0.5 ELSE 0.0 END
    \\    ) AS rrf_score,
    \\    f.fts_rank,
    \\    NULL AS vec_rank
    \\FROM union_ids u
    \\JOIN lattice_chunks c ON c.rowid = u.chunk_rowid
    \\JOIN lattice_nodes n  ON n.node_id = c.node_id
    \\LEFT JOIN fts_candidates f ON f.chunk_rowid = u.chunk_rowid
    \\WHERE (?2 = 0 OR (c.visibility = 'public' AND n.visibility = 'public'))
    \\  AND (?7 = 1 OR n.para_bucket != 'archive')
    \\ORDER BY rrf_score DESC, c.rowid ASC
    \\LIMIT ?6;
;

const SQL_HYBRID_RRF: []const u8 =
    \\WITH fts_raw AS MATERIALIZED (
    \\    SELECT
    \\        c.rowid AS chunk_rowid,
    \\        bm25(chunks_fts, 5.0, 3.0, 4.0, 1.0) AS bm25_score
    \\    FROM chunks_fts
    \\    JOIN lattice_chunks c ON c.rowid = chunks_fts.rowid
    \\    JOIN lattice_nodes n  ON n.node_id = c.node_id
    \\    WHERE chunks_fts MATCH ?1
    \\      AND (?2 = 0 OR (c.visibility = 'public' AND n.visibility = 'public'))
    \\      AND (?3 IS NULL OR n.project_id = ?3)
    \\      AND (?9 = 1 OR n.para_bucket != 'archive')
    \\    ORDER BY bm25_score ASC, c.rowid ASC
    \\    LIMIT 50
    \\),
    \\fts_candidates AS (
    \\    SELECT
    \\        chunk_rowid,
    \\        ROW_NUMBER() OVER (ORDER BY bm25_score ASC, chunk_rowid ASC) AS fts_rank
    \\    FROM fts_raw
    \\),
    \\vec_raw AS MATERIALIZED (
    \\    SELECT
    \\        v.chunk_rowid AS chunk_rowid,
    \\        v.distance AS vec_distance
    \\    FROM chunks_vec v
    \\    WHERE v.embedding MATCH ?4
    \\      AND v.k = 50
    \\      AND v.chunk_rowid IN (
    \\          SELECT c2.rowid
    \\          FROM lattice_chunks c2
    \\          JOIN lattice_nodes n2 ON n2.node_id = c2.node_id
    \\          WHERE (?2 = 0 OR (c2.visibility = 'public' AND n2.visibility = 'public'))
    \\            AND (?3 IS NULL OR n2.project_id = ?3)
    \\            AND (?9 = 1 OR n2.para_bucket != 'archive')
    \\      )
    \\),
    \\vec_candidates AS (
    \\    SELECT
    \\        chunk_rowid,
    \\        ROW_NUMBER() OVER (ORDER BY vec_distance ASC, chunk_rowid ASC) AS vec_rank
    \\    FROM vec_raw
    \\),
    \\union_ids AS (
    \\    SELECT chunk_rowid FROM fts_candidates
    \\    UNION
    \\    SELECT chunk_rowid FROM vec_candidates
    \\    UNION
    \\    SELECT c3.rowid AS chunk_rowid
    \\    FROM lattice_chunks c3
    \\    JOIN lattice_nodes n3 ON n3.node_id = c3.node_id
    \\    WHERE ?5 != ''
    \\      AND LOWER(c3.node_id) = LOWER(?5)
    \\      AND (?2 = 0 OR (c3.visibility = 'public' AND n3.visibility = 'public'))
    \\      AND (?3 IS NULL OR n3.project_id = ?3)
    \\      AND (?9 = 1 OR n3.para_bucket != 'archive')
    \\)
    \\SELECT
    \\    c.rowid,
    \\    c.chunk_id,
    \\    c.node_id,
    \\    n.rel_path,
    \\    c.title,
    \\    c.heading_path,
    \\    c.breadcrumb,
    \\    c.content,
    \\    c.visibility,
    \\    (
    \\        COALESCE(?6 / (60.0 + CAST(f.fts_rank AS REAL)), 0.0) +
    \\        COALESCE(?7 / (60.0 + CAST(vc.vec_rank AS REAL)), 0.0) +
    \\        CASE WHEN ?5 != '' AND LOWER(c.node_id) = LOWER(?5) THEN 0.5 ELSE 0.0 END
    \\    ) AS rrf_score,
    \\    f.fts_rank,
    \\    vc.vec_rank
    \\FROM union_ids u
    \\JOIN lattice_chunks c ON c.rowid = u.chunk_rowid
    \\JOIN lattice_nodes n  ON n.node_id = c.node_id
    \\LEFT JOIN fts_candidates f  ON f.chunk_rowid = u.chunk_rowid
    \\LEFT JOIN vec_candidates vc ON vc.chunk_rowid = u.chunk_rowid
    \\WHERE (?2 = 0 OR (c.visibility = 'public' AND n.visibility = 'public'))
    \\  AND (?9 = 1 OR n.para_bucket != 'archive')
    \\ORDER BY rrf_score DESC, c.rowid ASC
    \\LIMIT ?8;
;

const SQL_VECTOR_ONLY: []const u8 =
    \\WITH vec_raw AS MATERIALIZED (
    \\    SELECT
    \\        v.chunk_rowid AS chunk_rowid,
    \\        v.distance AS vec_distance
    \\    FROM chunks_vec v
    \\    WHERE v.embedding MATCH ?3
    \\      AND v.k = 50
    \\      AND v.chunk_rowid IN (
    \\          SELECT c2.rowid
    \\          FROM lattice_chunks c2
    \\          JOIN lattice_nodes n2 ON n2.node_id = c2.node_id
    \\          WHERE (?1 = 0 OR (c2.visibility = 'public' AND n2.visibility = 'public'))
    \\            AND (?2 IS NULL OR n2.project_id = ?2)
    \\            AND (?6 = 1 OR n2.para_bucket != 'archive')
    \\      )
    \\),
    \\vec_candidates AS (
    \\    SELECT
    \\        chunk_rowid,
    \\        ROW_NUMBER() OVER (ORDER BY vec_distance ASC, chunk_rowid ASC) AS vec_rank
    \\    FROM vec_raw
    \\)
    \\SELECT
    \\    c.rowid,
    \\    c.chunk_id,
    \\    c.node_id,
    \\    n.rel_path,
    \\    c.title,
    \\    c.heading_path,
    \\    c.breadcrumb,
    \\    c.content,
    \\    c.visibility,
    \\    COALESCE(?4 / (60.0 + CAST(vc.vec_rank AS REAL)), 0.0) AS rrf_score,
    \\    NULL AS fts_rank,
    \\    vc.vec_rank
    \\FROM vec_candidates vc
    \\JOIN lattice_chunks c ON c.rowid = vc.chunk_rowid
    \\JOIN lattice_nodes n  ON n.node_id = c.node_id
    \\WHERE (?1 = 0 OR (c.visibility = 'public' AND n.visibility = 'public'))
    \\  AND (?6 = 1 OR n.para_bucket != 'archive')
    \\ORDER BY rrf_score DESC, c.rowid ASC
    \\LIMIT ?5;
;

/// [INTENT]: Transforms an arbitrary user or agent query string into a syntax-safe FTS5 `MATCH` expression.
/// [ASSUMES]: `raw_query` is any UTF-8 byte slice (may contain hyphens, backslashes, unbalanced quotes, or FTS5 operators).
/// [ASSERTS]: Extracts alphanumeric/underscore/UTF-8 tokens, quotes every token with `"..."*` prefix matching so `AND`/`OR`/`NOT`/`NEAR`/`-`/`"` can never cause an FTS5 syntax error, and returns `""` when zero searchable tokens exist.
/// [RETURNS]: Caller-owned `[]u8` allocated with `allocator` (`defer allocator.free(...)`).
pub fn sanitizeFts5QueryAlloc(allocator: std.mem.Allocator, raw_query: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var token_count: usize = 0;
    var i: usize = 0;
    while (i < raw_query.len and token_count < MAX_FTS_TOKENS) {
        while (i < raw_query.len and !isFtsTokenByte(raw_query[i])) : (i += 1) {}
        if (i >= raw_query.len) break;

        const start = i;
        while (i < raw_query.len and isFtsTokenByte(raw_query[i])) : (i += 1) {}
        const token = raw_query[start..i];
        if (token.len == 0) continue;

        if (token_count > 0) {
            try out.append(allocator, ' ');
        }
        try out.append(allocator, '"');
        for (token) |b| {
            if (b == '"') {
                try out.appendSlice(allocator, "\"\"");
            } else {
                try out.append(allocator, b);
            }
        }
        try out.appendSlice(allocator, "\"*");
        token_count += 1;
    }

    return try out.toOwnedSlice(allocator);
}

/// [INTENT]: Inserts or replaces a 512-dimensional little-endian `f32` embedding in `chunks_vec` for `chunk_rowid`.
/// [ASSUMES]: `database` is writable with `chunks_vec` initialized and `embedding` holds `EMBEDDING_DIM` (`512`) `f32` lanes.
/// [ASSERTS]: Executes atomic `DELETE` + `INSERT` inside a SQLite `SAVEPOINT` (safe for `vec0` virtual tables) using `SQLITE_TRANSIENT` blob binding.
/// [RETURNS]: `void` on success, or `LaticoreError`.
pub fn upsertChunkEmbedding(
    database: *db.Database,
    chunk_rowid: i64,
    embedding: *const [types.EMBEDDING_DIM]f32,
) !void {
    try database.execSql("SAVEPOINT laticore_upsert_vec;");
    errdefer {
        database.execSql("ROLLBACK TO SAVEPOINT laticore_upsert_vec;") catch {};
        database.execSql("RELEASE SAVEPOINT laticore_upsert_vec;") catch {};
    }

    {
        const del_sql = "DELETE FROM chunks_vec WHERE chunk_rowid = ?1;";
        const stmt = try prepareStmt(database, del_sql);
        defer _ = c.sqlite3_finalize(stmt);
        try bindInt64(stmt, 1, chunk_rowid);
        try stepDone(stmt);
    }

    {
        const ins_sql = "INSERT INTO chunks_vec (chunk_rowid, embedding) VALUES (?1, ?2);";
        const stmt = try prepareStmt(database, ins_sql);
        defer _ = c.sqlite3_finalize(stmt);
        try bindInt64(stmt, 1, chunk_rowid);

        const bytes = std.mem.sliceAsBytes(embedding[0..]);
        if (c.sqlite3_bind_blob(stmt, 2, bytes.ptr, @intCast(bytes.len), c.SQLITE_TRANSIENT) != c.SQLITE_OK) {
            return types.LaticoreError.SqliteBindFailed;
        }
        try stepDone(stmt);
    }

    try database.execSql("RELEASE SAVEPOINT laticore_upsert_vec;");
}

/// [INTENT]: Deletes all `chunks_vec` embeddings whose `chunk_rowid` belongs to `node_id` in `lattice_chunks`.
/// [ASSUMES]: `database` is writable with `lattice_chunks` and `chunks_vec` initialized.
/// [ASSERTS]: Parameterized `?1` binding with zero SQL string interpolation.
/// [RETURNS]: `void` on success, or `LaticoreError`.
pub fn deleteChunkEmbeddingsForNode(database: *db.Database, node_id: []const u8) !void {
    const sql = "DELETE FROM chunks_vec WHERE chunk_rowid IN (SELECT rowid FROM lattice_chunks WHERE node_id = ?1);";
    const stmt = try prepareStmt(database, sql);
    defer _ = c.sqlite3_finalize(stmt);
    try c.bindText(stmt, 1, node_id);
    try stepDone(stmt);
}

/// [INTENT]: Executes SQLite FTS5 `integrity-check` against `chunks_fts` to detect external-content drift.
/// [ASSUMES]: `database` is initialized with `chunks_fts`.
/// [ASSERTS]: Fails with `LaticoreError.SqliteExecFailed` if `chunks_fts` is out of sync with `lattice_chunks`.
/// [RETURNS]: `void` on clean verification.
pub fn integrityCheckFts(database: *db.Database) !void {
    try database.execSql("INSERT INTO chunks_fts(chunks_fts) VALUES('integrity-check');");
}

/// [INTENT]: Rebuilds the external-content `chunks_fts` inverted index from `lattice_chunks`.
/// [ASSUMES]: `database` is writable and initialized with `chunks_fts` and `lattice_chunks`.
/// [ASSERTS]: Restores full FTS5 index parity with `lattice_chunks`.
/// [RETURNS]: `void` on success, or `LaticoreError.SqliteExecFailed`.
pub fn rebuildFts(database: *db.Database) !void {
    try database.execSql("INSERT INTO chunks_fts(chunks_fts) VALUES('rebuild');");
}

/// [INTENT]: Executes parameterized Hybrid RRF (`k = 60.0`) or Lexical-Only search over `chunks_fts` and `chunks_vec`.
/// [ASSUMES]: `database` is open with `lattice_nodes`, `lattice_chunks`, `chunks_fts`, and `chunks_vec` initialized.
/// [ASSERTS]: Enforces weighted BM25 `(5.0, 3.0, 4.0, 1.0)`, `v.chunk_rowid IN (...)` pre-filtering for `only_public`/`project_id`/`include_archived`, default exclusion of `para_bucket = 'archive'` unless `include_archived == true`, graceful FTS5-only degradation when `query_embedding == null` or `mode == .lexical`, exact `node_id` `+0.5` boost, and zero private rows when `only_public == true`.
/// [RETURNS]: Caller-owned slice of `types.SearchHit` ordered by `rrf_score DESC, chunk_rowid ASC` (release with `freeSearchHits`).
pub fn searchHybridAlloc(
    database: *db.Database,
    allocator: std.mem.Allocator,
    query: types.SearchQuery,
) ![]types.SearchHit {
    if (query.limit == 0) return &.{};

    const fts_query = try sanitizeFts5QueryAlloc(allocator, query.query_text);
    defer allocator.free(fts_query);

    const use_vec = (query.mode == .hybrid) and (query.query_embedding != null);
    if (fts_query.len == 0 and !use_vec) {
        return &.{};
    }

    const exact_node_id = std.mem.trim(u8, query.query_text, " \t\r\n");
    const only_public_int: c_int = if (query.only_public) 1 else 0;
    const include_archived_int: c_int = if (query.include_archived) 1 else 0;
    const limit_i64: i64 = @intCast(query.limit);

    const stmt: *c.sqlite3_stmt = if (use_vec and fts_query.len > 0) blk: {
        const s = try prepareStmt(database, SQL_HYBRID_RRF);
        errdefer _ = c.sqlite3_finalize(s);
        const emb = query.query_embedding.?;
        const emb_bytes = std.mem.sliceAsBytes(emb[0..]);

        try c.bindText(s, 1, fts_query);
        try bindInt(s, 2, only_public_int);
        try c.bindOptionalText(s, 3, query.project_id);
        if (c.sqlite3_bind_blob(s, 4, emb_bytes.ptr, @intCast(emb_bytes.len), c.SQLITE_TRANSIENT) != c.SQLITE_OK) {
            return types.LaticoreError.SqliteBindFailed;
        }
        try c.bindText(s, 5, exact_node_id);
        try bindDouble(s, 6, query.w_fts);
        try bindDouble(s, 7, query.w_vec);
        try bindInt64(s, 8, limit_i64);
        try bindInt(s, 9, include_archived_int);
        break :blk s;
    } else if (use_vec) blk: {
        const s = try prepareStmt(database, SQL_VECTOR_ONLY);
        errdefer _ = c.sqlite3_finalize(s);
        const emb = query.query_embedding.?;
        const emb_bytes = std.mem.sliceAsBytes(emb[0..]);

        try bindInt(s, 1, only_public_int);
        try c.bindOptionalText(s, 2, query.project_id);
        if (c.sqlite3_bind_blob(s, 3, emb_bytes.ptr, @intCast(emb_bytes.len), c.SQLITE_TRANSIENT) != c.SQLITE_OK) {
            return types.LaticoreError.SqliteBindFailed;
        }
        try bindDouble(s, 4, query.w_vec);
        try bindInt64(s, 5, limit_i64);
        try bindInt(s, 6, include_archived_int);
        break :blk s;
    } else blk: {
        const s = try prepareStmt(database, SQL_LEXICAL_ONLY);
        errdefer _ = c.sqlite3_finalize(s);

        try c.bindText(s, 1, fts_query);
        try bindInt(s, 2, only_public_int);
        try c.bindOptionalText(s, 3, query.project_id);
        try c.bindText(s, 4, exact_node_id);
        try bindDouble(s, 5, query.w_fts);
        try bindInt64(s, 6, limit_i64);
        try bindInt(s, 7, include_archived_int);
        break :blk s;
    };
    defer _ = c.sqlite3_finalize(stmt);

    var hits: std.ArrayList(types.SearchHit) = .empty;
    errdefer {
        for (hits.items) |h| freeSearchHitFields(allocator, h);
        hits.deinit(allocator);
    }

    while (true) {
        const rc = c.sqlite3_step(stmt);
        if (rc == c.SQLITE_DONE) break;
        if (rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

        const vis = types.Visibility.parseFailClosed(c.columnTextSlice(stmt, 8));
        if (query.only_public and vis != .public) {
            return types.LaticoreError.PrivacyGateViolation;
        }

        const chunk_rowid = c.sqlite3_column_int64(stmt, 0);
        const chunk_id = try dupeRequiredColumn(allocator, stmt, 1);
        errdefer allocator.free(chunk_id);
        const node_id = try dupeRequiredColumn(allocator, stmt, 2);
        errdefer allocator.free(node_id);
        const rel_path = try dupeRequiredColumn(allocator, stmt, 3);
        errdefer allocator.free(rel_path);
        const title = try dupeRequiredColumn(allocator, stmt, 4);
        errdefer allocator.free(title);
        const heading_path = try dupeRequiredColumn(allocator, stmt, 5);
        errdefer allocator.free(heading_path);
        const breadcrumb = try dupeRequiredColumn(allocator, stmt, 6);
        errdefer allocator.free(breadcrumb);
        const content = try dupeRequiredColumn(allocator, stmt, 7);
        errdefer allocator.free(content);
        const rrf_score = c.sqlite3_column_double(stmt, 9);

        const fts_rank: ?u32 = if (c.sqlite3_column_type(stmt, 10) == c.SQLITE_NULL)
            null
        else
            @intCast(c.sqlite3_column_int64(stmt, 10));

        const vec_rank: ?u32 = if (c.sqlite3_column_type(stmt, 11) == c.SQLITE_NULL)
            null
        else
            @intCast(c.sqlite3_column_int64(stmt, 11));

        try hits.append(allocator, .{
            .chunk_rowid = chunk_rowid,
            .chunk_id = chunk_id,
            .node_id = node_id,
            .rel_path = rel_path,
            .title = title,
            .heading_path = heading_path,
            .breadcrumb = breadcrumb,
            .content = content,
            .visibility = vis,
            .rrf_score = rrf_score,
            .fts_rank = fts_rank,
            .vec_rank = vec_rank,
        });
    }

    if (hits.items.len == 0) {
        hits.deinit(allocator);
        hits = .empty;
        return &.{};
    }
    return try hits.toOwnedSlice(allocator);
}

/// [INTENT]: Releases a slice of `types.SearchHit` and every owned string slice allocated by `searchHybridAlloc`.
/// [ASSUMES]: `hits` was returned by `searchHybridAlloc` with `allocator`.
/// [ASSERTS]: Handles empty `&.{}` slices cleanly with zero leaked bytes.
/// [RETURNS]: `void`.
pub fn freeSearchHits(allocator: std.mem.Allocator, hits: []types.SearchHit) void {
    for (hits) |h| freeSearchHitFields(allocator, h);
    if (hits.len > 0) allocator.free(hits);
}

fn freeSearchHitFields(allocator: std.mem.Allocator, h: types.SearchHit) void {
    allocator.free(h.chunk_id);
    allocator.free(h.node_id);
    allocator.free(h.rel_path);
    allocator.free(h.title);
    allocator.free(h.heading_path);
    allocator.free(h.breadcrumb);
    allocator.free(h.content);
}

fn isFtsTokenByte(b: u8) bool {
    return std.ascii.isAlphanumeric(b) or b == '_' or b >= 0x80;
}

fn prepareStmt(database: *db.Database, sql: []const u8) types.LaticoreError!*c.sqlite3_stmt {
    var raw_stmt: ?*c.sqlite3_stmt = null;
    const rc = c.sqlite3_prepare_v2(database.handle, sql.ptr, @intCast(sql.len), &raw_stmt, null);
    if (rc != c.SQLITE_OK or raw_stmt == null) {
        return types.LaticoreError.SqlitePrepareFailed;
    }
    return raw_stmt.?;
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

fn makeUnitNode(
    node_id: []const u8,
    rel_path: []const u8,
    title: []const u8,
    project_id: ?[]const u8,
    visibility: types.Visibility,
    ts: i64,
) types.NodeRecord {
    return .{
        .node_id = node_id,
        .rel_path = rel_path,
        .title = title,
        .doc_type = "note",
        .project_id = project_id,
        .para_bucket = types.ParaBucket.fromRelPath(rel_path).asText(),
        .visibility = visibility,
        .tags_json = "[]",
        .sha256_hash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        .file_size = 100,
        .mtime_epoch = ts,
        .raw_content = "raw",
        .indexed_at = ts,
    };
}

test "sanitizeFts5QueryAlloc prevents FTS5 syntax errors on paths, hyphens, operators, and unmatched quotes" {
    const allocator = std.testing.allocator;
    var database = try db.Database.openInMemoryInitialized();
    defer database.close();

    try database.execSql(
        \\INSERT INTO lattice_nodes (node_id, rel_path, title, para_bucket, visibility, sha256_hash, file_size, mtime_epoch, raw_content, indexed_at)
        \\VALUES ('n1', '01_Projects/lati_core/doc.md', 'zig-017-systems sqlite-vec v0.1.9', 'projects', 'public', '0000', 10, 1, 'body', 1);
        \\INSERT INTO lattice_chunks (chunk_id, node_id, chunk_index, title, heading_path, tags_text, breadcrumb, content, visibility)
        \\VALUES ('n1#0', 'n1', 0, 'zig-017-systems sqlite-vec v0.1.9', 'C:\LatiCore', 'zig_017', '[doc: n1]', 'unmatched quote AND OR NOT NEAR', 'public');
    );

    const cases = [_]struct { raw: []const u8, expected: []const u8, expect_match: bool }{
        .{ .raw = "zig-017-systems", .expected = "\"zig\"* \"017\"* \"systems\"*", .expect_match = true },
        .{ .raw = "C:\\LatiCore", .expected = "\"C\"* \"LatiCore\"*", .expect_match = true },
        .{ .raw = "sqlite-vec v0.1.9", .expected = "\"sqlite\"* \"vec\"* \"v0\"* \"1\"* \"9\"*", .expect_match = true },
        .{ .raw = "unmatched \"quote", .expected = "\"unmatched\"* \"quote\"*", .expect_match = true },
        .{ .raw = "AND OR NOT NEAR", .expected = "\"AND\"* \"OR\"* \"NOT\"* \"NEAR\"*", .expect_match = true },
        .{ .raw = "   --- \"\"\" ::: () * ^ ", .expected = "", .expect_match = false },
    };

    const match_sql = "SELECT COUNT(*) FROM chunks_fts WHERE chunks_fts MATCH ?1;";
    const stmt = try prepareStmt(&database, match_sql);
    defer _ = c.sqlite3_finalize(stmt);

    for (cases) |tc| {
        const sanitized = try sanitizeFts5QueryAlloc(allocator, tc.raw);
        defer allocator.free(sanitized);
        try std.testing.expectEqualStrings(tc.expected, sanitized);

        if (sanitized.len > 0) {
            _ = c.sqlite3_reset(stmt);
            _ = c.sqlite3_clear_bindings(stmt);
            try c.bindText(stmt, 1, sanitized);
            try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(stmt));
            const count = c.sqlite3_column_int(stmt, 0);
            if (tc.expect_match) {
                try std.testing.expectEqual(@as(c_int, 1), count);
            }
        }
    }

    try integrityCheckFts(&database);
    try rebuildFts(&database);
    try integrityCheckFts(&database);
}

test "upsertChunkEmbedding idempotent replacement and deleteChunkEmbeddingsForNode" {
    var database = try db.Database.openInMemoryInitialized();
    defer database.close();

    try database.execSql(
        \\INSERT INTO lattice_nodes (node_id, rel_path, title, para_bucket, visibility, sha256_hash, file_size, mtime_epoch, raw_content, indexed_at)
        \\VALUES ('vnode', '01_Projects/lati_core/v.md', 'Vec', 'projects', 'public', '0000', 10, 1, 'body', 1);
        \\INSERT INTO lattice_chunks (chunk_id, node_id, chunk_index, title, heading_path, tags_text, breadcrumb, content, visibility)
        \\VALUES ('vnode#0', 'vnode', 0, 'Vec', 'root', '', '[doc: vnode]', 'hello', 'public');
    );

    const rowid = c.sqlite3_last_insert_rowid(database.handle);

    var emb1: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    emb1[0] = 1.0;
    try upsertChunkEmbedding(&database, rowid, &emb1);

    var emb2: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    emb2[1] = 1.0;
    try upsertChunkEmbedding(&database, rowid, &emb2);

    const counts1 = try graph_repo.getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 1), counts1.chunks_vec_total);

    try deleteChunkEmbeddingsForNode(&database, "vnode");
    const counts2 = try graph_repo.getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 0), counts2.chunks_vec_total);
}

test "BM25 column weight ordering (title > tags > heading_path > content)" {
    const allocator = std.testing.allocator;
    var database = try db.Database.openInMemoryInitialized();
    defer database.close();

    // Insert in reverse order (D, C, B, A) so rowid ordering cannot accidentally mask BM25 rank!
    const docs = [_]struct {
        id: []const u8,
        path: []const u8,
        title: []const u8,
        heading: []const u8,
        tags: []const u8,
        content: []const u8,
    }{
        .{
            .id = "doc_d_content",
            .path = "01_Projects/lati_core/d.md",
            .title = "filler_ta filler_tb",
            .heading = "filler_ha filler_hb",
            .tags = "filler_ga filler_gb",
            .content = "matryoshka filler_cb filler_cc",
        },
        .{
            .id = "doc_c_heading",
            .path = "01_Projects/lati_core/c.md",
            .title = "filler_ta filler_tb",
            .heading = "matryoshka filler_hb",
            .tags = "filler_ga filler_gb",
            .content = "filler_ca filler_cb filler_cc",
        },
        .{
            .id = "doc_b_tags",
            .path = "01_Projects/lati_core/b.md",
            .title = "filler_ta filler_tb",
            .heading = "filler_ha filler_hb",
            .tags = "matryoshka filler_gb",
            .content = "filler_ca filler_cb filler_cc",
        },
        .{
            .id = "doc_a_title",
            .path = "01_Projects/lati_core/a.md",
            .title = "matryoshka filler_tb",
            .heading = "filler_ha filler_hb",
            .tags = "filler_ga filler_gb",
            .content = "filler_ca filler_cb filler_cc",
        },
    };

    for (docs) |d| {
        const node = makeUnitNode(d.id, d.path, d.title, "lati_core", .public, 100);
        const chunk = [_]types.ChunkDraft{.{
            .chunk_index = 0,
            .title = d.title,
            .heading_path = d.heading,
            .tags_text = d.tags,
            .breadcrumb = "[doc]",
            .content = d.content,
        }};
        const ids = try graph_repo.upsertNodeBundle(&database, allocator, node, &chunk, &.{}, null);
        allocator.free(ids);
    }

    const hits = try searchHybridAlloc(&database, allocator, .{
        .query_text = "matryoshka",
        .mode = .lexical,
        .limit = 10,
    });
    defer freeSearchHits(allocator, hits);

    try std.testing.expectEqual(@as(usize, 4), hits.len);
    try std.testing.expectEqualStrings("doc_a_title", hits[0].node_id);
    try std.testing.expectEqualStrings("doc_b_tags", hits[1].node_id);
    try std.testing.expectEqualStrings("doc_c_heading", hits[2].node_id);
    try std.testing.expectEqualStrings("doc_d_content", hits[3].node_id);
    try std.testing.expectEqual(@as(?u32, 1), hits[0].fts_rank);
    try std.testing.expectEqual(@as(?u32, 2), hits[1].fts_rank);
    try std.testing.expectEqual(@as(?u32, 3), hits[2].fts_rank);
    try std.testing.expectEqual(@as(?u32, 4), hits[3].fts_rank);
    try std.testing.expectEqual(@as(?u32, null), hits[0].vec_rank);
}

test "exact RRF k=60 floating-point math, deterministic tie-breaking, semantic-only hit, and exact node_id boost" {
    const allocator = std.testing.allocator;
    var database = try db.Database.openInMemoryInitialized();
    defer database.close();

    // Chunk 1: fts_rank = 1 (title match), vec_rank = 2
    const n1 = makeUnitNode("rrf_node_1", "01_Projects/lati_core/n1.md", "quantum engine", "lati_core", .public, 100);
    const c1 = [_]types.ChunkDraft{.{
        .chunk_index = 0,
        .title = "quantum engine",
        .heading_path = "overview",
        .tags_text = "zig",
        .breadcrumb = "[doc: rrf_node_1]",
        .content = "alpha beta gamma",
    }};
    const ids1 = try graph_repo.upsertNodeBundle(&database, allocator, n1, &c1, &.{}, null);
    defer allocator.free(ids1);

    // Chunk 2: fts_rank = 2 (content match), vec_rank = 1
    const n2 = makeUnitNode("rrf_node_2", "01_Projects/lati_core/n2.md", "neutral heading", "lati_core", .public, 100);
    const c2 = [_]types.ChunkDraft{.{
        .chunk_index = 0,
        .title = "neutral heading",
        .heading_path = "overview",
        .tags_text = "zig",
        .breadcrumb = "[doc: rrf_node_2]",
        .content = "alpha quantum gamma",
    }};
    const ids2 = try graph_repo.upsertNodeBundle(&database, allocator, n2, &c2, &.{}, null);
    defer allocator.free(ids2);

    // Chunk 3: fts_rank = null (zero lexical overlap), vec_rank = 3
    const n3 = makeUnitNode("rrf_node_3", "01_Projects/lati_core/n3.md", "orthogonal topic", "lati_core", .public, 100);
    const c3 = [_]types.ChunkDraft{.{
        .chunk_index = 0,
        .title = "orthogonal topic",
        .heading_path = "semantic",
        .tags_text = "vector",
        .breadcrumb = "[doc: rrf_node_3]",
        .content = "completely disjoint vocabulary",
    }};
    const ids3 = try graph_repo.upsertNodeBundle(&database, allocator, n3, &c3, &.{}, null);
    defer allocator.free(ids3);

    var vec1: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    vec1[1] = 1.0; // cos sim with query = 0.55 -> vec_rank = 2
    var vec2: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    vec2[0] = 1.0; // cos sim with query = 0.80 -> vec_rank = 1
    var vec3: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    vec3[2] = 1.0; // cos sim with query = 0.24 -> vec_rank = 3

    try upsertChunkEmbedding(&database, ids1[0].rowid, &vec1);
    try upsertChunkEmbedding(&database, ids2[0].rowid, &vec2);
    try upsertChunkEmbedding(&database, ids3[0].rowid, &vec3);

    var qvec: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    qvec[0] = 0.80;
    qvec[1] = 0.55;
    qvec[2] = 0.24;

    const hits = try searchHybridAlloc(&database, allocator, .{
        .query_text = "quantum",
        .mode = .hybrid,
        .query_embedding = &qvec,
        .limit = 10,
    });
    defer freeSearchHits(allocator, hits);

    try std.testing.expectEqual(@as(usize, 3), hits.len);

    const expected_12: f64 = (1.0 / 61.0) + (1.0 / 62.0);
    const expected_3: f64 = 1.0 / 63.0;

    // Chunk 1 and Chunk 2 have identical RRF scores; deterministic tie-break by chunk_rowid ASC puts Chunk 1 first.
    try std.testing.expectEqualStrings("rrf_node_1", hits[0].node_id);
    try std.testing.expectEqual(@as(?u32, 1), hits[0].fts_rank);
    try std.testing.expectEqual(@as(?u32, 2), hits[0].vec_rank);
    try std.testing.expectApproxEqAbs(expected_12, hits[0].rrf_score, 1e-9);

    try std.testing.expectEqualStrings("rrf_node_2", hits[1].node_id);
    try std.testing.expectEqual(@as(?u32, 2), hits[1].fts_rank);
    try std.testing.expectEqual(@as(?u32, 1), hits[1].vec_rank);
    try std.testing.expectApproxEqAbs(expected_12, hits[1].rrf_score, 1e-9);

    try std.testing.expectEqualStrings("rrf_node_3", hits[2].node_id);
    try std.testing.expectEqual(@as(?u32, null), hits[2].fts_rank);
    try std.testing.expectEqual(@as(?u32, 3), hits[2].vec_rank);
    try std.testing.expectApproxEqAbs(expected_3, hits[2].rrf_score, 1e-9);

    // Exact node_id query boost (+0.5) promotes rrf_node_3 to #1 even in lexical mode (and hybrid mode)
    const exact_hits = try searchHybridAlloc(&database, allocator, .{
        .query_text = "RRF_NODE_3",
        .mode = .hybrid,
        .query_embedding = &qvec,
        .limit = 5,
    });
    defer freeSearchHits(allocator, exact_hits);
    try std.testing.expect(exact_hits.len >= 1);
    try std.testing.expectEqualStrings("rrf_node_3", exact_hits[0].node_id);
    try std.testing.expectApproxEqAbs(0.5 + expected_3, exact_hits[0].rrf_score, 1e-9);
}

test "FTS5-first graceful degradation when chunks_vec is empty and query_embedding is null" {
    const allocator = std.testing.allocator;
    var database = try db.Database.openInMemoryInitialized();
    defer database.close();

    const n = makeUnitNode("degrade_doc", "01_Projects/lati_core/degrade.md", "Graceful Degradation", "lati_core", .public, 100);
    const ch = [_]types.ChunkDraft{.{
        .chunk_index = 0,
        .title = "Graceful Degradation",
        .heading_path = "Fallback",
        .tags_text = "sqlite_wal",
        .breadcrumb = "[doc: degrade_doc]",
        .content = "Lexical FTS5 operates with zero embeddings.",
    }};
    const ids = try graph_repo.upsertNodeBundle(&database, allocator, n, &ch, &.{}, null);
    allocator.free(ids);

    const counts = try graph_repo.getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 0), counts.chunks_vec_total);

    const hits = try searchHybridAlloc(&database, allocator, .{
        .query_text = "Lexical embeddings",
        .mode = .hybrid,
        .query_embedding = null,
        .limit = 5,
    });
    defer freeSearchHits(allocator, hits);
    try std.testing.expectEqual(@as(usize, 1), hits.len);
    try std.testing.expectEqualStrings("degrade_doc", hits[0].node_id);
    try std.testing.expectEqual(@as(?u32, 1), hits[0].fts_rank);
    try std.testing.expectEqual(@as(?u32, null), hits[0].vec_rank);

    // Empty / whitespace query with null embedding returns empty slice immediately
    const empty_hits = try searchHybridAlloc(&database, allocator, .{
        .query_text = "   ---   ",
        .mode = .hybrid,
        .query_embedding = null,
        .limit = 5,
    });
    defer freeSearchHits(allocator, empty_hits);
    try std.testing.expectEqual(@as(usize, 0), empty_hits.len);

    // Hybrid mode with non-null query_embedding on empty chunks_vec still returns FTS5 hits cleanly
    var dummy_vec: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    dummy_vec[0] = 1.0;
    const hybrid_empty_vec = try searchHybridAlloc(&database, allocator, .{
        .query_text = "Lexical embeddings",
        .project_id = "lati_core",
        .mode = .hybrid,
        .query_embedding = &dummy_vec,
        .limit = 5,
    });
    defer freeSearchHits(allocator, hybrid_empty_vec);
    try std.testing.expectEqual(@as(usize, 1), hybrid_empty_vec.len);
    try std.testing.expectEqual(@as(?u32, 1), hybrid_empty_vec[0].fts_rank);
    try std.testing.expectEqual(@as(?u32, null), hybrid_empty_vec[0].vec_rank);

    // Non-matching project_id filter returns 0 hits
    const wrong_proj = try searchHybridAlloc(&database, allocator, .{
        .query_text = "Lexical embeddings",
        .project_id = "other_project",
        .mode = .hybrid,
        .query_embedding = &dummy_vec,
        .limit = 5,
    });
    defer freeSearchHits(allocator, wrong_proj);
    try std.testing.expectEqual(@as(usize, 0), wrong_proj.len);
}

test "re-upsert and delete drift-free integrity across chunks, FTS5, and chunks_vec" {
    const allocator = std.testing.allocator;
    var database = try db.Database.openInMemoryInitialized();
    defer database.close();

    const n = makeUnitNode("drift_doc", "01_Projects/lati_core/drift.md", "Drift Test", "lati_core", .public, 100);
    const three_chunks = [_]types.ChunkDraft{
        .{ .chunk_index = 0, .title = "Drift Test", .heading_path = "H1", .tags_text = "v1", .breadcrumb = "[0]", .content = "legacy_token_one" },
        .{ .chunk_index = 1, .title = "Drift Test", .heading_path = "H2", .tags_text = "v1", .breadcrumb = "[1]", .content = "legacy_token_two" },
        .{ .chunk_index = 2, .title = "Drift Test", .heading_path = "H3", .tags_text = "v1", .breadcrumb = "[2]", .content = "legacy_token_three" },
    };
    const edge = [_]types.EdgeRecord{
        .{ .source_node_id = "drift_doc", .target_node_id = "lati_core", .relation_type = .belongs_to, .is_resolved = false },
    };
    const trace: types.DecisionTraceDraft = .{
        .trace_id = "dt_drift",
        .input_snapshot = "in",
        .agent_proposal = "prop",
        .verdict = .modified,
        .rationale = "rationale",
    };

    const ids3 = try graph_repo.upsertNodeBundle(&database, allocator, n, &three_chunks, &edge, trace);
    defer allocator.free(ids3);
    try std.testing.expectEqual(@as(usize, 3), ids3.len);

    var emb: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    emb[0] = 1.0;
    for (ids3) |item| {
        try upsertChunkEmbedding(&database, item.rowid, &emb);
    }

    const before = try graph_repo.getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 3), before.chunks_total);
    try std.testing.expectEqual(@as(u32, 3), before.chunks_vec_total);

    // Re-upsert with 1 modified chunk -> old 3 chunks and 3 vectors MUST be purged cleanly
    const one_chunk = [_]types.ChunkDraft{
        .{ .chunk_index = 0, .title = "Drift Test", .heading_path = "H1", .tags_text = "v2", .breadcrumb = "[0]", .content = "fresh_token_alpha" },
    };
    const ids1 = try graph_repo.upsertNodeBundle(&database, allocator, n, &one_chunk, &edge, trace);
    defer allocator.free(ids1);

    const mid = try graph_repo.getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 1), mid.chunks_total);
    try std.testing.expectEqual(@as(u32, 0), mid.chunks_vec_total);
    try integrityCheckFts(&database);

    const stale_hits = try searchHybridAlloc(&database, allocator, .{ .query_text = "legacy_token_one", .mode = .lexical });
    defer freeSearchHits(allocator, stale_hits);
    try std.testing.expectEqual(@as(usize, 0), stale_hits.len);

    const fresh_hits = try searchHybridAlloc(&database, allocator, .{ .query_text = "fresh_token_alpha", .mode = .lexical });
    defer freeSearchHits(allocator, fresh_hits);
    try std.testing.expectEqual(@as(usize, 1), fresh_hits.len);

    // Re-embed the 1 surviving chunk, then deleteNodeById -> 0 rows everywhere
    try upsertChunkEmbedding(&database, ids1[0].rowid, &emb);
    try graph_repo.deleteNodeById(&database, "drift_doc");

    const after = try graph_repo.getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 0), after.nodes_total);
    try std.testing.expectEqual(@as(u32, 0), after.chunks_total);
    try std.testing.expectEqual(@as(u32, 0), after.chunks_vec_total);
    try std.testing.expectEqual(@as(u32, 0), after.edges_total);
    try std.testing.expectEqual(@as(u32, 0), after.traces_total);
    try integrityCheckFts(&database);

    const post_del_hits = try searchHybridAlloc(&database, allocator, .{ .query_text = "fresh_token_alpha", .mode = .lexical });
    defer freeSearchHits(allocator, post_del_hits);
    try std.testing.expectEqual(@as(usize, 0), post_del_hits.len);
}

test "Fail-Closed negative privacy gate (only_public = true) across lexical, hybrid vec0 pre-filter, graph, and traces" {
    const allocator = std.testing.allocator;
    var database = try db.Database.openInMemoryInitialized();
    defer database.close();

    var query_vec: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    query_vec[0] = 1.0;

    var pub_vec: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    pub_vec[0] = 0.6;
    pub_vec[1] = 0.8;

    // Seed 5 private nodes with secret keyword "topsecret_omega" AND identical query_vec (distance = 0.0!)
    const priv_ids = [_][]const u8{ "priv_0", "priv_1", "priv_2", "priv_3", "priv_4" };
    const priv_paths = [_][]const u8{
        "02_Areas/employer/p0.md",
        "02_Areas/employer/p1.md",
        "02_Areas/employer/p2.md",
        "02_Areas/employer/p3.md",
        "02_Areas/employer/p4.md",
    };
    const priv_trace_ids = [_][]const u8{ "pt_0", "pt_1", "pt_2", "pt_3", "pt_4" };

    for (priv_ids, priv_paths, priv_trace_ids, 0..) |pid, ppath, tid, idx| {
        const node = makeUnitNode(pid, ppath, "topsecret_omega architecture", "lati_core", .private, 500 + @as(i64, @intCast(idx)));
        const ch = [_]types.ChunkDraft{.{
            .chunk_index = 0,
            .title = "topsecret_omega architecture",
            .heading_path = "Secret",
            .tags_text = "topsecret_omega",
            .breadcrumb = "[private]",
            .content = "topsecret_omega confidential architecture notes",
        }};
        const tr: types.DecisionTraceDraft = .{
            .trace_id = tid,
            .input_snapshot = "secret_in",
            .agent_proposal = "secret_prop",
            .verdict = .rejected,
            .rationale = "confidential employer decision",
        };
        const ids = try graph_repo.upsertNodeBundle(&database, allocator, node, &ch, &.{}, tr);
        defer allocator.free(ids);
        try upsertChunkEmbedding(&database, ids[0].rowid, &query_vec);
    }

    // Seed 2 public nodes with lower BM25 and non-zero cosine distance, plus a cross-visibility edge pub_0 -> priv_0
    const pub_edges = [_]types.EdgeRecord{
        .{ .source_node_id = "pub_0", .target_node_id = "priv_0", .relation_type = .references, .is_resolved = false },
        .{ .source_node_id = "pub_0", .target_node_id = "pub_1", .relation_type = .references, .is_resolved = false },
    };
    const pub_trace: types.DecisionTraceDraft = .{
        .trace_id = "pub_trace_0",
        .input_snapshot = "pub_in",
        .agent_proposal = "pub_prop",
        .verdict = .approved,
        .rationale = "public architecture decision",
    };

    {
        const n_pub0 = makeUnitNode("pub_0", "01_Projects/lati_core/pub0.md", "Public Doc Zero", "lati_core", .public, 100);
        const c_pub0 = [_]types.ChunkDraft{.{
            .chunk_index = 0,
            .title = "Public Doc Zero",
            .heading_path = "Overview",
            .tags_text = "laticore_v2",
            .breadcrumb = "[doc: pub_0]",
            .content = "Sovereign architecture overview for public readers.",
        }};
        const ids = try graph_repo.upsertNodeBundle(&database, allocator, n_pub0, &c_pub0, &pub_edges, pub_trace);
        defer allocator.free(ids);
        try upsertChunkEmbedding(&database, ids[0].rowid, &pub_vec);
    }
    {
        const n_pub1 = makeUnitNode("pub_1", "01_Projects/lati_core/pub1.md", "Public Doc One", "lati_core", .public, 110);
        const c_pub1 = [_]types.ChunkDraft{.{
            .chunk_index = 0,
            .title = "Public Doc One",
            .heading_path = "Details",
            .tags_text = "laticore_v2",
            .breadcrumb = "[doc: pub_1]",
            .content = "Secondary public architecture documentation.",
        }};
        const ids = try graph_repo.upsertNodeBundle(&database, allocator, n_pub1, &c_pub1, &.{}, null);
        defer allocator.free(ids);
        try upsertChunkEmbedding(&database, ids[0].rowid, &pub_vec);
    }

    try graph_repo.resolveAllEdges(&database);

    // 1. Lexical secret query under only_public = true MUST return 0 hits (even though 5 private chunks match)
    const secret_lex = try searchHybridAlloc(&database, allocator, .{
        .query_text = "topsecret_omega",
        .mode = .lexical,
        .only_public = true,
        .limit = 10,
    });
    defer freeSearchHits(allocator, secret_lex);
    try std.testing.expectEqual(@as(usize, 0), secret_lex.len);

    // 2. Hybrid query with query_vec identical to 5 private vectors (which outrank public in both BM25 & cosine!)
    // MUST return 0 private hits AND still return both public hits via chunk_rowid IN (...) pre-filtering!
    const hybrid_pub = try searchHybridAlloc(&database, allocator, .{
        .query_text = "architecture",
        .mode = .hybrid,
        .query_embedding = &query_vec,
        .only_public = true,
        .limit = 5,
    });
    defer freeSearchHits(allocator, hybrid_pub);
    try std.testing.expectEqual(@as(usize, 2), hybrid_pub.len);
    for (hybrid_pub) |hit| {
        try std.testing.expectEqual(types.Visibility.public, hit.visibility);
        try std.testing.expect(std.mem.startsWith(u8, hit.node_id, "pub_"));
        try std.testing.expect(hit.vec_rank != null);
    }

    // 3. Vector-only query (empty text) under only_public = true MUST also return 0 private hits and 2 public hits
    const vec_only_pub = try searchHybridAlloc(&database, allocator, .{
        .query_text = "",
        .mode = .hybrid,
        .query_embedding = &query_vec,
        .only_public = true,
        .limit = 5,
    });
    defer freeSearchHits(allocator, vec_only_pub);
    try std.testing.expectEqual(@as(usize, 2), vec_only_pub.len);
    for (vec_only_pub) |hit| {
        try std.testing.expectEqual(types.Visibility.public, hit.visibility);
    }

    // 4. Exact private node_id query under only_public = true MUST return 0 hits
    const exact_priv = try searchHybridAlloc(&database, allocator, .{
        .query_text = "priv_0",
        .mode = .lexical,
        .only_public = true,
        .limit = 5,
    });
    defer freeSearchHits(allocator, exact_priv);
    try std.testing.expectEqual(@as(usize, 0), exact_priv.len);

    // 5. Direct graph & decision trace public gates
    try std.testing.expectEqual(@as(?types.NodeRecord, null), try graph_repo.getNodeByIdAlloc(&database, allocator, "priv_0", true));

    const pub_neighbors = try graph_repo.getNeighborsAlloc(&database, allocator, "pub_0", null, true);
    defer graph_repo.freeNeighborRecords(allocator, pub_neighbors);
    try std.testing.expectEqual(@as(usize, 1), pub_neighbors.len);
    try std.testing.expectEqualStrings("pub_1", pub_neighbors[0].target_node_id);

    const pub_traces = try graph_repo.getDecisionTracesAlloc(&database, allocator, null, null, true);
    defer graph_repo.freeDecisionTraceRecords(allocator, pub_traces);
    try std.testing.expectEqual(@as(usize, 1), pub_traces.len);
    try std.testing.expectEqualStrings("pub_trace_0", pub_traces[0].trace_id);
    try std.testing.expectEqual(types.Visibility.public, pub_traces[0].visibility);
}

test "archive default exclusion (include_archived = false) and Fail-Closed privacy dominance across all search paths" {
    const allocator = std.testing.allocator;
    var database = try db.Database.openInMemoryInitialized();
    defer database.close();

    var query_vec: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    query_vec[0] = 1.0;

    var active_vec: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    active_vec[0] = 0.6;
    active_vec[1] = 0.8;

    // 1. Public archived node: strongest BM25 (title+tags match) AND exact cosine match (distance = 0.0)
    {
        const n = makeUnitNode("arch_pub_node", "04_Archive/2026_handshake.md", "chrono_beacon legacy", "lati_core", .public, 100);
        const ch = [_]types.ChunkDraft{.{
            .chunk_index = 0,
            .title = "chrono_beacon legacy",
            .heading_path = "Archive",
            .tags_text = "chrono_beacon",
            .breadcrumb = "[doc: arch_pub_node]",
            .content = "chrono_beacon historical public archive note",
        }};
        const ids = try graph_repo.upsertNodeBundle(&database, allocator, n, &ch, &.{}, null);
        defer allocator.free(ids);
        try upsertChunkEmbedding(&database, ids[0].rowid, &query_vec);
    }

    // 2. Private archived node: strongest BM25 + exact cosine match (must NEVER leak under only_public = true)
    {
        const n = makeUnitNode("arch_priv_node", "04_Archive/private_handshake.md", "chrono_beacon secret_archive_canary", "lati_core", .private, 101);
        const ch = [_]types.ChunkDraft{.{
            .chunk_index = 0,
            .title = "chrono_beacon secret_archive_canary",
            .heading_path = "Private Archive",
            .tags_text = "chrono_beacon secret_archive_canary",
            .breadcrumb = "[doc: arch_priv_node]",
            .content = "chrono_beacon secret_archive_canary confidential historical log",
        }};
        const ids = try graph_repo.upsertNodeBundle(&database, allocator, n, &ch, &.{}, null);
        defer allocator.free(ids);
        try upsertChunkEmbedding(&database, ids[0].rowid, &query_vec);
    }

    // 3. Active public project node: lower BM25 (content-only) and larger cosine distance
    {
        const n = makeUnitNode("active_pub_node", "01_Projects/lati_core/active.md", "Active Spec", "lati_core", .public, 200);
        const ch = [_]types.ChunkDraft{.{
            .chunk_index = 0,
            .title = "Active Spec",
            .heading_path = "Current",
            .tags_text = "laticore_v2",
            .breadcrumb = "[doc: active_pub_node]",
            .content = "Current architecture mentioning chrono_beacon in passing.",
        }};
        const ids = try graph_repo.upsertNodeBundle(&database, allocator, n, &ch, &.{}, null);
        defer allocator.free(ids);
        try upsertChunkEmbedding(&database, ids[0].rowid, &active_vec);
    }

    // A. Default (include_archived = false) excludes archived nodes across lexical, hybrid, vector-only, and exact node_id
    {
        const lex_def = try searchHybridAlloc(&database, allocator, .{
            .query_text = "chrono_beacon",
            .mode = .lexical,
            .limit = 10,
        });
        defer freeSearchHits(allocator, lex_def);
        try std.testing.expectEqual(@as(usize, 1), lex_def.len);
        try std.testing.expectEqualStrings("active_pub_node", lex_def[0].node_id);

        const hyb_def = try searchHybridAlloc(&database, allocator, .{
            .query_text = "chrono_beacon",
            .mode = .hybrid,
            .query_embedding = &query_vec,
            .limit = 10,
        });
        defer freeSearchHits(allocator, hyb_def);
        try std.testing.expectEqual(@as(usize, 1), hyb_def.len);
        try std.testing.expectEqualStrings("active_pub_node", hyb_def[0].node_id);
        try std.testing.expect(hyb_def[0].vec_rank != null);

        const vec_def = try searchHybridAlloc(&database, allocator, .{
            .query_text = "",
            .mode = .hybrid,
            .query_embedding = &query_vec,
            .limit = 10,
        });
        defer freeSearchHits(allocator, vec_def);
        try std.testing.expectEqual(@as(usize, 1), vec_def.len);
        try std.testing.expectEqualStrings("active_pub_node", vec_def[0].node_id);

        const exact_lex_def = try searchHybridAlloc(&database, allocator, .{
            .query_text = "arch_pub_node",
            .mode = .lexical,
            .limit = 10,
        });
        defer freeSearchHits(allocator, exact_lex_def);
        try std.testing.expectEqual(@as(usize, 0), exact_lex_def.len);

        const exact_hyb_def = try searchHybridAlloc(&database, allocator, .{
            .query_text = "arch_pub_node",
            .mode = .hybrid,
            .query_embedding = &query_vec,
            .limit = 10,
        });
        defer freeSearchHits(allocator, exact_hyb_def);
        for (exact_hyb_def) |hit| {
            try std.testing.expect(!std.mem.startsWith(u8, hit.node_id, "arch_"));
        }
    }

    // B. Explicit opt-in (include_archived = true) returns archived nodes across lexical, hybrid, vector-only, and exact node_id
    {
        const lex_inc = try searchHybridAlloc(&database, allocator, .{
            .query_text = "chrono_beacon",
            .mode = .lexical,
            .include_archived = true,
            .limit = 10,
        });
        defer freeSearchHits(allocator, lex_inc);
        try std.testing.expectEqual(@as(usize, 3), lex_inc.len);

        const hyb_inc = try searchHybridAlloc(&database, allocator, .{
            .query_text = "chrono_beacon",
            .mode = .hybrid,
            .query_embedding = &query_vec,
            .include_archived = true,
            .limit = 10,
        });
        defer freeSearchHits(allocator, hyb_inc);
        try std.testing.expectEqual(@as(usize, 3), hyb_inc.len);

        const vec_inc = try searchHybridAlloc(&database, allocator, .{
            .query_text = "",
            .mode = .hybrid,
            .query_embedding = &query_vec,
            .include_archived = true,
            .limit = 10,
        });
        defer freeSearchHits(allocator, vec_inc);
        try std.testing.expectEqual(@as(usize, 3), vec_inc.len);

        const exact_inc = try searchHybridAlloc(&database, allocator, .{
            .query_text = "arch_pub_node",
            .mode = .lexical,
            .include_archived = true,
            .limit = 10,
        });
        defer freeSearchHits(allocator, exact_inc);
        try std.testing.expectEqual(@as(usize, 1), exact_inc.len);
        try std.testing.expectEqualStrings("arch_pub_node", exact_inc[0].node_id);

        // Direct getNodeByIdAlloc still resolves archived nodes without search opt-in
        const direct_arch = (try graph_repo.getNodeByIdAlloc(&database, allocator, "arch_pub_node", false)).?;
        defer graph_repo.freeNodeRecord(allocator, direct_arch);
        try std.testing.expectEqualStrings("archive", direct_arch.para_bucket);
    }

    // C. Fail-Closed Interaction Gate: include_archived = true AND only_public = true MUST STILL block private archived nodes
    {
        const priv_canary_lex = try searchHybridAlloc(&database, allocator, .{
            .query_text = "secret_archive_canary",
            .mode = .lexical,
            .only_public = true,
            .include_archived = true,
            .limit = 10,
        });
        defer freeSearchHits(allocator, priv_canary_lex);
        try std.testing.expectEqual(@as(usize, 0), priv_canary_lex.len);

        const priv_exact = try searchHybridAlloc(&database, allocator, .{
            .query_text = "arch_priv_node",
            .mode = .lexical,
            .only_public = true,
            .include_archived = true,
            .limit = 10,
        });
        defer freeSearchHits(allocator, priv_exact);
        try std.testing.expectEqual(@as(usize, 0), priv_exact.len);

        const pub_hyb = try searchHybridAlloc(&database, allocator, .{
            .query_text = "chrono_beacon",
            .mode = .hybrid,
            .query_embedding = &query_vec,
            .only_public = true,
            .include_archived = true,
            .limit = 10,
        });
        defer freeSearchHits(allocator, pub_hyb);
        try std.testing.expectEqual(@as(usize, 2), pub_hyb.len);
        for (pub_hyb) |hit| {
            try std.testing.expectEqual(types.Visibility.public, hit.visibility);
            try std.testing.expect(!std.mem.eql(u8, hit.node_id, "arch_priv_node"));
        }

        const pub_vec = try searchHybridAlloc(&database, allocator, .{
            .query_text = "",
            .mode = .hybrid,
            .query_embedding = &query_vec,
            .only_public = true,
            .include_archived = true,
            .limit = 10,
        });
        defer freeSearchHits(allocator, pub_vec);
        try std.testing.expectEqual(@as(usize, 2), pub_vec.len);
        for (pub_vec) |hit| {
            try std.testing.expectEqual(types.Visibility.public, hit.visibility);
            try std.testing.expect(!std.mem.eql(u8, hit.node_id, "arch_priv_node"));
        }
    }
}
