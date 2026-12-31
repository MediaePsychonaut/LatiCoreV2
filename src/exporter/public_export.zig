// =============================================================================
// [MODULE_NAME]: public_export.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Fail-Closed Public Projection Engine
// [INTENT]: Deterministic clean-slate projection of public lattice artifacts (public_lattice.db + public_graph.json) with post-export zero-leak verification.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");
const common = @import("common");
const c = @import("c_bindings");
const storage = @import("storage");
const types = common.types;

pub const public_export = @This();

pub const ExportOptions = struct {
    out_dir: []const u8,
    db_filename: []const u8 = "public_lattice.db",
    json_filename: []const u8 = "public_graph.json",
};

pub const ExportReport = struct {
    public_nodes: u32 = 0,
    public_chunks: u32 = 0,
    public_vectors: u32 = 0,
    public_edges: u32 = 0,
    public_traces: u32 = 0,
};

/// [INTENT]: Projects strictly `visibility = 'public'` (non-archived, non-firewall) records from a read-only `source_db` into atomic temporary artifacts, audits them via `verifyZeroPrivateLeakage` and JSON topology checks, and atomically promotes them to `<out_dir>/<db_filename>` and `<out_dir>/<json_filename>`.
/// [ASSUMES]: `source_db` is an initialized LatiCore v2 SQLite handle opened strictly in `.read_only` mode.
/// [ASSERTS]: Never copies `laticore.db` in place; writes fresh single-file `PRAGMA journal_mode = DELETE; VACUUM;` B-trees; tears down all temporary and target artifacts on any error or `LaticoreError.PrivacyGateViolation`.
/// [RETURNS]: `ExportReport` summarizing exported public counts, or `LaticoreError` / `std.Io` error.
pub fn exportPublicArtifacts(
    source_db: *storage.db.Database,
    allocator: std.mem.Allocator,
    io: std.Io,
    options: ExportOptions,
) !ExportReport {
    if (source_db.mode != .read_only) {
        return types.LaticoreError.PrivacyGateViolation;
    }
    if (options.out_dir.len == 0 or !isSafeArtifactFilename(options.db_filename) or !isSafeArtifactFilename(options.json_filename)) {
        return types.LaticoreError.InvalidCliUsage;
    }
    if (std.mem.eql(u8, options.db_filename, options.json_filename)) {
        return types.LaticoreError.InvalidCliUsage;
    }

    try ensureDirExists(io, options.out_dir);

    var out_dir_handle = try std.Io.Dir.cwd().openDir(io, options.out_dir, .{});
    defer out_dir_handle.close(io);

    const tmp_db_name = try allocator.print("{s}.tmp", .{options.db_filename});
    defer allocator.free(tmp_db_name);

    const tmp_json_name = try allocator.print("{s}.tmp", .{options.json_filename});
    defer allocator.free(tmp_json_name);

    const tmp_db_path = try std.Io.Dir.path.join(allocator, &.{ options.out_dir, tmp_db_name });
    defer allocator.free(tmp_db_path);

    const final_db_path = try std.Io.Dir.path.join(allocator, &.{ options.out_dir, options.db_filename });
    defer allocator.free(final_db_path);

    // Purge any stale temporary artifacts and sidecars before opening a zero-byte fresh SQLite file.
    try unlinkDbBundleIgnoreMissing(allocator, io, out_dir_handle, tmp_db_name);
    deleteFileIgnoreMissing(out_dir_handle, io, tmp_json_name);

    var public_db = try storage.db.Database.open(allocator, tmp_db_path, .read_write_create);
    var public_db_open = true;
    var promoted_db = false;
    var promoted_json = false;

    errdefer {
        if (public_db_open) {
            public_db.close();
            public_db_open = false;
        }
        unlinkDbBundleIgnoreMissing(allocator, io, out_dir_handle, tmp_db_name) catch {};
        deleteFileIgnoreMissing(out_dir_handle, io, tmp_json_name);
        if (promoted_db) {
            unlinkDbBundleIgnoreMissing(allocator, io, out_dir_handle, options.db_filename) catch {};
        }
        if (promoted_json) {
            deleteFileIgnoreMissing(out_dir_handle, io, options.json_filename);
        }
    }

    // Switch immediately to single-file DELETE journal mode before creating any schema pages.
    try public_db.execSql("PRAGMA journal_mode = DELETE; PRAGMA foreign_keys = ON;");
    try public_db.initSchema();

    var report: ExportReport = .{};

    var allow_set = try buildPublicAllowSet(source_db, allocator);
    defer allow_set.deinit(allocator);

    try storage.graph_repo.beginImmediate(&public_db);
    {
        errdefer storage.graph_repo.rollbackNoError(&public_db);

        try projectAllowedMetadata(source_db, &public_db, allocator);
        report.public_nodes = try projectPublicNodes(source_db, &public_db, allocator, &allow_set);
        const chunk_counts = try projectPublicChunksAndVectors(source_db, &public_db, allocator, &allow_set);
        report.public_chunks = chunk_counts.chunks;
        report.public_vectors = chunk_counts.vectors;
        report.public_edges = try projectPublicEdges(source_db, &public_db);
        report.public_traces = try projectPublicTraces(source_db, &public_db, allocator, &allow_set);
    }
    try storage.graph_repo.commit(&public_db);

    // Emit deterministic public_graph.json directly from the committed public_db tables.
    try writePublicGraphJson(&public_db, allocator, io, out_dir_handle, tmp_json_name);

    // Run FTS5 integrity check on writable handle, compact via VACUUM to zero freelist slack, and close.
    try storage.search_repo.integrityCheckFts(&public_db);
    try public_db.execSql("VACUUM;");
    public_db.close();
    public_db_open = false;

    // Purge any residual journal/WAL/SHM sidecars next to the temporary DB.
    try unlinkDbSidecarsIgnoreMissing(allocator, io, out_dir_handle, tmp_db_name);

    // Mandatory post-export Fail-Closed audits on BOTH temporary artifacts prior to promotion.
    try verifyZeroPrivateLeakage(allocator, tmp_db_path);
    try verifyPublicGraphJsonArtifact(allocator, io, out_dir_handle, tmp_json_name, report);

    // Clean-slate unlink of any prior target DB, WAL/SHM sidecars, and JSON before atomic promotion.
    try unlinkDbBundleIgnoreMissing(allocator, io, out_dir_handle, options.db_filename);
    deleteFileIgnoreMissing(out_dir_handle, io, options.json_filename);

    try out_dir_handle.rename(tmp_db_name, out_dir_handle, options.db_filename, io);
    promoted_db = true;

    try out_dir_handle.rename(tmp_json_name, out_dir_handle, options.json_filename, io);
    promoted_json = true;

    // Final read-only post-promotion verification against the promoted SQLite artifact.
    try verifyZeroPrivateLeakage(allocator, final_db_path);

    return report;
}

/// [INTENT]: Independently opens an exported `public_db_path` in `.read_only` mode and asserts zero non-public rows, zero forbidden paths/buckets, zero dangling/cross-boundary edges or vectors, and clean FTS5 index integrity.
/// [ASSUMES]: `public_db_path` points to an on-disk SQLite 3 database file.
/// [ASSERTS]: Opens strictly in `OpenMode.read_only` and returns `LaticoreError.PrivacyGateViolation` if any privacy, path, metadata, edge, or vector invariant is violated.
/// [RETURNS]: `void` when all Fail-Closed audit assertions pass, or `LaticoreError`.
pub fn verifyZeroPrivateLeakage(
    allocator: std.mem.Allocator,
    public_db_path: []const u8,
) !void {
    var ro_db = try storage.db.Database.open(allocator, public_db_path, .read_only);
    defer ro_db.close();

    // 1. Zero non-public rows in lattice_nodes.
    if (try querySingleCount(&ro_db, "SELECT COUNT(*) FROM lattice_nodes WHERE visibility != 'public';") != 0) {
        return types.LaticoreError.PrivacyGateViolation;
    }

    // 2. Zero non-public rows in lattice_chunks (or orphaned chunks without public parent).
    if (try querySingleCount(
        &ro_db,
        "SELECT COUNT(*) FROM lattice_chunks c WHERE c.visibility != 'public' " ++
            "OR NOT EXISTS (SELECT 1 FROM lattice_nodes n WHERE n.node_id = c.node_id AND n.visibility = 'public');",
    ) != 0) {
        return types.LaticoreError.PrivacyGateViolation;
    }

    // 3. Zero non-public rows in decision_traces (or non-public superseded_by leaks).
    if (try querySingleCount(
        &ro_db,
        "SELECT COUNT(*) FROM decision_traces t WHERE t.visibility != 'public' " ++
            "OR NOT EXISTS (SELECT 1 FROM lattice_nodes n WHERE n.node_id = t.node_id AND n.visibility = 'public');",
    ) != 0) {
        return types.LaticoreError.PrivacyGateViolation;
    }

    // 4. Zero firewall/excluded buckets, folders, or raw host filesystem prefixes in lattice_nodes.
    if (try querySingleCount(
        &ro_db,
        "SELECT COUNT(*) FROM lattice_nodes WHERE " ++
            "para_bucket IN ('areas', 'archive') " ++
            "OR rel_path LIKE '02_Areas/%' OR rel_path LIKE '02_Areas\\%' " ++
            "OR rel_path LIKE '04_Archive/%' OR rel_path LIKE '04_Archive\\%' " ++
            "OR rel_path LIKE '00_Inbox/%' OR rel_path LIKE '00_Inbox\\%' " ++
            "OR rel_path LIKE '88_Directives/%' OR rel_path LIKE '88_Directives\\%' " ++
            "OR rel_path LIKE '%:%' OR rel_path LIKE '/%' OR rel_path LIKE '\\%';",
    ) != 0) {
        return types.LaticoreError.PrivacyGateViolation;
    }

    // 5. Zero unresolved or cross-boundary edges.
    if (try querySingleCount(
        &ro_db,
        "SELECT COUNT(*) FROM lattice_edges e WHERE " ++
            "NOT EXISTS (SELECT 1 FROM lattice_nodes s WHERE s.node_id = e.source_node_id AND s.visibility = 'public') " ++
            "OR NOT EXISTS (SELECT 1 FROM lattice_nodes t WHERE t.node_id = e.target_node_id AND t.visibility = 'public') " ++
            "OR e.is_resolved != 1;",
    ) != 0) {
        return types.LaticoreError.PrivacyGateViolation;
    }

    // 6. Zero orphaned vector embeddings in chunks_vec.
    if (try querySingleCount(
        &ro_db,
        "SELECT COUNT(*) FROM chunks_vec v WHERE NOT EXISTS (SELECT 1 FROM lattice_chunks c WHERE c.rowid = v.chunk_rowid);",
    ) != 0) {
        return types.LaticoreError.PrivacyGateViolation;
    }

    // 6b. Zero unapproved metadata keys or host path prefixes in lattice_meta.
    if (try querySingleCount(
        &ro_db,
        "SELECT COUNT(*) FROM lattice_meta WHERE " ++
            "key NOT IN ('schema_version', 'embedding_model', 'embedding_dim', 'export_visibility') " ++
            "OR value LIKE '%C:\\%' OR value LIKE '%C:/%' OR value LIKE '%\\\\Users\\\\%' OR value LIKE '%/Users/%';",
    ) != 0) {
        return types.LaticoreError.PrivacyGateViolation;
    }

    const export_vis = (try ro_db.getMetaAlloc(allocator, "export_visibility")) orelse return types.LaticoreError.PrivacyGateViolation;
    defer allocator.free(export_vis);
    if (!std.mem.eql(u8, export_vis, "public")) {
        return types.LaticoreError.PrivacyGateViolation;
    }

    // 7. FTS5 external-content integrity check on read-only handle.
    try verifyFtsIntegrityReadOnly(&ro_db);
}

fn verifyFtsIntegrityReadOnly(ro_db: *storage.db.Database) !void {
    // Attempt SQLite FTS5 built-in `'integrity-check'` command first; if SQLite rejects `INSERT`
    // because the handle is `SQLITE_OPEN_READONLY`, verify external-content parity via read-only SQL.
    var errmsg: ?[*:0]u8 = null;
    const rc = c.sqlite3_exec(
        ro_db.handle,
        "INSERT INTO chunks_fts(chunks_fts) VALUES('integrity-check');",
        null,
        null,
        &errmsg,
    );
    if (errmsg) |msg| {
        c.sqlite3_free(@ptrCast(msg));
    }
    if (rc == c.SQLITE_OK) return;

    if (rc != c.SQLITE_READONLY) {
        return types.LaticoreError.SqliteExecFailed;
    }

    const chunks_count = try querySingleCount(ro_db, "SELECT COUNT(*) FROM lattice_chunks;");
    const fts_doc_count = try querySingleCount(ro_db, "SELECT COUNT(*) FROM chunks_fts;");
    if (chunks_count != fts_doc_count) {
        return types.LaticoreError.SqliteExecFailed;
    }
}

fn projectAllowedMetadata(
    source_db: *storage.db.Database,
    public_db: *storage.db.Database,
    allocator: std.mem.Allocator,
) !void {
    if (try source_db.getMetaAlloc(allocator, "schema_version")) |schema_ver| {
        defer allocator.free(schema_ver);
        if (!std.mem.eql(u8, schema_ver, types.SCHEMA_VERSION)) {
            return types.LaticoreError.SchemaVersionMismatch;
        }
        try public_db.setMeta("schema_version", schema_ver);
    }

    if (try source_db.getMetaAlloc(allocator, "embedding_model")) |emb_model| {
        defer allocator.free(emb_model);
        if (containsRawHostPathFragment(emb_model)) {
            return types.LaticoreError.PrivacyGateViolation;
        }
        try public_db.setMeta("embedding_model", emb_model);
    }

    if (try source_db.getMetaAlloc(allocator, "embedding_dim")) |emb_dim| {
        defer allocator.free(emb_dim);
        if (!std.mem.eql(u8, emb_dim, "512")) {
            return types.LaticoreError.EmbeddingDimMismatch;
        }
        try public_db.setMeta("embedding_dim", emb_dim);
    }

    try public_db.setMeta("export_visibility", "public");
}

const PublicAllowSet = struct {
    arena: std.heap.ArenaAllocator,
    node_refs: std.StringHashMapUnmanaged(void) = .empty,
    trace_ids: std.StringHashMapUnmanaged(void) = .empty,

    fn deinit(self: *PublicAllowSet, backing_allocator: std.mem.Allocator) void {
        _ = backing_allocator;
        self.arena.deinit();
        self.node_refs = .empty;
        self.trace_ids = .empty;
    }

    fn putLowerKey(
        map: *std.StringHashMapUnmanaged(void),
        arena_alloc: std.mem.Allocator,
        raw: []const u8,
    ) !void {
        const trimmed = std.mem.trim(u8, raw, " \t\r\n");
        if (trimmed.len == 0) return;
        const lowered = try arena_alloc.alloc(u8, trimmed.len);
        for (trimmed, 0..) |ch, i| {
            lowered[i] = std.ascii.toLower(ch);
        }
        try map.put(arena_alloc, lowered, {});
    }

    fn isPublicNodeRef(self: *const PublicAllowSet, raw_target: []const u8) bool {
        const cleaned = normalizeLinkTarget(raw_target);
        if (cleaned.len == 0) return false;

        var lower_buf: [512]u8 = undefined;
        if (cleaned.len > lower_buf.len) return false;
        for (cleaned, 0..) |ch, i| {
            lower_buf[i] = if (ch == '\\') '/' else std.ascii.toLower(ch);
        }
        return self.node_refs.contains(lower_buf[0..cleaned.len]);
    }

    fn isPublicTraceOrNodeRef(self: *const PublicAllowSet, raw_id: []const u8) bool {
        const trimmed = stripMatchingQuotes(std.mem.trim(u8, raw_id, " \t\r\n"));
        if (trimmed.len == 0) return false;

        var lower_buf: [512]u8 = undefined;
        if (trimmed.len > lower_buf.len) return false;
        for (trimmed, 0..) |ch, i| {
            lower_buf[i] = std.ascii.toLower(ch);
        }
        if (self.trace_ids.contains(lower_buf[0..trimmed.len])) return true;
        return self.isPublicNodeRef(trimmed);
    }
};

fn buildPublicAllowSet(
    source_db: *storage.db.Database,
    backing_allocator: std.mem.Allocator,
) !PublicAllowSet {
    var allow: PublicAllowSet = .{
        .arena = std.heap.ArenaAllocator.init(backing_allocator),
    };
    errdefer allow.deinit(backing_allocator);
    const arena_alloc = allow.arena.allocator();

    {
        const nodes_sql =
            \\SELECT node_id, rel_path, para_bucket, visibility
            \\FROM lattice_nodes
            \\WHERE visibility = 'public'
            \\ORDER BY node_id ASC;
        ;
        const stmt = try prepareStmt(source_db, nodes_sql);
        defer _ = c.sqlite3_finalize(stmt);

        while (true) {
            const rc = c.sqlite3_step(stmt);
            if (rc == c.SQLITE_DONE) break;
            if (rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

            const node_id = c.columnTextSlice(stmt, 0) orelse return types.LaticoreError.SqliteStepFailed;
            const rel_path = c.columnTextSlice(stmt, 1) orelse return types.LaticoreError.SqliteStepFailed;
            const para_bucket = c.columnTextSlice(stmt, 2) orelse return types.LaticoreError.SqliteStepFailed;
            const vis = types.Visibility.parseFailClosed(c.columnTextSlice(stmt, 3));
            if (vis != .public) return types.LaticoreError.PrivacyGateViolation;

            if (types.Visibility.isForcedPrivatePath(rel_path) or std.mem.eql(u8, para_bucket, "areas")) {
                return types.LaticoreError.PrivacyGateViolation;
            }
            if (hasRawHostPathPrefix(rel_path)) {
                return types.LaticoreError.PrivacyGateViolation;
            }
            if (std.mem.eql(u8, para_bucket, "archive") or isNonExportableVaultPath(rel_path)) {
                continue;
            }

            try PublicAllowSet.putLowerKey(&allow.node_refs, arena_alloc, node_id);
            const stem = stripMarkdownExtension(rel_path);
            try PublicAllowSet.putLowerKey(&allow.node_refs, arena_alloc, stem);
            const base = std.Io.Dir.path.basename(stem);
            try PublicAllowSet.putLowerKey(&allow.node_refs, arena_alloc, base);
        }
    }

    {
        const traces_sql =
            \\SELECT t.trace_id, n.rel_path, n.para_bucket
            \\FROM decision_traces t
            \\JOIN lattice_nodes n ON n.node_id = t.node_id
            \\WHERE t.visibility = 'public'
            \\  AND n.visibility = 'public'
            \\  AND n.para_bucket != 'archive'
            \\ORDER BY t.trace_id ASC;
        ;
        const stmt = try prepareStmt(source_db, traces_sql);
        defer _ = c.sqlite3_finalize(stmt);

        while (true) {
            const rc = c.sqlite3_step(stmt);
            if (rc == c.SQLITE_DONE) break;
            if (rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

            const trace_id = c.columnTextSlice(stmt, 0) orelse return types.LaticoreError.SqliteStepFailed;
            const rel_path = c.columnTextSlice(stmt, 1) orelse return types.LaticoreError.SqliteStepFailed;
            const para_bucket = c.columnTextSlice(stmt, 2) orelse return types.LaticoreError.SqliteStepFailed;

            if (std.mem.eql(u8, para_bucket, "archive") or isNonExportableVaultPath(rel_path)) {
                continue;
            }
            try PublicAllowSet.putLowerKey(&allow.trace_ids, arena_alloc, trace_id);
        }
    }

    return allow;
}

fn stripMarkdownExtension(path_slice: []const u8) []const u8 {
    if (path_slice.len > 3 and std.ascii.eqlIgnoreCase(path_slice[path_slice.len - 3 ..], ".md")) {
        return path_slice[0 .. path_slice.len - 3];
    }
    if (path_slice.len > 9 and std.ascii.eqlIgnoreCase(path_slice[path_slice.len - 9 ..], ".markdown")) {
        return path_slice[0 .. path_slice.len - 9];
    }
    return path_slice;
}

fn stripMatchingQuotes(s: []const u8) []const u8 {
    if (s.len >= 2) {
        if ((s[0] == '"' and s[s.len - 1] == '"') or (s[0] == '\'' and s[s.len - 1] == '\'')) {
            return s[1 .. s.len - 1];
        }
    }
    return s;
}

fn normalizeLinkTarget(raw_target: []const u8) []const u8 {
    var s = stripMatchingQuotes(std.mem.trim(u8, raw_target, " \t\r\n"));
    if (std.mem.findScalar(u8, s, '|')) |pipe_idx| {
        s = s[0..pipe_idx];
    }
    if (std.mem.findScalar(u8, s, '#')) |hash_idx| {
        s = s[0..hash_idx];
    }
    s = std.mem.trim(u8, s, " \t\r\n");
    while (std.mem.cutPrefix(u8, s, "./")) |rest| {
        s = rest;
    }
    return stripMarkdownExtension(s);
}

const SanitizedSlice = struct {
    slice: []const u8,
    owned: bool,

    fn deinit(self: SanitizedSlice, allocator: std.mem.Allocator) void {
        if (self.owned) {
            allocator.free(self.slice);
        }
    }
};

fn sanitizeInlineTextBorrowedOrAlloc(
    allocator: std.mem.Allocator,
    input: []const u8,
    allow_set: *const PublicAllowSet,
) !SanitizedSlice {
    if (std.mem.find(u8, input, "[[") == null and std.mem.find(u8, input, "](") == null) {
        return .{ .slice = input, .owned = false };
    }
    const owned = try sanitizePublicMarkdownAlloc(allocator, input, allow_set, false);
    return .{ .slice = owned, .owned = true };
}

fn sanitizePublicMarkdownAlloc(
    allocator: std.mem.Allocator,
    input: []const u8,
    allow_set: *const PublicAllowSet,
    has_frontmatter: bool,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var body_start: usize = 0;
    if (has_frontmatter) {
        if (findFrontmatterEnd(input)) |fm_end| {
            try sanitizeFrontmatterBlock(&out, allocator, input[0..fm_end], allow_set);
            body_start = fm_end;
        }
    }

    try sanitizeLinksInBody(&out, allocator, input[body_start..], allow_set);
    return try out.toOwnedSlice(allocator);
}

fn findFrontmatterEnd(raw: []const u8) ?usize {
    const after_open: usize = if (std.mem.startsWith(u8, raw, "---\n"))
        4
    else if (std.mem.startsWith(u8, raw, "---\r\n"))
        5
    else
        return null;

    var pos: usize = after_open;
    while (pos < raw.len) {
        const nl_rel = std.mem.findScalarPos(u8, raw, pos, '\n');
        const line_end = nl_rel orelse raw.len;
        const line_no_cr = std.mem.trimEnd(u8, raw[pos..line_end], "\r");
        if (std.mem.eql(u8, line_no_cr, "---")) {
            return if (nl_rel) |nl| nl + 1 else raw.len;
        }
        if (nl_rel) |nl| {
            pos = nl + 1;
        } else {
            break;
        }
    }
    return null;
}

fn isFrontmatterRelationKey(key: []const u8) bool {
    return std.ascii.eqlIgnoreCase(key, "depends_on") or
        std.ascii.eqlIgnoreCase(key, "references") or
        std.ascii.eqlIgnoreCase(key, "belongs_to") or
        std.ascii.eqlIgnoreCase(key, "supersedes");
}

fn sanitizeFrontmatterBlock(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    fm_slice: []const u8,
    allow_set: *const PublicAllowSet,
) !void {
    var active_rel_block_list = false;
    var pending_rel_key: ?[]const u8 = null;
    var pending_rel_newline: []const u8 = "\n";

    var pos: usize = 0;
    while (pos < fm_slice.len) {
        const nl_idx = std.mem.findScalarPos(u8, fm_slice, pos, '\n');
        const next_pos = if (nl_idx) |nl| nl + 1 else fm_slice.len;
        const full_line = fm_slice[pos..next_pos];
        const line_ending: []const u8 = if (std.mem.endsWith(u8, full_line, "\r\n"))
            "\r\n"
        else if (std.mem.endsWith(u8, full_line, "\n"))
            "\n"
        else
            "";
        const line = std.mem.trimEnd(u8, full_line, "\r\n");
        pos = next_pos;

        if (active_rel_block_list) {
            const trimmed_left = std.mem.trimStart(u8, line, " \t");
            if (std.mem.startsWith(u8, trimmed_left, "- ")) {
                const item_val = std.mem.trim(u8, trimmed_left[2..], " \t");
                if (allow_set.isPublicNodeRef(item_val)) {
                    if (pending_rel_key) |pk| {
                        try out.appendSlice(allocator, pk);
                        try out.append(allocator, ':');
                        try out.appendSlice(allocator, pending_rel_newline);
                        pending_rel_key = null;
                    }
                    try out.appendSlice(allocator, full_line);
                }
                continue;
            } else {
                if (pending_rel_key) |pk| {
                    try out.appendSlice(allocator, pk);
                    try out.appendSlice(allocator, ": []");
                    try out.appendSlice(allocator, pending_rel_newline);
                    pending_rel_key = null;
                }
                active_rel_block_list = false;
            }
        }

        // Only top-level keys (unindented, not `---`, not comments) are inspected.
        if (line.len > 0 and line[0] != ' ' and line[0] != '\t' and line[0] != '#' and !std.mem.eql(u8, line, "---")) {
            if (std.mem.findScalar(u8, line, ':')) |colon_idx| {
                const key = std.mem.trim(u8, line[0..colon_idx], " \t");
                const val = std.mem.trim(u8, line[colon_idx + 1 ..], " \t");

                if (isFrontmatterRelationKey(key)) {
                    if (val.len == 0) {
                        active_rel_block_list = true;
                        pending_rel_key = key;
                        pending_rel_newline = if (line_ending.len > 0) line_ending else "\n";
                        continue;
                    }
                    if (val.len >= 2 and val[0] == '[' and val[val.len - 1] == ']') {
                        try out.appendSlice(allocator, key);
                        try out.appendSlice(allocator, ": [");
                        const inner = val[1 .. val.len - 1];
                        var it = std.mem.splitScalar(u8, inner, ',');
                        var kept: usize = 0;
                        while (it.next()) |raw_item| {
                            const item_trimmed = std.mem.trim(u8, raw_item, " \t");
                            if (item_trimmed.len == 0) continue;
                            if (allow_set.isPublicNodeRef(item_trimmed)) {
                                if (kept > 0) try out.appendSlice(allocator, ", ");
                                try out.appendSlice(allocator, item_trimmed);
                                kept += 1;
                            }
                        }
                        try out.append(allocator, ']');
                        try out.appendSlice(allocator, line_ending);
                        continue;
                    }
                    if (allow_set.isPublicNodeRef(val)) {
                        try out.appendSlice(allocator, full_line);
                    } else {
                        try out.appendSlice(allocator, key);
                        try out.appendSlice(allocator, ": []");
                        try out.appendSlice(allocator, line_ending);
                    }
                    continue;
                }

                if (std.ascii.eqlIgnoreCase(key, "superseded_by")) {
                    if (val.len == 0 or std.ascii.eqlIgnoreCase(val, "null") or std.mem.eql(u8, val, "~")) {
                        try out.appendSlice(allocator, full_line);
                    } else if (allow_set.isPublicTraceOrNodeRef(val)) {
                        try out.appendSlice(allocator, full_line);
                    }
                    // Strip non-public `superseded_by` line completely so confidential trace/node IDs never leak.
                    continue;
                }
            }
        }

        try out.appendSlice(allocator, full_line);
    }

    if (pending_rel_key) |pk| {
        try out.appendSlice(allocator, pk);
        try out.appendSlice(allocator, ": []");
        try out.appendSlice(allocator, pending_rel_newline);
    }
}

fn isSafeExternalOrAnchorHref(href: []const u8) bool {
    const t = std.mem.trim(u8, href, " \t\r\n");
    if (t.len == 0) return true;
    if (t[0] == '#') return true;
    if (std.ascii.startsWithIgnoreCase(t, "https://")) return true;
    if (std.ascii.startsWithIgnoreCase(t, "http://")) return true;
    if (std.ascii.startsWithIgnoreCase(t, "mailto:")) return true;
    return false;
}

fn sanitizeLinksInBody(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    body: []const u8,
    allow_set: *const PublicAllowSet,
) !void {
    var i: usize = 0;
    while (i < body.len) {
        // 1. Wikilinks `[[target]]`, `[[target|alias]]`, `[[target#section]]`
        if (i + 1 < body.len and body[i] == '[' and body[i + 1] == '[') {
            const content_start = i + 2;
            var scan = content_start;
            var close_idx: ?usize = null;
            var malformed = false;
            while (scan < body.len) : (scan += 1) {
                const ch = body[scan];
                if (ch == '\n' or ch == '\r' or ch == '[' or ch == '"') {
                    malformed = true;
                    break;
                }
                if (ch == ']') {
                    if (scan + 1 < body.len and body[scan + 1] == ']') {
                        close_idx = scan;
                    } else {
                        malformed = true;
                    }
                    break;
                }
            }

            if (!malformed) {
                if (close_idx) |c_idx| {
                    const inner = body[content_start..c_idx];
                    const hash_trimmed = std.mem.trim(u8, inner, " \t");
                    if (std.mem.startsWith(u8, hash_trimmed, "#") or allow_set.isPublicNodeRef(inner)) {
                        try out.appendSlice(allocator, body[i .. c_idx + 2]);
                    } else {
                        try out.appendSlice(allocator, "[private-ref]");
                    }
                    i = c_idx + 2;
                    continue;
                }
            }
        }

        // 2. Standard Markdown links `[label](href)` referencing internal vault targets
        if (body[i] == '[' and (i + 1 >= body.len or body[i + 1] != '[')) {
            var scan_lbl = i + 1;
            var lbl_end: ?usize = null;
            while (scan_lbl < body.len) : (scan_lbl += 1) {
                const ch = body[scan_lbl];
                if (ch == '\n' or ch == '\r' or ch == '[') break;
                if (ch == ']') {
                    lbl_end = scan_lbl;
                    break;
                }
            }
            if (lbl_end) |le| {
                if (le + 1 < body.len and body[le + 1] == '(') {
                    var scan_url = le + 2;
                    var url_end: ?usize = null;
                    while (scan_url < body.len) : (scan_url += 1) {
                        const ch = body[scan_url];
                        if (ch == '\n' or ch == '\r' or ch == '(') break;
                        if (ch == ')') {
                            url_end = scan_url;
                            break;
                        }
                    }
                    if (url_end) |ue| {
                        const href = body[le + 2 .. ue];
                        if (isSafeExternalOrAnchorHref(href) or allow_set.isPublicNodeRef(href)) {
                            try out.appendSlice(allocator, body[i .. ue + 1]);
                        } else {
                            try out.appendSlice(allocator, "[private-ref]");
                        }
                        i = ue + 1;
                        continue;
                    }
                }
            }
        }

        try out.append(allocator, body[i]);
        i += 1;
    }
}

fn projectPublicNodes(
    source_db: *storage.db.Database,
    public_db: *storage.db.Database,
    allocator: std.mem.Allocator,
    allow_set: *const PublicAllowSet,
) !u32 {
    const sel_sql =
        \\SELECT
        \\    node_id, rel_path, title, doc_type, project_id, para_bucket,
        \\    visibility, tags_json, sha256_hash, file_size, mtime_epoch,
        \\    raw_content, indexed_at
        \\FROM lattice_nodes
        \\WHERE visibility = 'public'
        \\ORDER BY node_id ASC;
    ;
    const sel_stmt = try prepareStmt(source_db, sel_sql);
    defer _ = c.sqlite3_finalize(sel_stmt);

    const ins_sql =
        \\INSERT INTO lattice_nodes (
        \\    node_id, rel_path, title, doc_type, project_id, para_bucket,
        \\    visibility, tags_json, sha256_hash, file_size, mtime_epoch,
        \\    raw_content, indexed_at
        \\) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'public', ?7, ?8, ?9, ?10, ?11, ?12);
    ;
    const ins_stmt = try prepareStmt(public_db, ins_sql);
    defer _ = c.sqlite3_finalize(ins_stmt);

    var exported_count: u32 = 0;

    while (true) {
        const rc = c.sqlite3_step(sel_stmt);
        if (rc == c.SQLITE_DONE) break;
        if (rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

        const node_id = c.columnTextSlice(sel_stmt, 0) orelse return types.LaticoreError.SqliteStepFailed;
        const rel_path = c.columnTextSlice(sel_stmt, 1) orelse return types.LaticoreError.SqliteStepFailed;
        const title = c.columnTextSlice(sel_stmt, 2) orelse return types.LaticoreError.SqliteStepFailed;
        const doc_type = c.columnTextSlice(sel_stmt, 3) orelse return types.LaticoreError.SqliteStepFailed;
        const project_id = c.columnTextSlice(sel_stmt, 4);
        const para_bucket = c.columnTextSlice(sel_stmt, 5) orelse return types.LaticoreError.SqliteStepFailed;
        const vis = types.Visibility.parseFailClosed(c.columnTextSlice(sel_stmt, 6));
        if (vis != .public) {
            return types.LaticoreError.PrivacyGateViolation;
        }

        // Defense-in-depth: 02_Areas/ or raw host filesystem paths in rel_path trigger an immediate Fail-Closed abort.
        if (types.Visibility.isForcedPrivatePath(rel_path) or std.mem.eql(u8, para_bucket, "areas")) {
            return types.LaticoreError.PrivacyGateViolation;
        }
        if (hasRawHostPathPrefix(rel_path)) {
            return types.LaticoreError.PrivacyGateViolation;
        }

        // Non-exportable operational/historical buckets (04_Archive/, 00_Inbox/, 88_Directives/) are excluded cleanly.
        if (std.mem.eql(u8, para_bucket, "archive") or isNonExportableVaultPath(rel_path)) {
            continue;
        }

        const tags_json = c.columnTextSlice(sel_stmt, 7) orelse "[]";
        const sha256_hash = c.columnTextSlice(sel_stmt, 8) orelse return types.LaticoreError.SqliteStepFailed;
        const mtime_epoch = c.sqlite3_column_int64(sel_stmt, 10);
        const raw_content = c.columnTextSlice(sel_stmt, 11) orelse return types.LaticoreError.SqliteStepFailed;
        const indexed_at = c.sqlite3_column_int64(sel_stmt, 12);

        const sanitized_title = try sanitizeInlineTextBorrowedOrAlloc(allocator, title, allow_set);
        defer sanitized_title.deinit(allocator);
        const sanitized_raw = try sanitizePublicMarkdownAlloc(allocator, raw_content, allow_set, true);
        defer allocator.free(sanitized_raw);
        const sanitized_size: i64 = @intCast(sanitized_raw.len);

        _ = c.sqlite3_reset(ins_stmt);
        _ = c.sqlite3_clear_bindings(ins_stmt);

        try c.bindText(ins_stmt, 1, node_id);
        try c.bindText(ins_stmt, 2, rel_path);
        try c.bindText(ins_stmt, 3, sanitized_title.slice);
        try c.bindText(ins_stmt, 4, doc_type);
        try c.bindOptionalText(ins_stmt, 5, project_id);
        try c.bindText(ins_stmt, 6, para_bucket);
        try c.bindText(ins_stmt, 7, tags_json);
        try c.bindText(ins_stmt, 8, sha256_hash);
        try bindInt64(ins_stmt, 9, sanitized_size);
        try bindInt64(ins_stmt, 10, mtime_epoch);
        try c.bindText(ins_stmt, 11, sanitized_raw);
        try bindInt64(ins_stmt, 12, indexed_at);

        try stepDone(ins_stmt);
        exported_count += 1;
    }

    return exported_count;
}

const ChunkProjectionCounts = struct {
    chunks: u32,
    vectors: u32,
};

fn projectPublicChunksAndVectors(
    source_db: *storage.db.Database,
    public_db: *storage.db.Database,
    allocator: std.mem.Allocator,
    allow_set: *const PublicAllowSet,
) !ChunkProjectionCounts {
    const sel_chunks_sql =
        \\SELECT
        \\    c.rowid, c.chunk_id, c.node_id, c.chunk_index, c.title,
        \\    c.heading_path, c.tags_text, c.breadcrumb, c.content, c.visibility
        \\FROM lattice_chunks c
        \\JOIN lattice_nodes n ON n.node_id = c.node_id
        \\WHERE c.visibility = 'public'
        \\  AND n.visibility = 'public'
        \\  AND n.para_bucket != 'archive'
        \\ORDER BY c.node_id ASC, c.chunk_index ASC;
    ;
    const sel_chunks_stmt = try prepareStmt(source_db, sel_chunks_sql);
    defer _ = c.sqlite3_finalize(sel_chunks_stmt);

    const sel_vec_sql = "SELECT embedding FROM chunks_vec WHERE chunk_rowid = ?1;";
    const sel_vec_stmt = try prepareStmt(source_db, sel_vec_sql);
    defer _ = c.sqlite3_finalize(sel_vec_stmt);

    const pub_node_exists_sql = "SELECT 1 FROM lattice_nodes WHERE node_id = ?1;";
    const pub_node_exists_stmt = try prepareStmt(public_db, pub_node_exists_sql);
    defer _ = c.sqlite3_finalize(pub_node_exists_stmt);

    const ins_chunk_sql =
        \\INSERT INTO lattice_chunks (
        \\    chunk_id, node_id, chunk_index, title, heading_path,
        \\    tags_text, breadcrumb, content, visibility
        \\) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'public');
    ;
    const ins_chunk_stmt = try prepareStmt(public_db, ins_chunk_sql);
    defer _ = c.sqlite3_finalize(ins_chunk_stmt);

    const ins_vec_sql = "INSERT INTO chunks_vec (chunk_rowid, embedding) VALUES (?1, ?2);";
    const ins_vec_stmt = try prepareStmt(public_db, ins_vec_sql);
    defer _ = c.sqlite3_finalize(ins_vec_stmt);

    const expected_vec_bytes: c_int = @intCast(@sizeOf([types.EMBEDDING_DIM]f32));

    var counts: ChunkProjectionCounts = .{ .chunks = 0, .vectors = 0 };

    while (true) {
        const rc = c.sqlite3_step(sel_chunks_stmt);
        if (rc == c.SQLITE_DONE) break;
        if (rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

        const source_chunk_rowid = c.sqlite3_column_int64(sel_chunks_stmt, 0);
        const chunk_id = c.columnTextSlice(sel_chunks_stmt, 1) orelse return types.LaticoreError.SqliteStepFailed;
        const node_id = c.columnTextSlice(sel_chunks_stmt, 2) orelse return types.LaticoreError.SqliteStepFailed;
        const chunk_index = c.sqlite3_column_int64(sel_chunks_stmt, 3);
        const title = c.columnTextSlice(sel_chunks_stmt, 4) orelse return types.LaticoreError.SqliteStepFailed;
        const heading_path = c.columnTextSlice(sel_chunks_stmt, 5) orelse return types.LaticoreError.SqliteStepFailed;
        const tags_text = c.columnTextSlice(sel_chunks_stmt, 6) orelse return types.LaticoreError.SqliteStepFailed;
        const breadcrumb = c.columnTextSlice(sel_chunks_stmt, 7) orelse return types.LaticoreError.SqliteStepFailed;
        const content = c.columnTextSlice(sel_chunks_stmt, 8) orelse return types.LaticoreError.SqliteStepFailed;
        const vis = types.Visibility.parseFailClosed(c.columnTextSlice(sel_chunks_stmt, 9));
        if (vis != .public) {
            return types.LaticoreError.PrivacyGateViolation;
        }

        if (!try nodeExistsInPublicDb(pub_node_exists_stmt, node_id)) {
            continue;
        }

        const sanitized_title = try sanitizeInlineTextBorrowedOrAlloc(allocator, title, allow_set);
        defer sanitized_title.deinit(allocator);
        const sanitized_heading = try sanitizeInlineTextBorrowedOrAlloc(allocator, heading_path, allow_set);
        defer sanitized_heading.deinit(allocator);
        const sanitized_breadcrumb = try sanitizeInlineTextBorrowedOrAlloc(allocator, breadcrumb, allow_set);
        defer sanitized_breadcrumb.deinit(allocator);
        const sanitized_content = try sanitizePublicMarkdownAlloc(allocator, content, allow_set, false);
        defer allocator.free(sanitized_content);

        _ = c.sqlite3_reset(ins_chunk_stmt);
        _ = c.sqlite3_clear_bindings(ins_chunk_stmt);

        try c.bindText(ins_chunk_stmt, 1, chunk_id);
        try c.bindText(ins_chunk_stmt, 2, node_id);
        try bindInt64(ins_chunk_stmt, 3, chunk_index);
        try c.bindText(ins_chunk_stmt, 4, sanitized_title.slice);
        try c.bindText(ins_chunk_stmt, 5, sanitized_heading.slice);
        try c.bindText(ins_chunk_stmt, 6, tags_text);
        try c.bindText(ins_chunk_stmt, 7, sanitized_breadcrumb.slice);
        try c.bindText(ins_chunk_stmt, 8, sanitized_content);

        try stepDone(ins_chunk_stmt);
        const public_chunk_rowid = c.sqlite3_last_insert_rowid(public_db.handle);
        counts.chunks += 1;

        // Copy matching 512-d f32 embedding under the newly assigned dense public_chunk_rowid.
        _ = c.sqlite3_reset(sel_vec_stmt);
        _ = c.sqlite3_clear_bindings(sel_vec_stmt);
        try bindInt64(sel_vec_stmt, 1, source_chunk_rowid);

        const vec_rc = c.sqlite3_step(sel_vec_stmt);
        if (vec_rc == c.SQLITE_ROW) {
            const blob_ptr = c.sqlite3_column_blob(sel_vec_stmt, 0);
            const blob_len = c.sqlite3_column_bytes(sel_vec_stmt, 0);
            if (blob_ptr == null or blob_len != expected_vec_bytes) {
                return types.LaticoreError.EmbeddingDimMismatch;
            }

            _ = c.sqlite3_reset(ins_vec_stmt);
            _ = c.sqlite3_clear_bindings(ins_vec_stmt);
            try bindInt64(ins_vec_stmt, 1, public_chunk_rowid);
            if (c.sqlite3_bind_blob(ins_vec_stmt, 2, blob_ptr, blob_len, c.SQLITE_TRANSIENT) != c.SQLITE_OK) {
                return types.LaticoreError.SqliteBindFailed;
            }
            try stepDone(ins_vec_stmt);
            counts.vectors += 1;
        } else if (vec_rc != c.SQLITE_DONE) {
            return types.LaticoreError.SqliteStepFailed;
        }
    }

    return counts;
}

fn projectPublicEdges(
    source_db: *storage.db.Database,
    public_db: *storage.db.Database,
) !u32 {
    const sel_sql =
        \\SELECT
        \\    e.source_node_id, e.target_node_id, e.relation_type
        \\FROM lattice_edges e
        \\JOIN lattice_nodes src ON src.node_id = e.source_node_id
        \\JOIN lattice_nodes dst ON dst.node_id = e.target_node_id
        \\WHERE src.visibility = 'public'
        \\  AND dst.visibility = 'public'
        \\  AND src.para_bucket != 'archive'
        \\  AND dst.para_bucket != 'archive'
        \\ORDER BY e.source_node_id ASC, e.target_node_id ASC, e.relation_type ASC;
    ;
    const sel_stmt = try prepareStmt(source_db, sel_sql);
    defer _ = c.sqlite3_finalize(sel_stmt);

    const pub_node_exists_sql = "SELECT 1 FROM lattice_nodes WHERE node_id = ?1;";
    const pub_node_exists_stmt = try prepareStmt(public_db, pub_node_exists_sql);
    defer _ = c.sqlite3_finalize(pub_node_exists_stmt);

    const ins_sql =
        \\INSERT INTO lattice_edges (source_node_id, target_node_id, relation_type, is_resolved)
        \\VALUES (?1, ?2, ?3, 1);
    ;
    const ins_stmt = try prepareStmt(public_db, ins_sql);
    defer _ = c.sqlite3_finalize(ins_stmt);

    var exported_edges: u32 = 0;

    while (true) {
        const rc = c.sqlite3_step(sel_stmt);
        if (rc == c.SQLITE_DONE) break;
        if (rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

        const source_node_id = c.columnTextSlice(sel_stmt, 0) orelse return types.LaticoreError.SqliteStepFailed;
        const target_node_id = c.columnTextSlice(sel_stmt, 1) orelse return types.LaticoreError.SqliteStepFailed;
        const relation_type = c.columnTextSlice(sel_stmt, 2) orelse return types.LaticoreError.SqliteStepFailed;

        if (!try nodeExistsInPublicDb(pub_node_exists_stmt, source_node_id)) continue;
        if (!try nodeExistsInPublicDb(pub_node_exists_stmt, target_node_id)) continue;

        _ = c.sqlite3_reset(ins_stmt);
        _ = c.sqlite3_clear_bindings(ins_stmt);

        try c.bindText(ins_stmt, 1, source_node_id);
        try c.bindText(ins_stmt, 2, target_node_id);
        try c.bindText(ins_stmt, 3, relation_type);

        try stepDone(ins_stmt);
        exported_edges += 1;
    }

    return exported_edges;
}

fn projectPublicTraces(
    source_db: *storage.db.Database,
    public_db: *storage.db.Database,
    allocator: std.mem.Allocator,
    allow_set: *const PublicAllowSet,
) !u32 {
    const sel_sql =
        \\SELECT
        \\    t.trace_id, t.node_id, t.project_id, t.input_snapshot, t.agent_proposal,
        \\    t.verdict, t.rationale, t.error_weight, t.status,
        \\    CASE
        \\        WHEN t.superseded_by IS NOT NULL AND (
        \\            EXISTS (
        \\                SELECT 1 FROM decision_traces st
        \\                JOIN lattice_nodes sn ON sn.node_id = st.node_id
        \\                WHERE st.trace_id = t.superseded_by
        \\                  AND st.visibility = 'public'
        \\                  AND sn.visibility = 'public'
        \\                  AND sn.para_bucket != 'archive'
        \\            )
        \\            OR EXISTS (
        \\                SELECT 1 FROM lattice_nodes sn2
        \\                WHERE sn2.node_id = t.superseded_by
        \\                  AND sn2.visibility = 'public'
        \\                  AND sn2.para_bucket != 'archive'
        \\            )
        \\        ) THEN t.superseded_by
        \\        ELSE NULL
        \\    END AS safe_superseded_by,
        \\    t.visibility, t.created_at
        \\FROM decision_traces t
        \\JOIN lattice_nodes n ON n.node_id = t.node_id
        \\WHERE t.visibility = 'public'
        \\  AND n.visibility = 'public'
        \\  AND n.para_bucket != 'archive'
        \\ORDER BY t.trace_id ASC;
    ;
    const sel_stmt = try prepareStmt(source_db, sel_sql);
    defer _ = c.sqlite3_finalize(sel_stmt);

    const pub_node_exists_sql = "SELECT 1 FROM lattice_nodes WHERE node_id = ?1;";
    const pub_node_exists_stmt = try prepareStmt(public_db, pub_node_exists_sql);
    defer _ = c.sqlite3_finalize(pub_node_exists_stmt);

    const ins_sql =
        \\INSERT INTO decision_traces (
        \\    trace_id, node_id, project_id, input_snapshot, agent_proposal,
        \\    verdict, rationale, error_weight, status, superseded_by,
        \\    visibility, created_at
        \\) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'public', ?11);
    ;
    const ins_stmt = try prepareStmt(public_db, ins_sql);
    defer _ = c.sqlite3_finalize(ins_stmt);

    var exported_traces: u32 = 0;

    while (true) {
        const rc = c.sqlite3_step(sel_stmt);
        if (rc == c.SQLITE_DONE) break;
        if (rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

        const trace_id = c.columnTextSlice(sel_stmt, 0) orelse return types.LaticoreError.SqliteStepFailed;
        const node_id = c.columnTextSlice(sel_stmt, 1) orelse return types.LaticoreError.SqliteStepFailed;
        const project_id = c.columnTextSlice(sel_stmt, 2);
        const input_snapshot = c.columnTextSlice(sel_stmt, 3) orelse return types.LaticoreError.SqliteStepFailed;
        const agent_proposal = c.columnTextSlice(sel_stmt, 4) orelse return types.LaticoreError.SqliteStepFailed;
        const verdict = c.columnTextSlice(sel_stmt, 5) orelse return types.LaticoreError.SqliteStepFailed;
        const rationale = c.columnTextSlice(sel_stmt, 6) orelse return types.LaticoreError.SqliteStepFailed;
        const error_weight = c.sqlite3_column_double(sel_stmt, 7);
        const status = c.columnTextSlice(sel_stmt, 8) orelse return types.LaticoreError.SqliteStepFailed;
        const superseded_by = c.columnTextSlice(sel_stmt, 9);
        const vis = types.Visibility.parseFailClosed(c.columnTextSlice(sel_stmt, 10));
        if (vis != .public) {
            return types.LaticoreError.PrivacyGateViolation;
        }
        const created_at = c.sqlite3_column_int64(sel_stmt, 11);

        if (!try nodeExistsInPublicDb(pub_node_exists_stmt, node_id)) continue;

        const clean_snap = try sanitizeInlineTextBorrowedOrAlloc(allocator, input_snapshot, allow_set);
        defer clean_snap.deinit(allocator);
        const clean_prop = try sanitizeInlineTextBorrowedOrAlloc(allocator, agent_proposal, allow_set);
        defer clean_prop.deinit(allocator);
        const clean_rat = try sanitizeInlineTextBorrowedOrAlloc(allocator, rationale, allow_set);
        defer clean_rat.deinit(allocator);

        _ = c.sqlite3_reset(ins_stmt);
        _ = c.sqlite3_clear_bindings(ins_stmt);

        try c.bindText(ins_stmt, 1, trace_id);
        try c.bindText(ins_stmt, 2, node_id);
        try c.bindOptionalText(ins_stmt, 3, project_id);
        try c.bindText(ins_stmt, 4, clean_snap.slice);
        try c.bindText(ins_stmt, 5, clean_prop.slice);
        try c.bindText(ins_stmt, 6, verdict);
        try c.bindText(ins_stmt, 7, clean_rat.slice);
        try bindDouble(ins_stmt, 8, error_weight);
        try c.bindText(ins_stmt, 9, status);
        try c.bindOptionalText(ins_stmt, 10, superseded_by);
        try bindInt64(ins_stmt, 11, created_at);

        try stepDone(ins_stmt);
        exported_traces += 1;
    }

    return exported_traces;
}

fn writePublicGraphJson(
    public_db: *storage.db.Database,
    allocator: std.mem.Allocator,
    io: std.Io,
    out_dir_handle: std.Io.Dir,
    tmp_json_name: []const u8,
) !void {
    var json_buf: std.Io.Writer.Allocating = .init(allocator);
    defer json_buf.deinit();

    var jw: std.json.Stringify = .{
        .writer = &json_buf.writer,
        .options = .{ .whitespace = .indent_2 },
    };

    const schema_ver_opt = try public_db.getMetaAlloc(allocator, "schema_version");
    defer if (schema_ver_opt) |sv| allocator.free(sv);
    const schema_ver = schema_ver_opt orelse types.SCHEMA_VERSION;

    try jw.beginObject();

    try jw.objectField("schema_version");
    try jw.write(schema_ver);

    // 1. Lexicographically sorted nodes (omitting raw_content, sha256_hash, mtime_epoch, and rel_path).
    try jw.objectField("nodes");
    try jw.beginArray();
    {
        const nodes_sql =
            \\SELECT node_id, title, doc_type, project_id, para_bucket, tags_json
            \\FROM lattice_nodes
            \\WHERE visibility = 'public'
            \\ORDER BY node_id ASC;
        ;
        const stmt = try prepareStmt(public_db, nodes_sql);
        defer _ = c.sqlite3_finalize(stmt);

        while (true) {
            const rc = c.sqlite3_step(stmt);
            if (rc == c.SQLITE_DONE) break;
            if (rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

            const node_id = c.columnTextSlice(stmt, 0) orelse return types.LaticoreError.SqliteStepFailed;
            const title = c.columnTextSlice(stmt, 1) orelse return types.LaticoreError.SqliteStepFailed;
            const doc_type = c.columnTextSlice(stmt, 2) orelse return types.LaticoreError.SqliteStepFailed;
            const project_id = c.columnTextSlice(stmt, 3);
            const para_bucket = c.columnTextSlice(stmt, 4) orelse return types.LaticoreError.SqliteStepFailed;
            const tags_json = c.columnTextSlice(stmt, 5) orelse "[]";

            const cluster_id: []const u8 = if (project_id) |pid|
                (if (pid.len > 0) pid else para_bucket)
            else
                para_bucket;

            try jw.beginObject();
            try jw.objectField("id");
            try jw.write(node_id);
            try jw.objectField("title");
            try jw.write(title);
            try jw.objectField("doc_type");
            try jw.write(doc_type);
            try jw.objectField("project_id");
            try jw.write(project_id);
            try jw.objectField("cluster_id");
            try jw.write(cluster_id);
            try jw.objectField("tags");
            try writeParsedTagsArray(&jw, allocator, tags_json);
            try jw.endObject();
        }
    }
    try jw.endArray();

    // 2. Lexicographically sorted public->public edges.
    try jw.objectField("edges");
    try jw.beginArray();
    {
        const edges_sql =
            \\SELECT source_node_id, target_node_id, relation_type
            \\FROM lattice_edges
            \\WHERE is_resolved = 1
            \\ORDER BY source_node_id ASC, target_node_id ASC, relation_type ASC;
        ;
        const stmt = try prepareStmt(public_db, edges_sql);
        defer _ = c.sqlite3_finalize(stmt);

        while (true) {
            const rc = c.sqlite3_step(stmt);
            if (rc == c.SQLITE_DONE) break;
            if (rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

            const source_id = c.columnTextSlice(stmt, 0) orelse return types.LaticoreError.SqliteStepFailed;
            const target_id = c.columnTextSlice(stmt, 1) orelse return types.LaticoreError.SqliteStepFailed;
            const relation_type = c.columnTextSlice(stmt, 2) orelse return types.LaticoreError.SqliteStepFailed;

            try jw.beginObject();
            try jw.objectField("source");
            try jw.write(source_id);
            try jw.objectField("target");
            try jw.write(target_id);
            try jw.objectField("relation_type");
            try jw.write(relation_type);
            try jw.endObject();
        }
    }
    try jw.endArray();

    // 3. Lexicographically sorted cluster summaries.
    try jw.objectField("clusters");
    try jw.beginArray();
    {
        const clusters_sql =
            \\SELECT
            \\    CASE
            \\        WHEN project_id IS NOT NULL AND project_id != '' THEN project_id
            \\        ELSE para_bucket
            \\    END AS cluster_id,
            \\    COUNT(*) AS node_count
            \\FROM lattice_nodes
            \\WHERE visibility = 'public'
            \\GROUP BY cluster_id
            \\ORDER BY cluster_id ASC;
        ;
        const stmt = try prepareStmt(public_db, clusters_sql);
        defer _ = c.sqlite3_finalize(stmt);

        while (true) {
            const rc = c.sqlite3_step(stmt);
            if (rc == c.SQLITE_DONE) break;
            if (rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

            const cluster_id = c.columnTextSlice(stmt, 0) orelse return types.LaticoreError.SqliteStepFailed;
            const node_count = c.sqlite3_column_int64(stmt, 1);

            try jw.beginObject();
            try jw.objectField("id");
            try jw.write(cluster_id);
            try jw.objectField("node_count");
            try jw.write(node_count);
            try jw.endObject();
        }
    }
    try jw.endArray();

    try jw.endObject();
    try json_buf.writer.writeByte('\n');

    try out_dir_handle.writeFile(io, .{
        .sub_path = tmp_json_name,
        .data = json_buf.written(),
    });
}

fn writeParsedTagsArray(
    jw: *std.json.Stringify,
    allocator: std.mem.Allocator,
    tags_json: []const u8,
) !void {
    const trimmed = std.mem.trim(u8, tags_json, " \t\r\n");
    if (trimmed.len == 0 or std.mem.eql(u8, trimmed, "[]")) {
        try jw.beginArray();
        try jw.endArray();
        return;
    }

    const parsed = std.json.parseFromSlice([]const []const u8, allocator, trimmed, .{}) catch {
        try jw.beginArray();
        try jw.endArray();
        return;
    };
    defer parsed.deinit();

    try jw.beginArray();
    for (parsed.value) |tag| {
        try jw.write(tag);
    }
    try jw.endArray();
}

const PublicGraphJsonDoc = struct {
    schema_version: []const u8,
    nodes: []const struct {
        id: []const u8,
        title: []const u8,
        doc_type: []const u8,
        project_id: ?[]const u8 = null,
        cluster_id: []const u8,
        tags: []const []const u8,
    },
    edges: []const struct {
        source: []const u8,
        target: []const u8,
        relation_type: []const u8,
    },
    clusters: []const struct {
        id: []const u8,
        node_count: u32,
    },
};

fn verifyPublicGraphJsonArtifact(
    allocator: std.mem.Allocator,
    io: std.Io,
    out_dir_handle: std.Io.Dir,
    json_filename: []const u8,
    expected_report: ExportReport,
) !void {
    const raw_bytes = try out_dir_handle.readFileAlloc(io, json_filename, allocator, .limited(64 * 1024 * 1024));
    defer allocator.free(raw_bytes);

    var parsed = std.json.parseFromSlice(PublicGraphJsonDoc, allocator, raw_bytes, .{
        .ignore_unknown_fields = false,
    }) catch return types.LaticoreError.PrivacyGateViolation;
    defer parsed.deinit();

    const doc = parsed.value;
    if (!std.mem.eql(u8, doc.schema_version, types.SCHEMA_VERSION)) {
        return types.LaticoreError.PrivacyGateViolation;
    }
    if (doc.nodes.len != expected_report.public_nodes) {
        return types.LaticoreError.PrivacyGateViolation;
    }
    if (doc.edges.len != expected_report.public_edges) {
        return types.LaticoreError.PrivacyGateViolation;
    }

    var node_ids: std.StringHashMapUnmanaged(void) = .empty;
    defer node_ids.deinit(allocator);

    for (doc.nodes, 0..) |n, idx| {
        if (std.mem.eql(u8, n.cluster_id, "areas") or std.mem.eql(u8, n.cluster_id, "archive")) {
            return types.LaticoreError.PrivacyGateViolation;
        }
        if (idx > 0 and std.mem.order(u8, doc.nodes[idx - 1].id, n.id) != .lt) {
            return types.LaticoreError.PrivacyGateViolation;
        }
        try node_ids.put(allocator, n.id, {});
    }

    for (doc.edges) |e| {
        if (!node_ids.contains(e.source) or !node_ids.contains(e.target)) {
            return types.LaticoreError.PrivacyGateViolation;
        }
    }

    var cluster_node_sum: u32 = 0;
    for (doc.clusters, 0..) |cl, idx| {
        if (idx > 0 and std.mem.order(u8, doc.clusters[idx - 1].id, cl.id) != .lt) {
            return types.LaticoreError.PrivacyGateViolation;
        }
        cluster_node_sum += cl.node_count;
    }
    if (cluster_node_sum != expected_report.public_nodes) {
        return types.LaticoreError.PrivacyGateViolation;
    }
}

fn nodeExistsInPublicDb(stmt: *c.sqlite3_stmt, node_id: []const u8) !bool {
    _ = c.sqlite3_reset(stmt);
    _ = c.sqlite3_clear_bindings(stmt);
    try c.bindText(stmt, 1, node_id);
    const rc = c.sqlite3_step(stmt);
    if (rc == c.SQLITE_ROW) return true;
    if (rc == c.SQLITE_DONE) return false;
    return types.LaticoreError.SqliteStepFailed;
}

fn querySingleCount(database: *storage.db.Database, sql: []const u8) !i64 {
    const stmt = try prepareStmt(database, sql);
    defer _ = c.sqlite3_finalize(stmt);

    if (c.sqlite3_step(stmt) != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;
    return c.sqlite3_column_int64(stmt, 0);
}

fn prepareStmt(database: *storage.db.Database, sql: []const u8) types.LaticoreError!*c.sqlite3_stmt {
    var raw_stmt: ?*c.sqlite3_stmt = null;
    const rc = c.sqlite3_prepare_v2(database.handle, sql.ptr, @intCast(sql.len), &raw_stmt, null);
    if (rc != c.SQLITE_OK or raw_stmt == null) {
        return types.LaticoreError.SqlitePrepareFailed;
    }
    return raw_stmt.?;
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

fn isSafeArtifactFilename(name: []const u8) bool {
    if (name.len == 0) return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    if (std.mem.findScalar(u8, name, '/') != null) return false;
    if (std.mem.findScalar(u8, name, '\\') != null) return false;
    if (std.mem.findScalar(u8, name, ':') != null) return false;
    return true;
}

fn isNonExportableVaultPath(rel_path: []const u8) bool {
    const seg = leadingVaultSegment(rel_path);
    return std.mem.eql(u8, seg, "04_Archive") or
        std.mem.eql(u8, seg, "00_Inbox") or
        std.mem.eql(u8, seg, "88_Directives");
}

fn hasRawHostPathPrefix(rel_path: []const u8) bool {
    const trimmed = std.mem.trim(u8, rel_path, " \t\r\n");
    if (trimmed.len == 0) return true;
    if (std.Io.Dir.path.isAbsolute(trimmed)) return true;
    if (std.mem.findScalar(u8, trimmed, ':') != null) return true;
    if (trimmed[0] == '/' or trimmed[0] == '\\') return true;

    var it = std.mem.tokenizeAny(u8, trimmed, "/\\");
    while (it.next()) |seg| {
        if (std.mem.eql(u8, seg, "..")) return true;
    }
    return false;
}

fn containsRawHostPathFragment(text: []const u8) bool {
    if (std.mem.find(u8, text, ":\\") != null) return true;
    if (std.mem.find(u8, text, ":/") != null) return true;
    if (std.mem.find(u8, text, "\\Users\\") != null) return true;
    if (std.mem.find(u8, text, "/Users/") != null) return true;
    return false;
}

fn leadingVaultSegment(rel_path: []const u8) []const u8 {
    var s = std.mem.trim(u8, rel_path, " \t\r\n");
    while (true) {
        if (std.mem.cutPrefix(u8, s, "./")) |rest| {
            s = rest;
        } else if (std.mem.cutPrefix(u8, s, ".\\")) |rest| {
            s = rest;
        } else if (std.mem.cutPrefix(u8, s, "/")) |rest| {
            s = rest;
        } else if (std.mem.cutPrefix(u8, s, "\\")) |rest| {
            s = rest;
        } else {
            break;
        }
    }
    const slash_idx = std.mem.findScalar(u8, s, '/');
    const bslash_idx = std.mem.findScalar(u8, s, '\\');
    const end_idx = if (slash_idx) |si|
        if (bslash_idx) |bi| @min(si, bi) else si
    else
        bslash_idx orelse s.len;
    return s[0..end_idx];
}

fn ensureDirExists(io: std.Io, dir_path: []const u8) !void {
    if (dir_path.len == 0) return types.LaticoreError.InvalidCliUsage;
    var comp_it = std.Io.Dir.path.componentIterator(dir_path);
    if (comp_it.last() == null) return;
    try std.Io.Dir.cwd().createDirPath(io, dir_path);
}

fn unlinkDbBundleIgnoreMissing(
    allocator: std.mem.Allocator,
    io: std.Io,
    dir: std.Io.Dir,
    db_filename: []const u8,
) !void {
    deleteFileIgnoreMissing(dir, io, db_filename);
    try unlinkDbSidecarsIgnoreMissing(allocator, io, dir, db_filename);
}

fn unlinkDbSidecarsIgnoreMissing(
    allocator: std.mem.Allocator,
    io: std.Io,
    dir: std.Io.Dir,
    db_filename: []const u8,
) !void {
    var stack_buf: [1024]u8 = undefined;
    var bfa = std.heap.BufferFirstAllocator.init(&stack_buf, allocator);
    const bfa_alloc = bfa.allocator();

    inline for (.{ "-wal", "-shm", "-journal" }) |suffix| {
        const sidecar = try bfa_alloc.print("{s}{s}", .{ db_filename, suffix });
        defer bfa_alloc.free(sidecar);
        deleteFileIgnoreMissing(dir, io, sidecar);
    }
}

fn deleteFileIgnoreMissing(dir: std.Io.Dir, io: std.Io, sub_path: []const u8) void {
    dir.deleteFile(io, sub_path) catch |err| switch (err) {
        error.FileNotFound => {},
        else => {},
    };
}

test "exportPublicArtifacts rejects non-read-only source_db and exports zero-public vault cleanly" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var dir_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buf);
    const base_dir = dir_buf[0..dir_len];

    const src_db_path = try std.Io.Dir.path.join(allocator, &.{ base_dir, "sovereign.db" });
    defer allocator.free(src_db_path);
    const out_dir = try std.Io.Dir.path.join(allocator, &.{ base_dir, "public_out" });
    defer allocator.free(out_dir);

    {
        var rw_db = try storage.db.Database.open(allocator, src_db_path, .read_write_create);
        defer rw_db.close();
        try rw_db.initSchema();

        const priv_node: types.NodeRecord = .{
            .node_id = "priv_only_node",
            .rel_path = "01_Projects/lati_core/secret.md",
            .title = "Confidential Spec",
            .doc_type = "spec",
            .project_id = "lati_core",
            .para_bucket = "projects",
            .visibility = .private,
            .tags_json = "[\"secret_tag\"]",
            .sha256_hash = "1111111111111111111111111111111111111111111111111111111111111111",
            .file_size = 42,
            .mtime_epoch = 1000,
            .raw_content = "SECRET_PRIVATE_CANARY_000",
            .indexed_at = 1000,
        };
        const priv_chunks = [_]types.ChunkDraft{.{
            .chunk_index = 0,
            .title = "Confidential Spec",
            .heading_path = "root",
            .tags_text = "secret_tag",
            .breadcrumb = "[doc: priv_only_node]",
            .content = "SECRET_PRIVATE_CANARY_000",
        }};
        const ids = try storage.graph_repo.upsertNodeBundle(&rw_db, allocator, priv_node, &priv_chunks, &.{}, null);
        defer allocator.free(ids);

        // Passing a writable source_db MUST fail closed immediately.
        try std.testing.expectError(
            types.LaticoreError.PrivacyGateViolation,
            exportPublicArtifacts(&rw_db, allocator, io, .{ .out_dir = out_dir }),
        );
    }

    var ro_src = try storage.db.Database.open(allocator, src_db_path, .read_only);
    defer ro_src.close();

    const report = try exportPublicArtifacts(&ro_src, allocator, io, .{ .out_dir = out_dir });
    try std.testing.expectEqual(@as(u32, 0), report.public_nodes);
    try std.testing.expectEqual(@as(u32, 0), report.public_chunks);
    try std.testing.expectEqual(@as(u32, 0), report.public_vectors);
    try std.testing.expectEqual(@as(u32, 0), report.public_edges);
    try std.testing.expectEqual(@as(u32, 0), report.public_traces);

    const out_db_path = try std.Io.Dir.path.join(allocator, &.{ out_dir, "public_lattice.db" });
    defer allocator.free(out_db_path);
    try verifyZeroPrivateLeakage(allocator, out_db_path);

    var out_dir_h = try std.Io.Dir.cwd().openDir(io, out_dir, .{});
    defer out_dir_h.close(io);
    const json_bytes = try out_dir_h.readFileAlloc(io, "public_graph.json", allocator, .limited(1024 * 1024));
    defer allocator.free(json_bytes);
    try std.testing.expect(std.mem.find(u8, json_bytes, "\"nodes\": []") != null);
    try std.testing.expect(std.mem.find(u8, json_bytes, "\"edges\": []") != null);
    try std.testing.expect(std.mem.find(u8, json_bytes, "\"clusters\": []") != null);
    try std.testing.expect(std.mem.find(u8, json_bytes, "SECRET_PRIVATE_CANARY_000") == null);

    const db_bytes = try out_dir_h.readFileAlloc(io, "public_lattice.db", allocator, .limited(16 * 1024 * 1024));
    defer allocator.free(db_bytes);
    try std.testing.expect(std.mem.find(u8, db_bytes, "SECRET_PRIVATE_CANARY_000") == null);
    try std.testing.expect(std.mem.find(u8, db_bytes, "priv_only_node") == null);
}

test "verifyZeroPrivateLeakage catches tampered private rows and tampered 02_Areas source rows" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var dir_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buf);
    const base_dir = dir_buf[0..dir_len];

    const tampered_src_path = try std.Io.Dir.path.join(allocator, &.{ base_dir, "tampered_src.db" });
    defer allocator.free(tampered_src_path);
    const out_dir = try std.Io.Dir.path.join(allocator, &.{ base_dir, "tampered_out" });
    defer allocator.free(out_dir);

    {
        var rw_db = try storage.db.Database.open(allocator, tampered_src_path, .read_write_create);
        defer rw_db.close();
        try rw_db.initSchema();
        // Bypass frontmatter parser and force a 02_Areas path with visibility='public' in SQLite.
        try rw_db.execSql(
            \\INSERT INTO lattice_nodes (
            \\    node_id, rel_path, title, doc_type, para_bucket, visibility,
            \\    tags_json, sha256_hash, file_size, mtime_epoch, raw_content, indexed_at
            \\) VALUES (
            \\    'breach_area_node', '02_Areas/employer/secret.md', 'Breach', 'note', 'projects', 'public',
            \\    '[]', '2222', 10, 1000, 'AREA_BREACH_PAYLOAD', 1000
            \\);
        );
    }

    {
        var ro_tampered = try storage.db.Database.open(allocator, tampered_src_path, .read_only);
        defer ro_tampered.close();

        try std.testing.expectError(
            types.LaticoreError.PrivacyGateViolation,
            exportPublicArtifacts(&ro_tampered, allocator, io, .{ .out_dir = out_dir }),
        );
    }

    // Confirm Fail-Closed teardown left neither final artifacts nor .tmp files behind.
    var out_dir_h = try std.Io.Dir.cwd().openDir(io, out_dir, .{});
    defer out_dir_h.close(io);
    try std.testing.expectError(error.FileNotFound, out_dir_h.statFile(io, "public_lattice.db", .{}));
    try std.testing.expectError(error.FileNotFound, out_dir_h.statFile(io, "public_graph.json", .{}));
    try std.testing.expectError(error.FileNotFound, out_dir_h.statFile(io, "public_lattice.db.tmp", .{}));
    try std.testing.expectError(error.FileNotFound, out_dir_h.statFile(io, "public_graph.json.tmp", .{}));
}
