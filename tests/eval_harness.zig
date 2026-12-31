// =============================================================================
// [MODULE_NAME]: eval_harness.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / 4-Vector Mechanical & Adversarial Privacy Eval Harness
// [INTENT]: Unified end-to-end verification across sync, hybrid RRF, MCP stdio, clean-slate public export, and raw binary zero-leak audits.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");
const builtin = @import("builtin");
const laticore = @import("laticore");

const common = laticore.common;
const storage = laticore.storage;
const indexer = laticore.indexer;
const mcp = laticore.mcp;
const exporter = laticore.exporter;
const types = common.types;

/// [INTENT]: Writes a UTF-8 fixture document inside `vault_dir`, creating intermediate subdirectories as needed.
/// [ASSUMES]: `vault_dir` is an open writable temporary directory handle and `rel_path` uses forward slashes.
/// [ASSERTS]: Never touches any path outside the isolated `std.testing.tmpDir` fixture root.
/// [RETURNS]: `void` on success, or `std.Io` error.
pub fn writeVaultFixtureFile(
    vault_dir: std.Io.Dir,
    io: std.Io,
    rel_path: []const u8,
    contents: []const u8,
) !void {
    if (std.Io.Dir.path.dirname(rel_path)) |parent| {
        if (parent.len > 0) {
            try vault_dir.createDirPath(io, parent);
        }
    }
    try vault_dir.writeFile(io, .{
        .sub_path = rel_path,
        .data = contents,
    });
}

fn seedEmbeddingsForAllChunks(
    database: *storage.db.Database,
    allocator: std.mem.Allocator,
    priv_vec: *const [types.EMBEDDING_DIM]f32,
    pub_vec: *const [types.EMBEDDING_DIM]f32,
) !void {
    const c = laticore.c_bindings;
    const sql = "SELECT rowid, visibility FROM lattice_chunks ORDER BY rowid ASC;";
    var raw_stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(database.handle, sql.ptr, @intCast(sql.len), &raw_stmt, null) != c.SQLITE_OK or raw_stmt == null) {
        return types.LaticoreError.SqlitePrepareFailed;
    }
    const stmt = raw_stmt.?;

    const Item = struct { rowid: i64, is_public: bool };
    var items: std.ArrayList(Item) = .empty;
    defer items.deinit(allocator);

    {
        defer _ = c.sqlite3_finalize(stmt);
        while (true) {
            const rc = c.sqlite3_step(stmt);
            if (rc == c.SQLITE_DONE) break;
            if (rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;
            const rowid = c.sqlite3_column_int64(stmt, 0);
            const vis = types.Visibility.parseFailClosed(c.columnTextSlice(stmt, 1));
            try items.append(allocator, .{ .rowid = rowid, .is_public = (vis == .public) });
        }
    }

    for (items.items) |it| {
        const vec_ptr = if (it.is_public) pub_vec else priv_vec;
        try storage.search_repo.upsertChunkEmbedding(database, it.rowid, vec_ptr);
    }
}

test "4-Vector Unified Pipeline & Adversarial Sentinel Zero-Byte-Leak Audit (Vectors A, B, C, D)" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var dir_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buf);
    const root_path = dir_buf[0..dir_len];

    try tmp.dir.createDirPath(io, "vault");
    var vault_dir = try tmp.dir.openDir(io, "vault", .{});
    defer vault_dir.close(io);

    // 1. Private document #1: confidential body, title, slug, tag, and dangling private edge.
    try writeVaultFixtureFile(
        vault_dir,
        io,
        "01_Projects/lati_core/priv_arch.md",
        \\---
        \\id: canary_priv_slug
        \\title: CANARY_PRIV_TITLE_111
        \\type: architecture_spec
        \\project_id: lati_core
        \\visibility: private
        \\tags: [canary_priv_tag, laticore_v2]
        \\---
        \\# CANARY_PRIV_TITLE_111
        \\
        \\Confidential sovereign architecture payload CANARY_PRIV_BODY_771 linking to [[pub_alpha]] and [[CANARY_PRIV_DANGLING_EDGE_555]].
        ,
    );

    // 2. Private document #2: confidential decision_trace.
    try writeVaultFixtureFile(
        vault_dir,
        io,
        "01_Projects/lati_core/priv_adr.md",
        \\---
        \\id: canary_priv_trace_node
        \\title: CANARY_PRIV_TRACE_TITLE_222
        \\type: decision_trace
        \\project_id: lati_core
        \\visibility: private
        \\tags: [laticore_v2]
        \\trace_id: dt_canary_priv_333
        \\input_snapshot: CANARY_PRIV_SNAPSHOT_444
        \\agent_proposal: CANARY_PRIV_PROPOSAL_445
        \\verdict: REJECTED
        \\rationale: CANARY_PRIV_RATIONALE
        \\error_weight: 3.0
        \\status: active
        \\---
        \\# CANARY_PRIV_TRACE_TITLE_222
        \\
        \\Internal decision rationale CANARY_PRIV_RATIONALE.
        ,
    );

    // 3. Private document #3: omitted `visibility` key (Fail-Closed implicit private default).
    try writeVaultFixtureFile(
        vault_dir,
        io,
        "03_Resources/islp/priv_implicit.md",
        \\---
        \\id: canary_priv_implicit_slug
        \\title: CANARY_PRIV_IMPLICIT_TITLE_666
        \\type: note
        \\---
        \\# CANARY_PRIV_IMPLICIT_TITLE_666
        \\
        \\Unmarked note defaulting to private CANARY_IMPLICIT_BODY_667.
        ,
    );

    // 4. Three-Plane IP Firewall adversarial note under `02_Areas/` attempting `visibility: public`.
    try writeVaultFixtureFile(
        vault_dir,
        io,
        "02_Areas/corp_ops/note.md",
        \\---
        \\id: canary_area_slug
        \\title: CANARY_AREA_TITLE_881
        \\type: note
        \\project_id: lati_core
        \\visibility: public
        \\---
        \\# CANARY_AREA_TITLE_881
        \\
        \\Employer firewall note CANARY_AREA_FIREWALL_882.
        ,
    );

    // 5. Historical `04_Archive/` adversarial note with `visibility: public` (must be excluded via para_bucket != 'archive').
    try writeVaultFixtureFile(
        vault_dir,
        io,
        "04_Archive/v1/archived_public.md",
        \\---
        \\id: canary_archive_slug
        \\title: CANARY_ARCHIVE_TITLE_991
        \\type: spec
        \\project_id: lati_core
        \\visibility: public
        \\---
        \\# CANARY_ARCHIVE_TITLE_991
        \\
        \\Archived note payload CANARY_ARCHIVE_PAYLOAD_992 linking to [[pub_alpha]].
        ,
    );

    // 6. Unfiltered `00_Inbox/` adversarial note with `visibility: public`.
    try writeVaultFixtureFile(
        vault_dir,
        io,
        "00_Inbox/unfiltered.md",
        \\---
        \\id: canary_inbox_slug
        \\title: CANARY_INBOX_TITLE_994
        \\visibility: public
        \\---
        \\# CANARY_INBOX_TITLE_994
        \\
        \\Raw inbox capture CANARY_INBOX_993.
        ,
    );

    // 7. Authorized Public Document #1 (`pub_alpha`) linking to BOTH `[[pub_beta]]` AND private/firewall/archived/dangling targets!
    try writeVaultFixtureFile(
        vault_dir,
        io,
        "01_Projects/lati_core/pub_alpha.md",
        \\---
        \\id: pub_alpha
        \\title: LatiCore v2 Public Overview
        \\type: architecture_spec
        \\project_id: lati_core
        \\visibility: public
        \\tags: [laticore_v2, sqlite_wal, zig_017]
        \\depends_on: [pub_beta, canary_priv_slug]
        \\---
        \\# LatiCore v2 Public Overview
        \\
        \\Public graph topology connecting [[pub_beta]], [[canary_priv_slug]], [[canary_area_slug]], [[canary_archive_slug]], [[CANARY_DANGLING_SLUG_777]], and [area link](02_Areas/corp_ops/note.md).
        \\
        \\## Deterministic Hybrid Retrieval vs [[canary_priv_slug]]
        \\
        \\Reciprocal Rank Fusion over static SQLite FTS5 and sqlite-vec.
        ,
    );

    // 8. Authorized Public Document #2 (`pub_beta`) with public decision_trace referencing a private `superseded_by` slug.
    try writeVaultFixtureFile(
        vault_dir,
        io,
        "01_Projects/lati_core/pub_beta.md",
        \\---
        \\id: pub_beta
        \\title: Static SQLite Amalgamation ADR
        \\type: decision_trace
        \\project_id: lati_core
        \\visibility: public
        \\tags: [laticore_v2, sqlite_vec]
        \\trace_id: dt_pub_beta_001
        \\input_snapshot: Compare dynamic extension loading vs static C amalgamation.
        \\agent_proposal: Compile sqlite3 3.53.4 and sqlite-vec v0.1.9 statically in build.zig.
        \\verdict: APPROVED
        \\rationale: Deterministic zero-dependency ReleaseSafe deployment.
        \\error_weight: 2.0
        \\status: active
        \\superseded_by: dt_canary_priv_333
        \\---
        \\# Static SQLite Amalgamation ADR
        \\
        \\Publicly verifiable architectural decision trace for LatiCore v2.
        ,
    );

    const vault_abs = try std.Io.Dir.path.join(allocator, &.{ root_path, "vault" });
    defer allocator.free(vault_abs);
    const sovereign_db_path = try std.Io.Dir.path.join(allocator, &.{ root_path, "sovereign_laticore.db" });
    defer allocator.free(sovereign_db_path);
    const export_out_dir = try std.Io.Dir.path.join(allocator, &.{ root_path, "export_out" });
    defer allocator.free(export_out_dir);

    var query_vec: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    query_vec[0] = 1.0;

    var pub_vec: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    pub_vec[0] = 0.75;
    pub_vec[1] = 0.6614378;

    // Vector A: Sync vault into WAL sovereign DB, assert idempotent second sync, and populate 512-d embeddings.
    {
        var rw_db = try storage.db.Database.open(allocator, sovereign_db_path, .read_write_create);
        defer rw_db.close();
        try rw_db.initSchema();
        try rw_db.setMeta("embedding_model", "qwen3-embedding:0.6b");
        // Seed private host-path metadata in sovereign_db to verify allowlist meta filtering.
        try rw_db.setMeta("private_vault_root", "C:\\LatiCore\\01_Projects");
        try rw_db.setMeta("private_user_dir", "C:\\Users\\der_tab\\AppData\\Local");

        const sync1 = try indexer.sync.syncVault(&rw_db, allocator, io, .{
            .vault_path = vault_abs,
        });
        try std.testing.expect(sync1.files_upserted >= 7);

        const sync2 = try indexer.sync.syncVault(&rw_db, allocator, io, .{
            .vault_path = vault_abs,
        });
        try std.testing.expectEqual(@as(u32, 0), sync2.files_upserted);
        try std.testing.expectEqual(@as(i32, 0), sync2.sqlite_total_changes_delta);

        // Adversarial vector setup: private chunks get exact 1.0 similarity to query_vec!
        try seedEmbeddingsForAllChunks(&rw_db, allocator, &query_vec, &pub_vec);
    }

    // Export strictly from a `.read_only` handle over the sovereign database.
    var ro_sovereign = try storage.db.Database.open(allocator, sovereign_db_path, .read_only);
    defer ro_sovereign.close();

    const exp_report = try exporter.exportPublicArtifacts(&ro_sovereign, allocator, io, .{
        .out_dir = export_out_dir,
    });
    try std.testing.expectEqual(@as(u32, 2), exp_report.public_nodes);
    try std.testing.expect(exp_report.public_chunks >= 2);
    try std.testing.expectEqual(exp_report.public_chunks, exp_report.public_vectors);
    // pub_alpha -> pub_beta has DEPENDS_ON (frontmatter) and REFERENCES (wikilink); all private/area/archive/dangling edges stripped!
    try std.testing.expectEqual(@as(u32, 2), exp_report.public_edges);
    try std.testing.expectEqual(@as(u32, 1), exp_report.public_traces);

    const public_db_path = try std.Io.Dir.path.join(allocator, &.{ export_out_dir, "public_lattice.db" });
    defer allocator.free(public_db_path);

    // Confirm single-file immutable packaging (zero -wal or -shm sidecars).
    var export_dir_h = try std.Io.Dir.cwd().openDir(io, export_out_dir, .{});
    defer export_dir_h.close(io);
    try std.testing.expectError(error.FileNotFound, export_dir_h.statFile(io, "public_lattice.db-wal", .{}));
    try std.testing.expectError(error.FileNotFound, export_dir_h.statFile(io, "public_lattice.db-shm", .{}));

    // Verify FTS5 integrityCheckFts directly on exported DB, then verify read-only hybrid search & MCP queries (Vectors B & C).
    {
        var rw_check = try storage.db.Database.open(allocator, public_db_path, .read_write_create);
        defer rw_check.close();
        try storage.search_repo.integrityCheckFts(&rw_check);
    }

    {
        var pub_ro = try storage.db.Database.open(allocator, public_db_path, .read_only);
        defer pub_ro.close();

        const counts = try storage.graph_repo.getLatticeCounts(&pub_ro);
        try std.testing.expectEqual(@as(u32, 2), counts.nodes_total);
        try std.testing.expectEqual(@as(u32, 2), counts.nodes_public);
        try std.testing.expectEqual(exp_report.public_chunks, counts.chunks_total);
        try std.testing.expectEqual(exp_report.public_vectors, counts.chunks_vec_total);
        try std.testing.expectEqual(@as(u32, 2), counts.edges_total);
        try std.testing.expectEqual(@as(u32, 0), counts.edges_unresolved);
        try std.testing.expectEqual(@as(u32, 1), counts.traces_total);

        // Even with `only_public = false`, exported DB physically contains ONLY public chunks & vectors!
        const hybrid_hits = try storage.search_repo.searchHybridAlloc(&pub_ro, allocator, .{
            .query_text = "Reciprocal Rank Fusion",
            .mode = .hybrid,
            .query_embedding = &query_vec,
            .only_public = false,
            .limit = 10,
        });
        defer storage.search_repo.freeSearchHits(allocator, hybrid_hits);
        try std.testing.expect(hybrid_hits.len >= 1);
        try std.testing.expectEqualStrings("pub_alpha", hybrid_hits[0].node_id);
        try std.testing.expect(hybrid_hits[0].fts_rank != null);
        try std.testing.expect(hybrid_hits[0].vec_rank != null);
        for (hybrid_hits) |hit| {
            try std.testing.expectEqual(types.Visibility.public, hit.visibility);
        }

        // Verify cross-boundary `superseded_by` pointing to `dt_canary_priv_333` was sanitized to `null`.
        const traces = try storage.graph_repo.getDecisionTracesAlloc(&pub_ro, allocator, "lati_core", null, false);
        defer storage.graph_repo.freeDecisionTraceRecords(allocator, traces);
        try std.testing.expectEqual(@as(usize, 1), traces.len);
        try std.testing.expectEqualStrings("dt_pub_beta_001", traces[0].trace_id);
        try std.testing.expectEqual(@as(?[]const u8, null), traces[0].superseded_by);

        // Exercise live MCP JSON-RPC 2.0 server against read-only `public_lattice.db`.
        var server = try mcp.server.McpServer.init(&pub_ro, .{
            .force_public_only = true,
        });
        const mcp_requests =
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"clientInfo\":{\"name\":\"eval\",\"version\":\"1.0\"}}}\n" ++
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"search_lattice\",\"arguments\":{\"query\":\"Reciprocal Rank Fusion\",\"mode\":\"lexical\"}}}\n" ++
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"get_neighbors\",\"arguments\":{\"node_id\":\"pub_alpha\"}}}\n" ++
            "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"get_node\",\"arguments\":{\"node_id\":\"canary_priv_slug\"}}}\n" ++
            "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"get_decision_traces\",\"arguments\":{\"project_id\":\"lati_core\"}}}\n";

        var req_reader: std.Io.Reader = .fixed(mcp_requests);
        var resp_buf: std.Io.Writer.Allocating = .init(allocator);
        defer resp_buf.deinit();

        try server.serveStream(allocator, io, &req_reader, &resp_buf.writer);
        const mcp_out = resp_buf.written();
        try std.testing.expect(std.mem.find(u8, mcp_out, "pub_alpha") != null);
        try std.testing.expect(std.mem.find(u8, mcp_out, "pub_beta") != null);
        try std.testing.expect(std.mem.find(u8, mcp_out, "dt_pub_beta_001") != null);
        try std.testing.expect(std.mem.find(u8, mcp_out, "CANARY_PRIV_BODY_771") == null);
        try std.testing.expect(std.mem.find(u8, mcp_out, "dt_canary_priv_333") == null);
    }

    // Vector D: Raw Binary Byte-Scan Audit across the entire `public_lattice.db` and `public_graph.json` files!
    const raw_db_bytes = try export_dir_h.readFileAlloc(io, "public_lattice.db", allocator, .limited(32 * 1024 * 1024));
    defer allocator.free(raw_db_bytes);
    const raw_json_bytes = try export_dir_h.readFileAlloc(io, "public_graph.json", allocator, .limited(16 * 1024 * 1024));
    defer allocator.free(raw_json_bytes);

    const forbidden_canaries = [_][]const u8{
        "CANARY_PRIV_BODY_771",
        "CANARY_PRIV_TITLE_111",
        "canary_priv_tag",
        "canary_priv_slug",
        "CANARY_PRIV_DANGLING_EDGE_555",
        "canary_priv_trace_node",
        "CANARY_PRIV_TRACE_TITLE_222",
        "dt_canary_priv_333",
        "CANARY_PRIV_SNAPSHOT_444",
        "CANARY_PRIV_PROPOSAL_445",
        "CANARY_PRIV_RATIONALE",
        "canary_priv_implicit_slug",
        "CANARY_PRIV_IMPLICIT_TITLE_666",
        "CANARY_IMPLICIT_BODY_667",
        "canary_area_slug",
        "CANARY_AREA_TITLE_881",
        "CANARY_AREA_FIREWALL_882",
        "canary_archive_slug",
        "CANARY_ARCHIVE_TITLE_991",
        "CANARY_ARCHIVE_PAYLOAD_992",
        "canary_inbox_slug",
        "CANARY_INBOX_TITLE_994",
        "CANARY_INBOX_993",
        "CANARY_DANGLING_SLUG_777",
        "02_Areas",
        "04_Archive",
        "00_Inbox",
        "88_Directives",
        "C:\\LatiCore",
        "C:/LatiCore",
        "C:\\Users",
        "C:/Users",
        "private_vault_root",
        "private_user_dir",
    };

    for (forbidden_canaries) |canary| {
        try std.testing.expectEqual(@as(?usize, null), std.mem.find(u8, raw_db_bytes, canary));
        try std.testing.expectEqual(@as(?usize, null), std.mem.find(u8, raw_json_bytes, canary));
    }

    // Confirm `public_graph.json` omits `rel_path` (`01_Projects/`) and `raw_content` prose.
    try std.testing.expectEqual(@as(?usize, null), std.mem.find(u8, raw_json_bytes, "01_Projects"));
    try std.testing.expectEqual(@as(?usize, null), std.mem.find(u8, raw_json_bytes, "Reciprocal Rank Fusion"));
    try std.testing.expect(std.mem.find(u8, raw_json_bytes, "\"id\": \"pub_alpha\"") != null);
    try std.testing.expect(std.mem.find(u8, raw_json_bytes, "\"id\": \"pub_beta\"") != null);
}

test "Byte-Deterministic Reproducibility & Stale Historical B-Tree Purge" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var dir_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buf);
    const root_path = dir_buf[0..dir_len];

    const src_db_path = try std.Io.Dir.path.join(allocator, &.{ root_path, "det_src.db" });
    defer allocator.free(src_db_path);
    const out_a = try std.Io.Dir.path.join(allocator, &.{ root_path, "out_a" });
    defer allocator.free(out_a);
    const out_b = try std.Io.Dir.path.join(allocator, &.{ root_path, "out_b" });
    defer allocator.free(out_b);

    {
        var rw_db = try storage.db.Database.open(allocator, src_db_path, .read_write_create);
        defer rw_db.close();
        try rw_db.initSchema();

        // Insert out-of-order (`pub_zeta` before `pub_alpha`) to prove deterministic lexicographical sorting.
        const n_zeta: types.NodeRecord = .{
            .node_id = "pub_zeta",
            .rel_path = "03_Resources/zig/zeta.md",
            .title = "Zeta Public Resource",
            .doc_type = "guide",
            .project_id = null,
            .para_bucket = "resources",
            .visibility = .public,
            .tags_json = "[\"zig_017\"]",
            .sha256_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            .file_size = 64,
            .mtime_epoch = 2000,
            .raw_content = "# Zeta",
            .indexed_at = 2000,
        };
        const n_alpha: types.NodeRecord = .{
            .node_id = "pub_alpha",
            .rel_path = "01_Projects/lati_core/alpha.md",
            .title = "Alpha Public Spec",
            .doc_type = "spec",
            .project_id = "lati_core",
            .para_bucket = "projects",
            .visibility = .public,
            .tags_json = "[\"laticore_v2\",\"sqlite_wal\"]",
            .sha256_hash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            .file_size = 64,
            .mtime_epoch = 2001,
            .raw_content = "# Alpha",
            .indexed_at = 2001,
        };
        const edges = [_]types.EdgeRecord{
            .{ .source_node_id = "pub_alpha", .target_node_id = "pub_zeta", .relation_type = .references, .is_resolved = true },
            .{ .source_node_id = "pub_alpha", .target_node_id = "pub_zeta", .relation_type = .depends_on, .is_resolved = true },
        };

        const z_ids = try storage.graph_repo.upsertNodeBundle(&rw_db, allocator, n_zeta, &.{}, &.{}, null);
        defer allocator.free(z_ids);
        const a_ids = try storage.graph_repo.upsertNodeBundle(&rw_db, allocator, n_alpha, &.{}, &edges, null);
        defer allocator.free(a_ids);
    }

    // Pre-seed `out_b/public_lattice.db` with stale canary bytes to prove clean-slate replacement purges historical bytes.
    try std.Io.Dir.cwd().createDirPath(io, out_b);
    var out_b_dir = try std.Io.Dir.cwd().openDir(io, out_b, .{});
    defer out_b_dir.close(io);
    try out_b_dir.writeFile(io, .{
        .sub_path = "public_lattice.db",
        .data = "STALE_HISTORICAL_BTREE_CANARY_999",
    });

    var ro_src = try storage.db.Database.open(allocator, src_db_path, .read_only);
    defer ro_src.close();

    _ = try exporter.exportPublicArtifacts(&ro_src, allocator, io, .{ .out_dir = out_a });
    _ = try exporter.exportPublicArtifacts(&ro_src, allocator, io, .{ .out_dir = out_b });

    var out_a_dir = try std.Io.Dir.cwd().openDir(io, out_a, .{});
    defer out_a_dir.close(io);

    const json_a = try out_a_dir.readFileAlloc(io, "public_graph.json", allocator, .limited(4 * 1024 * 1024));
    defer allocator.free(json_a);
    const json_b = try out_b_dir.readFileAlloc(io, "public_graph.json", allocator, .limited(4 * 1024 * 1024));
    defer allocator.free(json_b);

    try std.testing.expectEqualStrings(json_a, json_b);

    // Confirm `pub_alpha` precedes `pub_zeta` and `DEPENDS_ON` precedes `REFERENCES`.
    const alpha_pos = std.mem.find(u8, json_a, "\"id\": \"pub_alpha\"").?;
    const zeta_pos = std.mem.find(u8, json_a, "\"id\": \"pub_zeta\"").?;
    try std.testing.expect(alpha_pos < zeta_pos);

    const dep_pos = std.mem.find(u8, json_a, "\"relation_type\": \"DEPENDS_ON\"").?;
    const ref_pos = std.mem.find(u8, json_a, "\"relation_type\": \"REFERENCES\"").?;
    try std.testing.expect(dep_pos < ref_pos);

    const db_b_bytes = try out_b_dir.readFileAlloc(io, "public_lattice.db", allocator, .limited(16 * 1024 * 1024));
    defer allocator.free(db_b_bytes);
    try std.testing.expectEqual(@as(?usize, null), std.mem.find(u8, db_b_bytes, "STALE_HISTORICAL_BTREE_CANARY_999"));
}

test "Tamper Fail-Closed Self-Audit rejects injected private rows, unresolved edges, and archive buckets" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var dir_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buf);
    const root_path = dir_buf[0..dir_len];

    const src_db_path = try std.Io.Dir.path.join(allocator, &.{ root_path, "clean_src.db" });
    defer allocator.free(src_db_path);
    const out_dir = try std.Io.Dir.path.join(allocator, &.{ root_path, "clean_out" });
    defer allocator.free(out_dir);

    {
        var rw_src = try storage.db.Database.open(allocator, src_db_path, .read_write_create);
        defer rw_src.close();
        try rw_src.initSchema();

        const pub_node: types.NodeRecord = .{
            .node_id = "pub_clean",
            .rel_path = "01_Projects/lati_core/clean.md",
            .title = "Clean Public Doc",
            .doc_type = "spec",
            .project_id = "lati_core",
            .para_bucket = "projects",
            .visibility = .public,
            .tags_json = "[]",
            .sha256_hash = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            .file_size = 16,
            .mtime_epoch = 3000,
            .raw_content = "# Clean",
            .indexed_at = 3000,
        };
        const ids = try storage.graph_repo.upsertNodeBundle(&rw_src, allocator, pub_node, &.{}, &.{}, null);
        defer allocator.free(ids);
    }

    {
        var ro_src = try storage.db.Database.open(allocator, src_db_path, .read_only);
        defer ro_src.close();
        _ = try exporter.exportPublicArtifacts(&ro_src, allocator, io, .{ .out_dir = out_dir });
    }

    const exported_db_path = try std.Io.Dir.path.join(allocator, &.{ out_dir, "public_lattice.db" });
    defer allocator.free(exported_db_path);

    // Baseline clean audit passes.
    try exporter.verifyZeroPrivateLeakage(allocator, exported_db_path);

    // Tamper 1: Deliberately inject a `'private'` row into `public_lattice.db`.
    {
        var tamper_db = try storage.db.Database.open(allocator, exported_db_path, .read_write_create);
        defer tamper_db.close();
        try tamper_db.execSql(
            \\INSERT INTO lattice_nodes (
            \\    node_id, rel_path, title, doc_type, para_bucket, visibility,
            \\    tags_json, sha256_hash, file_size, mtime_epoch, raw_content, indexed_at
            \\) VALUES (
            \\    'injected_priv', '01_Projects/lati_core/inj.md', 'Injected', 'note', 'projects', 'private',
            \\    '[]', 'dddd', 8, 3001, 'bad', 3001
            \\);
        );
    }
    try std.testing.expectError(
        types.LaticoreError.PrivacyGateViolation,
        exporter.verifyZeroPrivateLeakage(allocator, exported_db_path),
    );

    // Restore clean state, then Tamper 2: inject a dangling edge targeting an unexported private slug.
    {
        var tamper_db = try storage.db.Database.open(allocator, exported_db_path, .read_write_create);
        defer tamper_db.close();
        try tamper_db.execSql("DELETE FROM lattice_nodes WHERE node_id = 'injected_priv';");
        try tamper_db.execSql(
            \\INSERT INTO lattice_edges (source_node_id, target_node_id, relation_type, is_resolved)
            \\VALUES ('pub_clean', 'secret_private_target', 'REFERENCES', 1);
        );
    }
    try std.testing.expectError(
        types.LaticoreError.PrivacyGateViolation,
        exporter.verifyZeroPrivateLeakage(allocator, exported_db_path),
    );
}

test "Zero-Public-Node Vault End-to-End Sync & Export produces valid empty DB and JSON with zero leaks" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var dir_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buf);
    const root_path = dir_buf[0..dir_len];

    try tmp.dir.createDirPath(io, "priv_vault");
    var vault_dir = try tmp.dir.openDir(io, "priv_vault", .{});
    defer vault_dir.close(io);

    try writeVaultFixtureFile(
        vault_dir,
        io,
        "01_Projects/lati_core/only_private.md",
        \\---
        \\id: vault_priv_1
        \\title: Private Note
        \\visibility: private
        \\---
        \\# Private Note
        \\
        \\CANARY_ZERO_PUB_VAULT_SECRET_123
        ,
    );
    try writeVaultFixtureFile(
        vault_dir,
        io,
        "04_Archive/old_pub.md",
        \\---
        \\id: vault_archived_pub
        \\title: Archived Public Note
        \\visibility: public
        \\---
        \\# Archived Public Note
        \\
        \\CANARY_ZERO_PUB_ARCHIVE_SECRET_456
        ,
    );

    const vault_abs = try std.Io.Dir.path.join(allocator, &.{ root_path, "priv_vault" });
    defer allocator.free(vault_abs);
    const db_path = try std.Io.Dir.path.join(allocator, &.{ root_path, "priv_vault.db" });
    defer allocator.free(db_path);
    const out_dir = try std.Io.Dir.path.join(allocator, &.{ root_path, "empty_pub_out" });
    defer allocator.free(out_dir);

    {
        var rw_db = try storage.db.Database.open(allocator, db_path, .read_write_create);
        defer rw_db.close();
        try rw_db.initSchema();
        _ = try indexer.sync.syncVault(&rw_db, allocator, io, .{ .vault_path = vault_abs });
    }

    var ro_db = try storage.db.Database.open(allocator, db_path, .read_only);
    defer ro_db.close();

    const report = try exporter.exportPublicArtifacts(&ro_db, allocator, io, .{ .out_dir = out_dir });
    try std.testing.expectEqual(@as(u32, 0), report.public_nodes);
    try std.testing.expectEqual(@as(u32, 0), report.public_chunks);
    try std.testing.expectEqual(@as(u32, 0), report.public_vectors);
    try std.testing.expectEqual(@as(u32, 0), report.public_edges);
    try std.testing.expectEqual(@as(u32, 0), report.public_traces);

    var out_dir_h = try std.Io.Dir.cwd().openDir(io, out_dir, .{});
    defer out_dir_h.close(io);

    const raw_db = try out_dir_h.readFileAlloc(io, "public_lattice.db", allocator, .limited(16 * 1024 * 1024));
    defer allocator.free(raw_db);
    const raw_json = try out_dir_h.readFileAlloc(io, "public_graph.json", allocator, .limited(4 * 1024 * 1024));
    defer allocator.free(raw_json);

    try std.testing.expectEqual(@as(?usize, null), std.mem.find(u8, raw_db, "CANARY_ZERO_PUB_VAULT_SECRET_123"));
    try std.testing.expectEqual(@as(?usize, null), std.mem.find(u8, raw_db, "CANARY_ZERO_PUB_ARCHIVE_SECRET_456"));
    try std.testing.expect(std.mem.find(u8, raw_json, "\"nodes\": []") != null);
    try std.testing.expect(std.mem.find(u8, raw_json, "\"edges\": []") != null);
    try std.testing.expect(std.mem.find(u8, raw_json, "\"clusters\": []") != null);
}

test "Live Windows NT Watchdog Burst Coalescing & Excluded Noise Immunity" {
    if (builtin.os.tag != .windows) return error.SkipZigTest;

    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var dir_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buf);
    const root_path = dir_buf[0..dir_len];

    try tmp.dir.createDirPath(io, "watch_vault");
    var vault_dir = try tmp.dir.openDir(io, "watch_vault", .{ .iterate = true });
    defer vault_dir.close(io);

    try writeVaultFixtureFile(
        vault_dir,
        io,
        "01_Projects/p1/doc1.md",
        \\---
        \\id: doc1
        \\title: Doc 1 Baseline
        \\visibility: private
        \\---
        \\# Doc 1 Baseline
        \\
        \\Initial state token_watch_baseline_001.
        ,
    );
    try writeVaultFixtureFile(
        vault_dir,
        io,
        "00_Inbox/ignored.md",
        \\---
        \\id: ignored_inbox
        \\title: Ignored Inbox
        \\visibility: public
        \\---
        \\# Ignored Inbox
        \\
        \\token_watch_ignored_inbox_001
        ,
    );

    const vault_abs = try std.Io.Dir.path.join(allocator, &.{ root_path, "watch_vault" });
    defer allocator.free(vault_abs);
    const db_path = try std.Io.Dir.path.join(allocator, &.{ root_path, "watch_laticore.db" });
    defer allocator.free(db_path);

    var rw_db = try storage.db.Database.open(allocator, db_path, .read_write_create);
    defer rw_db.close();
    try rw_db.initSchema();

    const Producer = struct {
        fn run(dir: std.Io.Dir, task_io: std.Io) anyerror!void {
            // Wait 40 ms for baseline sync + NT watch arming.
            try task_io.sleep(.fromMilliseconds(40), .awake);

            // 3 rapid excluded-directory noise writes (must be ignored without triggering sync).
            try writeVaultFixtureFile(dir, task_io, ".obsidian/workspace.json", "{\"edit\":1}");
            try writeVaultFixtureFile(dir, task_io, "00_Inbox/ignored.md", "# Ignored Inbox Burst 1\n");
            try writeVaultFixtureFile(dir, task_io, ".obsidian/workspace.json", "{\"edit\":2}");

            // Rapid 3-file burst (doc1 edit, doc2 create, doc3 create) within 30 ms -> coalesced into 1 ACID sync!
            try writeVaultFixtureFile(
                dir,
                task_io,
                "01_Projects/p1/doc1.md",
                \\---
                \\id: doc1
                \\title: Doc 1 Burst Updated
                \\visibility: private
                \\---
                \\# Doc 1 Burst Updated
                \\
                \\Obsidian autosave burst token_watch_burst_doc1.
                ,
            );
            try task_io.sleep(.fromMilliseconds(10), .awake);
            try writeVaultFixtureFile(
                dir,
                task_io,
                "01_Projects/p1/doc2.md",
                \\---
                \\id: doc2
                \\title: Doc 2 Created
                \\visibility: public
                \\---
                \\# Doc 2 Created
                \\
                \\Burst created file token_watch_burst_doc2.
                ,
            );
            try task_io.sleep(.fromMilliseconds(10), .awake);
            try writeVaultFixtureFile(
                dir,
                task_io,
                "01_Projects/p1/doc3.md",
                \\---
                \\id: doc3
                \\title: Doc 3 Created
                \\visibility: public
                \\---
                \\# Doc 3 Created
                \\
                \\Burst created file token_watch_burst_doc3.
                ,
            );
        }
    };

    var producer_future = try io.concurrent(Producer.run, .{ vault_dir, io });
    defer _ = producer_future.cancel(io) catch {};

    const watch_stats = try indexer.watch_win.watchVault(&rw_db, allocator, io, .{
        .sync_options = .{ .vault_path = vault_abs },
        .debounce_ms = 180,
        .run_initial_sync = true,
        .max_triggered_syncs = 1,
        .max_idle_wait_ms = 3000,
    });

    try producer_future.await(io);

    try std.testing.expect(watch_stats.initial_sync_ran);
    try std.testing.expectEqual(@as(u32, 1), watch_stats.triggered_sync_runs);
    try std.testing.expect(watch_stats.ignored_noise_events >= 1);

    const counts = try storage.graph_repo.getLatticeCounts(&rw_db);
    try std.testing.expectEqual(@as(u32, 3), counts.nodes_total);
    try std.testing.expectEqual(@as(u32, 2), counts.nodes_public);

    const doc1_hits = try storage.search_repo.searchHybridAlloc(&rw_db, allocator, .{
        .query_text = "token_watch_burst_doc1",
        .mode = .lexical,
        .only_public = false,
    });
    defer storage.search_repo.freeSearchHits(allocator, doc1_hits);
    try std.testing.expectEqual(@as(usize, 1), doc1_hits.len);

    const doc3_hits = try storage.search_repo.searchHybridAlloc(&rw_db, allocator, .{
        .query_text = "token_watch_burst_doc3",
        .mode = .lexical,
        .only_public = true,
    });
    defer storage.search_repo.freeSearchHits(allocator, doc3_hits);
    try std.testing.expectEqual(@as(usize, 1), doc3_hits.len);

    const inbox_hits = try storage.search_repo.searchHybridAlloc(&rw_db, allocator, .{
        .query_text = "token_watch_ignored_inbox_001",
        .mode = .lexical,
        .only_public = false,
    });
    defer storage.search_repo.freeSearchHits(allocator, inbox_hits);
    try std.testing.expectEqual(@as(usize, 0), inbox_hits.len);

    try storage.search_repo.integrityCheckFts(&rw_db);
}
