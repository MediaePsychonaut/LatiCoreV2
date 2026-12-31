// =============================================================================
// [MODULE_NAME]: root.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Public Library Root
// [INTENT]: Umbrella library root re-exporting active LatiCore v2 domain modules and cross-module integration tests.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");

pub const common = @import("common");
pub const c_bindings = @import("c_bindings");
pub const storage = @import("storage");
pub const parser = @import("parser");
pub const indexer = @import("indexer");
pub const mcp = @import("mcp");
pub const exporter = @import("exporter");

test {
    _ = common;
    _ = c_bindings;
    _ = storage;
    _ = parser;
    _ = indexer;
    _ = mcp;
    _ = exporter;
}

fn indexMarkdownForTest(
    database: *storage.db.Database,
    allocator: std.mem.Allocator,
    rel_path: []const u8,
    raw_markdown: []const u8,
    indexed_at: i64,
) ![]storage.graph_repo.UpsertedChunkId {
    var meta = try parser.frontmatter.parseDocumentMeta(allocator, rel_path, raw_markdown);
    defer meta.deinit(allocator);

    const edges = try parser.links.extractEdges(allocator, meta);
    defer parser.links.freeEdges(allocator, edges);

    const chunks = try parser.markdown_ast.chunkMarkdown(allocator, meta, .{});
    defer parser.markdown_ast.freeChunks(allocator, chunks);

    const sha_hex = common.hash.sha256Hex(raw_markdown);
    const node: common.types.NodeRecord = .{
        .node_id = meta.node_id,
        .rel_path = rel_path,
        .title = meta.title,
        .doc_type = meta.doc_type,
        .project_id = meta.project_id,
        .para_bucket = common.types.ParaBucket.fromRelPath(rel_path).asText(),
        .visibility = meta.visibility,
        .tags_json = meta.tags_json,
        .sha256_hash = &sha_hex,
        .file_size = @intCast(raw_markdown.len),
        .mtime_epoch = indexed_at,
        .raw_content = raw_markdown,
        .indexed_at = indexed_at,
    };

    return try storage.graph_repo.upsertNodeBundle(
        database,
        allocator,
        node,
        chunks,
        edges,
        meta.decision_trace,
    );
}

test "end-to-end parser -> storage -> hybrid RRF & IP-Firewall Fail-Closed integration" {
    const allocator = std.testing.allocator;
    var database = try storage.db.Database.openInMemoryInitialized();
    defer database.close();

    const now_epoch = std.Io.Clock.real.now(std.testing.io).toSeconds();

    const pub_spec_md =
        \\---
        \\id: laticore_arch_spec
        \\title: LatiCore Sovereign Architecture
        \\type: spec
        \\project_id: lati_core
        \\visibility: public
        \\tags: [laticore_v2, zig_017, sqlite_wal]
        \\depends_on: [DECISION_001]
        \\---
        \\# LatiCore Sovereign Architecture
        \\
        \\LatiCore indexes Markdown graphs into SQLite WAL with [[EMPLOYER_SECRET]] and [[DECISION_001]].
        \\
        \\## Hybrid Retrieval
        \\
        \\Reciprocal Rank Fusion combines BM25 lexical ranking with cosine vector KNN.
    ;

    const pub_trace_md =
        \\---
        \\id: decision_001
        \\title: Adopt Static sqlite-vec
        \\type: decision_trace
        \\project_id: lati_core
        \\visibility: public
        \\tags: [laticore_v2, sqlite_vec]
        \\trace_id: dt_static_vec_001
        \\input_snapshot: Evaluate dynamic vs static sqlite-vec linking on Windows.
        \\agent_proposal: Compile sqlite-vec statically with SQLITE_VEC_STATIC=1.
        \\verdict: APPROVED
        \\rationale: Zero DLL deployment friction and deterministic ReleaseSafe binary.
        \\error_weight: 2.0
        \\status: active
        \\---
        \\# Decision Trace: Static sqlite-vec
        \\
        \\Static linkage guarantees deterministic Windows execution.
    ;

    // Adversarial employer document under 02_Areas/ that attempts `visibility: public` -> MUST be forced private!
    const employer_area_md =
        \\---
        \\id: employer_secret
        \\title: Employer Proprietary Pipeline
        \\type: decision_trace
        \\project_id: lati_core
        \\visibility: public
        \\tags: [laticore_v2]
        \\trace_id: dt_employer_secret
        \\input_snapshot: Confidential vendor pricing schema.
        \\agent_proposal: Share pipeline architecture externally.
        \\verdict: REJECTED
        \\rationale: Three-Plane IP Firewall prohibits leaking employer notes.
        \\---
        \\# Employer Proprietary Pipeline
        \\
        \\Reciprocal Rank Fusion confidential employer benchmark secret_payload_99.
    ;

    const spec_ids = try indexMarkdownForTest(&database, allocator, "01_Projects/lati_core/SPEC.md", pub_spec_md, now_epoch);
    defer allocator.free(spec_ids);
    const trace_ids = try indexMarkdownForTest(&database, allocator, "01_Projects/lati_core/DECISION_001.md", pub_trace_md, now_epoch + 1);
    defer allocator.free(trace_ids);
    const emp_ids = try indexMarkdownForTest(&database, allocator, "02_Areas/employer_slug/EMPLOYER_SECRET.md", employer_area_md, now_epoch + 2);
    defer allocator.free(emp_ids);

    try storage.graph_repo.resolveAllEdges(&database);

    // Attach embeddings where employer doc has exact 1.0 match to query_vec while public spec has 0.7 similarity
    var qvec: [common.types.EMBEDDING_DIM]f32 = @splat(0.0);
    qvec[0] = 1.0;

    var pub_vec: [common.types.EMBEDDING_DIM]f32 = @splat(0.0);
    pub_vec[0] = 0.7;
    pub_vec[1] = 0.714;

    for (spec_ids) |id| try storage.search_repo.upsertChunkEmbedding(&database, id.rowid, &pub_vec);
    for (trace_ids) |id| try storage.search_repo.upsertChunkEmbedding(&database, id.rowid, &pub_vec);
    for (emp_ids) |id| try storage.search_repo.upsertChunkEmbedding(&database, id.rowid, &qvec);

    // Confirm employer node was forced private despite `visibility: public` in YAML
    const emp_private = (try storage.graph_repo.getNodeByIdAlloc(&database, allocator, "employer_secret", false)).?;
    defer storage.graph_repo.freeNodeRecord(allocator, emp_private);
    try std.testing.expectEqual(common.types.Visibility.private, emp_private.visibility);
    try std.testing.expectEqual(@as(?common.types.NodeRecord, null), try storage.graph_repo.getNodeByIdAlloc(&database, allocator, "employer_secret", true));

    // Public hybrid RRF query MUST omit employer_secret even though its vector distance is 0.0
    const pub_hits = try storage.search_repo.searchHybridAlloc(&database, allocator, .{
        .query_text = "Reciprocal Rank Fusion",
        .project_id = "lati_core",
        .mode = .hybrid,
        .query_embedding = &qvec,
        .only_public = true,
        .limit = 10,
    });
    defer storage.search_repo.freeSearchHits(allocator, pub_hits);
    try std.testing.expect(pub_hits.len >= 1);
    for (pub_hits) |hit| {
        try std.testing.expectEqual(common.types.Visibility.public, hit.visibility);
        try std.testing.expect(!std.mem.eql(u8, hit.node_id, "employer_secret"));
    }

    // Public graph neighbors from laticore_arch_spec MUST show resolved decision_001 but hide employer_secret
    const pub_neighbors = try storage.graph_repo.getNeighborsAlloc(&database, allocator, "laticore_arch_spec", null, true);
    defer storage.graph_repo.freeNeighborRecords(allocator, pub_neighbors);
    try std.testing.expect(pub_neighbors.len >= 1);
    for (pub_neighbors) |nb| {
        try std.testing.expect(!std.mem.eql(u8, nb.target_node_id, "employer_secret"));
        try std.testing.expectEqualStrings("decision_001", nb.target_node_id);
        try std.testing.expect(nb.is_resolved);
    }

    // Public decision traces MUST include dt_static_vec_001 and exclude dt_employer_secret
    const pub_traces = try storage.graph_repo.getDecisionTracesAlloc(&database, allocator, "lati_core", .active, true);
    defer storage.graph_repo.freeDecisionTraceRecords(allocator, pub_traces);
    try std.testing.expectEqual(@as(usize, 1), pub_traces.len);
    try std.testing.expectEqualStrings("dt_static_vec_001", pub_traces[0].trace_id);

    try storage.search_repo.integrityCheckFts(&database);
}
