// =============================================================================
// [MODULE_NAME]: sync.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Incremental Vault Indexer
// [INTENT]: Read-only std.Io.Dir selective vault walker with P.A.R.A. exclusions, O(1) early-discard, and ACID batch sync.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");
const common = @import("common");
const c = @import("c_bindings");
const storage = @import("storage");
const parser = @import("parser");
const types = common.types;

pub const EXCLUDED_DIR_NAMES: []const []const u8 = &.{
    "00_Inbox",
    "88_Directives",
    ".obsidian",
    ".git",
    ".stfolder",
    ".stversions",
    ".zig-cache",
    "zig-out",
    "node_modules",
};

/// Optional callback hook populated in Cycle 4.5 for decoupled `/v1/embeddings` indexing.
/// Remains `null` in Cycle 4.4 (100% FTS5-first with zero external network calls).
pub const EmbedBatchHook = *const fn (
    ctx: *anyopaque,
    database: *storage.db.Database,
    allocator: std.mem.Allocator,
    io: std.Io,
    chunks: []const types.ChunkDraft,
    upserted_ids: []const storage.graph_repo.UpsertedChunkId,
) anyerror!u32;

pub const SyncOptions = struct {
    vault_path: []const u8,
    max_file_bytes: usize = 4 * 1024 * 1024,
    dry_run: bool = false,
    force_rehash: bool = false,
    chunker_config: parser.markdown_ast.ChunkerConfig = .{},
    embed_ctx: ?*anyopaque = null,
    embed_hook: ?EmbedBatchHook = null,
};

pub const SyncReport = struct {
    files_scanned: u32 = 0,
    files_unchanged_fast: u32 = 0,
    files_unchanged_hash: u32 = 0,
    files_upserted: u32 = 0,
    files_deleted: u32 = 0,
    chunks_written: u32 = 0,
    vectors_written: u32 = 0,
    edges_written: u32 = 0,
    traces_written: u32 = 0,
    sqlite_total_changes_delta: i32 = 0,
    elapsed_ms: i64 = 0,
};

/// [INTENT]: Determines whether a directory basename must be pruned without opening an OS handle.
/// [ASSUMES]: `dir_basename` is the single-segment name of a directory entry returned by `SelectiveWalker`.
/// [ASSERTS]: Matches `EXCLUDED_DIR_NAMES` ASCII case-insensitively and prunes all dot-prefixed hidden directories.
/// [RETURNS]: `true` if traversal MUST skip entering this directory, otherwise `false`.
pub fn isExcludedDir(dir_basename: []const u8) bool {
    if (dir_basename.len == 0) return false;
    if (dir_basename[0] == '.') return true;
    for (EXCLUDED_DIR_NAMES) |excluded| {
        if (std.ascii.eqlIgnoreCase(dir_basename, excluded)) {
            return true;
        }
    }
    return false;
}

/// [INTENT]: Normalizes OS relative path separators (`\` -> `/`) and strips redundant leading `./` or `/` prefixes.
/// [ASSUMES]: `raw_rel_path` is a vault-relative path produced by directory traversal or caller input.
/// [ASSERTS]: Returned slice contains zero backslashes (`\`) and is owned by `allocator`.
/// [RETURNS]: Caller-owned normalized UTF-8 path slice (`defer allocator.free(...)`).
pub fn normalizeRelPathAlloc(allocator: std.mem.Allocator, raw_rel_path: []const u8) ![]u8 {
    var trimmed = raw_rel_path;
    while (true) {
        if (std.mem.cutPrefix(u8, trimmed, "./")) |rest| {
            trimmed = rest;
        } else if (std.mem.cutPrefix(u8, trimmed, ".\\")) |rest| {
            trimmed = rest;
        } else if (std.mem.cutPrefix(u8, trimmed, "/")) |rest| {
            trimmed = rest;
        } else if (std.mem.cutPrefix(u8, trimmed, "\\")) |rest| {
            trimmed = rest;
        } else {
            break;
        }
    }

    const out = try allocator.alloc(u8, trimmed.len);
    for (trimmed, 0..) |ch, idx| {
        out[idx] = if (ch == '\\') '/' else ch;
    }
    return out;
}

/// [INTENT]: Synchronizes `options.vault_path` (strictly read-only) into `database` using selective walking and two-stage O(1) early-discard.
/// [ASSUMES]: `database` is open and schema-initialized (`initSchema()`), and `options.vault_path` points to an existing readable directory.
/// [ASSERTS]: Never mutates `options.vault_path`; prunes excluded directories without opening them; guarantees `report.sqlite_total_changes_delta == 0` when no `.md` files were added, edited, or deleted or when `options.dry_run == true`.
/// [RETURNS]: Populated `SyncReport` summarizing scanned, skipped, upserted, deleted, and written entity counts plus elapsed milliseconds.
pub fn syncVault(
    database: *storage.db.Database,
    allocator: std.mem.Allocator,
    io: std.Io,
    options: SyncOptions,
) !SyncReport {
    const start_ts = std.Io.Clock.awake.now(io);
    const now_epoch: i64 = std.Io.Clock.real.now(io).toSeconds();
    const changes_before: i32 = c.sqlite3_total_changes(database.handle);

    var report: SyncReport = .{};

    var stamps = try storage.graph_repo.loadAllNodeStamps(database, allocator);
    defer storage.graph_repo.freeNodeStamps(allocator, &stamps);

    var seen_paths: std.StringHashMapUnmanaged(void) = .empty;
    defer freeOwnedSet(allocator, &seen_paths);

    var node_id_owners: std.StringHashMapUnmanaged([]u8) = .empty;
    defer freeOwnedStringMap(allocator, &node_id_owners);

    {
        var st_it = stamps.iterator();
        while (st_it.next()) |entry| {
            try putOwnedStringMap(allocator, &node_id_owners, entry.value_ptr.node_id, entry.key_ptr.*);
        }
    }

    var vault_dir = try std.Io.Dir.cwd().openDir(io, options.vault_path, .{ .iterate = true });
    defer vault_dir.close(io);

    var walker = try vault_dir.walkSelectively(allocator);
    defer {
        while (walker.stack.items.len > 1) {
            walker.leave(io);
        }
        walker.deinit();
    }

    var file_arena: std.heap.ArenaAllocator = .init(allocator);
    defer file_arena.deinit();

    var tx_open = false;
    errdefer if (tx_open) storage.graph_repo.rollbackNoError(database);

    while (try walker.next(io)) |entry| {
        if (entry.kind == .directory) {
            if (!isExcludedDir(entry.basename)) {
                try walker.enter(io, entry);
            }
            continue;
        }

        if (entry.kind != .file or !isMarkdownFile(entry.basename)) {
            continue;
        }

        const rel_path = try normalizeRelPathAlloc(allocator, entry.path);
        const rel_key = try insertOwnedSet(allocator, &seen_paths, rel_path);
        report.files_scanned += 1;

        const st = try entry.dir.statFile(io, entry.basename, .{});
        const mtime_epoch: i64 = st.mtime.toSeconds();
        const file_size: i64 = @intCast(st.size);

        const existing_stamp = stamps.get(rel_key);

        // Stage 1 Fast-Path: (mtime_epoch, file_size) O(1) early-discard (zero file read, zero SQLite writes).
        if (!options.force_rehash) {
            if (existing_stamp) |stamp| {
                if (stamp.mtime_epoch == mtime_epoch and stamp.file_size == file_size) {
                    report.files_unchanged_fast += 1;
                    continue;
                }
            }
        }

        // Stage 2 Content Hash: read bytes into bounded per-file arena and compare SHA-256 hex digest.
        _ = file_arena.reset(.{ .retain_with_limit = 256 * 1024 });
        const file_alloc = file_arena.allocator();

        const raw_bytes = try entry.dir.readFileAlloc(
            io,
            entry.basename,
            file_alloc,
            .limited(options.max_file_bytes),
        );
        const digest_hex = common.hash.sha256Hex(raw_bytes);

        if (existing_stamp) |stamp| {
            if (std.mem.eql(u8, &stamp.sha256_hash, &digest_hex)) {
                report.files_unchanged_hash += 1;
                continue;
            }
        }

        // Stage 3 Parse, Resolve Collisions & Lazily Open ACID Transaction.
        var meta = try parser.frontmatter.parseDocumentMeta(file_alloc, rel_key, raw_bytes);

        const resolved_node_id = try resolveUniqueNodeIdAlloc(
            file_alloc,
            vault_dir,
            io,
            &node_id_owners,
            meta.node_id,
            rel_key,
        );
        if (!std.mem.eql(u8, resolved_node_id, meta.node_id)) {
            if (meta.decision_trace) |*dt| {
                if (std.mem.eql(u8, dt.trace_id, meta.node_id)) {
                    dt.trace_id = resolved_node_id;
                }
            }
            meta.node_id = resolved_node_id;
        }

        const edges = try parser.links.extractEdges(file_alloc, meta);
        const chunks = try parser.markdown_ast.chunkMarkdown(file_alloc, meta, options.chunker_config);

        if (!options.dry_run) {
            if (!tx_open) {
                try storage.graph_repo.beginImmediate(database);
                tx_open = true;
            }

            // If this file previously existed under a different node_id, purge the old row first to avoid rel_path UNIQUE collision.
            if (existing_stamp) |stamp| {
                if (!std.mem.eql(u8, stamp.node_id, meta.node_id)) {
                    try storage.graph_repo.deleteNodeById(database, stamp.node_id);
                    removeOwnedStringMapIfValueMatches(allocator, &node_id_owners, stamp.node_id, rel_key);
                }
            }

            const node: types.NodeRecord = .{
                .node_id = meta.node_id,
                .rel_path = rel_key,
                .title = meta.title,
                .doc_type = meta.doc_type,
                .project_id = meta.project_id,
                .para_bucket = types.ParaBucket.fromRelPath(rel_key).asText(),
                .visibility = meta.visibility,
                .tags_json = meta.tags_json,
                .sha256_hash = &digest_hex,
                .file_size = file_size,
                .mtime_epoch = mtime_epoch,
                .raw_content = raw_bytes,
                .indexed_at = now_epoch,
            };

            const upserted_ids = try storage.graph_repo.upsertNodeBundle(
                database,
                file_alloc,
                node,
                chunks,
                edges,
                meta.decision_trace,
            );

            if (options.embed_hook) |hook| {
                if (options.embed_ctx) |ctx| {
                    if (chunks.len > 0) {
                        report.vectors_written += try hook(
                            ctx,
                            database,
                            file_alloc,
                            io,
                            chunks,
                            upserted_ids,
                        );
                    }
                }
            }
        }

        try putOwnedStringMap(allocator, &node_id_owners, meta.node_id, rel_key);

        report.files_upserted += 1;
        report.chunks_written += @intCast(chunks.len);
        report.edges_written += @intCast(edges.len);
        if (meta.decision_trace != null) {
            report.traces_written += 1;
        }
    }

    // Stage 4 Deleted-File Cascade Purge.
    {
        var stamp_it = stamps.iterator();
        while (stamp_it.next()) |entry| {
            const stored_rel_path = entry.key_ptr.*;
            if (!seen_paths.contains(stored_rel_path)) {
                report.files_deleted += 1;
                if (!options.dry_run) {
                    if (!tx_open) {
                        try storage.graph_repo.beginImmediate(database);
                        tx_open = true;
                    }
                    try storage.graph_repo.deleteNodeByRelPath(database, stored_rel_path);
                }
            }
        }
    }

    // Stage 5 Post-Batch Edge Resolution & Atomic Commit (skipped completely when no mutations occurred).
    if (tx_open) {
        try storage.graph_repo.resolveAllEdges(database);
        try storage.graph_repo.commit(database);
        tx_open = false;
    }

    report.sqlite_total_changes_delta = c.sqlite3_total_changes(database.handle) - changes_before;
    report.elapsed_ms = start_ts.untilNow(io, .awake).toMilliseconds();
    return report;
}

fn isMarkdownFile(basename: []const u8) bool {
    if (basename.len < 3) return false;
    return std.ascii.eqlIgnoreCase(basename[basename.len - 3 ..], ".md");
}

fn resolveUniqueNodeIdAlloc(
    arena_alloc: std.mem.Allocator,
    vault_dir: std.Io.Dir,
    io: std.Io,
    node_id_owners: *const std.StringHashMapUnmanaged([]u8),
    candidate: []const u8,
    rel_path: []const u8,
) ![]const u8 {
    if (!hasLiveCollision(vault_dir, io, node_id_owners, candidate, rel_path)) {
        return candidate;
    }

    const rel_hash = common.hash.sha256Hex(rel_path);
    const base_disambig = try arena_alloc.print("{s}__{s}", .{ candidate, rel_hash[0..8] });
    if (!hasLiveCollision(vault_dir, io, node_id_owners, base_disambig, rel_path)) {
        return base_disambig;
    }

    var suffix: u32 = 2;
    while (true) : (suffix += 1) {
        const numbered = try arena_alloc.print("{s}_{d}", .{ base_disambig, suffix });
        if (!hasLiveCollision(vault_dir, io, node_id_owners, numbered, rel_path)) {
            return numbered;
        }
    }
}

fn hasLiveCollision(
    vault_dir: std.Io.Dir,
    io: std.Io,
    node_id_owners: *const std.StringHashMapUnmanaged([]u8),
    node_id: []const u8,
    rel_path: []const u8,
) bool {
    const owner_rel = node_id_owners.get(node_id) orelse return false;
    if (std.mem.eql(u8, owner_rel, rel_path)) return false;

    // Distinguish a genuine live two-file collision from a moved/deleted file.
    if (vault_dir.statFile(io, owner_rel, .{})) |_| {
        return true;
    } else |_| {
        return false;
    }
}

fn insertOwnedSet(
    allocator: std.mem.Allocator,
    set: *std.StringHashMapUnmanaged(void),
    owned_key: []u8,
) ![]const u8 {
    errdefer allocator.free(owned_key);
    const gop = try set.getOrPut(allocator, owned_key);
    if (gop.found_existing) {
        allocator.free(owned_key);
        return gop.key_ptr.*;
    }
    gop.value_ptr.* = {};
    return gop.key_ptr.*;
}

fn freeOwnedSet(allocator: std.mem.Allocator, set: *std.StringHashMapUnmanaged(void)) void {
    var it = set.keyIterator();
    while (it.next()) |key_ptr| {
        allocator.free(key_ptr.*);
    }
    set.deinit(allocator);
    set.* = .empty;
}

fn putOwnedStringMap(
    allocator: std.mem.Allocator,
    map: *std.StringHashMapUnmanaged([]u8),
    key: []const u8,
    value: []const u8,
) !void {
    const owned_val = try allocator.dupe(u8, value);
    errdefer allocator.free(owned_val);

    if (map.getPtr(key)) |existing_val_ptr| {
        allocator.free(existing_val_ptr.*);
        existing_val_ptr.* = owned_val;
        return;
    }

    const owned_key = try allocator.dupe(u8, key);
    errdefer allocator.free(owned_key);

    try map.put(allocator, owned_key, owned_val);
}

fn removeOwnedStringMapIfValueMatches(
    allocator: std.mem.Allocator,
    map: *std.StringHashMapUnmanaged([]u8),
    key: []const u8,
    expected_value: []const u8,
) void {
    const existing_val = map.get(key) orelse return;
    if (!std.mem.eql(u8, existing_val, expected_value)) return;
    if (map.fetchRemove(key)) |removed| {
        allocator.free(removed.key);
        allocator.free(removed.value);
    }
}

fn freeOwnedStringMap(allocator: std.mem.Allocator, map: *std.StringHashMapUnmanaged([]u8)) void {
    var it = map.iterator();
    while (it.next()) |entry| {
        allocator.free(entry.key_ptr.*);
        allocator.free(entry.value_ptr.*);
    }
    map.deinit(allocator);
    map.* = .empty;
}

// =============================================================================
// Unit & Integration Tests
// =============================================================================

fn writeFixtureFile(dir: std.Io.Dir, io: std.Io, sub_path: []const u8, content: []const u8) !void {
    if (std.Io.Dir.path.dirname(sub_path)) |parent| {
        if (parent.len > 0) {
            try dir.createDirPath(io, parent);
        }
    }
    var file = try dir.createFile(io, sub_path, .{ .truncate = true });
    defer file.close(io);
    try file.writeStreamingAll(io, content);
}

fn getTmpDirRealPathAlloc(tmp: std.testing.TmpDir, allocator: std.mem.Allocator, io: std.Io) ![]u8 {
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(io, &buf);
    return try allocator.dupe(u8, buf[0..len]);
}

fn populateBaseFixtureVault(dir: std.Io.Dir, io: std.Io) !void {
    try writeFixtureFile(dir, io, "01_Projects/lati_core/spec.md",
        \\---
        \\id: spec
        \\title: LatiCore Spec
        \\type: spec
        \\project_id: lati_core
        \\visibility: public
        \\tags: [laticore_v2, zig_017]
        \\---
        \\# LatiCore Spec
        \\
        \\Links to [[adr_01]] and [[missing_doc]].
        \\
    );

    try writeFixtureFile(dir, io, "01_Projects/lati_core/adr_01.md",
        \\---
        \\id: adr_01
        \\title: ADR 01 Static Linkage
        \\type: decision_trace
        \\project_id: lati_core
        \\visibility: private
        \\tags: [laticore_v2, sqlite_vec]
        \\trace_id: dt_adr_01
        \\input_snapshot: Choose static vs dynamic linkage for sqlite-vec.
        \\agent_proposal: Compile sqlite-vec statically into laticore.exe.
        \\verdict: APPROVED
        \\rationale: Eliminates runtime DLL drift on Windows.
        \\---
        \\# ADR 01 Static Linkage
        \\
        \\Static linkage keeps the single binary deterministic.
        \\
    );

    try writeFixtureFile(dir, io, "02_Areas/career_log/win.md",
        \\---
        \\id: win
        \\title: Employer Win Log
        \\type: note
        \\visibility: public
        \\tags: [career_note]
        \\---
        \\# Employer Win Log
        \\
        \\Confidential proprietary_employer_metric_7742 must never leak.
        \\
    );

    try writeFixtureFile(dir, io, "00_Inbox/raw_idea.md",
        \\---
        \\id: raw_idea
        \\title: Raw Inbox Idea
        \\visibility: public
        \\---
        \\# Raw Inbox Idea
        \\
        \\Should never be indexed inbox_secret_token_001.
        \\
    );

    try writeFixtureFile(dir, io, "88_Directives/task.md",
        \\---
        \\id: directive_task
        \\title: Internal Directive
        \\visibility: public
        \\---
        \\# Internal Directive
        \\
        \\Should never be indexed directive_secret_token_002.
        \\
    );

    try writeFixtureFile(dir, io, ".obsidian/workspace.json", "{\"main\":true}");
    try writeFixtureFile(dir, io, ".obsidian/hidden_note.md", "# Hidden Obsidian Note\n");
    try writeFixtureFile(dir, io, ".git/HEAD", "ref: refs/heads/main\n");
    try writeFixtureFile(dir, io, ".git/commit_note.md", "# Hidden Git Note\n");
}

test "isExcludedDir prunes P.A.R.A. exclusions and hidden directories case-insensitively" {
    try std.testing.expect(isExcludedDir("00_Inbox"));
    try std.testing.expect(isExcludedDir("00_inbox"));
    try std.testing.expect(isExcludedDir("88_Directives"));
    try std.testing.expect(isExcludedDir("88_DIRECTIVES"));
    try std.testing.expect(isExcludedDir(".obsidian"));
    try std.testing.expect(isExcludedDir(".git"));
    try std.testing.expect(isExcludedDir(".stfolder"));
    try std.testing.expect(isExcludedDir(".stversions"));
    try std.testing.expect(isExcludedDir(".zig-cache"));
    try std.testing.expect(isExcludedDir(".trash"));
    try std.testing.expect(isExcludedDir("zig-out"));
    try std.testing.expect(isExcludedDir("node_modules"));
    try std.testing.expect(isExcludedDir("NODE_MODULES"));

    try std.testing.expect(!isExcludedDir("01_Projects"));
    try std.testing.expect(!isExcludedDir("02_Areas"));
    try std.testing.expect(!isExcludedDir("03_Resources"));
    try std.testing.expect(!isExcludedDir("04_Archive"));
    try std.testing.expect(!isExcludedDir("99_Global_Specs"));
    try std.testing.expect(!isExcludedDir("skills"));
    try std.testing.expect(!isExcludedDir(""));
}

test "normalizeRelPathAlloc converts Windows separators and trims leading prefixes" {
    const allocator = std.testing.allocator;

    const p1 = try normalizeRelPathAlloc(allocator, "01_Projects\\lati_core\\SPEC.md");
    defer allocator.free(p1);
    try std.testing.expectEqualStrings("01_Projects/lati_core/SPEC.md", p1);

    const p2 = try normalizeRelPathAlloc(allocator, ".\\02_Areas\\career\\win.md");
    defer allocator.free(p2);
    try std.testing.expectEqualStrings("02_Areas/career/win.md", p2);

    const p3 = try normalizeRelPathAlloc(allocator, "/03_Resources/notes.md");
    defer allocator.free(p3);
    try std.testing.expectEqualStrings("03_Resources/notes.md", p3);

    const p4 = try normalizeRelPathAlloc(allocator, "01_Projects/lati_core/already_norm.md");
    defer allocator.free(p4);
    try std.testing.expectEqualStrings("01_Projects/lati_core/already_norm.md", p4);
}

test "hard exclusions, 02_Areas IP firewall, edge resolution, and decision_trace projection" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try populateBaseFixtureVault(tmp.dir, io);

    const vault_path = try getTmpDirRealPathAlloc(tmp, allocator, io);
    defer allocator.free(vault_path);

    var database = try storage.db.Database.openInMemoryInitialized();
    defer database.close();

    const rep = try syncVault(&database, allocator, io, .{ .vault_path = vault_path });
    try std.testing.expectEqual(@as(u32, 3), rep.files_scanned);
    try std.testing.expectEqual(@as(u32, 3), rep.files_upserted);
    try std.testing.expectEqual(@as(u32, 0), rep.files_deleted);
    try std.testing.expectEqual(@as(u32, 1), rep.traces_written);
    try std.testing.expect(rep.sqlite_total_changes_delta > 0);

    const counts = try storage.graph_repo.getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 3), counts.nodes_total);
    try std.testing.expectEqual(@as(u32, 1), counts.nodes_public);
    try std.testing.expectEqual(@as(u32, 1), counts.traces_total);

    // 00_Inbox and 88_Directives MUST NOT exist in DB.
    try std.testing.expectEqual(@as(?types.NodeRecord, null), try storage.graph_repo.getNodeByIdAlloc(&database, allocator, "raw_idea", false));
    try std.testing.expectEqual(@as(?types.NodeRecord, null), try storage.graph_repo.getNodeByIdAlloc(&database, allocator, "directive_task", false));

    // 02_Areas/career_log/win.md MUST be forced private in both lattice_nodes and lattice_chunks.
    const win_node = (try storage.graph_repo.getNodeByIdAlloc(&database, allocator, "win", false)).?;
    defer storage.graph_repo.freeNodeRecord(allocator, win_node);
    try std.testing.expectEqual(types.Visibility.private, win_node.visibility);
    try std.testing.expectEqual(@as(?types.NodeRecord, null), try storage.graph_repo.getNodeByIdAlloc(&database, allocator, "win", true));

    const win_pub_hits = try storage.search_repo.searchHybridAlloc(&database, allocator, .{
        .query_text = "proprietary_employer_metric_7742",
        .mode = .lexical,
        .only_public = true,
    });
    defer storage.search_repo.freeSearchHits(allocator, win_pub_hits);
    try std.testing.expectEqual(@as(usize, 0), win_pub_hits.len);

    const win_priv_hits = try storage.search_repo.searchHybridAlloc(&database, allocator, .{
        .query_text = "proprietary_employer_metric_7742",
        .mode = .lexical,
        .only_public = false,
    });
    defer storage.search_repo.freeSearchHits(allocator, win_priv_hits);
    try std.testing.expectEqual(@as(usize, 1), win_priv_hits.len);
    try std.testing.expectEqual(types.Visibility.private, win_priv_hits[0].visibility);

    // Check edges from `spec`: [[adr_01]] resolved, [[missing_doc]] unresolved.
    const neighbors = try storage.graph_repo.getNeighborsAlloc(&database, allocator, "spec", .references, false);
    defer storage.graph_repo.freeNeighborRecords(allocator, neighbors);

    var found_adr = false;
    var found_missing = false;
    for (neighbors) |nb| {
        if (nb.direction != .outgoing) continue;
        if (std.mem.eql(u8, nb.target_node_id, "adr_01")) {
            found_adr = true;
            try std.testing.expect(nb.is_resolved);
        } else if (std.mem.eql(u8, nb.target_node_id, "missing_doc")) {
            found_missing = true;
            try std.testing.expect(!nb.is_resolved);
        }
    }
    try std.testing.expect(found_adr);
    try std.testing.expect(found_missing);

    // Check decision_trace projection for adr_01.
    const traces = try storage.graph_repo.getDecisionTracesAlloc(&database, allocator, "lati_core", .active, false);
    defer storage.graph_repo.freeDecisionTraceRecords(allocator, traces);
    try std.testing.expectEqual(@as(usize, 1), traces.len);
    try std.testing.expectEqualStrings("dt_adr_01", traces[0].trace_id);
    try std.testing.expectEqual(types.Verdict.approved, traces[0].verdict);
    try std.testing.expectEqual(types.Visibility.private, traces[0].visibility);

    try storage.search_repo.integrityCheckFts(&database);
}

test "O(1) early-discard zero-write invariant on unchanged vault (fast-path and force_rehash)" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try populateBaseFixtureVault(tmp.dir, io);

    const vault_path = try getTmpDirRealPathAlloc(tmp, allocator, io);
    defer allocator.free(vault_path);

    var database = try storage.db.Database.openInMemoryInitialized();
    defer database.close();

    const pass1 = try syncVault(&database, allocator, io, .{ .vault_path = vault_path });
    try std.testing.expectEqual(@as(u32, 3), pass1.files_upserted);

    // Second pass: Stage 1 (mtime, size) fast-path -> 0 file reads, 0 SQLite writes.
    const pass2 = try syncVault(&database, allocator, io, .{ .vault_path = vault_path });
    try std.testing.expectEqual(@as(u32, 3), pass2.files_scanned);
    try std.testing.expectEqual(@as(u32, 3), pass2.files_unchanged_fast);
    try std.testing.expectEqual(@as(u32, 0), pass2.files_unchanged_hash);
    try std.testing.expectEqual(@as(u32, 0), pass2.files_upserted);
    try std.testing.expectEqual(@as(u32, 0), pass2.files_deleted);
    try std.testing.expectEqual(@as(i32, 0), pass2.sqlite_total_changes_delta);

    // Third pass with force_rehash = true: Stage 2 SHA-256 early-discard -> 0 SQLite writes.
    const pass3 = try syncVault(&database, allocator, io, .{
        .vault_path = vault_path,
        .force_rehash = true,
    });
    try std.testing.expectEqual(@as(u32, 3), pass3.files_scanned);
    try std.testing.expectEqual(@as(u32, 0), pass3.files_unchanged_fast);
    try std.testing.expectEqual(@as(u32, 3), pass3.files_unchanged_hash);
    try std.testing.expectEqual(@as(u32, 0), pass3.files_upserted);
    try std.testing.expectEqual(@as(u32, 0), pass3.files_deleted);
    try std.testing.expectEqual(@as(i32, 0), pass3.sqlite_total_changes_delta);
}

test "incremental edit, new target resolution, and deleted-file cascade purge across FTS5 and vec0" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try populateBaseFixtureVault(tmp.dir, io);

    const vault_path = try getTmpDirRealPathAlloc(tmp, allocator, io);
    defer allocator.free(vault_path);

    var database = try storage.db.Database.openInMemoryInitialized();
    defer database.close();

    _ = try syncVault(&database, allocator, io, .{ .vault_path = vault_path });

    // Attach 512-d vectors to win and spec chunks to prove chunks_vec cascade cleanup on edit/delete.
    var test_vec: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    test_vec[0] = 1.0;

    const win_hits_before = try storage.search_repo.searchHybridAlloc(&database, allocator, .{
        .query_text = "proprietary_employer_metric_7742",
        .mode = .lexical,
        .only_public = false,
    });
    defer storage.search_repo.freeSearchHits(allocator, win_hits_before);
    try std.testing.expectEqual(@as(usize, 1), win_hits_before.len);
    try storage.search_repo.upsertChunkEmbedding(&database, win_hits_before[0].chunk_rowid, &test_vec);

    const spec_hits_before = try storage.search_repo.searchHybridAlloc(&database, allocator, .{
        .query_text = "LatiCore Spec",
        .mode = .lexical,
        .only_public = true,
    });
    defer storage.search_repo.freeSearchHits(allocator, spec_hits_before);
    try std.testing.expect(spec_hits_before.len >= 1);
    try storage.search_repo.upsertChunkEmbedding(&database, spec_hits_before[0].chunk_rowid, &test_vec);

    const counts_with_vec = try storage.graph_repo.getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 2), counts_with_vec.chunks_vec_total);

    // 1. Edit spec.md (different size & content -> forces re-index)
    try writeFixtureFile(tmp.dir, io, "01_Projects/lati_core/spec.md",
        \\---
        \\id: spec
        \\title: LatiCore Spec v2.1
        \\type: spec
        \\project_id: lati_core
        \\visibility: public
        \\tags: [laticore_v2, zig_017]
        \\---
        \\# LatiCore Spec v2.1
        \\
        \\Updated architecture links [[adr_01]] and [[missing_doc]] with incremental_update_marker.
        \\
    );

    // 2. Create previously missing target document
    try writeFixtureFile(tmp.dir, io, "03_Resources/missing_doc.md",
        \\---
        \\id: missing_doc
        \\title: Resolved Reference Document
        \\type: resource
        \\visibility: public
        \\---
        \\# Resolved Reference Document
        \\
        \\This resource resolves the dangling wikilink from spec.
        \\
    );

    // 3. Delete 02_Areas/career_log/win.md
    try tmp.dir.deleteFile(io, "02_Areas/career_log/win.md");

    const pass2 = try syncVault(&database, allocator, io, .{ .vault_path = vault_path });
    try std.testing.expectEqual(@as(u32, 3), pass2.files_scanned);
    try std.testing.expectEqual(@as(u32, 2), pass2.files_upserted);
    try std.testing.expectEqual(@as(u32, 1), pass2.files_deleted);
    try std.testing.expectEqual(@as(u32, 1), pass2.files_unchanged_fast);

    // Deleted win.md and re-indexed spec.md MUST have purged all stale chunks_vec rows (0 remaining).
    const counts_after = try storage.graph_repo.getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 3), counts_after.nodes_total);
    try std.testing.expectEqual(@as(u32, 2), counts_after.nodes_public);
    try std.testing.expectEqual(@as(u32, 0), counts_after.chunks_vec_total);

    // win.md node and FTS5 tokens MUST be completely purged.
    try std.testing.expectEqual(@as(?types.NodeRecord, null), try storage.graph_repo.getNodeByIdAlloc(&database, allocator, "win", false));
    const win_hits_after = try storage.search_repo.searchHybridAlloc(&database, allocator, .{
        .query_text = "proprietary_employer_metric_7742",
        .mode = .lexical,
        .only_public = false,
    });
    defer storage.search_repo.freeSearchHits(allocator, win_hits_after);
    try std.testing.expectEqual(@as(usize, 0), win_hits_after.len);

    // Updated spec.md content MUST be searchable.
    const spec_updated_hits = try storage.search_repo.searchHybridAlloc(&database, allocator, .{
        .query_text = "incremental_update_marker",
        .mode = .lexical,
        .only_public = true,
    });
    defer storage.search_repo.freeSearchHits(allocator, spec_updated_hits);
    try std.testing.expectEqual(@as(usize, 1), spec_updated_hits.len);

    // Edge spec -> missing_doc MUST now be resolved!
    const neighbors = try storage.graph_repo.getNeighborsAlloc(&database, allocator, "spec", .references, true);
    defer storage.graph_repo.freeNeighborRecords(allocator, neighbors);
    var resolved_missing = false;
    for (neighbors) |nb| {
        if (nb.direction == .outgoing and std.mem.eql(u8, nb.target_node_id, "missing_doc")) {
            resolved_missing = nb.is_resolved;
        }
    }
    try std.testing.expect(resolved_missing);

    try storage.search_repo.integrityCheckFts(&database);
}

test "dry_run mode performs zero SQLite writes while scanning and validating documents" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try populateBaseFixtureVault(tmp.dir, io);

    const vault_path = try getTmpDirRealPathAlloc(tmp, allocator, io);
    defer allocator.free(vault_path);

    var database = try storage.db.Database.openInMemoryInitialized();
    defer database.close();

    const rep = try syncVault(&database, allocator, io, .{
        .vault_path = vault_path,
        .dry_run = true,
    });
    try std.testing.expectEqual(@as(u32, 3), rep.files_scanned);
    try std.testing.expectEqual(@as(u32, 3), rep.files_upserted);
    try std.testing.expectEqual(@as(i32, 0), rep.sqlite_total_changes_delta);

    const counts = try storage.graph_repo.getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 0), counts.nodes_total);
    try std.testing.expectEqual(@as(u32, 0), counts.chunks_total);
    try std.testing.expectEqual(@as(u32, 0), counts.edges_total);
}

test "duplicate fallback node_id stems disambiguate cleanly and remain zero-write idempotent" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    // Two distinct SKILL.md files with no `id:` field in YAML -> both fallback to stem `SKILL`.
    try writeFixtureFile(tmp.dir, io, "skills/alpha/SKILL.md",
        \\---
        \\name: alpha
        \\visibility: private
        \\---
        \\# Alpha Skill
        \\
        \\Alpha skill documentation body.
        \\
    );
    try writeFixtureFile(tmp.dir, io, "skills/beta/SKILL.md",
        \\---
        \\name: beta
        \\visibility: private
        \\---
        \\# Beta Skill
        \\
        \\Beta skill documentation body.
        \\
    );

    const vault_path = try getTmpDirRealPathAlloc(tmp, allocator, io);
    defer allocator.free(vault_path);

    var database = try storage.db.Database.openInMemoryInitialized();
    defer database.close();

    const pass1 = try syncVault(&database, allocator, io, .{ .vault_path = vault_path });
    try std.testing.expectEqual(@as(u32, 2), pass1.files_scanned);
    try std.testing.expectEqual(@as(u32, 2), pass1.files_upserted);

    const counts = try storage.graph_repo.getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 2), counts.nodes_total);

    const pass2 = try syncVault(&database, allocator, io, .{ .vault_path = vault_path });
    try std.testing.expectEqual(@as(u32, 2), pass2.files_unchanged_fast);
    try std.testing.expectEqual(@as(u32, 0), pass2.files_upserted);
    try std.testing.expectEqual(@as(i32, 0), pass2.sqlite_total_changes_delta);
}
