// =============================================================================
// [MODULE_NAME]: types.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Shared Domain Contract
// [INTENT]: Defines frozen cross-cycle domain constants, enums, DTO structs, and LaticoreError.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");

pub const EMBEDDING_DIM: usize = 512;
pub const MAX_TAGS: usize = 5;
pub const RRF_K: f64 = 60.0;
pub const SCHEMA_VERSION: []const u8 = "2";

pub const Visibility = enum(u8) {
    private = 0,
    public = 1,

    /// [INTENT]: Converts a `Visibility` tag to its canonical SQLite TEXT representation.
    /// [ASSUMES]: `self` is a valid `Visibility` enum value.
    /// [ASSERTS]: Output is strictly `"private"` or `"public"`.
    /// [RETURNS]: Static UTF-8 slice matching the SQLite `CHECK` constraint.
    pub fn asText(self: Visibility) []const u8 {
        return switch (self) {
            .private => "private",
            .public => "public",
        };
    }

    /// [INTENT]: Parses raw frontmatter or SQL text into `Visibility` under Fail-Closed rules.
    /// [ASSUMES]: `raw` may be null, empty, untrimmed, uppercase, or arbitrary UTF-8 bytes.
    /// [ASSERTS]: Returns `.public` ONLY if trimmed `raw` equals exact `"public"`; all other inputs return `.private`.
    /// [RETURNS]: Resolved `Visibility` enum tag defaulting to `.private`.
    pub fn parseFailClosed(raw: ?[]const u8) Visibility {
        const s = raw orelse return .private;
        const trimmed = std.mem.trim(u8, s, " \t\r\n");
        if (std.mem.eql(u8, trimmed, "public")) {
            return .public;
        }
        return .private;
    }

    /// [INTENT]: Enforces Three-Plane IP Firewall forced-private path override for `02_Areas/`.
    /// [ASSUMES]: `rel_path` is a vault-relative path (forward-slash normalized or raw backslash).
    /// [ASSERTS]: Any path rooted under `02_Areas` returns `true` regardless of trailing segments.
    /// [RETURNS]: `true` when the document MUST be forced to `Visibility.private`, else `false`.
    pub fn isForcedPrivatePath(rel_path: []const u8) bool {
        const cleaned = cleanLeadingRelPath(rel_path);
        const seg = firstPathSegment(cleaned);
        return std.mem.eql(u8, seg, "02_Areas");
    }
};

pub const ParaBucket = enum {
    projects,
    areas,
    resources,
    global_specs,
    archive,
    other,

    /// [INTENT]: Classifies a vault-relative document path into its canonical P.A.R.A. bucket.
    /// [ASSUMES]: `rel_path` is a vault-relative path string.
    /// [ASSERTS]: Never allocates or panics on empty or unrooted paths.
    /// [RETURNS]: Matching `ParaBucket` variant (`.other` when outside top-level P.A.R.A. roots).
    pub fn fromRelPath(rel_path: []const u8) ParaBucket {
        const cleaned = cleanLeadingRelPath(rel_path);
        const seg = firstPathSegment(cleaned);
        if (std.mem.eql(u8, seg, "01_Projects")) return .projects;
        if (std.mem.eql(u8, seg, "02_Areas")) return .areas;
        if (std.mem.eql(u8, seg, "03_Resources")) return .resources;
        if (std.mem.eql(u8, seg, "99_Global_Specs")) return .global_specs;
        if (std.mem.eql(u8, seg, "04_Archive")) return .archive;
        return .other;
    }

    /// [INTENT]: Serializes `ParaBucket` to its canonical lowercase SQLite identifier.
    /// [ASSUMES]: `self` is a valid `ParaBucket` tag.
    /// [ASSERTS]: Returned slice is non-empty static ASCII.
    /// [RETURNS]: Static UTF-8 slice for `lattice_nodes.para_bucket`.
    pub fn asText(self: ParaBucket) []const u8 {
        return switch (self) {
            .projects => "projects",
            .areas => "areas",
            .resources => "resources",
            .global_specs => "global_specs",
            .archive => "archive",
            .other => "other",
        };
    }
};

pub const RelationType = enum {
    references,
    belongs_to,
    depends_on,
    supersedes,

    /// [INTENT]: Serializes `RelationType` to its uppercase SQLite `CHECK` token.
    /// [ASSUMES]: `self` is a valid `RelationType` tag.
    /// [ASSERTS]: Output is one of `"REFERENCES"`, `"BELONGS_TO"`, `"DEPENDS_ON"`, or `"SUPERSEDES"`.
    /// [RETURNS]: Static uppercase SQL token slice.
    pub fn asSqlText(self: RelationType) []const u8 {
        return switch (self) {
            .references => "REFERENCES",
            .belongs_to => "BELONGS_TO",
            .depends_on => "DEPENDS_ON",
            .supersedes => "SUPERSEDES",
        };
    }

    /// [INTENT]: Parses a SQLite `relation_type` column string into `RelationType`.
    /// [ASSUMES]: `raw` is a UTF-8 slice read from SQLite or caller input.
    /// [ASSERTS]: Unknown tokens return `null` without panicking.
    /// [RETURNS]: Matching `RelationType` or `null` if invalid.
    pub fn fromSqlText(raw: []const u8) ?RelationType {
        const trimmed = std.mem.trim(u8, raw, " \t\r\n");
        if (std.mem.eql(u8, trimmed, "REFERENCES")) return .references;
        if (std.mem.eql(u8, trimmed, "BELONGS_TO")) return .belongs_to;
        if (std.mem.eql(u8, trimmed, "DEPENDS_ON")) return .depends_on;
        if (std.mem.eql(u8, trimmed, "SUPERSEDES")) return .supersedes;
        return null;
    }
};

pub const Verdict = enum {
    approved,
    rejected,
    modified,

    /// [INTENT]: Serializes `Verdict` to its uppercase SQLite `CHECK` token.
    /// [ASSUMES]: `self` is a valid `Verdict` tag.
    /// [ASSERTS]: Output is one of `"APPROVED"`, `"REJECTED"`, or `"MODIFIED"`.
    /// [RETURNS]: Static uppercase SQL token slice.
    pub fn asSqlText(self: Verdict) []const u8 {
        return switch (self) {
            .approved => "APPROVED",
            .rejected => "REJECTED",
            .modified => "MODIFIED",
        };
    }

    /// [INTENT]: Parses a frontmatter or SQLite verdict token into `Verdict`.
    /// [ASSUMES]: `raw` is an ASCII/UTF-8 string slice.
    /// [ASSERTS]: Only case-insensitive `"APPROVED"`, `"REJECTED"`, or `"MODIFIED"` succeed.
    /// [RETURNS]: Matching `Verdict` or `null` on unrecognized tokens.
    pub fn fromText(raw: []const u8) ?Verdict {
        const trimmed = std.mem.trim(u8, raw, " \t\r\n");
        if (std.ascii.eqlIgnoreCase(trimmed, "APPROVED")) return .approved;
        if (std.ascii.eqlIgnoreCase(trimmed, "REJECTED")) return .rejected;
        if (std.ascii.eqlIgnoreCase(trimmed, "MODIFIED")) return .modified;
        return null;
    }
};

pub const TraceStatus = enum {
    active,
    superseded,

    /// [INTENT]: Serializes `TraceStatus` to its canonical lowercase SQLite `CHECK` token.
    /// [ASSUMES]: `self` is a valid `TraceStatus` tag.
    /// [ASSERTS]: Output is strictly `"active"` or `"superseded"`.
    /// [RETURNS]: Static lowercase SQL token slice.
    pub fn asSqlText(self: TraceStatus) []const u8 {
        return switch (self) {
            .active => "active",
            .superseded => "superseded",
        };
    }

    /// [INTENT]: Parses a frontmatter or SQLite status token into `TraceStatus`.
    /// [ASSUMES]: `raw` is an ASCII/UTF-8 string slice.
    /// [ASSERTS]: Only case-insensitive `"active"` or `"superseded"` succeed.
    /// [RETURNS]: Matching `TraceStatus` or `null` on unrecognized tokens.
    pub fn fromText(raw: []const u8) ?TraceStatus {
        const trimmed = std.mem.trim(u8, raw, " \t\r\n");
        if (std.ascii.eqlIgnoreCase(trimmed, "active")) return .active;
        if (std.ascii.eqlIgnoreCase(trimmed, "superseded")) return .superseded;
        return null;
    }
};

pub const SearchMode = enum {
    hybrid,
    lexical,

    /// [INTENT]: Parses an optional CLI or MCP search mode parameter into `SearchMode`.
    /// [ASSUMES]: `raw` is `null` (omitted parameter) or a UTF-8 mode token.
    /// [ASSERTS]: `null` defaults to `.hybrid`; invalid non-null strings return `null`.
    /// [RETURNS]: Resolved `SearchMode` or `null` when `raw` is unrecognized.
    pub fn fromText(raw: ?[]const u8) ?SearchMode {
        const s = raw orelse return .hybrid;
        const trimmed = std.mem.trim(u8, s, " \t\r\n");
        if (std.ascii.eqlIgnoreCase(trimmed, "hybrid")) return .hybrid;
        if (std.ascii.eqlIgnoreCase(trimmed, "lexical")) return .lexical;
        return null;
    }
};

pub const NodeStamp = struct {
    node_id: []const u8,
    sha256_hash: [64]u8,
    file_size: i64,
    mtime_epoch: i64,
};

pub const NodeRecord = struct {
    node_id: []const u8,
    rel_path: []const u8,
    title: []const u8,
    doc_type: []const u8,
    project_id: ?[]const u8,
    para_bucket: []const u8,
    visibility: Visibility,
    tags_json: []const u8,
    sha256_hash: []const u8,
    file_size: i64,
    mtime_epoch: i64,
    raw_content: []const u8,
    indexed_at: i64,
};

pub const EdgeRecord = struct {
    source_node_id: []const u8,
    target_node_id: []const u8,
    relation_type: RelationType,
    is_resolved: bool,
};

pub const NeighborDirection = enum { outgoing, incoming };

pub const NeighborRecord = struct {
    source_node_id: []const u8,
    target_node_id: []const u8,
    relation_type: RelationType,
    is_resolved: bool,
    direction: NeighborDirection,
};

pub const ChunkDraft = struct {
    chunk_index: u32,
    title: []const u8,
    heading_path: []const u8,
    tags_text: []const u8,
    breadcrumb: []const u8,
    content: []const u8,
};

pub const ChunkRecord = struct {
    rowid: i64 = 0,
    chunk_id: []const u8,
    node_id: []const u8,
    chunk_index: u32,
    title: []const u8,
    heading_path: []const u8,
    tags_text: []const u8,
    breadcrumb: []const u8,
    content: []const u8,
    visibility: Visibility,
};

pub const DecisionTraceDraft = struct {
    trace_id: []const u8,
    input_snapshot: []const u8,
    agent_proposal: []const u8,
    verdict: Verdict,
    rationale: []const u8,
    error_weight: f64 = 1.0,
    status: TraceStatus = .active,
    superseded_by: ?[]const u8 = null,
};

pub const DecisionTraceRecord = struct {
    trace_id: []const u8,
    node_id: []const u8,
    project_id: ?[]const u8,
    input_snapshot: []const u8,
    agent_proposal: []const u8,
    verdict: Verdict,
    rationale: []const u8,
    error_weight: f64,
    status: TraceStatus,
    superseded_by: ?[]const u8,
    visibility: Visibility,
    created_at: i64,
};

pub const SearchQuery = struct {
    query_text: []const u8,
    project_id: ?[]const u8 = null,
    limit: u32 = 10,
    mode: SearchMode = .hybrid,
    only_public: bool = false,
    include_archived: bool = false,
    query_embedding: ?*const [EMBEDDING_DIM]f32 = null,
    w_fts: f64 = 1.0,
    w_vec: f64 = 1.0,
};

pub const SearchHit = struct {
    chunk_rowid: i64,
    chunk_id: []const u8,
    node_id: []const u8,
    rel_path: []const u8,
    title: []const u8,
    heading_path: []const u8,
    breadcrumb: []const u8,
    content: []const u8,
    visibility: Visibility,
    rrf_score: f64,
    fts_rank: ?u32,
    vec_rank: ?u32,
};

pub const LaticoreError = error{
    SqliteOpenFailed,
    SqlitePrepareFailed,
    SqliteBindFailed,
    SqliteStepFailed,
    SqliteExecFailed,
    SqliteConstraintViolation,
    VecExtensionInitFailed,
    SchemaVersionMismatch,
    EmbeddingModelMismatch,
    EmbeddingDimMismatch,
    EmbeddingEndpointOffline,
    EmbeddingHttpFailed,
    EmbeddingMalformedResponse,
    InvalidFrontmatter,
    VaultMutationForbidden,
    PrivacyGateViolation,
    InvalidCliUsage,
    JsonRpcParseError,
    JsonRpcInvalidRequest,
    McpMethodNotFound,
    McpInvalidParams,
};

fn cleanLeadingRelPath(rel_path: []const u8) []const u8 {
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
    return s;
}

fn firstPathSegment(cleaned_path: []const u8) []const u8 {
    const slash_idx = std.mem.findScalar(u8, cleaned_path, '/');
    const bslash_idx = std.mem.findScalar(u8, cleaned_path, '\\');
    const end_idx = if (slash_idx) |si|
        if (bslash_idx) |bi| @min(si, bi) else si
    else
        bslash_idx orelse cleaned_path.len;
    return cleaned_path[0..end_idx];
}

test "Visibility Fail-Closed parser and 02_Areas IP-Firewall path guard" {
    try std.testing.expectEqual(Visibility.private, Visibility.parseFailClosed(null));
    try std.testing.expectEqual(Visibility.private, Visibility.parseFailClosed(""));
    try std.testing.expectEqual(Visibility.private, Visibility.parseFailClosed("PUBLIC"));
    try std.testing.expectEqual(Visibility.private, Visibility.parseFailClosed("Public"));
    try std.testing.expectEqual(Visibility.private, Visibility.parseFailClosed("internal"));
    try std.testing.expectEqual(Visibility.private, Visibility.parseFailClosed("true"));
    try std.testing.expectEqual(Visibility.private, Visibility.parseFailClosed("\"public\""));
    try std.testing.expectEqual(Visibility.public, Visibility.parseFailClosed("public"));
    try std.testing.expectEqual(Visibility.public, Visibility.parseFailClosed("  public \r\n"));

    try std.testing.expectEqualStrings("private", Visibility.private.asText());
    try std.testing.expectEqualStrings("public", Visibility.public.asText());

    try std.testing.expect(Visibility.isForcedPrivatePath("02_Areas/career_notes/win.md"));
    try std.testing.expect(Visibility.isForcedPrivatePath("02_Areas\\meat_business\\brag.md"));
    try std.testing.expect(Visibility.isForcedPrivatePath("./02_Areas/note.md"));
    try std.testing.expect(Visibility.isForcedPrivatePath("02_Areas"));
    try std.testing.expect(!Visibility.isForcedPrivatePath("01_Projects/lati_core/spec.md"));
    try std.testing.expect(!Visibility.isForcedPrivatePath("02_Areas_Other/note.md"));
    try std.testing.expect(!Visibility.isForcedPrivatePath("99_Global_Specs/AGENTS.md"));
}

test "ParaBucket classification and serialization" {
    try std.testing.expectEqual(ParaBucket.projects, ParaBucket.fromRelPath("01_Projects/lati_core/SPEC.md"));
    try std.testing.expectEqual(ParaBucket.areas, ParaBucket.fromRelPath("02_Areas/meat_business/win.md"));
    try std.testing.expectEqual(ParaBucket.resources, ParaBucket.fromRelPath("03_Resources/islp/ch4.md"));
    try std.testing.expectEqual(ParaBucket.global_specs, ParaBucket.fromRelPath("99_Global_Specs/AGENTS.md"));
    try std.testing.expectEqual(ParaBucket.archive, ParaBucket.fromRelPath("04_Archive/old.md"));
    try std.testing.expectEqual(ParaBucket.other, ParaBucket.fromRelPath("skills/zig-017-systems/SKILL.md"));
    try std.testing.expectEqual(ParaBucket.other, ParaBucket.fromRelPath(""));

    try std.testing.expectEqualStrings("projects", ParaBucket.projects.asText());
    try std.testing.expectEqualStrings("areas", ParaBucket.areas.asText());
    try std.testing.expectEqualStrings("resources", ParaBucket.resources.asText());
    try std.testing.expectEqualStrings("global_specs", ParaBucket.global_specs.asText());
    try std.testing.expectEqualStrings("archive", ParaBucket.archive.asText());
    try std.testing.expectEqualStrings("other", ParaBucket.other.asText());
}

test "RelationType, Verdict, TraceStatus, and SearchMode round-trips" {
    inline for (.{
        .{ RelationType.references, "REFERENCES" },
        .{ RelationType.belongs_to, "BELONGS_TO" },
        .{ RelationType.depends_on, "DEPENDS_ON" },
        .{ RelationType.supersedes, "SUPERSEDES" },
    }) |pair| {
        try std.testing.expectEqualStrings(pair[1], pair[0].asSqlText());
        try std.testing.expectEqual(@as(?RelationType, pair[0]), RelationType.fromSqlText(pair[1]));
    }
    try std.testing.expectEqual(@as(?RelationType, null), RelationType.fromSqlText("references"));
    try std.testing.expectEqual(@as(?RelationType, null), RelationType.fromSqlText("UNKNOWN"));

    try std.testing.expectEqualStrings("APPROVED", Verdict.approved.asSqlText());
    try std.testing.expectEqualStrings("REJECTED", Verdict.rejected.asSqlText());
    try std.testing.expectEqualStrings("MODIFIED", Verdict.modified.asSqlText());
    try std.testing.expectEqual(@as(?Verdict, .approved), Verdict.fromText("APPROVED"));
    try std.testing.expectEqual(@as(?Verdict, .rejected), Verdict.fromText(" rejected \n"));
    try std.testing.expectEqual(@as(?Verdict, .modified), Verdict.fromText("Modified"));
    try std.testing.expectEqual(@as(?Verdict, null), Verdict.fromText("MAYBE"));

    try std.testing.expectEqualStrings("active", TraceStatus.active.asSqlText());
    try std.testing.expectEqualStrings("superseded", TraceStatus.superseded.asSqlText());
    try std.testing.expectEqual(@as(?TraceStatus, .active), TraceStatus.fromText("active"));
    try std.testing.expectEqual(@as(?TraceStatus, .superseded), TraceStatus.fromText("SUPERSEDED"));
    try std.testing.expectEqual(@as(?TraceStatus, null), TraceStatus.fromText("archived"));

    try std.testing.expectEqual(@as(?SearchMode, .hybrid), SearchMode.fromText(null));
    try std.testing.expectEqual(@as(?SearchMode, .hybrid), SearchMode.fromText("hybrid"));
    try std.testing.expectEqual(@as(?SearchMode, .lexical), SearchMode.fromText("lexical"));
    try std.testing.expectEqual(@as(?SearchMode, null), SearchMode.fromText("invalid"));
}
