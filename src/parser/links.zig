// =============================================================================
// [MODULE_NAME]: links.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Zero-Copy Markdown Link & Graph Edge Extractor
// [INTENT]: Extracts deduplicated outgoing graph edges from frontmatter relations, WikiLinks, and relative Markdown links while ignoring code blocks.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");
const common = @import("common");
const types = common.types;
const frontmatter = @import("frontmatter.zig");

/// [INTENT]: Extracts deduplicated outgoing `EdgeRecord` entries from frontmatter metadata and Markdown body links.
/// [ASSUMES]: `meta` was produced by `frontmatter.parseDocumentMeta` and its backing slices remain alive while returned edges are inspected.
/// [ASSERTS]: Emits `BELONGS_TO`, `DEPENDS_ON`, `SUPERSEDES` (including inverse `decision_trace.superseded_by`), and `REFERENCES` edges with `is_resolved = false`, strictly ignoring fenced/inline code, external URIs, and self-links; never panics on arbitrary bytes.
/// [RETURNS]: Caller-owned slice of deduplicated `types.EdgeRecord` allocated in `allocator` (free via `freeEdges` or per-document arena teardown).
pub fn extractEdges(
    allocator: std.mem.Allocator,
    meta: frontmatter.ParsedFrontmatter,
) ![]types.EdgeRecord {
    var edges: std.ArrayList(types.EdgeRecord) = .empty;
    errdefer {
        for (edges.items) |edge| {
            allocator.free(edge.target_node_id);
        }
        edges.deinit(allocator);
    }

    // 1. BELONGS_TO edge from project_id
    if (meta.project_id) |project_id| {
        try appendNormalizedEdge(allocator, &edges, meta.node_id, project_id, .belongs_to);
    }

    // 2. DEPENDS_ON edges from frontmatter depends_on
    for (meta.depends_on) |dep| {
        try appendNormalizedEdge(allocator, &edges, meta.node_id, dep, .depends_on);
    }

    // 3. SUPERSEDES edge from meta.supersedes and inverse from decision_trace.superseded_by
    if (meta.supersedes) |sup| {
        try appendNormalizedEdge(allocator, &edges, meta.node_id, sup, .supersedes);
    }
    if (meta.decision_trace) |dt| {
        if (dt.superseded_by) |newer_id| {
            const clean_newer = std.mem.trim(u8, newer_id, " \t\r\n");
            if (clean_newer.len > 0) {
                try appendNormalizedEdge(allocator, &edges, clean_newer, meta.node_id, .supersedes);
            }
        }
    }

    // 4. REFERENCES edges from Markdown body outside fenced code blocks and inline code spans
    try scanBodyLinks(allocator, &edges, meta.node_id, meta.body);

    if (edges.items.len == 0) {
        edges.deinit(allocator);
        return &.{};
    }
    return try edges.toOwnedSlice(allocator);
}

/// [INTENT]: Frees a slice of `EdgeRecord` and its owned normalized `target_node_id` strings allocated by `extractEdges`.
/// [ASSUMES]: `edges` was returned by `extractEdges` using the same `allocator`.
/// [ASSERTS]: Releases all heap memory owned by `edges` with zero leaks under `std.testing.allocator`.
/// [RETURNS]: `void`.
pub fn freeEdges(allocator: std.mem.Allocator, edges: []const types.EdgeRecord) void {
    for (edges) |edge| {
        allocator.free(edge.target_node_id);
    }
    if (edges.len > 0) {
        allocator.free(edges);
    }
}

fn appendNormalizedEdge(
    allocator: std.mem.Allocator,
    edges: *std.ArrayList(types.EdgeRecord),
    source_node_id: []const u8,
    raw_target: []const u8,
    relation_type: types.RelationType,
) !void {
    const clean_source = std.mem.trim(u8, source_node_id, " \t\r\n");
    if (clean_source.len == 0) return;

    const normalized = (try normalizeTargetSlugAlloc(allocator, raw_target)) orelse return;
    if (std.mem.eql(u8, normalized, clean_source)) {
        allocator.free(normalized);
        return;
    }

    for (edges.items) |existing| {
        if (existing.relation_type == relation_type and
            std.mem.eql(u8, existing.source_node_id, clean_source) and
            std.mem.eql(u8, existing.target_node_id, normalized))
        {
            allocator.free(normalized);
            return;
        }
    }

    edges.append(allocator, .{
        .source_node_id = clean_source,
        .target_node_id = normalized,
        .relation_type = relation_type,
        .is_resolved = false,
    }) catch |err| {
        allocator.free(normalized);
        return err;
    };
}

fn normalizeTargetSlugAlloc(allocator: std.mem.Allocator, raw_target: []const u8) !?[]const u8 {
    var s = std.mem.trim(u8, raw_target, " \t\r\n");
    if (s.len == 0) return null;

    // Unwrap accidental WikiLink brackets in YAML values (e.g. `depends_on: ["[[spec_a]]"]`)
    if (std.mem.startsWith(u8, s, "[[") and std.mem.endsWith(u8, s, "]]") and s.len >= 4) {
        s = std.mem.trim(u8, s[2 .. s.len - 2], " \t\r\n");
    }

    // Strip optional angle brackets `<path.md>`
    if (s.len >= 2 and s[0] == '<' and s[s.len - 1] == '>') {
        s = std.mem.trim(u8, s[1 .. s.len - 1], " \t\r\n");
    }

    // Strip WikiLink alias (`|alias`)
    if (std.mem.findScalar(u8, s, '|')) |pipe_idx| {
        s = s[0..pipe_idx];
    }

    // Strip fragment anchor (`#heading`) and query (`?param`)
    if (std.mem.findScalar(u8, s, '#')) |hash_idx| {
        s = s[0..hash_idx];
    }
    if (std.mem.findScalar(u8, s, '?')) |q_idx| {
        s = s[0..q_idx];
    }

    s = std.mem.trim(u8, s, " \t\r\n");
    if (s.len == 0) return null;
    if (isExternalUri(s)) return null;

    // Strip leading `./`, `.\`, `/`, `\`
    while (true) {
        if (std.mem.cutPrefix(u8, s, "./")) |r| {
            s = r;
        } else if (std.mem.cutPrefix(u8, s, ".\\")) |r| {
            s = r;
        } else if (std.mem.cutPrefix(u8, s, "/")) |r| {
            s = r;
        } else if (std.mem.cutPrefix(u8, s, "\\")) |r| {
            s = r;
        } else {
            break;
        }
    }

    // Strip `.md` or `.markdown` extension case-insensitively
    if (s.len >= 3 and std.ascii.eqlIgnoreCase(s[s.len - 3 ..], ".md")) {
        s = s[0 .. s.len - 3];
    } else if (s.len >= 9 and std.ascii.eqlIgnoreCase(s[s.len - 9 ..], ".markdown")) {
        s = s[0 .. s.len - 9];
    }

    s = std.mem.trim(u8, s, " \t\r\n");
    if (s.len == 0) return null;

    // Reject control bytes (e.g. NUL or embedded newlines)
    for (s) |ch| {
        if (ch < 0x20 or ch == 0x7f) return null;
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.ensureTotalCapacity(allocator, s.len);

    var prev_slash = false;
    for (s) |raw_ch| {
        const ch: u8 = if (raw_ch == '\\') '/' else raw_ch;
        if (ch == '/') {
            if (prev_slash) continue;
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        try out.append(allocator, ch);
    }

    while (out.items.len > 0 and out.items[out.items.len - 1] == '/') {
        _ = out.pop();
    }

    if (out.items.len == 0) {
        out.deinit(allocator);
        return null;
    }
    return try out.toOwnedSlice(allocator);
}

fn isExternalUri(target: []const u8) bool {
    if (startsWithIgnoreCase(target, "http://") or
        startsWithIgnoreCase(target, "https://") or
        startsWithIgnoreCase(target, "mailto:") or
        startsWithIgnoreCase(target, "file://") or
        startsWithIgnoreCase(target, "ftp://") or
        startsWithIgnoreCase(target, "data:") or
        startsWithIgnoreCase(target, "tel:"))
    {
        return true;
    }
    // Generic RFC 3986 URI scheme (`scheme:`) or Windows drive path (`C:\`)
    if (std.mem.findScalar(u8, target, ':')) |colon_idx| {
        if (colon_idx >= 1) {
            const first = target[0];
            if ((first >= 'a' and first <= 'z') or (first >= 'A' and first <= 'Z')) {
                var valid_scheme = true;
                for (target[1..colon_idx]) |ch| {
                    const ok = (ch >= 'a' and ch <= 'z') or
                        (ch >= 'A' and ch <= 'Z') or
                        (ch >= '0' and ch <= '9') or
                        ch == '+' or ch == '-' or ch == '.';
                    if (!ok) {
                        valid_scheme = false;
                        break;
                    }
                }
                if (valid_scheme) return true;
            }
        }
    }
    return false;
}

fn startsWithIgnoreCase(haystack: []const u8, prefix: []const u8) bool {
    if (haystack.len < prefix.len) return false;
    return std.ascii.eqlIgnoreCase(haystack[0..prefix.len], prefix);
}

const FenceState = struct {
    active: bool = false,
    marker: u8 = 0,
    len: usize = 0,

    fn updateLine(self: *FenceState, line: []const u8) bool {
        var indent: usize = 0;
        while (indent < line.len and line[indent] == ' ') : (indent += 1) {}
        if (indent > 3) return self.active;

        const rest = line[indent..];
        if (rest.len < 3) return self.active;
        const ch = rest[0];
        if (ch != '`' and ch != '~') return self.active;

        var run: usize = 0;
        while (run < rest.len and rest[run] == ch) : (run += 1) {}
        if (run < 3) return self.active;

        if (!self.active) {
            // Backtick info strings cannot contain backticks (CommonMark)
            if (ch == '`' and std.mem.findScalar(u8, rest[run..], '`') != null) {
                return false;
            }
            self.active = true;
            self.marker = ch;
            self.len = run;
            return true;
        } else {
            if (ch == self.marker and run >= self.len and std.mem.trim(u8, rest[run..], " \t").len == 0) {
                self.active = false;
                self.marker = 0;
                self.len = 0;
            }
            return true;
        }
    }
};

fn scanBodyLinks(
    allocator: std.mem.Allocator,
    edges: *std.ArrayList(types.EdgeRecord),
    source_node_id: []const u8,
    body: []const u8,
) !void {
    var fence: FenceState = .{};
    var pos: usize = 0;

    while (pos < body.len) {
        const line_start = pos;
        const nl_opt = std.mem.findScalarPos(u8, body, pos, '\n');
        const line_end_raw = nl_opt orelse body.len;
        const line_end = if (line_end_raw > line_start and body[line_end_raw - 1] == '\r')
            line_end_raw - 1
        else
            line_end_raw;
        const next_pos = if (nl_opt) |nl| nl + 1 else body.len;

        const line = body[line_start..line_end];
        if (fence.updateLine(line)) {
            pos = next_pos;
            continue;
        }

        try scanLineLinks(allocator, edges, source_node_id, line);
        pos = next_pos;
    }
}

fn scanLineLinks(
    allocator: std.mem.Allocator,
    edges: *std.ArrayList(types.EdgeRecord),
    source_node_id: []const u8,
    line: []const u8,
) !void {
    var i: usize = 0;
    while (i < line.len) {
        const ch = line[i];

        // Escaped character outside code spans
        if (ch == '\\' and i + 1 < line.len) {
            i += 2;
            continue;
        }

        // Inline backtick code span: match exact run length of backticks on this line
        if (ch == '`') {
            const run_start = i;
            while (i < line.len and line[i] == '`') : (i += 1) {}
            const run_len = i - run_start;
            if (findMatchingBacktickRun(line, i, run_len)) |close_end| {
                i = close_end;
            }
            continue;
        }

        // WikiLink: `[[target]]`, `[[target|alias]]`, `[[target#heading]]`
        if (ch == '[' and i + 1 < line.len and line[i + 1] == '[') {
            const content_start = i + 2;
            // Advance past nested opening `[[` so `[[[[a]]` evaluates innermost `[[a]]`
            if (content_start < line.len and line[content_start] == '[') {
                i += 1;
                continue;
            }
            if (findWikiLinkClose(line, content_start)) |close_idx| {
                const raw_inner = line[content_start..close_idx];
                try appendNormalizedEdge(allocator, edges, source_node_id, raw_inner, .references);
                i = close_idx + 2;
                continue;
            }
            i += 2;
            continue;
        }

        // Markdown link: `[label](target.md)` (skip image syntax `![alt](...)`)
        if (ch == '[') {
            const is_image = i > 0 and line[i - 1] == '!';
            if (parseMarkdownLinkAt(line, i)) |parsed| {
                if (!is_image) {
                    if (extractRelativeMarkdownTarget(parsed.raw_dest)) |rel_md_target| {
                        try appendNormalizedEdge(allocator, edges, source_node_id, rel_md_target, .references);
                    }
                }
                i = parsed.next_idx;
                continue;
            }
        }

        i += 1;
    }
}

fn findMatchingBacktickRun(line: []const u8, start: usize, run_len: usize) ?usize {
    var j = start;
    while (j < line.len) {
        if (line[j] == '`') {
            const r_start = j;
            while (j < line.len and line[j] == '`') : (j += 1) {}
            if (j - r_start == run_len) {
                return j;
            }
        } else {
            j += 1;
        }
    }
    return null;
}

fn findWikiLinkClose(line: []const u8, start: usize) ?usize {
    var j = start;
    while (j + 1 < line.len) : (j += 1) {
        if (line[j] == '[' and line[j + 1] == '[') {
            // Nested `[[` encountered before closing `]]`: abort outer match so inner match runs
            return null;
        }
        if (line[j] == ']' and line[j + 1] == ']') {
            return j;
        }
    }
    return null;
}

const ParsedMdLink = struct {
    raw_dest: []const u8,
    next_idx: usize,
};

fn parseMarkdownLinkAt(line: []const u8, open_bracket: usize) ?ParsedMdLink {
    var j = open_bracket + 1;
    var bracket_depth: usize = 1;

    while (j < line.len and bracket_depth > 0) : (j += 1) {
        if (line[j] == '\\' and j + 1 < line.len) {
            j += 1;
            continue;
        }
        if (line[j] == '`') {
            const r_start = j;
            while (j < line.len and line[j] == '`') : (j += 1) {}
            const run_len = j - r_start;
            if (findMatchingBacktickRun(line, j, run_len)) |close_end| {
                j = close_end - 1;
            } else {
                j -= 1;
            }
            continue;
        }
        if (line[j] == '[') {
            bracket_depth += 1;
        } else if (line[j] == ']') {
            bracket_depth -= 1;
        }
    }

    if (bracket_depth != 0) return null;
    // `j` is immediately after matching `]`
    if (j >= line.len or line[j] != '(') return null;

    const dest_start = j + 1;
    var k = dest_start;
    var paren_depth: usize = 1;
    var in_angle = false;
    var in_quote: u8 = 0;

    while (k < line.len and paren_depth > 0) : (k += 1) {
        const c = line[k];
        if (c == '\\' and k + 1 < line.len) {
            k += 1;
            continue;
        }
        if (in_quote != 0) {
            if (c == in_quote) in_quote = 0;
            continue;
        }
        if (k == dest_start and c == '<') {
            in_angle = true;
            continue;
        }
        if (in_angle) {
            if (c == '>') in_angle = false;
            continue;
        }
        if (c == '"' or c == '\'') {
            in_quote = c;
            continue;
        }
        if (c == '(') {
            paren_depth += 1;
        } else if (c == ')') {
            paren_depth -= 1;
        }
    }

    if (paren_depth != 0) return null;
    const raw_inner = std.mem.trim(u8, line[dest_start .. k - 1], " \t");
    return .{
        .raw_dest = raw_inner,
        .next_idx = k,
    };
}

fn extractRelativeMarkdownTarget(raw_dest: []const u8) ?[]const u8 {
    if (raw_dest.len == 0) return null;

    var dest = raw_dest;
    if (dest[0] == '<') {
        const close_angle = std.mem.findScalarPos(u8, dest, 1, '>') orelse return null;
        dest = std.mem.trim(u8, dest[1..close_angle], " \t");
    } else {
        // Strip optional title separated by whitespace (`path.md "Title"`)
        var split_end = dest.len;
        for (dest, 0..) |ch, idx| {
            if (ch == ' ' or ch == '\t') {
                split_end = idx;
                break;
            }
        }
        dest = dest[0..split_end];
    }

    if (dest.len == 0) return null;
    if (dest[0] == '#') return null;
    if (isExternalUri(dest)) return null;

    // Strip `#heading` and `?query` before verifying `.md` / `.markdown` suffix
    var path_only = dest;
    if (std.mem.findScalar(u8, path_only, '#')) |h_idx| {
        path_only = path_only[0..h_idx];
    }
    if (std.mem.findScalar(u8, path_only, '?')) |q_idx| {
        path_only = path_only[0..q_idx];
    }
    if (path_only.len == 0) return null;

    const is_md = (path_only.len >= 3 and std.ascii.eqlIgnoreCase(path_only[path_only.len - 3 ..], ".md")) or
        (path_only.len >= 9 and std.ascii.eqlIgnoreCase(path_only[path_only.len - 9 ..], ".markdown"));
    if (!is_md) return null;

    return path_only;
}

test "extractEdges frontmatter relations, inverse superseded_by, deduplication, and self-link guard" {
    const allocator = std.testing.allocator;
    const raw =
        "---\n" ++
        "id: adr_004_static_sqlite\n" ++
        "type: decision_trace\n" ++
        "project_id: lati_core\n" ++
        "depends_on: [global_agents_contract, adr_004_static_sqlite, 03_system_topology.md, global_agents_contract]\n" ++
        "supersedes: adr_001_chromadb\n" ++
        "verdict: APPROVED\n" ++
        "rationale: Lock static SQLite.\n" ++
        "superseded_by: adr_005_wal_tuning\n" ++
        "---\n" ++
        "See [[03_system_topology#binding|Topology]], [[03_system_topology]], and [[adr_004_static_sqlite]].\n";

    var meta = try frontmatter.parseDocumentMeta(allocator, "01_Projects/lati_core/adr_004.md", raw);
    defer meta.deinit(allocator);

    const edges = try extractEdges(allocator, meta);
    defer freeEdges(allocator, edges);

    // Expected deduplicated edges:
    // 1. BELONGS_TO -> lati_core
    // 2. DEPENDS_ON -> global_agents_contract
    // 3. DEPENDS_ON -> 03_system_topology (self-link adr_004 dropped, duplicate dropped)
    // 4. SUPERSEDES -> adr_001_chromadb
    // 5. SUPERSEDES (inverse): adr_005_wal_tuning -> adr_004_static_sqlite
    // 6. REFERENCES -> 03_system_topology (self-link dropped, duplicate dropped)
    try std.testing.expectEqual(@as(usize, 6), edges.len);

    try std.testing.expectEqualStrings("adr_004_static_sqlite", edges[0].source_node_id);
    try std.testing.expectEqualStrings("lati_core", edges[0].target_node_id);
    try std.testing.expectEqual(types.RelationType.belongs_to, edges[0].relation_type);
    try std.testing.expect(!edges[0].is_resolved);

    try std.testing.expectEqualStrings("global_agents_contract", edges[1].target_node_id);
    try std.testing.expectEqual(types.RelationType.depends_on, edges[1].relation_type);

    try std.testing.expectEqualStrings("03_system_topology", edges[2].target_node_id);
    try std.testing.expectEqual(types.RelationType.depends_on, edges[2].relation_type);

    try std.testing.expectEqualStrings("adr_001_chromadb", edges[3].target_node_id);
    try std.testing.expectEqual(types.RelationType.supersedes, edges[3].relation_type);

    try std.testing.expectEqualStrings("adr_005_wal_tuning", edges[4].source_node_id);
    try std.testing.expectEqualStrings("adr_004_static_sqlite", edges[4].target_node_id);
    try std.testing.expectEqual(types.RelationType.supersedes, edges[4].relation_type);

    try std.testing.expectEqualStrings("03_system_topology", edges[5].target_node_id);
    try std.testing.expectEqual(types.RelationType.references, edges[5].relation_type);
}

test "extractEdges ignores fenced code, inline code, external URIs, and non-markdown links" {
    const allocator = std.testing.allocator;
    const raw =
        "---\n" ++
        "id: parser_spec\n" ++
        "---\n" ++
        "Real wiki [[specs\\arch_v2.md#section|Arch]] and relative [Roadmap](./99_Global_Specs/04_GLOBAL_ROADMAP.md#m4 \"Roadmap\").\n" ++
        "Inline code `[[ignored_inline]]` and ``[ignored](inline.md)`` and `[arr](0)`.\n" ++
        "External [Web](https://example.com/a.md), [Mail](mailto:a@b.com), [File](file:///C:/a.md), [Img](diagram.png), [Local](#sec).\n" ++
        "```zig\n" ++
        "// [[fake_in_backtick_fence]]\n" ++
        "// [fake](inside_fence.md)\n" ++
        "const x = arr[0](1);\n" ++
        "```\n" ++
        "~~~\n" ++
        "[[fake_in_tilde_fence]]\n" ++
        "[fake](tilde.md)\n" ++
        "~~~\n" ++
        "Post-fence valid link [[after_code]] and nested [[[[deep_slug]].\n";

    var meta = try frontmatter.parseDocumentMeta(allocator, "notes/parser_spec.md", raw);
    defer meta.deinit(allocator);

    const edges = try extractEdges(allocator, meta);
    defer freeEdges(allocator, edges);

    try std.testing.expectEqual(@as(usize, 4), edges.len);
    try std.testing.expectEqualStrings("specs/arch_v2", edges[0].target_node_id);
    try std.testing.expectEqualStrings("99_Global_Specs/04_GLOBAL_ROADMAP", edges[1].target_node_id);
    try std.testing.expectEqualStrings("after_code", edges[2].target_node_id);
    try std.testing.expectEqualStrings("deep_slug", edges[3].target_node_id);

    for (edges) |edge| {
        try std.testing.expectEqual(types.RelationType.references, edge.relation_type);
        try std.testing.expect(!edge.is_resolved);
    }
}

test "extractEdges OOM allocation-failure leak check" {
    const S = struct {
        fn run(ally: std.mem.Allocator) !void {
            const raw =
                "---\n" ++
                "id: oom_links\n" ++
                "project_id: lati_core\n" ++
                "depends_on: [dep_one, dep_two]\n" ++
                "supersedes: old_node\n" ++
                "---\n" ++
                "Links: [[a\\b.md#h|alias]] and [C](./c/d.md).\n";
            var meta = try frontmatter.parseDocumentMeta(ally, "01_Projects/lati_core/oom_links.md", raw);
            defer meta.deinit(ally);
            const edges = try extractEdges(ally, meta);
            defer freeEdges(ally, edges);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, S.run, .{});
}
