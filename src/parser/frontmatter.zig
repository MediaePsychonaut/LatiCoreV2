// =============================================================================
// [MODULE_NAME]: frontmatter.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Zero-Copy Markdown & YAML Parser
// [INTENT]: Zero-copy YAML frontmatter and decision_trace extractor enforcing Fail-Closed privacy and IP-Firewall rules.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");
const common = @import("common");
const types = common.types;

pub const ParsedFrontmatter = struct {
    /// Derived from YAML `id` (trimmed) or fallback sanitized stem of `rel_path` (without `.md`).
    node_id: []const u8,
    /// Derived from YAML `title`, or first `# ` H1 heading in `body`, or `node_id`.
    title: []const u8,
    /// Derived from YAML `type` (default `"note"`).
    doc_type: []const u8,
    /// Derived from YAML `project_id` or `project`, or inferred from `01_Projects/<slug>/...` when absent.
    project_id: ?[]const u8,
    /// Derived via `Visibility.parseFailClosed` AND forced `.private` when `Visibility.isForcedPrivatePath(rel_path)`.
    visibility: types.Visibility,
    /// Up to `types.MAX_TAGS` (5) validated `snake_case` slices (`[a-z0-9_]+`). Non-compliant or excess tags are dropped/flagged without panicking.
    tags: []const []const u8,
    /// Canonical JSON array string (e.g. `["laticore_v2","zig_017"]`) allocated in `allocator`.
    tags_json: []const u8,
    /// Space-separated tag string (e.g. `"laticore_v2 zig_017"`) for `FTS5` `tags_text`, allocated in `allocator`.
    tags_text: []const u8,
    /// Slices from YAML `depends_on: [...]` or block list.
    depends_on: []const []const u8,
    /// Optional YAML `supersedes` target node ID.
    supersedes: ?[]const u8,
    /// Populated ONLY when `doc_type` equals `"decision_trace"` AND required verdict/rationale fields are valid.
    decision_trace: ?types.DecisionTraceDraft,
    /// Zero-copy slice into `raw_markdown` starting immediately after the closing `---\n` (or full buffer if frontmatter is absent/malformed).
    body: []const u8,
    /// True if valid opening/closing `---` delimiters were parsed; false on missing/unclosed frontmatter.
    has_valid_yaml: bool,
    /// Internal tracking list for synthesized heap buffers (e.g. folded `>-`/`|` scalars or sanitized fallback stems) freed by `deinit`.
    _owned_bufs: []const []const u8 = &.{},

    /// [INTENT]: Releases all heap-allocated slices owned by `ParsedFrontmatter` while leaving zero-copy `raw_markdown`/`rel_path` views untouched.
    /// [ASSUMES]: `allocator` is the same allocator passed to `parseDocumentMeta`.
    /// [ASSERTS]: Frees synthesized strings, `tags`, `tags_json`, `tags_text`, and `depends_on` with zero leaks under `std.testing.allocator`.
    /// [RETURNS]: `void`.
    pub fn deinit(self: *ParsedFrontmatter, allocator: std.mem.Allocator) void {
        for (self._owned_bufs) |buf| {
            allocator.free(buf);
        }
        if (self._owned_bufs.len > 0) allocator.free(self._owned_bufs);
        if (self.tags.len > 0) allocator.free(self.tags);
        allocator.free(self.tags_json);
        allocator.free(self.tags_text);
        if (self.depends_on.len > 0) allocator.free(self.depends_on);
        self.* = undefined;
    }
};

/// [INTENT]: Validates LatiCore v2 `snake_case` tag taxonomy compliance.
/// [ASSUMES]: `tag` is a trimmed UTF-8 candidate tag slice.
/// [ASSERTS]: Non-empty, strictly ASCII lowercase `[a-z0-9_]`, with no leading `_`, trailing `_`, or consecutive `__`.
/// [RETURNS]: `true` if `tag` is compliant `snake_case`, otherwise `false`.
pub fn isValidSnakeCaseTag(tag: []const u8) bool {
    if (tag.len == 0) return false;
    if (tag[0] == '_' or tag[tag.len - 1] == '_') return false;

    var prev_underscore = false;
    for (tag) |ch| {
        const is_lower_alnum = (ch >= 'a' and ch <= 'z') or (ch >= '0' and ch <= '9');
        if (ch == '_') {
            if (prev_underscore) return false;
            prev_underscore = true;
        } else if (is_lower_alnum) {
            prev_underscore = false;
        } else {
            return false;
        }
    }
    return true;
}

const ActiveListTarget = enum {
    none,
    tags,
    depends_on,
    ignored,
};

const BlockScalarMode = enum {
    folded,
    literal,
};

const SplitResult = struct {
    yaml_slice: []const u8,
    body_slice: []const u8,
    found_delimiters: bool,
};

/// [INTENT]: Parses YAML frontmatter and optional `decision_trace` metadata without mutating `raw_markdown`.
/// [ASSUMES]: `rel_path` and `raw_markdown` remain alive for the lifetime of the returned `ParsedFrontmatter`.
/// [ASSERTS]: Never panics on arbitrary/adversarial bytes; falls back to `Visibility.private` on missing/malformed YAML or `02_Areas/` paths.
/// [RETURNS]: Populated `ParsedFrontmatter` whose heap allocations are owned by `allocator` (`defer meta.deinit(allocator)` or arena teardown).
pub fn parseDocumentMeta(
    allocator: std.mem.Allocator,
    rel_path: []const u8,
    raw_markdown: []const u8,
) !ParsedFrontmatter {
    var owned_bufs: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (owned_bufs.items) |buf| allocator.free(buf);
        owned_bufs.deinit(allocator);
    }

    var valid_tags: std.ArrayList([]const u8) = .empty;
    errdefer valid_tags.deinit(allocator);

    var depends_list: std.ArrayList([]const u8) = .empty;
    errdefer depends_list.deinit(allocator);

    const after_bom = std.mem.cutPrefix(u8, raw_markdown, "\xEF\xBB\xBF") orelse raw_markdown;
    const split = splitFrontmatter(after_bom);

    var has_valid_yaml = split.found_delimiters;
    if (has_valid_yaml) {
        if (std.mem.findScalar(u8, split.yaml_slice, 0) != null or
            !std.unicode.utf8ValidateSlice(split.yaml_slice))
        {
            has_valid_yaml = false;
        }
    }

    var raw_id: ?[]const u8 = null;
    var raw_title: ?[]const u8 = null;
    var raw_type: ?[]const u8 = null;
    var raw_project_id: ?[]const u8 = null;
    var raw_supersedes: ?[]const u8 = null;

    var raw_trace_id: ?[]const u8 = null;
    var raw_verdict: ?[]const u8 = null;
    var raw_rationale: ?[]const u8 = null;
    var raw_error_weight: ?[]const u8 = null;
    var raw_status: ?[]const u8 = null;
    var raw_superseded_by: ?[]const u8 = null;
    var raw_input_snapshot: ?[]const u8 = null;
    var raw_agent_proposal: ?[]const u8 = null;

    var visibility_seen_count: usize = 0;
    var visibility_poisoned = false;
    var parsed_visibility: types.Visibility = .private;

    if (has_valid_yaml) {
        const lines_slice = split.yaml_slice;
        var pos: usize = 0;
        var list_target: ActiveListTarget = .none;

        while (pos < lines_slice.len) {
            const line_bounds = nextLine(lines_slice, pos);
            pos = line_bounds.next_pos;
            const raw_line = line_bounds.line;

            const indent = countLeadingIndent(raw_line);
            const trimmed = std.mem.trim(u8, raw_line, " \t");
            if (trimmed.len == 0 or trimmed[0] == '#') continue;

            // Check block list item `- item`
            if (std.mem.eql(u8, trimmed, "-") or std.mem.startsWith(u8, trimmed, "- ") or std.mem.startsWith(u8, trimmed, "-\t")) {
                if (list_target == .none) {
                    has_valid_yaml = false;
                    break;
                }
                const after_dash = if (trimmed.len > 1) std.mem.trim(u8, trimmed[1..], " \t") else "";
                const item_val = try parseYamlScalar(allocator, &owned_bufs, after_dash);
                if (item_val.len > 0) {
                    switch (list_target) {
                        .tags => try pushValidatedTag(allocator, &valid_tags, item_val),
                        .depends_on => try pushUniqueSlice(allocator, &depends_list, item_val),
                        .ignored, .none => {},
                    }
                }
                continue;
            }

            // Indented non-list continuation line under an unrecognized nested map: ignore if indented, fail if top-level lacks ':'
            if (indent > 0 and list_target == .ignored) {
                continue;
            }

            list_target = .none;

            const colon_idx = std.mem.findScalar(u8, trimmed, ':') orelse {
                has_valid_yaml = false;
                break;
            };

            const key = std.mem.trim(u8, trimmed[0..colon_idx], " \t");
            if (key.len == 0 or !isValidYamlKey(key)) {
                has_valid_yaml = false;
                break;
            }

            const raw_rest = trimmed[colon_idx + 1 ..];
            // In YAML, `:` must be at EOL or followed by whitespace (` ` or `\t`)
            if (raw_rest.len > 0 and raw_rest[0] != ' ' and raw_rest[0] != '\t') {
                has_valid_yaml = false;
                break;
            }

            const val_uncommented = stripInlineComment(std.mem.trim(u8, raw_rest, " \t"));

            // Check multi-line block scalar indicators (`>-`, `>`, `|-`, `|`, `>+`, `|+`)
            if (parseBlockScalarHeader(val_uncommented)) |block_mode| {
                const block_res = try consumeBlockScalar(allocator, &owned_bufs, lines_slice, pos, indent, block_mode);
                pos = block_res.next_pos;
                assignScalarKey(
                    key,
                    block_res.value,
                    &raw_id,
                    &raw_title,
                    &raw_type,
                    &raw_project_id,
                    &raw_supersedes,
                    &raw_trace_id,
                    &raw_verdict,
                    &raw_rationale,
                    &raw_error_weight,
                    &raw_status,
                    &raw_superseded_by,
                    &raw_input_snapshot,
                    &raw_agent_proposal,
                    &visibility_seen_count,
                    &visibility_poisoned,
                    &parsed_visibility,
                );
                continue;
            }

            // Empty value on `key:` line -> subsequent indented `- ` items or nested map
            if (val_uncommented.len == 0) {
                if (std.mem.eql(u8, key, "tags")) {
                    list_target = .tags;
                } else if (std.mem.eql(u8, key, "depends_on")) {
                    list_target = .depends_on;
                } else if (std.mem.eql(u8, key, "visibility")) {
                    visibility_seen_count += 1;
                    visibility_poisoned = true;
                    parsed_visibility = .private;
                    list_target = .ignored;
                } else {
                    list_target = .ignored;
                }
                continue;
            }

            // Check inline list `[a, b, c]`
            if (val_uncommented[0] == '[') {
                if (val_uncommented[val_uncommented.len - 1] != ']') {
                    has_valid_yaml = false;
                    break;
                }
                if (std.mem.eql(u8, key, "visibility")) {
                    visibility_seen_count += 1;
                    visibility_poisoned = true;
                    parsed_visibility = .private;
                    continue;
                }
                const inner = std.mem.trim(u8, val_uncommented[1 .. val_uncommented.len - 1], " \t");
                if (inner.len > 0) {
                    try parseInlineListItems(
                        allocator,
                        &owned_bufs,
                        inner,
                        key,
                        &valid_tags,
                        &depends_list,
                    );
                }
                continue;
            }

            const scalar_val = try parseYamlScalar(allocator, &owned_bufs, val_uncommented);
            assignScalarKey(
                key,
                scalar_val,
                &raw_id,
                &raw_title,
                &raw_type,
                &raw_project_id,
                &raw_supersedes,
                &raw_trace_id,
                &raw_verdict,
                &raw_rationale,
                &raw_error_weight,
                &raw_status,
                &raw_superseded_by,
                &raw_input_snapshot,
                &raw_agent_proposal,
                &visibility_seen_count,
                &visibility_poisoned,
                &parsed_visibility,
            );
        }
    }

    // Enforce Fail-Closed reset if YAML turned out malformed mid-block
    const effective_body: []const u8 = if (has_valid_yaml) split.body_slice else after_bom;
    if (!has_valid_yaml) {
        raw_id = null;
        raw_title = null;
        raw_type = null;
        raw_project_id = null;
        raw_supersedes = null;
        raw_trace_id = null;
        raw_verdict = null;
        raw_rationale = null;
        raw_error_weight = null;
        raw_status = null;
        raw_superseded_by = null;
        raw_input_snapshot = null;
        raw_agent_proposal = null;
        parsed_visibility = .private;
        valid_tags.clearRetainingCapacity();
        depends_list.clearRetainingCapacity();
    }

    const node_id: []const u8 = if (nonEmptyNonNullYaml(raw_id)) |id_val|
        id_val
    else
        try deriveFallbackNodeId(allocator, &owned_bufs, rel_path);

    const title: []const u8 = if (nonEmptyNonNullYaml(raw_title)) |t_val|
        t_val
    else if (extractFirstH1Title(effective_body)) |h1_val|
        h1_val
    else
        node_id;

    const doc_type: []const u8 = nonEmptyNonNullYaml(raw_type) orelse "note";

    const project_id: ?[]const u8 = if (nonEmptyNonNullYaml(raw_project_id)) |pid|
        pid
    else
        inferProjectIdFromRelPath(rel_path);

    var final_visibility: types.Visibility = if (has_valid_yaml and !visibility_poisoned and visibility_seen_count > 0)
        parsed_visibility
    else
        .private;
    if (types.Visibility.isForcedPrivatePath(rel_path)) {
        final_visibility = .private;
    }

    const supersedes: ?[]const u8 = nonEmptyNonNullYaml(raw_supersedes);

    const decision_trace: ?types.DecisionTraceDraft = if (std.mem.eql(u8, doc_type, "decision_trace"))
        buildDecisionTraceDraft(
            node_id,
            effective_body,
            raw_trace_id,
            raw_verdict,
            raw_rationale,
            raw_error_weight,
            raw_status,
            raw_superseded_by,
            raw_input_snapshot,
            raw_agent_proposal,
        )
    else
        null;

    const tags_json = try std.json.Stringify.valueAlloc(allocator, valid_tags.items, .{});
    errdefer allocator.free(tags_json);

    const tags_text = try std.mem.join(allocator, " ", valid_tags.items);
    errdefer allocator.free(tags_text);

    const tags_slice = if (valid_tags.items.len > 0)
        try valid_tags.toOwnedSlice(allocator)
    else blk: {
        valid_tags.deinit(allocator);
        valid_tags = .empty;
        break :blk &[_][]const u8{};
    };
    errdefer if (tags_slice.len > 0) allocator.free(tags_slice);

    const depends_slice = if (depends_list.items.len > 0)
        try depends_list.toOwnedSlice(allocator)
    else blk: {
        depends_list.deinit(allocator);
        depends_list = .empty;
        break :blk &[_][]const u8{};
    };
    errdefer if (depends_slice.len > 0) allocator.free(depends_slice);

    const owned_slice = if (owned_bufs.items.len > 0)
        try owned_bufs.toOwnedSlice(allocator)
    else blk: {
        owned_bufs.deinit(allocator);
        owned_bufs = .empty;
        break :blk &[_][]const u8{};
    };

    return .{
        .node_id = node_id,
        .title = title,
        .doc_type = doc_type,
        .project_id = project_id,
        .visibility = final_visibility,
        .tags = tags_slice,
        .tags_json = tags_json,
        .tags_text = tags_text,
        .depends_on = depends_slice,
        .supersedes = supersedes,
        .decision_trace = decision_trace,
        .body = effective_body,
        .has_valid_yaml = has_valid_yaml,
        ._owned_bufs = owned_slice,
    };
}

const LineBounds = struct {
    line: []const u8,
    next_pos: usize,
};

fn nextLine(buf: []const u8, start: usize) LineBounds {
    if (std.mem.findScalarPos(u8, buf, start, '\n')) |nl_idx| {
        const end_no_cr = if (nl_idx > start and buf[nl_idx - 1] == '\r') nl_idx - 1 else nl_idx;
        return .{
            .line = buf[start..end_no_cr],
            .next_pos = nl_idx + 1,
        };
    }
    const end_no_cr = if (buf.len > start and buf[buf.len - 1] == '\r') buf.len - 1 else buf.len;
    return .{
        .line = buf[start..end_no_cr],
        .next_pos = buf.len,
    };
}

fn isFenceDelimiterLine(line: []const u8) bool {
    if (!std.mem.startsWith(u8, line, "---")) return false;
    const rest = std.mem.trim(u8, line[3..], " \t");
    return rest.len == 0;
}

fn splitFrontmatter(after_bom: []const u8) SplitResult {
    if (after_bom.len < 3) {
        return .{ .yaml_slice = "", .body_slice = after_bom, .found_delimiters = false };
    }
    const first = nextLine(after_bom, 0);
    // Opening `---` MUST be followed by a newline (`first.next_pos <= after_bom.len` and actual `\n` found)
    if (!isFenceDelimiterLine(first.line) or first.next_pos >= after_bom.len and !std.mem.endsWith(u8, after_bom, "\n")) {
        return .{ .yaml_slice = "", .body_slice = after_bom, .found_delimiters = false };
    }

    const yaml_start = first.next_pos;
    var pos = yaml_start;
    while (pos < after_bom.len) {
        const line_start = pos;
        const cur = nextLine(after_bom, pos);
        pos = cur.next_pos;
        if (isFenceDelimiterLine(cur.line)) {
            return .{
                .yaml_slice = after_bom[yaml_start..line_start],
                .body_slice = after_bom[pos..],
                .found_delimiters = true,
            };
        }
    }

    return .{ .yaml_slice = "", .body_slice = after_bom, .found_delimiters = false };
}

fn countLeadingIndent(line: []const u8) usize {
    var i: usize = 0;
    while (i < line.len and (line[i] == ' ' or line[i] == '\t')) : (i += 1) {}
    return i;
}

fn isValidYamlKey(key: []const u8) bool {
    for (key) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or
            (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or
            ch == '_' or ch == '-' or ch == '.';
        if (!ok) return false;
    }
    return true;
}

fn stripInlineComment(val: []const u8) []const u8 {
    var in_single = false;
    var in_double = false;
    var i: usize = 0;
    while (i < val.len) : (i += 1) {
        const ch = val[i];
        if (ch == '\\' and in_double and i + 1 < val.len) {
            i += 1;
            continue;
        }
        if (ch == '\'' and !in_double) {
            in_single = !in_single;
            continue;
        }
        if (ch == '"' and !in_single) {
            in_double = !in_double;
            continue;
        }
        if (!in_single and !in_double and ch == '#') {
            if (i == 0 or val[i - 1] == ' ' or val[i - 1] == '\t') {
                return std.mem.trimEnd(u8, val[0..i], " \t");
            }
        }
    }
    return std.mem.trimEnd(u8, val, " \t");
}

fn parseYamlScalar(
    allocator: std.mem.Allocator,
    owned_bufs: *std.ArrayList([]const u8),
    raw_val: []const u8,
) ![]const u8 {
    const trimmed = stripInlineComment(std.mem.trim(u8, raw_val, " \t"));
    if (trimmed.len >= 2) {
        if (trimmed[0] == '\'' and trimmed[trimmed.len - 1] == '\'') {
            const inner = trimmed[1 .. trimmed.len - 1];
            if (std.mem.find(u8, inner, "''") == null) {
                return inner;
            }
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            var idx: usize = 0;
            while (idx < inner.len) : (idx += 1) {
                if (idx + 1 < inner.len and inner[idx] == '\'' and inner[idx + 1] == '\'') {
                    try out.append(allocator, '\'');
                    idx += 1;
                } else {
                    try out.append(allocator, inner[idx]);
                }
            }
            const s = try out.toOwnedSlice(allocator);
            errdefer allocator.free(s);
            try owned_bufs.append(allocator, s);
            return s;
        }
        if (trimmed[0] == '"' and trimmed[trimmed.len - 1] == '"') {
            const inner = trimmed[1 .. trimmed.len - 1];
            if (std.mem.findScalar(u8, inner, '\\') == null) {
                return inner;
            }
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            var idx: usize = 0;
            while (idx < inner.len) : (idx += 1) {
                if (inner[idx] == '\\' and idx + 1 < inner.len) {
                    idx += 1;
                    const esc: u8 = switch (inner[idx]) {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        '"' => '"',
                        '\\' => '\\',
                        else => inner[idx],
                    };
                    try out.append(allocator, esc);
                } else {
                    try out.append(allocator, inner[idx]);
                }
            }
            const s = try out.toOwnedSlice(allocator);
            errdefer allocator.free(s);
            try owned_bufs.append(allocator, s);
            return s;
        }
    }
    return trimmed;
}

fn parseBlockScalarHeader(val: []const u8) ?BlockScalarMode {
    if (std.mem.eql(u8, val, ">") or std.mem.eql(u8, val, ">-") or std.mem.eql(u8, val, ">+")) {
        return .folded;
    }
    if (std.mem.eql(u8, val, "|") or std.mem.eql(u8, val, "|-") or std.mem.eql(u8, val, "|+")) {
        return .literal;
    }
    return null;
}

const BlockScalarResult = struct {
    value: []const u8,
    next_pos: usize,
};

fn consumeBlockScalar(
    allocator: std.mem.Allocator,
    owned_bufs: *std.ArrayList([]const u8),
    lines_slice: []const u8,
    start_pos: usize,
    key_indent: usize,
    mode: BlockScalarMode,
) !BlockScalarResult {
    var pos = start_pos;
    var block_indent: ?usize = null;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var pending_blank_lines: usize = 0;
    var wrote_any = false;

    while (pos < lines_slice.len) {
        const cur = nextLine(lines_slice, pos);
        const trimmed = std.mem.trim(u8, cur.line, " \t");
        if (trimmed.len == 0) {
            pending_blank_lines += 1;
            pos = cur.next_pos;
            continue;
        }

        const line_indent = countLeadingIndent(cur.line);
        if (line_indent <= key_indent) {
            break;
        }

        const base_indent = block_indent orelse blk: {
            block_indent = line_indent;
            break :blk line_indent;
        };

        if (wrote_any) {
            if (mode == .literal) {
                try out.appendNTimes(allocator, '\n', pending_blank_lines + 1);
            } else {
                if (pending_blank_lines > 0) {
                    try out.appendNTimes(allocator, '\n', pending_blank_lines);
                } else {
                    try out.append(allocator, ' ');
                }
            }
        }
        pending_blank_lines = 0;

        const slice_offset = @min(base_indent, cur.line.len);
        const content_part = if (mode == .folded)
            std.mem.trimEnd(u8, cur.line[slice_offset..], " \t")
        else
            cur.line[slice_offset..];
        try out.appendSlice(allocator, content_part);
        wrote_any = true;
        pos = cur.next_pos;
    }

    if (out.items.len == 0) {
        out.deinit(allocator);
        return .{ .value = "", .next_pos = pos };
    }

    const allocated = try out.toOwnedSlice(allocator);
    errdefer allocator.free(allocated);
    try owned_bufs.append(allocator, allocated);
    return .{ .value = allocated, .next_pos = pos };
}

fn parseInlineListItems(
    allocator: std.mem.Allocator,
    owned_bufs: *std.ArrayList([]const u8),
    inner: []const u8,
    key: []const u8,
    valid_tags: *std.ArrayList([]const u8),
    depends_list: *std.ArrayList([]const u8),
) !void {
    const is_tags = std.mem.eql(u8, key, "tags");
    const is_depends = std.mem.eql(u8, key, "depends_on");
    if (!is_tags and !is_depends) return;

    var in_single = false;
    var in_double = false;
    var token_start: usize = 0;
    var i: usize = 0;

    while (i <= inner.len) : (i += 1) {
        const at_end = i == inner.len;
        if (!at_end) {
            const ch = inner[i];
            if (ch == '\\' and in_double and i + 1 < inner.len) {
                i += 1;
                continue;
            }
            if (ch == '\'' and !in_double) {
                in_single = !in_single;
                continue;
            }
            if (ch == '"' and !in_single) {
                in_double = !in_double;
                continue;
            }
        }
        if (at_end or (inner[i] == ',' and !in_single and !in_double)) {
            const raw_item = std.mem.trim(u8, inner[token_start..i], " \t");
            if (raw_item.len > 0) {
                const item_val = try parseYamlScalar(allocator, owned_bufs, raw_item);
                if (item_val.len > 0) {
                    if (is_tags) {
                        try pushValidatedTag(allocator, valid_tags, item_val);
                    } else if (is_depends) {
                        try pushUniqueSlice(allocator, depends_list, item_val);
                    }
                }
            }
            token_start = i + 1;
        }
    }
}

fn pushValidatedTag(
    allocator: std.mem.Allocator,
    valid_tags: *std.ArrayList([]const u8),
    candidate: []const u8,
) !void {
    if (valid_tags.items.len >= types.MAX_TAGS) return;
    if (!isValidSnakeCaseTag(candidate)) return;
    for (valid_tags.items) |existing| {
        if (std.mem.eql(u8, existing, candidate)) return;
    }
    try valid_tags.append(allocator, candidate);
}

fn pushUniqueSlice(
    allocator: std.mem.Allocator,
    list: *std.ArrayList([]const u8),
    candidate: []const u8,
) !void {
    if (isNullYamlLiteral(candidate)) return;
    for (list.items) |existing| {
        if (std.mem.eql(u8, existing, candidate)) return;
    }
    try list.append(allocator, candidate);
}

fn assignScalarKey(
    key: []const u8,
    val: []const u8,
    raw_id: *?[]const u8,
    raw_title: *?[]const u8,
    raw_type: *?[]const u8,
    raw_project_id: *?[]const u8,
    raw_supersedes: *?[]const u8,
    raw_trace_id: *?[]const u8,
    raw_verdict: *?[]const u8,
    raw_rationale: *?[]const u8,
    raw_error_weight: *?[]const u8,
    raw_status: *?[]const u8,
    raw_superseded_by: *?[]const u8,
    raw_input_snapshot: *?[]const u8,
    raw_agent_proposal: *?[]const u8,
    visibility_seen_count: *usize,
    visibility_poisoned: *bool,
    parsed_visibility: *types.Visibility,
) void {
    if (std.mem.eql(u8, key, "visibility")) {
        visibility_seen_count.* += 1;
        const v = types.Visibility.parseFailClosed(val);
        if (v != .public) {
            visibility_poisoned.* = true;
            parsed_visibility.* = .private;
        } else if (!visibility_poisoned.*) {
            parsed_visibility.* = .public;
        }
        return;
    }
    if (std.mem.eql(u8, key, "id")) {
        raw_id.* = val;
    } else if (std.mem.eql(u8, key, "title")) {
        raw_title.* = val;
    } else if (std.mem.eql(u8, key, "type")) {
        raw_type.* = val;
    } else if (std.mem.eql(u8, key, "project_id")) {
        raw_project_id.* = val;
    } else if (std.mem.eql(u8, key, "project")) {
        if (raw_project_id.* == null) raw_project_id.* = val;
    } else if (std.mem.eql(u8, key, "supersedes")) {
        raw_supersedes.* = val;
    } else if (std.mem.eql(u8, key, "trace_id")) {
        raw_trace_id.* = val;
    } else if (std.mem.eql(u8, key, "verdict")) {
        raw_verdict.* = val;
    } else if (std.mem.eql(u8, key, "rationale")) {
        raw_rationale.* = val;
    } else if (std.mem.eql(u8, key, "error_weight")) {
        raw_error_weight.* = val;
    } else if (std.mem.eql(u8, key, "status")) {
        raw_status.* = val;
    } else if (std.mem.eql(u8, key, "superseded_by")) {
        raw_superseded_by.* = val;
    } else if (std.mem.eql(u8, key, "input_snapshot")) {
        raw_input_snapshot.* = val;
    } else if (std.mem.eql(u8, key, "agent_proposal")) {
        raw_agent_proposal.* = val;
    }
}

fn isNullYamlLiteral(val: []const u8) bool {
    return val.len == 0 or
        std.mem.eql(u8, val, "~") or
        std.ascii.eqlIgnoreCase(val, "null");
}

fn nonEmptyNonNullYaml(maybe_val: ?[]const u8) ?[]const u8 {
    const v = maybe_val orelse return null;
    if (isNullYamlLiteral(v)) return null;
    return v;
}

fn deriveFallbackNodeId(
    allocator: std.mem.Allocator,
    owned_bufs: *std.ArrayList([]const u8),
    rel_path: []const u8,
) ![]const u8 {
    const trimmed = std.mem.trim(u8, rel_path, " \t\r\n");
    var base_start: usize = 0;
    for (trimmed, 0..) |ch, idx| {
        if (ch == '/' or ch == '\\') {
            base_start = idx + 1;
        }
    }
    var stem = trimmed[base_start..];
    if (stem.len >= 3 and std.ascii.eqlIgnoreCase(stem[stem.len - 3 ..], ".md")) {
        stem = stem[0 .. stem.len - 3];
    } else if (stem.len >= 9 and std.ascii.eqlIgnoreCase(stem[stem.len - 9 ..], ".markdown")) {
        stem = stem[0 .. stem.len - 9];
    }
    stem = std.mem.trim(u8, stem, " \t");
    if (stem.len == 0) return "untitled";

    var all_clean_slug = true;
    for (stem) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or
            (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or
            ch == '_' or ch == '-' or ch == '.';
        if (!ok) {
            all_clean_slug = false;
            break;
        }
    }
    if (all_clean_slug) return stem;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var prev_sep = true;
    for (stem) |ch| {
        if ((ch >= 'a' and ch <= 'z') or (ch >= '0' and ch <= '9') or ch == '-') {
            try out.append(allocator, ch);
            prev_sep = false;
        } else if (ch >= 'A' and ch <= 'Z') {
            try out.append(allocator, ch + ('a' - 'A'));
            prev_sep = false;
        } else if (!prev_sep) {
            try out.append(allocator, '_');
            prev_sep = true;
        }
    }
    while (out.items.len > 0 and out.items[out.items.len - 1] == '_') {
        _ = out.pop();
    }
    if (out.items.len == 0) {
        out.deinit(allocator);
        return "untitled";
    }
    const allocated = try out.toOwnedSlice(allocator);
    errdefer allocator.free(allocated);
    try owned_bufs.append(allocator, allocated);
    return allocated;
}

fn inferProjectIdFromRelPath(rel_path: []const u8) ?[]const u8 {
    var s = std.mem.trim(u8, rel_path, " \t\r\n");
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

    const first_sep = findNextPathSep(s, 0) orelse return null;
    if (!std.mem.eql(u8, s[0..first_sep], "01_Projects")) return null;

    var slug_start = first_sep + 1;
    while (slug_start < s.len and (s[slug_start] == '/' or s[slug_start] == '\\')) : (slug_start += 1) {}
    const second_sep = findNextPathSep(s, slug_start) orelse return null;
    if (second_sep <= slug_start) return null;
    return s[slug_start..second_sep];
}

fn findNextPathSep(s: []const u8, start: usize) ?usize {
    const slash = std.mem.findScalarPos(u8, s, start, '/');
    const bslash = std.mem.findScalarPos(u8, s, start, '\\');
    return if (slash) |si|
        if (bslash) |bi| @min(si, bi) else si
    else
        bslash;
}

const FenceTrack = struct {
    active: bool = false,
    marker: u8 = 0,
    len: usize = 0,

    fn update(self: *FenceTrack, line: []const u8) bool {
        const indent = countLeadingIndent(line);
        if (indent > 3) return self.active;
        const rest = line[indent..];
        if (rest.len < 3) return self.active;
        const ch = rest[0];
        if (ch != '`' and ch != '~') return self.active;

        var run: usize = 0;
        while (run < rest.len and rest[run] == ch) : (run += 1) {}
        if (run < 3) return self.active;

        if (!self.active) {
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

fn extractFirstH1Title(body: []const u8) ?[]const u8 {
    var pos: usize = 0;
    var fence: FenceTrack = .{};

    while (pos < body.len) {
        const cur = nextLine(body, pos);
        pos = cur.next_pos;
        if (fence.update(cur.line)) continue;

        const trimmed = std.mem.trimStart(u8, cur.line, " \t");
        if (std.mem.startsWith(u8, trimmed, "# ") or std.mem.startsWith(u8, trimmed, "#\t")) {
            var h = std.mem.trim(u8, trimmed[1..], " \t");
            // Strip optional closing ATX hashes (`# Title #`)
            if (h.len > 0 and h[h.len - 1] == '#') {
                var end = h.len;
                while (end > 0 and h[end - 1] == '#') : (end -= 1) {}
                if (end == 0 or h[end - 1] == ' ' or h[end - 1] == '\t') {
                    h = std.mem.trimEnd(u8, h[0..end], " \t");
                }
            }
            if (h.len > 0) return h;
        }
    }
    return null;
}

fn extractH2SectionBody(body: []const u8, target_heading: []const u8) ?[]const u8 {
    var pos: usize = 0;
    var fence: FenceTrack = .{};
    var capture_start: ?usize = null;
    var capture_end: usize = body.len;

    while (pos < body.len) {
        const line_start = pos;
        const cur = nextLine(body, pos);
        pos = cur.next_pos;
        if (fence.update(cur.line)) continue;

        const trimmed = std.mem.trimStart(u8, cur.line, " \t");
        if (trimmed.len >= 2 and trimmed[0] == '#') {
            var hashes: usize = 0;
            while (hashes < trimmed.len and trimmed[hashes] == '#') : (hashes += 1) {}
            if (hashes <= 2 and hashes < trimmed.len and (trimmed[hashes] == ' ' or trimmed[hashes] == '\t')) {
                if (capture_start != null) {
                    capture_end = line_start;
                    break;
                }
                if (hashes == 2) {
                    const h_text = std.mem.trim(u8, trimmed[hashes..], " \t#");
                    if (std.ascii.eqlIgnoreCase(h_text, target_heading)) {
                        capture_start = pos;
                    }
                }
            }
        }
    }

    const start_idx = capture_start orelse return null;
    if (start_idx >= capture_end) return null;
    const section = std.mem.trim(u8, body[start_idx..capture_end], " \t\r\n");
    if (section.len == 0) return null;
    return section;
}

fn buildDecisionTraceDraft(
    node_id: []const u8,
    body: []const u8,
    raw_trace_id: ?[]const u8,
    raw_verdict: ?[]const u8,
    raw_rationale: ?[]const u8,
    raw_error_weight: ?[]const u8,
    raw_status: ?[]const u8,
    raw_superseded_by: ?[]const u8,
    raw_input_snapshot: ?[]const u8,
    raw_agent_proposal: ?[]const u8,
) ?types.DecisionTraceDraft {
    const verdict_str = nonEmptyNonNullYaml(raw_verdict) orelse return null;
    const verdict = types.Verdict.fromText(verdict_str) orelse return null;

    const rationale = nonEmptyNonNullYaml(raw_rationale) orelse
        extractH2SectionBody(body, "Rationale") orelse
        return null;

    const trace_id = nonEmptyNonNullYaml(raw_trace_id) orelse node_id;
    const input_snapshot = nonEmptyNonNullYaml(raw_input_snapshot) orelse
        extractH2SectionBody(body, "Input Snapshot") orelse
        "";
    const agent_proposal = nonEmptyNonNullYaml(raw_agent_proposal) orelse
        extractH2SectionBody(body, "Agent Proposal") orelse
        "";

    const error_weight: f64 = blk: {
        const ew_str = nonEmptyNonNullYaml(raw_error_weight) orelse break :blk 1.0;
        const parsed = std.fmt.parseFloat(f64, ew_str) catch break :blk 1.0;
        if (std.math.isNan(parsed) or std.math.isInf(parsed) or parsed <= 0.0) {
            break :blk 1.0;
        }
        break :blk parsed;
    };

    const status: types.TraceStatus = if (nonEmptyNonNullYaml(raw_status)) |st_str|
        types.TraceStatus.fromText(st_str) orelse .active
    else
        .active;

    const superseded_by = nonEmptyNonNullYaml(raw_superseded_by);

    return .{
        .trace_id = trace_id,
        .input_snapshot = input_snapshot,
        .agent_proposal = agent_proposal,
        .verdict = verdict,
        .rationale = rationale,
        .error_weight = error_weight,
        .status = status,
        .superseded_by = superseded_by,
    };
}

test "isValidSnakeCaseTag taxonomy enforcement" {
    try std.testing.expect(isValidSnakeCaseTag("laticore_v2"));
    try std.testing.expect(isValidSnakeCaseTag("zig_017"));
    try std.testing.expect(isValidSnakeCaseTag("a"));
    try std.testing.expect(isValidSnakeCaseTag("sqlite3_wal_fts5"));

    try std.testing.expect(!isValidSnakeCaseTag(""));
    try std.testing.expect(!isValidSnakeCaseTag("_leading"));
    try std.testing.expect(!isValidSnakeCaseTag("trailing_"));
    try std.testing.expect(!isValidSnakeCaseTag("double__underscore"));
    try std.testing.expect(!isValidSnakeCaseTag("Invalid-Tag!"));
    try std.testing.expect(!isValidSnakeCaseTag("UpperCase"));
    try std.testing.expect(!isValidSnakeCaseTag("has space"));
}

test "parseDocumentMeta valid LF, CRLF, BOM, folded scalars, and zero-copy slice invariants" {
    const allocator = std.testing.allocator;
    const raw =
        "\xEF\xBB\xBF---\r\n" ++
        "id: spec_laticore_v2\r\n" ++
        "title: \"LatiCore v2 Master Spec\"\r\n" ++
        "type: architecture_spec\r\n" ++
        "visibility: public\r\n" ++
        "tags: [laticore_v2, zig_017, Invalid-Tag!, sqlite_wal, mcp, fail_closed, seventh_dropped, eighth_dropped]\r\n" ++
        "depends_on:\r\n" ++
        "  - global_agents_contract\r\n" ++
        "  - '03_system_topology'\r\n" ++
        "supersedes: spec_laticore_v1\r\n" ++
        "---\r\n" ++
        "# Body Heading\r\n" ++
        "Zero-copy body content.\r\n";

    var meta = try parseDocumentMeta(allocator, "01_Projects/lati_core/SPEC_LATICORE_V2.md", raw);
    defer meta.deinit(allocator);

    try std.testing.expect(meta.has_valid_yaml);
    try std.testing.expectEqualStrings("spec_laticore_v2", meta.node_id);
    try std.testing.expectEqualStrings("LatiCore v2 Master Spec", meta.title);
    try std.testing.expectEqualStrings("architecture_spec", meta.doc_type);
    try std.testing.expectEqualStrings("lati_core", meta.project_id.?);
    try std.testing.expectEqual(types.Visibility.public, meta.visibility);

    // Zero-copy pointer range check: unescaped scalars and body point directly inside `raw`
    const raw_start = @intFromPtr(raw.ptr);
    const raw_end = raw_start + raw.len;
    try std.testing.expect(@intFromPtr(meta.node_id.ptr) >= raw_start and @intFromPtr(meta.node_id.ptr) < raw_end);
    try std.testing.expect(@intFromPtr(meta.title.ptr) >= raw_start and @intFromPtr(meta.title.ptr) < raw_end);
    try std.testing.expect(@intFromPtr(meta.body.ptr) >= raw_start and @intFromPtr(meta.body.ptr) <= raw_end);

    // Max 5 valid snake_case tags retained; "Invalid-Tag!" and tags 6+ dropped
    try std.testing.expectEqual(@as(usize, 5), meta.tags.len);
    try std.testing.expectEqualStrings(
        "[\"laticore_v2\",\"zig_017\",\"sqlite_wal\",\"mcp\",\"fail_closed\"]",
        meta.tags_json,
    );
    try std.testing.expectEqualStrings(
        "laticore_v2 zig_017 sqlite_wal mcp fail_closed",
        meta.tags_text,
    );

    try std.testing.expectEqual(@as(usize, 2), meta.depends_on.len);
    try std.testing.expectEqualStrings("global_agents_contract", meta.depends_on[0]);
    try std.testing.expectEqualStrings("03_system_topology", meta.depends_on[1]);
    try std.testing.expectEqualStrings("spec_laticore_v1", meta.supersedes.?);
    try std.testing.expectEqualStrings("# Body Heading\r\nZero-copy body content.\r\n", meta.body);
}

test "Fail-Closed frontmatter negative privacy suite and 02_Areas IP-Firewall override" {
    const allocator = std.testing.allocator;

    // 1. No frontmatter -> visibility == .private, fallback node_id & H1 title
    {
        const md = "# Standalone Note\n\nContent without YAML.";
        var meta = try parseDocumentMeta(allocator, "03_Resources/islp/Resampling Notes.md", md);
        defer meta.deinit(allocator);
        try std.testing.expect(!meta.has_valid_yaml);
        try std.testing.expectEqual(types.Visibility.private, meta.visibility);
        try std.testing.expectEqualStrings("resampling_notes", meta.node_id);
        try std.testing.expectEqualStrings("Standalone Note", meta.title);
        try std.testing.expectEqualStrings("[]", meta.tags_json);
    }

    // 2. Unclosed `---` frontmatter EVEN WITH `visibility: public` -> has_valid_yaml == false, visibility == .private
    {
        const md = "---\nid: leaked_attempt\nvisibility: public\ntags: [zig_017]\n# Missing closing fence\n";
        var meta = try parseDocumentMeta(allocator, "01_Projects/portfolio_web/post.md", md);
        defer meta.deinit(allocator);
        try std.testing.expect(!meta.has_valid_yaml);
        try std.testing.expectEqual(types.Visibility.private, meta.visibility);
        try std.testing.expectEqualStrings("post", meta.node_id);
    }

    // 3. Uppercase PUBLIC, unknown token, boolean, or duplicate conflicting visibility -> .private
    inline for (.{
        "---\nvisibility: PUBLIC\n---\nBody",
        "---\nvisibility: friends\n---\nBody",
        "---\nvisibility: true\n---\nBody",
        "---\nvisibility: public\nvisibility: private\n---\nBody",
        "---\nvisibility: private\nvisibility: public\n---\nBody",
    }) |adversarial_md| {
        var meta = try parseDocumentMeta(allocator, "01_Projects/portfolio_web/doc.md", adversarial_md);
        defer meta.deinit(allocator);
        try std.testing.expectEqual(types.Visibility.private, meta.visibility);
    }

    // 4. Three-Plane IP Firewall: `02_Areas/` with valid `visibility: public` -> FORCED `.private`
    {
        const md = "---\nid: employer_brag_2026\nvisibility: public\n---\nSanitized operational win.";
        var meta = try parseDocumentMeta(allocator, "02_Areas/external_role/brag_doc.md", md);
        defer meta.deinit(allocator);
        try std.testing.expect(meta.has_valid_yaml);
        try std.testing.expectEqual(types.Visibility.private, meta.visibility);
    }
}

test "decision_trace extraction with folded rationale, body sections, and Fail-Closed verdict guard" {
    const allocator = std.testing.allocator;

    const valid_adr =
        "---\n" ++
        "id: adr_004_static_sqlite\n" ++
        "type: decision_trace\n" ++
        "verdict: APPROVED\n" ++
        "error_weight: 2.5\n" ++
        "status: superseded\n" ++
        "superseded_by: adr_005_wal_tuning\n" ++
        "rationale: >-\n" ++
        "  Eliminates Python/ChromaDB runtime drift\n" ++
        "  and locks sub-2MB resident memory.\n" ++
        "---\n" ++
        "# ADR 004\n\n" ++
        "## Input Snapshot\n" ++
        "Legacy ChromaDB daemon consumed >350MB RAM.\n\n" ++
        "## Agent Proposal\n" ++
        "Compile SQLite 3.53.4 and sqlite-vec v0.1.9 statically.\n";

    var meta = try parseDocumentMeta(allocator, "01_Projects/lati_core/adr_004.md", valid_adr);
    defer meta.deinit(allocator);

    try std.testing.expect(meta.decision_trace != null);
    const dt = meta.decision_trace.?;
    try std.testing.expectEqualStrings("adr_004_static_sqlite", dt.trace_id);
    try std.testing.expectEqual(types.Verdict.approved, dt.verdict);
    try std.testing.expectEqual(@as(f64, 2.5), dt.error_weight);
    try std.testing.expectEqual(types.TraceStatus.superseded, dt.status);
    try std.testing.expectEqualStrings("adr_005_wal_tuning", dt.superseded_by.?);
    try std.testing.expectEqualStrings(
        "Eliminates Python/ChromaDB runtime drift and locks sub-2MB resident memory.",
        dt.rationale,
    );
    try std.testing.expectEqualStrings(
        "Legacy ChromaDB daemon consumed >350MB RAM.",
        dt.input_snapshot,
    );
    try std.testing.expectEqualStrings(
        "Compile SQLite 3.53.4 and sqlite-vec v0.1.9 statically.",
        dt.agent_proposal,
    );

    // Invalid verdict `MAYBE` -> decision_trace MUST be null (Fail-Closed)
    const invalid_adr =
        "---\n" ++
        "id: adr_bad\n" ++
        "type: decision_trace\n" ++
        "verdict: MAYBE\n" ++
        "rationale: Uncertain choice.\n" ++
        "---\n";
    var bad_meta = try parseDocumentMeta(allocator, "01_Projects/lati_core/adr_bad.md", invalid_adr);
    defer bad_meta.deinit(allocator);
    try std.testing.expect(bad_meta.decision_trace == null);
}

test "parseDocumentMeta OOM allocation-failure leak check" {
    const S = struct {
        fn run(ally: std.mem.Allocator) !void {
            const doc =
                "---\n" ++
                "id: oom_doc\n" ++
                "description: >-\n" ++
                "  Folded line one\n" ++
                "  Folded line two\n" ++
                "tags: [zig_017, laticore_v2]\n" ++
                "depends_on: [dep_a]\n" ++
                "---\n" ++
                "# Body\n";
            var m = try parseDocumentMeta(ally, "01_Projects/lati_core/oom note.md", doc);
            defer m.deinit(ally);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, S.run, .{});
}
