// =============================================================================
// [MODULE_NAME]: markdown_ast.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Structure-Aware Markdown AST Chunker
// [INTENT]: Segments Markdown bodies by H1-H4 hierarchy while keeping code blocks and pipe tables atomic and prepending contextual breadcrumbs.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");
const common = @import("common");
const types = common.types;
const frontmatter = @import("frontmatter.zig");
const links = @import("links.zig");

pub const ChunkerConfig = struct {
    /// Target prose chunk ceiling (~450 tokens ~= 1800 UTF-8 bytes).
    target_max_bytes: usize = 1800,
    /// Hard ceiling before splitting an oversized atomic code/table block (~800 tokens ~= 3200 UTF-8 bytes).
    hard_max_bytes: usize = 3200,
    /// Overlap ratio numerator/denominator (~12.5% paragraph overlap on fallback splits).
    overlap_bytes: usize = 220,
};

const BlockKind = enum {
    heading,
    prose,
    fenced_code,
    pipe_table,
};

const Block = struct {
    kind: BlockKind,
    text: []const u8,
};

const LineSpan = struct {
    start: usize,
    end: usize,
    next_pos: usize,

    fn slice(self: LineSpan, buf: []const u8) []const u8 {
        return buf[self.start..self.end];
    }
};

const HeadingInfo = struct {
    level: u8, // 1..4
    title: []const u8,
};

const FenceOpener = struct {
    marker: u8,
    len: usize,
};

/// [INTENT]: Segments `meta.body` along `#`..`####` headings with atomic fenced code blocks, atomic pipe tables, UTF-8 safe fallback splitting, and contextual breadcrumbs.
/// [ASSUMES]: `meta` was produced by `frontmatter.parseDocumentMeta` and its backing slices remain alive while returned `ChunkDraft` entries are used.
/// [ASSERTS]: Preserves code/table atomicity up to `config.hard_max_bytes`, never splits UTF-8 codepoints mid-sequence, prepends exact `[doc: ... | project: ... | section: ... | tags: ...]\n\n` breadcrumbs, and never panics on arbitrary bytes.
/// [RETURNS]: Caller-owned slice of `types.ChunkDraft` allocated in `allocator` (free via `freeChunks` or per-document arena teardown).
pub fn chunkMarkdown(
    allocator: std.mem.Allocator,
    meta: frontmatter.ParsedFrontmatter,
    config: ChunkerConfig,
) ![]types.ChunkDraft {
    const body = meta.body;
    if (std.mem.trim(u8, body, " \t\r\n").len == 0) {
        return &.{};
    }

    const target_max: usize = @max(config.target_max_bytes, 16);
    const hard_max: usize = @max(config.hard_max_bytes, target_max);
    const overlap_max: usize = @min(config.overlap_bytes, target_max / 2);

    const tags_csv = try formatTagsCsvAlloc(allocator, meta.tags);
    defer allocator.free(tags_csv);

    var chunks: std.ArrayList(types.ChunkDraft) = .empty;
    errdefer {
        for (chunks.items) |ch| {
            allocator.free(ch.heading_path);
            allocator.free(ch.breadcrumb);
            allocator.free(ch.content);
        }
        chunks.deinit(allocator);
    }

    var section_blocks: std.ArrayList(Block) = .empty;
    defer section_blocks.deinit(allocator);

    var heading_stack: [4]?[]const u8 = .{ null, null, null, null };
    var pending_heading_line: ?[]const u8 = null;

    var pos: usize = 0;
    while (pos < body.len) {
        const line_span = nextLineSpan(body, pos);
        const line = line_span.slice(body);
        const trimmed = std.mem.trim(u8, line, " \t");

        if (trimmed.len == 0) {
            pos = line_span.next_pos;
            continue;
        }

        // 1. Check ATX heading `#`..`####`
        if (parseAtxHeading(line)) |h| {
            if (section_blocks.items.len > 0) {
                try flushSection(
                    allocator,
                    &chunks,
                    meta,
                    tags_csv,
                    &heading_stack,
                    pending_heading_line,
                    section_blocks.items,
                    target_max,
                    hard_max,
                    overlap_max,
                );
                section_blocks.clearRetainingCapacity();
            }
            const lvl_idx: usize = h.level - 1;
            heading_stack[lvl_idx] = h.title;
            for (lvl_idx + 1..4) |clear_idx| {
                heading_stack[clear_idx] = null;
            }
            pending_heading_line = trimmed;
            pos = line_span.next_pos;
            continue;
        }

        // 2. Check fenced code block opener (` ``` ` or `~~~`)
        if (detectFenceOpener(line)) |opener| {
            const block_start = line_span.start;
            var block_end = line_span.end;
            var scan_pos = line_span.next_pos;
            while (scan_pos < body.len) {
                const cur = nextLineSpan(body, scan_pos);
                block_end = cur.end;
                scan_pos = cur.next_pos;
                if (isMatchingFenceCloser(cur.slice(body), opener)) {
                    break;
                }
            }
            try section_blocks.append(allocator, .{
                .kind = .fenced_code,
                .text = body[block_start..block_end],
            });
            pos = scan_pos;
            continue;
        }

        // 3. Check Markdown GFM pipe table (header row + separator row + contiguous pipe rows)
        if (isPipeTableStart(body, line_span)) {
            const block_start = line_span.start;
            const sep_span = nextLineSpan(body, line_span.next_pos);
            var block_end = sep_span.end;
            var scan_pos = sep_span.next_pos;
            while (scan_pos < body.len) {
                const cur = nextLineSpan(body, scan_pos);
                const cur_line = cur.slice(body);
                const cur_trim = std.mem.trim(u8, cur_line, " \t");
                if (cur_trim.len == 0) break;
                if (parseAtxHeading(cur_line) != null) break;
                if (detectFenceOpener(cur_line) != null) break;
                if (std.mem.findScalar(u8, cur_line, '|') == null) break;
                block_end = cur.end;
                scan_pos = cur.next_pos;
            }
            try section_blocks.append(allocator, .{
                .kind = .pipe_table,
                .text = body[block_start..block_end],
            });
            pos = scan_pos;
            continue;
        }

        // 4. Prose paragraph: collect contiguous non-blank non-special lines
        const para_start = line_span.start;
        var para_end = line_span.end;
        var scan_pos = line_span.next_pos;
        while (scan_pos < body.len) {
            const cur = nextLineSpan(body, scan_pos);
            const cur_line = cur.slice(body);
            if (std.mem.trim(u8, cur_line, " \t").len == 0) break;
            if (parseAtxHeading(cur_line) != null) break;
            if (detectFenceOpener(cur_line) != null) break;
            if (isPipeTableStart(body, cur)) break;
            para_end = cur.end;
            scan_pos = cur.next_pos;
        }
        const para_slice = std.mem.trim(u8, body[para_start..para_end], " \t\r\n");
        if (para_slice.len > 0) {
            try section_blocks.append(allocator, .{
                .kind = .prose,
                .text = para_slice,
            });
        }
        pos = scan_pos;
    }

    // Flush trailing section (or heading-only document if no chunks were emitted yet)
    if (section_blocks.items.len > 0 or (chunks.items.len == 0 and pending_heading_line != null)) {
        try flushSection(
            allocator,
            &chunks,
            meta,
            tags_csv,
            &heading_stack,
            pending_heading_line,
            section_blocks.items,
            target_max,
            hard_max,
            overlap_max,
        );
    }

    if (chunks.items.len == 0) {
        chunks.deinit(allocator);
        return &.{};
    }
    return try chunks.toOwnedSlice(allocator);
}

/// [INTENT]: Frees a slice of `ChunkDraft` and its owned `heading_path`, `breadcrumb`, and `content` allocations.
/// [ASSUMES]: `chunks` was returned by `chunkMarkdown` using the same `allocator`.
/// [ASSERTS]: Releases every synthesized chunk string and array slice with zero leaks under `std.testing.allocator`.
/// [RETURNS]: `void`.
pub fn freeChunks(allocator: std.mem.Allocator, chunks: []const types.ChunkDraft) void {
    for (chunks) |ch| {
        allocator.free(ch.heading_path);
        allocator.free(ch.breadcrumb);
        allocator.free(ch.content);
    }
    if (chunks.len > 0) {
        allocator.free(chunks);
    }
}

fn nextLineSpan(buf: []const u8, start: usize) LineSpan {
    if (std.mem.findScalarPos(u8, buf, start, '\n')) |nl_idx| {
        const end_no_cr = if (nl_idx > start and buf[nl_idx - 1] == '\r') nl_idx - 1 else nl_idx;
        return .{
            .start = start,
            .end = end_no_cr,
            .next_pos = nl_idx + 1,
        };
    }
    const end_no_cr = if (buf.len > start and buf[buf.len - 1] == '\r') buf.len - 1 else buf.len;
    return .{
        .start = start,
        .end = end_no_cr,
        .next_pos = buf.len,
    };
}

fn parseAtxHeading(line: []const u8) ?HeadingInfo {
    var indent: usize = 0;
    while (indent < line.len and line[indent] == ' ') : (indent += 1) {}
    if (indent > 3) return null;

    const rest = line[indent..];
    if (rest.len < 2 or rest[0] != '#') return null;

    var hashes: usize = 0;
    while (hashes < rest.len and rest[hashes] == '#') : (hashes += 1) {}
    if (hashes == 0 or hashes > 4) return null;
    if (hashes >= rest.len or (rest[hashes] != ' ' and rest[hashes] != '\t')) return null;

    var text = std.mem.trim(u8, rest[hashes..], " \t");
    // Strip optional closing ATX hashes preceded by whitespace (`## Heading ##`)
    if (text.len > 0 and text[text.len - 1] == '#') {
        var end = text.len;
        while (end > 0 and text[end - 1] == '#') : (end -= 1) {}
        if (end == 0 or text[end - 1] == ' ' or text[end - 1] == '\t') {
            text = std.mem.trimEnd(u8, text[0..end], " \t");
        }
    }
    if (text.len == 0) return null;
    return .{
        .level = @intCast(hashes),
        .title = text,
    };
}

fn detectFenceOpener(line: []const u8) ?FenceOpener {
    var indent: usize = 0;
    while (indent < line.len and line[indent] == ' ') : (indent += 1) {}
    if (indent > 3) return null;

    const rest = line[indent..];
    if (rest.len < 3) return null;
    const ch = rest[0];
    if (ch != '`' and ch != '~') return null;

    var run: usize = 0;
    while (run < rest.len and rest[run] == ch) : (run += 1) {}
    if (run < 3) return null;

    if (ch == '`' and std.mem.findScalar(u8, rest[run..], '`') != null) {
        return null;
    }
    return .{ .marker = ch, .len = run };
}

fn isMatchingFenceCloser(line: []const u8, opener: FenceOpener) bool {
    var indent: usize = 0;
    while (indent < line.len and line[indent] == ' ') : (indent += 1) {}
    if (indent > 3) return false;

    const rest = line[indent..];
    if (rest.len < opener.len or rest[0] != opener.marker) return false;

    var run: usize = 0;
    while (run < rest.len and rest[run] == opener.marker) : (run += 1) {}
    if (run < opener.len) return false;

    return std.mem.trim(u8, rest[run..], " \t").len == 0;
}

fn isPipeTableStart(body: []const u8, header_span: LineSpan) bool {
    const header_line = header_span.slice(body);
    if (std.mem.findScalar(u8, header_line, '|') == null) return false;
    if (header_span.next_pos >= body.len) return false;

    const sep_span = nextLineSpan(body, header_span.next_pos);
    return isPipeTableSeparatorLine(sep_span.slice(body));
}

fn isPipeTableSeparatorLine(line: []const u8) bool {
    const trimmed = std.mem.trim(u8, line, " \t");
    if (trimmed.len < 3) return false;
    if (std.mem.findScalar(u8, trimmed, '|') == null) return false;
    if (std.mem.findScalar(u8, trimmed, '-') == null) return false;

    var in_cell_has_dash = false;
    var valid_cells: usize = 0;
    var inner = trimmed;
    if (inner[0] == '|') inner = inner[1..];
    if (inner.len > 0 and inner[inner.len - 1] == '|') inner = inner[0 .. inner.len - 1];

    var i: usize = 0;
    while (i <= inner.len) : (i += 1) {
        if (i == inner.len or inner[i] == '|') {
            if (in_cell_has_dash) {
                valid_cells += 1;
                in_cell_has_dash = false;
            } else if (i < inner.len) {
                return false;
            }
            continue;
        }
        const ch = inner[i];
        if (ch == '-') {
            in_cell_has_dash = true;
        } else if (ch != ':' and ch != ' ' and ch != '\t') {
            return false;
        }
    }
    return valid_cells >= 1;
}

fn formatTagsCsvAlloc(allocator: std.mem.Allocator, tags: []const []const u8) ![]const u8 {
    if (tags.len == 0) {
        return try allocator.dupe(u8, "none");
    }
    return try std.mem.join(allocator, ",", tags);
}

fn buildHeadingPathAlloc(allocator: std.mem.Allocator, stack: *const [4]?[]const u8) ![]const u8 {
    var parts: [4][]const u8 = undefined;
    var count: usize = 0;
    for (stack.*) |maybe_h| {
        if (maybe_h) |h| {
            parts[count] = h;
            count += 1;
        }
    }
    if (count == 0) {
        return try allocator.dupe(u8, "root");
    }
    return try std.mem.join(allocator, " > ", parts[0..count]);
}

fn buildBreadcrumbAlloc(
    allocator: std.mem.Allocator,
    meta: frontmatter.ParsedFrontmatter,
    heading_path: []const u8,
    tags_csv: []const u8,
) ![]const u8 {
    const project = meta.project_id orelse "global";
    return try allocator.print(
        "[doc: {s} | project: {s} | section: {s} | tags: {s}]",
        .{ meta.node_id, project, heading_path, tags_csv },
    );
}

fn emitChunk(
    allocator: std.mem.Allocator,
    chunks: *std.ArrayList(types.ChunkDraft),
    meta: frontmatter.ParsedFrontmatter,
    heading_path_template: []const u8,
    breadcrumb_template: []const u8,
    payload: []const u8,
) !void {
    const trimmed = std.mem.trim(u8, payload, "\r\n");
    if (trimmed.len == 0) return;

    const heading_path = try allocator.dupe(u8, heading_path_template);
    errdefer allocator.free(heading_path);

    const breadcrumb = try allocator.dupe(u8, breadcrumb_template);
    errdefer allocator.free(breadcrumb);

    const content = try allocator.print("{s}\n\n{s}", .{ breadcrumb, trimmed });
    errdefer allocator.free(content);

    const idx: u32 = std.math.cast(u32, chunks.items.len) orelse return error.OutOfMemory;
    try chunks.append(allocator, .{
        .chunk_index = idx,
        .title = meta.title,
        .heading_path = heading_path,
        .tags_text = meta.tags_text,
        .breadcrumb = breadcrumb,
        .content = content,
    });
}

fn flushSection(
    allocator: std.mem.Allocator,
    chunks: *std.ArrayList(types.ChunkDraft),
    meta: frontmatter.ParsedFrontmatter,
    tags_csv: []const u8,
    heading_stack: *const [4]?[]const u8,
    heading_line: ?[]const u8,
    blocks: []const Block,
    target_max: usize,
    hard_max: usize,
    overlap_max: usize,
) !void {
    const heading_path = try buildHeadingPathAlloc(allocator, heading_stack);
    defer allocator.free(heading_path);

    const breadcrumb = try buildBreadcrumbAlloc(allocator, meta, heading_path, tags_csv);
    defer allocator.free(breadcrumb);

    if (blocks.len == 0) {
        if (heading_line) |hl| {
            try emitChunk(allocator, chunks, meta, heading_path, breadcrumb, hl);
        }
        return;
    }

    var cur: std.ArrayList(u8) = .empty;
    defer cur.deinit(allocator);
    var cur_only_heading = false;

    if (heading_line) |hl| {
        if (hl.len <= target_max) {
            try cur.appendSlice(allocator, hl);
            cur_only_heading = true;
        } else {
            try emitOversizedText(allocator, chunks, meta, heading_path, breadcrumb, hl, target_max, overlap_max);
        }
    }

    for (blocks) |blk| {
        const is_atomic = blk.kind == .fenced_code or blk.kind == .pipe_table;
        if (is_atomic) {
            if (blk.text.len <= hard_max) {
                if (cur.items.len == 0) {
                    try cur.appendSlice(allocator, blk.text);
                    cur_only_heading = false;
                } else {
                    const combined_len = cur.items.len + 2 + blk.text.len;
                    const allowed_limit = if (cur_only_heading) hard_max else target_max;
                    if (combined_len <= allowed_limit) {
                        try cur.appendSlice(allocator, "\n\n");
                        try cur.appendSlice(allocator, blk.text);
                        cur_only_heading = false;
                    } else {
                        try emitChunk(allocator, chunks, meta, heading_path, breadcrumb, cur.items);
                        cur.clearRetainingCapacity();
                        try cur.appendSlice(allocator, blk.text);
                        cur_only_heading = false;
                    }
                }
            } else {
                // Oversized atomic block exceeding hard_max: flush current buffer, then split on line/UTF-8 boundaries
                if (cur.items.len > 0) {
                    try emitChunk(allocator, chunks, meta, heading_path, breadcrumb, cur.items);
                    cur.clearRetainingCapacity();
                    cur_only_heading = false;
                }
                try emitOversizedAtomicBlock(allocator, chunks, meta, heading_path, breadcrumb, blk.text, hard_max);
            }
            continue;
        }

        // Prose paragraph block
        if (blk.text.len <= target_max) {
            if (cur.items.len == 0) {
                try cur.appendSlice(allocator, blk.text);
                cur_only_heading = false;
            } else if (cur.items.len + 2 + blk.text.len <= target_max) {
                try cur.appendSlice(allocator, "\n\n");
                try cur.appendSlice(allocator, blk.text);
                cur_only_heading = false;
            } else {
                try emitChunk(allocator, chunks, meta, heading_path, breadcrumb, cur.items);
                const max_overlap_for_next = if (blk.text.len + 2 < target_max)
                    @min(overlap_max, target_max - blk.text.len - 2)
                else
                    0;
                const overlap_tail = selectOverlapTail(cur.items, max_overlap_for_next);
                var overlap_copy: ?[]u8 = null;
                defer if (overlap_copy) |buf| allocator.free(buf);
                if (overlap_tail.len > 0) {
                    overlap_copy = try allocator.dupe(u8, overlap_tail);
                }

                cur.clearRetainingCapacity();
                if (overlap_copy) |ov| {
                    try cur.appendSlice(allocator, ov);
                    try cur.appendSlice(allocator, "\n\n");
                }
                try cur.appendSlice(allocator, blk.text);
                cur_only_heading = false;
            }
        } else {
            // Single oversized prose paragraph (> target_max)
            if (cur.items.len > 0) {
                try emitChunk(allocator, chunks, meta, heading_path, breadcrumb, cur.items);
                cur.clearRetainingCapacity();
                cur_only_heading = false;
            }
            try emitOversizedText(allocator, chunks, meta, heading_path, breadcrumb, blk.text, target_max, overlap_max);
        }
    }

    if (cur.items.len > 0) {
        try emitChunk(allocator, chunks, meta, heading_path, breadcrumb, cur.items);
    }
}

fn emitOversizedAtomicBlock(
    allocator: std.mem.Allocator,
    chunks: *std.ArrayList(types.ChunkDraft),
    meta: frontmatter.ParsedFrontmatter,
    heading_path: []const u8,
    breadcrumb: []const u8,
    text: []const u8,
    hard_max: usize,
) !void {
    var pos: usize = 0;
    while (pos < text.len) {
        const remaining = text.len - pos;
        if (remaining <= hard_max) {
            try emitChunk(allocator, chunks, meta, heading_path, breadcrumb, text[pos..]);
            break;
        }
        const raw_end = pos + hard_max;
        var split_end = snapUtf8Backward(text, raw_end, pos);

        // Prefer splitting on a newline boundary inside the current window
        if (findLastNewlineInRange(text, pos, split_end)) |nl_idx| {
            if (nl_idx > pos) {
                split_end = nl_idx;
            }
        }

        if (split_end <= pos) {
            split_end = advanceOneUtf8Codepoint(text, pos);
        }

        try emitChunk(allocator, chunks, meta, heading_path, breadcrumb, text[pos..split_end]);
        pos = split_end;
        if (pos < text.len and text[pos] == '\r') pos += 1;
        if (pos < text.len and text[pos] == '\n') pos += 1;
    }
}

fn emitOversizedText(
    allocator: std.mem.Allocator,
    chunks: *std.ArrayList(types.ChunkDraft),
    meta: frontmatter.ParsedFrontmatter,
    heading_path: []const u8,
    breadcrumb: []const u8,
    text: []const u8,
    target_max: usize,
    overlap_max: usize,
) !void {
    var pos: usize = 0;
    while (pos < text.len) {
        while (pos < text.len and (text[pos] == '\n' or text[pos] == '\r')) : (pos += 1) {}
        if (pos >= text.len) break;

        if (text.len - pos <= target_max) {
            try emitChunk(allocator, chunks, meta, heading_path, breadcrumb, text[pos..]);
            break;
        }

        const raw_end = pos + target_max;
        var split_end = snapUtf8Backward(text, raw_end, pos);

        // Prefer splitting on a newline or space in the last quarter of the window when available
        const min_preferred = pos + (target_max * 3) / 4;
        if (findLastBreakCharInRange(text, min_preferred, split_end)) |brk_idx| {
            if (brk_idx > pos) {
                split_end = brk_idx;
            }
        }

        if (split_end <= pos) {
            split_end = advanceOneUtf8Codepoint(text, pos);
        }

        try emitChunk(allocator, chunks, meta, heading_path, breadcrumb, text[pos..split_end]);
        if (split_end >= text.len) break;

        const window_len = split_end - pos;
        const desired_overlap = @min(overlap_max, window_len / 2);
        var next_pos = split_end;
        if (desired_overlap > 0 and split_end > desired_overlap) {
            var ov_start = snapUtf8Forward(text, split_end - desired_overlap, split_end);
            // Snap forward past a partial ASCII word if whitespace is nearby
            if (ov_start > pos and ov_start < split_end and isAsciiWordChar(text[ov_start - 1])) {
                if (findFirstSpaceInRange(text, ov_start, split_end)) |sp_idx| {
                    if (sp_idx + 1 < split_end) {
                        ov_start = sp_idx + 1;
                    }
                }
            }
            if (ov_start > pos and ov_start < split_end) {
                next_pos = ov_start;
            }
        }
        pos = next_pos;
    }
}

fn selectOverlapTail(prev_chunk: []const u8, max_overlap: usize) []const u8 {
    if (max_overlap == 0 or prev_chunk.len == 0) return "";
    if (prev_chunk.len <= max_overlap) {
        return std.mem.trim(u8, prev_chunk, " \t\r\n");
    }
    const raw_start = prev_chunk.len - max_overlap;
    var start = snapUtf8Forward(prev_chunk, raw_start, prev_chunk.len);
    // Avoid starting mid-word if whitespace exists in the first half of the tail
    if (start > 0 and start < prev_chunk.len and isAsciiWordChar(prev_chunk[start - 1])) {
        if (findFirstSpaceInRange(prev_chunk, start, prev_chunk.len)) |sp_idx| {
            if (sp_idx + 1 < prev_chunk.len) {
                start = sp_idx + 1;
            }
        }
    }
    return std.mem.trim(u8, prev_chunk[start..], " \t\r\n");
}

fn snapUtf8Backward(slice: []const u8, pos: usize, min_pos: usize) usize {
    if (pos >= slice.len) return slice.len;
    if (pos <= min_pos) return min_pos;
    var i = pos;
    var steps: usize = 0;
    while (i > min_pos and steps < 3 and (slice[i] & 0xC0) == 0x80) : (steps += 1) {
        i -= 1;
    }
    return i;
}

fn snapUtf8Forward(slice: []const u8, pos: usize, max_pos: usize) usize {
    var i = pos;
    var steps: usize = 0;
    while (i < max_pos and i < slice.len and steps < 3 and (slice[i] & 0xC0) == 0x80) : (steps += 1) {
        i += 1;
    }
    return i;
}

fn advanceOneUtf8Codepoint(slice: []const u8, pos: usize) usize {
    if (pos >= slice.len) return slice.len;
    return snapUtf8Forward(slice, pos + 1, slice.len);
}

fn findLastNewlineInRange(slice: []const u8, start: usize, end: usize) ?usize {
    if (end <= start) return null;
    var i = end;
    while (i > start) {
        i -= 1;
        if (slice[i] == '\n') return i;
    }
    return null;
}

fn findLastBreakCharInRange(slice: []const u8, start: usize, end: usize) ?usize {
    if (end <= start) return null;
    var i = end;
    while (i > start) {
        i -= 1;
        if (slice[i] == '\n' or slice[i] == ' ' or slice[i] == '\t') return i;
    }
    return null;
}

fn findFirstSpaceInRange(slice: []const u8, start: usize, end: usize) ?usize {
    var i = start;
    while (i < end) : (i += 1) {
        if (slice[i] == ' ' or slice[i] == '\t' or slice[i] == '\n') return i;
    }
    return null;
}

fn isAsciiWordChar(ch: u8) bool {
    return (ch >= 'a' and ch <= 'z') or
        (ch >= 'A' and ch <= 'Z') or
        (ch >= '0' and ch <= '9') or
        ch == '_';
}

test "chunkMarkdown preserves 45-line code block, 12-row pipe table, heading stack, and breadcrumbs" {
    const allocator = std.testing.allocator;
    var doc_buf: std.ArrayList(u8) = .empty;
    defer doc_buf.deinit(allocator);

    try doc_buf.appendSlice(
        allocator,
        "---\n" ++
            "id: spec_storage_engine\n" ++
            "project_id: lati_core\n" ++
            "visibility: public\n" ++
            "tags: [laticore_v2, zig_017, sqlite_wal]\n" ++
            "---\n" ++
            "# LatiCore Architecture\n\n" ++
            "## Storage & Parser Details\n\n" ++
            "Deterministic ingestion keeps code blocks and tables intact.\n\n" ++
            "```zig\n" ++
            "// # fake comment heading\n" ++
            "// [[fake_link]]\n",
    );

    var line_num: usize = 0;
    while (line_num < 43) : (line_num += 1) {
        const code_line = try allocator.print("const step_{d}: usize = {d};\n", .{ line_num, line_num * 2 });
        defer allocator.free(code_line);
        try doc_buf.appendSlice(allocator, code_line);
    }
    try doc_buf.appendSlice(
        allocator,
        "```\n\n" ++
            "| Row | Component | Status |\n" ++
            "| :--- | :---: | ---: |\n",
    );
    var row_num: usize = 1;
    while (row_num <= 12) : (row_num += 1) {
        const row_line = try allocator.print("| r{d:0>2} | module_{d} | verified |\n", .{ row_num, row_num });
        defer allocator.free(row_line);
        try doc_buf.appendSlice(allocator, row_line);
    }

    var meta = try frontmatter.parseDocumentMeta(allocator, "01_Projects/lati_core/spec_storage.md", doc_buf.items);
    defer meta.deinit(allocator);

    // Verify `[[fake_link]]` inside fenced code block emits 0 REFERENCES edges
    const edges = try links.extractEdges(allocator, meta);
    defer links.freeEdges(allocator, edges);
    for (edges) |e| {
        try std.testing.expect(e.relation_type != .references);
    }

    const chunks = try chunkMarkdown(allocator, meta, .{});
    defer freeChunks(allocator, chunks);
    try std.testing.expect(chunks.len >= 1);

    const expected_breadcrumb =
        "[doc: spec_storage_engine | project: lati_core | section: LatiCore Architecture > Storage & Parser Details | tags: laticore_v2,zig_017,sqlite_wal]";

    var found_complete_code = false;
    var found_complete_table = false;

    for (chunks, 0..) |ch, idx| {
        try std.testing.expectEqual(@as(u32, @intCast(idx)), ch.chunk_index);
        try std.testing.expectEqualStrings("LatiCore Architecture > Storage & Parser Details", ch.heading_path);
        try std.testing.expectEqualStrings(expected_breadcrumb, ch.breadcrumb);
        try std.testing.expect(std.mem.startsWith(u8, ch.content, expected_breadcrumb ++ "\n\n"));
        try std.testing.expect(std.unicode.utf8ValidateSlice(ch.content));

        if (std.mem.find(u8, ch.content, "```zig") != null) {
            // Entire 45-line code block (line 0 through line 42 + fake heading + closing fence) stays atomic
            try std.testing.expect(std.mem.find(u8, ch.content, "// # fake comment heading") != null);
            try std.testing.expect(std.mem.find(u8, ch.content, "const step_0: usize = 0;") != null);
            try std.testing.expect(std.mem.find(u8, ch.content, "const step_42: usize = 84;") != null);
            try std.testing.expect(std.mem.find(u8, ch.content, "\n```") != null);
            found_complete_code = true;
        }
        if (std.mem.find(u8, ch.content, "| Row | Component | Status |") != null) {
            // Entire 12-row table stays atomic inside one chunk
            try std.testing.expect(std.mem.find(u8, ch.content, "| r01 | module_1 | verified |") != null);
            try std.testing.expect(std.mem.find(u8, ch.content, "| r12 | module_12 | verified |") != null);
            found_complete_table = true;
        }
    }

    try std.testing.expect(found_complete_code);
    try std.testing.expect(found_complete_table);
}

test "chunkMarkdown oversized multi-paragraph prose and 5000-byte unbroken 3-byte UTF-8 line" {
    const allocator = std.testing.allocator;
    const cfg: ChunkerConfig = .{};

    // 1. Multi-paragraph prose section (~4500 bytes with multi-byte UTF-8 `áéíóú`, `—`, `λ`)
    {
        var prose_buf: std.ArrayList(u8) = .empty;
        defer prose_buf.deinit(allocator);
        try prose_buf.appendSlice(allocator, "---\nid: utf8_prose\n---\n# Análisis — λ\n\n");

        const para_unit = "Evaluación determinista de sistemas áéíóú — operador λ garantiza latencia predecible sin pérdida de memoria en arquitectura local-first. ";
        var p: usize = 0;
        while (p < 12) : (p += 1) {
            try prose_buf.appendSlice(allocator, para_unit);
            try prose_buf.appendSlice(allocator, para_unit);
            try prose_buf.appendSlice(allocator, para_unit);
            try prose_buf.appendSlice(allocator, "\n\n");
        }

        var meta = try frontmatter.parseDocumentMeta(allocator, "notes/utf8_prose.md", prose_buf.items);
        defer meta.deinit(allocator);

        const chunks = try chunkMarkdown(allocator, meta, cfg);
        defer freeChunks(allocator, chunks);

        try std.testing.expect(chunks.len >= 3);
        const expected_bc = "[doc: utf8_prose | project: global | section: Análisis — λ | tags: none]";
        for (chunks) |ch| {
            try std.testing.expectEqualStrings(expected_bc, ch.breadcrumb);
            try std.testing.expect(std.mem.startsWith(u8, ch.content, expected_bc ++ "\n\n"));
            try std.testing.expect(ch.content.len <= cfg.target_max_bytes + ch.breadcrumb.len + 2);
            try std.testing.expect(std.unicode.utf8ValidateSlice(ch.content));
        }
    }

    // 2. Single unbroken >5000-byte line of 3-byte UTF-8 em-dash `—` (`0xE2 0x80 0x94`)
    {
        var unbroken: std.ArrayList(u8) = .empty;
        defer unbroken.deinit(allocator);
        const em_dash = "—"; // 3 bytes
        try std.testing.expectEqual(@as(usize, 3), em_dash.len);
        var i: usize = 0;
        while (i < 1700) : (i += 1) { // 5100 bytes
            try unbroken.appendSlice(allocator, em_dash);
        }

        var meta = try frontmatter.parseDocumentMeta(allocator, "notes/unbroken.md", unbroken.items);
        defer meta.deinit(allocator);

        const chunks = try chunkMarkdown(allocator, meta, cfg);
        defer freeChunks(allocator, chunks);

        try std.testing.expect(chunks.len >= 3);
        for (chunks) |ch| {
            try std.testing.expectEqualStrings("root", ch.heading_path);
            try std.testing.expect(ch.content.len <= cfg.target_max_bytes + ch.breadcrumb.len + 2);
            try std.testing.expect(std.unicode.utf8ValidateSlice(ch.content));
        }
    }
}

test "chunkMarkdown H1-H4 hierarchy transitions, H5 containment, overlap, and oversized atomic split" {
    const allocator = std.testing.allocator;

    // 1. Heading stack transitions: root -> H1 -> H2 -> H3 -> H4 -> H2 (with H5 staying inside H2)
    {
        const md =
            "---\n" ++
            "id: hierarchy_doc\n" ++
            "---\n" ++
            "Preamble before any heading.\n\n" ++
            "# Top\n\n" ++
            "## Branch A\n\n" ++
            "### Leaf A1\n\n" ++
            "#### Deep A1a\n\n" ++
            "Deep content.\n\n" ++
            "## Branch B\n\n" ++
            "##### Minor Note Inside B\n\n" ++
            "Branch B body.\n";

        var meta = try frontmatter.parseDocumentMeta(allocator, "notes/hierarchy.md", md);
        defer meta.deinit(allocator);

        const chunks = try chunkMarkdown(allocator, meta, .{});
        defer freeChunks(allocator, chunks);

        try std.testing.expectEqual(@as(usize, 3), chunks.len);
        try std.testing.expectEqualStrings("root", chunks[0].heading_path);
        try std.testing.expectEqualStrings("Top > Branch A > Leaf A1 > Deep A1a", chunks[1].heading_path);
        try std.testing.expectEqualStrings("Top > Branch B", chunks[2].heading_path);
        try std.testing.expect(std.mem.find(u8, chunks[2].content, "##### Minor Note Inside B") != null);
    }

    // 2. Paragraph fallback overlap and oversized atomic code block (> hard_max_bytes)
    {
        const md =
            "---\n" ++
            "id: overlap_and_atomic\n" ++
            "---\n" ++
            "# Section\n\n" ++
            "Alpha paragraph one with unique sentinel token ALPHA_TAIL.\n\n" ++
            "Beta paragraph two continues the discussion cleanly here.\n\n" ++
            "```zig\n" ++
            "const line_a = 11111111111111111111;\n" ++
            "const line_b = 22222222222222222222;\n" ++
            "const line_c = 33333333333333333333;\n" ++
            "const line_d = 44444444444444444444;\n" ++
            "```\n";

        var meta = try frontmatter.parseDocumentMeta(allocator, "notes/overlap.md", md);
        defer meta.deinit(allocator);

        const chunks = try chunkMarkdown(allocator, meta, .{
            .target_max_bytes = 80,
            .hard_max_bytes = 96,
            .overlap_bytes = 20,
        });
        defer freeChunks(allocator, chunks);

        try std.testing.expect(chunks.len >= 4);
        // Second chunk carries overlap tail from first prose chunk
        try std.testing.expect(std.mem.find(u8, chunks[1].content, "ALPHA_TAIL.") != null);
        for (chunks) |ch| {
            try std.testing.expect(std.unicode.utf8ValidateSlice(ch.content));
        }
    }
}

test "chunkMarkdown OOM allocation-failure leak check" {
    const S = struct {
        fn run(ally: std.mem.Allocator) !void {
            const md =
                "---\n" ++
                "id: oom_chunk\n" ++
                "project_id: lati_core\n" ++
                "tags: [zig_017, laticore_v2]\n" ++
                "---\n" ++
                "# H1\n\n" ++
                "## H2\n\n" ++
                "Paragraph one with content.\n\n" ++
                "```zig\nconst a = 1;\n```\n\n" ++
                "| A | B |\n|---|---|\n| 1 | 2 |\n";
            var meta = try frontmatter.parseDocumentMeta(ally, "01_Projects/lati_core/oom.md", md);
            defer meta.deinit(ally);
            const chunks = try chunkMarkdown(ally, meta, .{ .target_max_bytes = 64, .hard_max_bytes = 128, .overlap_bytes = 16 });
            defer freeChunks(ally, chunks);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, S.run, .{});
}

fn fuzzCorpusEntry(comptime payload: []const u8) []const u8 {
    return std.mem.toBytes(std.mem.nativeToLittle(u32, @intCast(payload.len))) ++ payload;
}

fn fuzzFullParserPipeline(_: void, smith: *std.testing.Smith) !void {
    const allocator = std.testing.allocator;
    var buf: [4096]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];
    const input_is_valid_utf8 = std.unicode.utf8ValidateSlice(input);

    // 1. Standard path pipeline (`parseDocumentMeta` -> `extractEdges` -> `chunkMarkdown`)
    {
        var meta = try frontmatter.parseDocumentMeta(allocator, "01_Projects/lati_core/fuzz_doc.md", input);
        defer meta.deinit(allocator);

        // Fail-Closed invariant: without literal "public" anywhere in input, visibility MUST be `.private`
        if (std.mem.find(u8, input, "public") == null) {
            try std.testing.expectEqual(types.Visibility.private, meta.visibility);
        }

        const edges = try links.extractEdges(allocator, meta);
        defer links.freeEdges(allocator, edges);
        for (edges) |e| {
            try std.testing.expect(!e.is_resolved);
            try std.testing.expect(!std.mem.eql(u8, e.source_node_id, e.target_node_id));
        }

        const chunks = try chunkMarkdown(allocator, meta, .{
            .target_max_bytes = 256,
            .hard_max_bytes = 512,
            .overlap_bytes = 32,
        });
        defer freeChunks(allocator, chunks);

        for (chunks, 0..) |ch, idx| {
            try std.testing.expectEqual(@as(u32, @intCast(idx)), ch.chunk_index);
            try std.testing.expect(std.mem.startsWith(u8, ch.content, ch.breadcrumb));
            if (input_is_valid_utf8) {
                try std.testing.expect(std.unicode.utf8ValidateSlice(ch.content));
            }
        }
    }

    // 2. Three-Plane IP-Firewall invariant: `02_Areas/` MUST ALWAYS resolve to `.private`
    {
        var area_meta = try frontmatter.parseDocumentMeta(allocator, "02_Areas/external_role/fuzz_area.md", input);
        defer area_meta.deinit(allocator);
        try std.testing.expectEqual(types.Visibility.private, area_meta.visibility);
    }
}

test "Smith fuzz full parser pipeline (frontmatter -> links -> markdown_ast)" {
    try std.testing.fuzz({}, fuzzFullParserPipeline, .{
        .corpus = &.{
            fuzzCorpusEntry(""),
            fuzzCorpusEntry("---\nid: x\nvisibility: public\n# unclosed fence"),
            fuzzCorpusEntry("---\nvisibility: public\n---\n```zig\n[[[[nested]]\n# unclosed code"),
            fuzzCorpusEntry("|||\n|||\n|||\n[[[[a]]\n[x](y.md)\n```\n~~~\n"),
            fuzzCorpusEntry("---\nvisibility: public\x00\n---\n\x00\x00body"),
            fuzzCorpusEntry("# Truncated UTF-8\n\n\xE2\x80\xFF\xFE\xC0\xAF"),
            fuzzCorpusEntry("---\nid: dt\ntype: decision_trace\nverdict: APPROVED\nrationale: ok\nsuperseded_by: dt2\n---\n# H1\n## H2\n[[a|b]] [c](d.md)"),
        },
    });
}
