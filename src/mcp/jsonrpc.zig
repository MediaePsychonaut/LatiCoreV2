// =============================================================================
// [MODULE_NAME]: jsonrpc.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / MCP JSON-RPC 2.0 Transport
// [INTENT]: Line-delimited JSON-RPC 2.0 stdio framing, polymorphic RpcId serialization, and Smith fuzz target.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");
const common = @import("common");
const types = common.types;

pub const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;

pub const ErrorCode = struct {
    pub const parse_error: i32 = -32700;
    pub const invalid_request: i32 = -32600;
    pub const method_not_found: i32 = -32601;
    pub const invalid_params: i32 = -32602;
    pub const internal_error: i32 = -32603;
};

pub const RpcId = union(enum) {
    integer: i64,
    string: []const u8,
    null_id: void,

    /// [INTENT]: Writes this polymorphic JSON-RPC 2.0 `id` value to a `std.json.Stringify` stream.
    /// [ASSUMES]: `jw` is positioned at a valid JSON value slot (e.g., immediately after `jw.objectField("id")`).
    /// [ASSERTS]: Emits a JSON integer, JSON escaped string, or JSON `null` matching the active union tag.
    /// [RETURNS]: `void` on success, or `std.Io.Writer.Error`.
    pub fn writeJson(self: RpcId, jw: *std.json.Stringify) !void {
        switch (self) {
            .integer => |v| try jw.write(v),
            .string => |s| try jw.write(s),
            .null_id => try jw.write(null),
        }
    }
};

pub const RpcRequest = struct {
    /// `null` when the incoming message is a JSON-RPC 2.0 Notification (no `"id"` field present).
    id: ?RpcId,
    method: []const u8,
    params: ?std.json.Value,
};

/// [INTENT]: Reads the next non-empty line-delimited JSON-RPC frame from `reader` into `line_buf`.
/// [ASSUMES]: `reader` has a buffer capacity of at least 1 byte and `line_buf` is owned by the caller.
/// [ASSERTS]: Enforces `MAX_FRAME_BYTES`, consumes the `'\n'` delimiter via `reader.toss(1)` after `streamDelimiterLimit`, trims trailing `'\r'` for Windows CRLF pipes, skips whitespace-only lines, and drains the remainder of any oversized line to resynchronize framing.
/// [RETURNS]: Slice into `line_buf` containing the next non-empty frame, `null` on clean EOF, `error.StreamTooLong` on oversized frames, or `error.ReadFailed` / `error.OutOfMemory`.
pub fn readNextFrame(
    reader: *std.Io.Reader,
    line_buf: *std.Io.Writer.Allocating,
) !?[]const u8 {
    while (true) {
        line_buf.clearRetainingCapacity();

        // Pass `MAX_FRAME_BYTES + 1` so a frame of exact length `MAX_FRAME_BYTES`
        // followed by `'\n'` succeeds while any frame of `>= MAX_FRAME_BYTES + 1` fails.
        _ = reader.streamDelimiterLimit(
            &line_buf.writer,
            '\n',
            .limited(MAX_FRAME_BYTES + 1),
        ) catch |err| switch (err) {
            error.StreamTooLong => {
                _ = reader.discardDelimiterInclusive('\n') catch |d_err| switch (d_err) {
                    error.EndOfStream => 0,
                    error.ReadFailed => return error.ReadFailed,
                };
                line_buf.clearRetainingCapacity();
                return error.StreamTooLong;
            },
            error.WriteFailed => return error.OutOfMemory,
            error.ReadFailed => return error.ReadFailed,
        };

        var saw_newline = false;
        if (reader.seek < reader.end and reader.buffer[reader.seek] == '\n') {
            reader.toss(1);
            saw_newline = true;
        } else if (reader.peekByte()) |next_byte| {
            if (next_byte == '\n') {
                reader.toss(1);
                saw_newline = true;
            }
        } else |peek_err| switch (peek_err) {
            error.EndOfStream => {},
            error.ReadFailed => return error.ReadFailed,
        }

        const raw = line_buf.written();
        if (raw.len == 0 and !saw_newline) {
            return null;
        }

        const stripped = std.mem.trimEnd(u8, raw, "\r");
        if (std.mem.trim(u8, stripped, " \t\r").len == 0) {
            if (!saw_newline) return null;
            continue;
        }

        return stripped;
    }
}

/// [INTENT]: Parses a single line-delimited JSON-RPC 2.0 request or notification frame into an arena-backed `RpcRequest`.
/// [ASSUMES]: `arena` is a per-request `ArenaAllocator` that will be reset/freed by the caller; `frame` is a single non-empty line.
/// [ASSERTS]: Validates JSON syntax (`JsonRpcParseError`), root object shape, `"jsonrpc": "2.0"`, non-empty string `"method"`, and polymorphic `"id"` (`integer | string | null` or omitted for notifications).
/// [RETURNS]: Validated `RpcRequest` referencing `arena` memory, or `LaticoreError.JsonRpcParseError` / `LaticoreError.JsonRpcInvalidRequest` / `error.OutOfMemory`.
pub fn parseRequestLeaky(
    arena: std.mem.Allocator,
    frame: []const u8,
) !RpcRequest {
    const parsed = std.json.parseFromSliceLeaky(std.json.Value, arena, frame, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return types.LaticoreError.JsonRpcParseError,
    };

    const obj = switch (parsed) {
        .object => |o| o,
        else => return types.LaticoreError.JsonRpcInvalidRequest,
    };

    const jsonrpc_val = obj.get("jsonrpc") orelse return types.LaticoreError.JsonRpcInvalidRequest;
    const jsonrpc_str = switch (jsonrpc_val) {
        .string => |s| s,
        else => return types.LaticoreError.JsonRpcInvalidRequest,
    };
    if (!std.mem.eql(u8, jsonrpc_str, "2.0")) {
        return types.LaticoreError.JsonRpcInvalidRequest;
    }

    const method_val = obj.get("method") orelse return types.LaticoreError.JsonRpcInvalidRequest;
    const method_str = switch (method_val) {
        .string => |s| s,
        else => return types.LaticoreError.JsonRpcInvalidRequest,
    };
    if (method_str.len == 0) {
        return types.LaticoreError.JsonRpcInvalidRequest;
    }

    const rpc_id: ?RpcId = if (obj.get("id")) |id_val| switch (id_val) {
        .integer => |i| RpcId{ .integer = i },
        .string => |s| RpcId{ .string = s },
        .null => RpcId{ .null_id = {} },
        else => return types.LaticoreError.JsonRpcInvalidRequest,
    } else null;

    const params_val: ?std.json.Value = if (obj.get("params")) |p| switch (p) {
        .null => null,
        else => p,
    } else null;

    return .{
        .id = rpc_id,
        .method = method_str,
        .params = params_val,
    };
}

/// [INTENT]: Serializes a JSON-RPC 2.0 success response with a pre-serialized raw JSON `result` and flushes `writer`.
/// [ASSUMES]: `result_json_raw` is valid single-line minified JSON (zero unescaped newlines).
/// [ASSERTS]: Emits `{"jsonrpc":"2.0","id":<id>,"result":<result_json_raw>}\n` and invokes `writer.flush()`.
/// [RETURNS]: `void` on success, or `std.Io.Writer.Error`.
pub fn writeResultRaw(
    writer: *std.Io.Writer,
    id: RpcId,
    result_json_raw: []const u8,
) !void {
    var jw: std.json.Stringify = .{ .writer = writer };
    try jw.beginObject();
    try jw.objectField("jsonrpc");
    try jw.write("2.0");
    try jw.objectField("id");
    try id.writeJson(&jw);
    try jw.objectField("result");
    try jw.beginWriteRaw();
    try jw.writer.writeAll(result_json_raw);
    jw.endWriteRaw();
    try jw.endObject();
    try writer.writeByte('\n');
    try writer.flush();
}

/// [INTENT]: Serializes a JSON-RPC 2.0 error response envelope and flushes `writer`.
/// [ASSUMES]: `code` is a standard JSON-RPC 2.0 error code and `message` is valid UTF-8.
/// [ASSERTS]: Emits `{"jsonrpc":"2.0","id":<id>,"error":{"code":<code>,"message":<msg>}}\n` and invokes `writer.flush()`.
/// [RETURNS]: `void` on success, or `std.Io.Writer.Error`.
pub fn writeError(
    writer: *std.Io.Writer,
    id: RpcId,
    code: i32,
    message: []const u8,
) !void {
    var jw: std.json.Stringify = .{ .writer = writer };
    try jw.beginObject();
    try jw.objectField("jsonrpc");
    try jw.write("2.0");
    try jw.objectField("id");
    try id.writeJson(&jw);
    try jw.objectField("error");
    try jw.beginObject();
    try jw.objectField("code");
    try jw.write(code);
    try jw.objectField("message");
    try jw.write(message);
    try jw.endObject();
    try jw.endObject();
    try writer.writeByte('\n');
    try writer.flush();
}

// =============================================================================
// Unit & Smith Fuzz Tests
// =============================================================================

test "multi-frame chunked streaming with CRLF and large >16KB frame exceeding 4096-byte reader buffer" {
    const allocator = std.testing.allocator;

    var stream_data: std.ArrayList(u8) = .empty;
    defer stream_data.deinit(allocator);

    // Frame 1: integer id with Windows CRLF
    try stream_data.appendSlice(allocator, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\r\n");
    // Blank whitespace-only lines that MUST be skipped cleanly
    try stream_data.appendSlice(allocator, "\r\n   \t  \n");
    // Frame 2: Notification (no id) with LF
    try stream_data.appendSlice(allocator, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n");

    // Frame 3: Large >16KB single-line frame exceeding 4096-byte reader buffer, terminated with CRLF
    try stream_data.appendSlice(allocator, "{\"jsonrpc\":\"2.0\",\"id\":\"req-large\",\"method\":\"tools/call\",\"params\":{\"name\":\"search_lattice\",\"arguments\":{\"query\":\"");
    var pad_i: usize = 0;
    while (pad_i < 16384) : (pad_i += 1) {
        try stream_data.append(allocator, 'a');
    }
    try stream_data.appendSlice(allocator, "\"}}}\r\n");

    // Frame 4: null id at EOF WITHOUT trailing newline
    try stream_data.appendSlice(allocator, "{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}");

    // Feed through std.testing.Reader with artificial 64-byte partial pipe deliveries
    var read_buf: [64]u8 = undefined;
    var calls = [_]std.testing.Reader.Call{.{ .buffer = stream_data.items }};
    var mock_reader = std.testing.Reader.init(&read_buf, &calls);
    mock_reader.artificial_limit = .limited(64);
    const r: *std.Io.Reader = &mock_reader.interface;

    var line_buf: std.Io.Writer.Allocating = .init(allocator);
    defer line_buf.deinit();

    var req_arena: std.heap.ArenaAllocator = .init(allocator);
    defer req_arena.deinit();

    // Frame 1
    const f1 = (try readNextFrame(r, &line_buf)).?;
    const r1 = try parseRequestLeaky(req_arena.allocator(), f1);
    try std.testing.expectEqual(@as(?RpcId, .{ .integer = 1 }), r1.id);
    try std.testing.expectEqualStrings("initialize", r1.method);
    _ = req_arena.reset(.{ .retain_with_limit = 16 * 1024 });

    // Frame 2 (notification)
    const f2 = (try readNextFrame(r, &line_buf)).?;
    const r2 = try parseRequestLeaky(req_arena.allocator(), f2);
    try std.testing.expectEqual(@as(?RpcId, null), r2.id);
    try std.testing.expectEqualStrings("notifications/initialized", r2.method);
    _ = req_arena.reset(.{ .retain_with_limit = 16 * 1024 });

    // Frame 3 (>16KB string id)
    const f3 = (try readNextFrame(r, &line_buf)).?;
    try std.testing.expect(f3.len > 16384);
    const r3 = try parseRequestLeaky(req_arena.allocator(), f3);
    try std.testing.expectEqualStrings("req-large", r3.id.?.string);
    try std.testing.expectEqualStrings("tools/call", r3.method);
    _ = req_arena.reset(.{ .retain_with_limit = 16 * 1024 });

    // Frame 4 (EOF without trailing newline, explicit null id)
    const f4 = (try readNextFrame(r, &line_buf)).?;
    const r4 = try parseRequestLeaky(req_arena.allocator(), f4);
    try std.testing.expect(r4.id.? == .null_id);
    try std.testing.expectEqualStrings("ping", r4.method);
    _ = req_arena.reset(.{ .retain_with_limit = 16 * 1024 });

    // Clean EOF
    try std.testing.expectEqual(@as(?[]const u8, null), try readNextFrame(r, &line_buf));
}

test "oversized frame (>MAX_FRAME_BYTES) returns StreamTooLong and resynchronizes next frame" {
    const allocator = std.testing.allocator;

    const oversized_len = MAX_FRAME_BYTES + 128;
    const oversized = try allocator.alloc(u8, oversized_len + 1);
    defer allocator.free(oversized);
    @memset(oversized[0..oversized_len], 'x');
    oversized[oversized_len] = '\n';

    const valid_after = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n";

    var read_buf: [256]u8 = undefined;
    var calls = [_]std.testing.Reader.Call{
        .{ .buffer = oversized },
        .{ .buffer = valid_after },
    };
    var mock_reader = std.testing.Reader.init(&read_buf, &calls);
    const r: *std.Io.Reader = &mock_reader.interface;

    var line_buf: std.Io.Writer.Allocating = .init(allocator);
    defer line_buf.deinit();

    try std.testing.expectError(error.StreamTooLong, readNextFrame(r, &line_buf));

    // Next frame after oversized line MUST parse cleanly
    const next_frame = (try readNextFrame(r, &line_buf)).?;
    var req_arena: std.heap.ArenaAllocator = .init(allocator);
    defer req_arena.deinit();
    const req = try parseRequestLeaky(req_arena.allocator(), next_frame);
    try std.testing.expectEqual(@as(?RpcId, .{ .integer = 7 }), req.id);
    try std.testing.expectEqualStrings("ping", req.method);

    try std.testing.expectEqual(@as(?[]const u8, null), try readNextFrame(r, &line_buf));
}

test "parseRequestLeaky rejects malformed JSON (-32700) and invalid JSON-RPC envelopes (-32600)" {
    const allocator = std.testing.allocator;
    var req_arena: std.heap.ArenaAllocator = .init(allocator);
    defer req_arena.deinit();
    const arena = req_arena.allocator();

    // Malformed JSON -> JsonRpcParseError
    try std.testing.expectError(types.LaticoreError.JsonRpcParseError, parseRequestLeaky(arena, "{not-json"));
    try std.testing.expectError(types.LaticoreError.JsonRpcParseError, parseRequestLeaky(arena, "{\"jsonrpc\":\"2.0\""));

    // Invalid request envelopes -> JsonRpcInvalidRequest
    inline for (.{
        "[]",
        "42",
        "\"hello\"",
        "null",
        "{}",
        "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"ping\"}",
        "{\"jsonrpc\":2.0,\"id\":1,\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":1}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":123}",
        "{\"jsonrpc\":\"2.0\",\"id\":true,\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":1.5,\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":[],\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"ping\"}",
    }) |bad_frame| {
        try std.testing.expectError(types.LaticoreError.JsonRpcInvalidRequest, parseRequestLeaky(arena, bad_frame));
    }

    // Validate writeResultRaw and writeError serialization formats
    var out_alloc: std.Io.Writer.Allocating = .init(allocator);
    defer out_alloc.deinit();

    try writeResultRaw(&out_alloc.writer, .{ .integer = 42 }, "{\"ok\":true}");
    try std.testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"id\":42,\"result\":{\"ok\":true}}\n", out_alloc.written());

    out_alloc.clearRetainingCapacity();
    try writeError(&out_alloc.writer, .{ .null_id = {} }, ErrorCode.parse_error, "Parse error");
    try std.testing.expectEqualStrings(
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"}}\n",
        out_alloc.written(),
    );

    out_alloc.clearRetainingCapacity();
    try writeError(&out_alloc.writer, .{ .string = "req\"1" }, ErrorCode.method_not_found, "Method not found");
    const parsed_err = try std.json.parseFromSlice(std.json.Value, allocator, std.mem.trimEnd(u8, out_alloc.written(), "\n"), .{});
    defer parsed_err.deinit();
    try std.testing.expectEqualStrings("2.0", parsed_err.value.object.get("jsonrpc").?.string);
    try std.testing.expectEqualStrings("req\"1", parsed_err.value.object.get("id").?.string);
    try std.testing.expectEqual(@as(i64, ErrorCode.method_not_found), parsed_err.value.object.get("error").?.object.get("code").?.integer);
}

fn fuzzCorpusEntry(comptime payload: []const u8) []const u8 {
    return std.mem.toBytes(std.mem.nativeToLittle(u32, @intCast(payload.len))) ++ payload;
}

fn fuzzJsonRpcFraming(_: void, smith: *std.testing.Smith) !void {
    const allocator = std.testing.allocator;
    var buf: [4096]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];

    var read_buf: [64]u8 = undefined;
    var calls = [_]std.testing.Reader.Call{.{ .buffer = input }};
    var mock_reader = std.testing.Reader.init(&read_buf, &calls);
    const r: *std.Io.Reader = &mock_reader.interface;

    var line_buf: std.Io.Writer.Allocating = .init(allocator);
    defer line_buf.deinit();

    var req_arena: std.heap.ArenaAllocator = .init(allocator);
    defer req_arena.deinit();

    var out_buf: std.Io.Writer.Allocating = .init(allocator);
    defer out_buf.deinit();

    while (try readNextFrame(r, &line_buf)) |frame| {
        defer _ = req_arena.reset(.{ .retain_with_limit = 16 * 1024 });
        out_buf.clearRetainingCapacity();

        const req = parseRequestLeaky(req_arena.allocator(), frame) catch |err| switch (err) {
            types.LaticoreError.JsonRpcParseError => {
                try writeError(&out_buf.writer, .{ .null_id = {} }, ErrorCode.parse_error, "Parse error");
                const line = std.mem.trimEnd(u8, out_buf.written(), "\n");
                try std.testing.expect(std.mem.findScalar(u8, line, '\n') == null);
                const parsed = try std.json.parseFromSlice(std.json.Value, allocator, line, .{});
                defer parsed.deinit();
                try std.testing.expectEqual(@as(i64, ErrorCode.parse_error), parsed.value.object.get("error").?.object.get("code").?.integer);
                continue;
            },
            types.LaticoreError.JsonRpcInvalidRequest => {
                try writeError(&out_buf.writer, .{ .null_id = {} }, ErrorCode.invalid_request, "Invalid Request");
                const line = std.mem.trimEnd(u8, out_buf.written(), "\n");
                try std.testing.expect(std.mem.findScalar(u8, line, '\n') == null);
                const parsed = try std.json.parseFromSlice(std.json.Value, allocator, line, .{});
                defer parsed.deinit();
                try std.testing.expectEqual(@as(i64, ErrorCode.invalid_request), parsed.value.object.get("error").?.object.get("code").?.integer);
                continue;
            },
            else => return err,
        };

        if (req.id) |id| {
            try writeResultRaw(&out_buf.writer, id, "{}");
            const line = std.mem.trimEnd(u8, out_buf.written(), "\n");
            try std.testing.expect(std.mem.findScalar(u8, line, '\n') == null);
            const parsed = try std.json.parseFromSlice(std.json.Value, allocator, line, .{});
            defer parsed.deinit();
            try std.testing.expectEqualStrings("2.0", parsed.value.object.get("jsonrpc").?.string);
        }
    }
}

test "Smith fuzz JSON-RPC 2.0 line framing and envelope parser" {
    try std.testing.fuzz({}, fuzzJsonRpcFraming, .{
        .corpus = &.{
            fuzzCorpusEntry(""),
            fuzzCorpusEntry("\r\n\n   \r\n"),
            fuzzCorpusEntry("{invalid json}\n"),
            fuzzCorpusEntry("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\r\n"),
            fuzzCorpusEntry("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"),
            fuzzCorpusEntry("{\"jsonrpc\":\"1.0\",\"id\":\"a\",\"method\":\"x\"}\n[1,2,3]\nnull\n"),
            fuzzCorpusEntry("{\"jsonrpc\":\"2.0\",\"id\":\"x\\n\\\"y\",\"method\":\"tools/list\"}"),
            fuzzCorpusEntry("\x00\xFF\xFE\r\n{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}"),
        },
    });
}
