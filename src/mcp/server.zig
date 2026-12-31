// =============================================================================
// [MODULE_NAME]: server.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Read-Only MCP Protocol Router
// [INTENT]: Deterministic read-only MCP stdio server over JSON-RPC 2.0 exposing 4 Fail-Closed lattice tools.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");
const common = @import("common");
const storage = @import("storage");
const indexer = @import("indexer");
const jsonrpc = @import("jsonrpc.zig");
const types = common.types;

pub const MCP_PROTOCOL_VERSION: []const u8 = "2024-11-05";
pub const MCP_SERVER_NAME: []const u8 = "laticore";
pub const MCP_SERVER_VERSION: []const u8 = "2.0.0";
pub const ARENA_RETAIN_LIMIT_BYTES: usize = 128 * 1024;
pub const MAX_SEARCH_LIMIT: u32 = 50;
pub const DEFAULT_SEARCH_LIMIT: u32 = 10;

pub const ServerConfig = struct {
    force_public_only: bool = false,
    enable_query_embeddings: bool = false,
    embedding_config: indexer.embeddings.EmbeddingConfig = .{},
};

const MCP_INITIALIZE_INSTRUCTIONS: []const u8 =
    "laticore is a read-only sovereign knowledge graph and decision-trace index over C:\\\\LatiCore. " ++
    "Use search_lattice for cross-project discovery (04_Archive/ is excluded by default; set include_archived: true for explicit historical lookups), " ++
    "get_node to fetch full metadata and content, get_neighbors to inspect graph dependencies (REFERENCES, BELONGS_TO, DEPENDS_ON, SUPERSEDES), " ++
    "and get_decision_traces to check recorded architectural verdicts before proposing design changes. " ++
    "For files you plan to edit or files modified in the current session, read directly from disk because the index reflects the last laticore sync.";

const INITIALIZE_RESULT_JSON: []const u8 =
    "{\"protocolVersion\":\"" ++ MCP_PROTOCOL_VERSION ++
    "\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"" ++ MCP_SERVER_NAME ++
    "\",\"version\":\"" ++ MCP_SERVER_VERSION ++
    "\"},\"instructions\":\"" ++ MCP_INITIALIZE_INSTRUCTIONS ++ "\"}";

const TOOLS_LIST_RESULT_JSON: []const u8 =
    "{\"tools\":[" ++
    "{\"name\":\"search_lattice\"," ++
    "\"description\":\"Search the local LatiCore knowledge lattice using hybrid BM25 lexical + cosine vector RRF ranking (falls back gracefully to FTS5 lexical when embeddings are unavailable). Excludes 04_Archive/ by default unless include_archived is true. Strictly read-only.\"," ++
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{" ++
    "\"query\":{\"type\":\"string\",\"description\":\"Search query text or exact node_id.\"}," ++
    "\"project_id\":{\"type\":\"string\",\"description\":\"Optional canonical project_id filter.\"}," ++
    "\"limit\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":50,\"default\":10,\"description\":\"Maximum ranked chunks to return (1..50).\"}," ++
    "\"mode\":{\"type\":\"string\",\"enum\":[\"hybrid\",\"lexical\"],\"default\":\"hybrid\",\"description\":\"Retrieval mode: hybrid or lexical.\"}," ++
    "\"include_archived\":{\"type\":\"boolean\",\"default\":false,\"description\":\"Include archived documents from 04_Archive/ (excluded by default).\"}" ++
    "},\"required\":[\"query\"],\"additionalProperties\":false}}," ++
    "{\"name\":\"get_node\"," ++
    "\"description\":\"Fetch a complete LatiCore document node by canonical node_id, including metadata and raw Markdown content. Strictly read-only.\"," ++
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{" ++
    "\"node_id\":{\"type\":\"string\",\"description\":\"Canonical node_id of the document to retrieve.\"}" ++
    "},\"required\":[\"node_id\"],\"additionalProperties\":false}}," ++
    "{\"name\":\"get_neighbors\"," ++
    "\"description\":\"Retrieve outgoing and incoming knowledge-graph edges touching a node_id, optionally filtered by relation_type. Strictly read-only.\"," ++
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{" ++
    "\"node_id\":{\"type\":\"string\",\"description\":\"Canonical node_id to inspect graph neighbors for.\"}," ++
    "\"relation_type\":{\"type\":\"string\",\"enum\":[\"REFERENCES\",\"BELONGS_TO\",\"DEPENDS_ON\",\"SUPERSEDES\"],\"description\":\"Optional edge relation_type filter.\"}" ++
    "},\"required\":[\"node_id\"],\"additionalProperties\":false}}," ++
    "{\"name\":\"get_decision_traces\"," ++
    "\"description\":\"Retrieve architectural decision traces ordered newest first, optionally filtered by project_id and status. Strictly read-only.\"," ++
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{" ++
    "\"project_id\":{\"type\":\"string\",\"description\":\"Optional canonical project_id filter.\"}," ++
    "\"status\":{\"type\":\"string\",\"enum\":[\"active\",\"superseded\"],\"description\":\"Optional trace status filter.\"}" ++
    "},\"additionalProperties\":false}}" ++
    "]}";

pub const McpServer = struct {
    database: *storage.db.Database,
    config: ServerConfig,
    embed_adapter: ?indexer.embeddings.EmbeddingAdapter,

    /// [INTENT]: Initializes a read-only `McpServer` bound to an open SQLite handle and optional loopback embeddings adapter.
    /// [ASSUMES]: `database` outlives the returned `McpServer` and has the v2 schema initialized.
    /// [ASSERTS]: Rejects `.read_write_create` handles with `LaticoreError.VaultMutationForbidden` and enforces loopback privacy firewall if `config.enable_query_embeddings == true`.
    /// [RETURNS]: Initialized `McpServer` ready for `serveStream` or `handleFrame`.
    pub fn init(database: *storage.db.Database, config: ServerConfig) !McpServer {
        if (database.mode != .read_only and database.mode != .in_memory) {
            return types.LaticoreError.VaultMutationForbidden;
        }

        const adapter: ?indexer.embeddings.EmbeddingAdapter = if (config.enable_query_embeddings)
            try indexer.embeddings.EmbeddingAdapter.init(config.embedding_config)
        else
            null;

        return .{
            .database = database,
            .config = config,
            .embed_adapter = adapter,
        };
    }

    /// [INTENT]: Runs the blocking line-delimited JSON-RPC 2.0 stdio loop until `reader` hits clean EOF.
    /// [ASSUMES]: `reader` and `writer` are streaming `std.Io` interfaces (e.g., `.initStreaming(.stdin())` / `.initStreaming(.stdout())`).
    /// [ASSERTS]: Reuses a single `line_buf` and a single per-request `ArenaAllocator` reset to `<= 128 KiB` after every request for O(1) steady-state RAM, writes strictly valid single-line JSON-RPC 2.0 frames to `writer`, and emits 0 bytes for notifications.
    /// [RETURNS]: `void` on clean EOF, or `std.Io` / `error.OutOfMemory` on unrecoverable transport/allocation failure.
    pub fn serveStream(
        self: *McpServer,
        allocator: std.mem.Allocator,
        io: std.Io,
        reader: *std.Io.Reader,
        writer: *std.Io.Writer,
    ) !void {
        var line_buf: std.Io.Writer.Allocating = .init(allocator);
        defer line_buf.deinit();

        var req_arena: std.heap.ArenaAllocator = .init(allocator);
        defer req_arena.deinit();

        while (true) {
            const maybe_frame = jsonrpc.readNextFrame(reader, &line_buf) catch |err| switch (err) {
                error.StreamTooLong => {
                    try jsonrpc.writeError(
                        writer,
                        .{ .null_id = {} },
                        jsonrpc.ErrorCode.invalid_request,
                        "Frame exceeds maximum allowed size (2 MiB)",
                    );
                    if (line_buf.writer.buffer.len > ARENA_RETAIN_LIMIT_BYTES) {
                        line_buf.deinit();
                        line_buf = .init(allocator);
                    }
                    continue;
                },
                else => return err,
            };
            const frame = maybe_frame orelse break;

            defer {
                _ = req_arena.reset(.{ .retain_with_limit = ARENA_RETAIN_LIMIT_BYTES });
                if (line_buf.writer.buffer.len > ARENA_RETAIN_LIMIT_BYTES) {
                    line_buf.deinit();
                    line_buf = .init(allocator);
                }
            }

            try self.handleFrame(req_arena.allocator(), io, frame, writer);
        }
    }

    /// [INTENT]: Parses and dispatches a single JSON-RPC 2.0 MCP frame, writing the response directly to `writer`.
    /// [ASSUMES]: `req_arena` is a per-request arena allocator reclaimed by the caller after this call.
    /// [ASSERTS]: Emits 0 bytes for notifications (`id == null`), emits valid single-line JSON-RPC error envelopes (`-32700`, `-32600`, `-32601`, `-32602`, `-32603`) on protocol/param errors, and enforces `self.config.force_public_only` across all 4 read-only tools.
    /// [RETURNS]: `void` on handled frame, or `std.Io.Writer.Error` / `error.OutOfMemory`.
    pub fn handleFrame(
        self: *McpServer,
        req_arena: std.mem.Allocator,
        io: std.Io,
        frame: []const u8,
        writer: *std.Io.Writer,
    ) !void {
        const req = jsonrpc.parseRequestLeaky(req_arena, frame) catch |err| switch (err) {
            types.LaticoreError.JsonRpcParseError => {
                try jsonrpc.writeError(writer, .{ .null_id = {} }, jsonrpc.ErrorCode.parse_error, "Parse error");
                return;
            },
            types.LaticoreError.JsonRpcInvalidRequest => {
                try jsonrpc.writeError(writer, .{ .null_id = {} }, jsonrpc.ErrorCode.invalid_request, "Invalid Request");
                return;
            },
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                try jsonrpc.writeError(writer, .{ .null_id = {} }, jsonrpc.ErrorCode.internal_error, "Internal error");
                return;
            },
        };

        // JSON-RPC 2.0 Notifications (no `"id"` member, e.g., `notifications/initialized`) MUST emit 0 bytes.
        const id = req.id orelse return;

        if (std.mem.eql(u8, req.method, "initialize")) {
            try jsonrpc.writeResultRaw(writer, id, INITIALIZE_RESULT_JSON);
            return;
        }

        if (std.mem.eql(u8, req.method, "ping")) {
            try jsonrpc.writeResultRaw(writer, id, "{}");
            return;
        }

        if (std.mem.eql(u8, req.method, "tools/list")) {
            try jsonrpc.writeResultRaw(writer, id, TOOLS_LIST_RESULT_JSON);
            return;
        }

        if (std.mem.eql(u8, req.method, "tools/call")) {
            try self.handleToolsCall(req_arena, io, id, req.params, writer);
            return;
        }

        try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.method_not_found, "Method not found");
    }

    fn handleToolsCall(
        self: *McpServer,
        req_arena: std.mem.Allocator,
        io: std.Io,
        id: jsonrpc.RpcId,
        params_opt: ?std.json.Value,
        writer: *std.Io.Writer,
    ) !void {
        const params_val = params_opt orelse {
            try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: expected object");
            return;
        };
        const params_obj = switch (params_val) {
            .object => |o| o,
            else => {
                try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: expected object");
                return;
            },
        };

        const name_val = params_obj.get("name") orelse {
            try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: missing 'name'");
            return;
        };
        const tool_name = switch (name_val) {
            .string => |s| s,
            else => {
                try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: 'name' must be string");
                return;
            },
        };

        const empty_obj: std.json.ObjectMap = .empty;
        const args_obj: std.json.ObjectMap = if (params_obj.get("arguments")) |args_val| switch (args_val) {
            .object => |o| o,
            .null => empty_obj,
            else => {
                try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: 'arguments' must be object");
                return;
            },
        } else empty_obj;

        if (std.mem.eql(u8, tool_name, "search_lattice")) {
            try self.callSearchLattice(req_arena, io, id, args_obj, writer);
            return;
        }
        if (std.mem.eql(u8, tool_name, "get_node")) {
            try self.callGetNode(req_arena, id, args_obj, writer);
            return;
        }
        if (std.mem.eql(u8, tool_name, "get_neighbors")) {
            try self.callGetNeighbors(req_arena, id, args_obj, writer);
            return;
        }
        if (std.mem.eql(u8, tool_name, "get_decision_traces")) {
            try self.callGetDecisionTraces(req_arena, id, args_obj, writer);
            return;
        }

        try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Unknown tool name");
    }

    fn callSearchLattice(
        self: *McpServer,
        req_arena: std.mem.Allocator,
        io: std.Io,
        id: jsonrpc.RpcId,
        args: std.json.ObjectMap,
        writer: *std.Io.Writer,
    ) !void {
        const query_text = parseRequiredNonEmptyString(args, "query") catch {
            try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: 'query' must be a non-empty string");
            return;
        };
        const project_id = parseOptionalString(args, "project_id") catch {
            try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: 'project_id' must be a string");
            return;
        };

        var limit: u32 = DEFAULT_SEARCH_LIMIT;
        if (args.get("limit")) |lim_val| {
            switch (lim_val) {
                .null => {},
                .integer => |v| {
                    if (v < 1 or v > MAX_SEARCH_LIMIT) {
                        try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: 'limit' must be between 1 and 50");
                        return;
                    }
                    limit = @intCast(v);
                },
                else => {
                    try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: 'limit' must be an integer");
                    return;
                },
            }
        }

        const mode_raw = parseOptionalString(args, "mode") catch {
            try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: 'mode' must be 'hybrid' or 'lexical'");
            return;
        };
        const requested_mode = types.SearchMode.fromText(mode_raw) orelse {
            try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: 'mode' must be 'hybrid' or 'lexical'");
            return;
        };

        const include_archived = parseOptionalBool(args, "include_archived") catch {
            try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: 'include_archived' must be a boolean");
            return;
        };

        var query_vec: [types.EMBEDDING_DIM]f32 = undefined;
        var effective_mode: types.SearchMode = requested_mode;
        var query_embedding_ptr: ?*const [types.EMBEDDING_DIM]f32 = null;

        if (requested_mode == .hybrid) {
            if (self.embed_adapter) |*adapter| {
                const embedded = adapter.embedQuery(req_arena, io, query_text, &query_vec) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => blk: {
                        logStderr(io, "laticore mcp: query embedding error; degrading to lexical FTS5\n");
                        break :blk false;
                    },
                };
                if (embedded) {
                    query_embedding_ptr = &query_vec;
                } else {
                    effective_mode = .lexical;
                }
            } else {
                effective_mode = .lexical;
            }
        }

        const only_public = self.config.force_public_only;
        const hits = storage.search_repo.searchHybridAlloc(self.database, req_arena, .{
            .query_text = query_text,
            .project_id = project_id,
            .limit = limit,
            .mode = effective_mode,
            .only_public = only_public,
            .include_archived = include_archived,
            .query_embedding = query_embedding_ptr,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.internal_error, "Database search failed");
                return;
            },
        };

        // Defense-in-depth Fail-Closed verification before serializing any chunk.
        if (only_public) {
            for (hits) |hit| {
                if (hit.visibility != .public) {
                    try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.internal_error, "Privacy gate violation");
                    return;
                }
            }
        }

        var payload: std.Io.Writer.Allocating = .init(req_arena);
        var jw: std.json.Stringify = .{ .writer = &payload.writer };
        try jw.beginObject();
        try jw.objectField("query");
        try jw.write(query_text);
        try jw.objectField("mode");
        try jw.write(if (effective_mode == .hybrid) "hybrid" else "lexical");
        try jw.objectField("public_only");
        try jw.write(only_public);
        try jw.objectField("include_archived");
        try jw.write(include_archived);
        try jw.objectField("count");
        try jw.write(hits.len);
        try jw.objectField("hits");
        try jw.beginArray();
        for (hits) |hit| {
            try jw.beginObject();
            try jw.objectField("chunk_rowid");
            try jw.write(hit.chunk_rowid);
            try jw.objectField("chunk_id");
            try jw.write(hit.chunk_id);
            try jw.objectField("node_id");
            try jw.write(hit.node_id);
            try jw.objectField("rel_path");
            try jw.write(hit.rel_path);
            try jw.objectField("title");
            try jw.write(hit.title);
            try jw.objectField("heading_path");
            try jw.write(hit.heading_path);
            try jw.objectField("breadcrumb");
            try jw.write(hit.breadcrumb);
            try jw.objectField("content");
            try jw.write(hit.content);
            try jw.objectField("visibility");
            try jw.write(hit.visibility.asText());
            try jw.objectField("rrf_score");
            try jw.write(hit.rrf_score);
            try jw.objectField("fts_rank");
            try jw.write(hit.fts_rank);
            try jw.objectField("vec_rank");
            try jw.write(hit.vec_rank);
            try jw.endObject();
        }
        try jw.endArray();
        try jw.endObject();

        try writeToolEnvelope(req_arena, writer, id, payload.written(), false);
    }

    fn callGetNode(
        self: *McpServer,
        req_arena: std.mem.Allocator,
        id: jsonrpc.RpcId,
        args: std.json.ObjectMap,
        writer: *std.Io.Writer,
    ) !void {
        const node_id = parseRequiredNonEmptyString(args, "node_id") catch {
            try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: 'node_id' must be a non-empty string");
            return;
        };

        const only_public = self.config.force_public_only;
        const node_opt = storage.graph_repo.getNodeByIdAlloc(self.database, req_arena, node_id, only_public) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.internal_error, "Database node lookup failed");
                return;
            },
        };

        const node = node_opt orelse {
            var err_payload: std.Io.Writer.Allocating = .init(req_arena);
            var ejw: std.json.Stringify = .{ .writer = &err_payload.writer };
            try ejw.beginObject();
            try ejw.objectField("error");
            try ejw.write("node_not_found");
            try ejw.objectField("node_id");
            try ejw.write(node_id);
            try ejw.endObject();
            try writeToolEnvelope(req_arena, writer, id, err_payload.written(), true);
            return;
        };

        if (only_public and node.visibility != .public) {
            try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.internal_error, "Privacy gate violation");
            return;
        }

        const parsed_tags = std.json.parseFromSliceLeaky([]const []const u8, req_arena, node.tags_json, .{}) catch &[_][]const u8{};

        var payload: std.Io.Writer.Allocating = .init(req_arena);
        var jw: std.json.Stringify = .{ .writer = &payload.writer };
        try jw.beginObject();
        try jw.objectField("node_id");
        try jw.write(node.node_id);
        try jw.objectField("rel_path");
        try jw.write(node.rel_path);
        try jw.objectField("title");
        try jw.write(node.title);
        try jw.objectField("doc_type");
        try jw.write(node.doc_type);
        try jw.objectField("project_id");
        try jw.write(node.project_id);
        try jw.objectField("para_bucket");
        try jw.write(node.para_bucket);
        try jw.objectField("visibility");
        try jw.write(node.visibility.asText());
        try jw.objectField("tags");
        try jw.write(parsed_tags);
        try jw.objectField("sha256_hash");
        try jw.write(node.sha256_hash);
        try jw.objectField("file_size");
        try jw.write(node.file_size);
        try jw.objectField("mtime_epoch");
        try jw.write(node.mtime_epoch);
        try jw.objectField("indexed_at");
        try jw.write(node.indexed_at);
        try jw.objectField("raw_content");
        try jw.write(node.raw_content);
        try jw.endObject();

        try writeToolEnvelope(req_arena, writer, id, payload.written(), false);
    }

    fn callGetNeighbors(
        self: *McpServer,
        req_arena: std.mem.Allocator,
        id: jsonrpc.RpcId,
        args: std.json.ObjectMap,
        writer: *std.Io.Writer,
    ) !void {
        const node_id = parseRequiredNonEmptyString(args, "node_id") catch {
            try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: 'node_id' must be a non-empty string");
            return;
        };

        const rel_raw = parseOptionalString(args, "relation_type") catch {
            try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: 'relation_type' must be a valid relation enum string");
            return;
        };
        const relation_filter: ?types.RelationType = if (rel_raw) |r|
            types.RelationType.fromSqlText(r) orelse {
                try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: unsupported 'relation_type'");
                return;
            }
        else
            null;

        const only_public = self.config.force_public_only;
        const neighbors = storage.graph_repo.getNeighborsAlloc(self.database, req_arena, node_id, relation_filter, only_public) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.internal_error, "Database neighbor lookup failed");
                return;
            },
        };

        var payload: std.Io.Writer.Allocating = .init(req_arena);
        var jw: std.json.Stringify = .{ .writer = &payload.writer };
        try jw.beginObject();
        try jw.objectField("node_id");
        try jw.write(node_id);
        try jw.objectField("public_only");
        try jw.write(only_public);
        try jw.objectField("count");
        try jw.write(neighbors.len);
        try jw.objectField("neighbors");
        try jw.beginArray();
        for (neighbors) |nb| {
            try jw.beginObject();
            try jw.objectField("source_node_id");
            try jw.write(nb.source_node_id);
            try jw.objectField("target_node_id");
            try jw.write(nb.target_node_id);
            try jw.objectField("relation_type");
            try jw.write(nb.relation_type.asSqlText());
            try jw.objectField("is_resolved");
            try jw.write(nb.is_resolved);
            try jw.objectField("direction");
            try jw.write(switch (nb.direction) {
                .outgoing => "outgoing",
                .incoming => "incoming",
            });
            try jw.endObject();
        }
        try jw.endArray();
        try jw.endObject();

        try writeToolEnvelope(req_arena, writer, id, payload.written(), false);
    }

    fn callGetDecisionTraces(
        self: *McpServer,
        req_arena: std.mem.Allocator,
        id: jsonrpc.RpcId,
        args: std.json.ObjectMap,
        writer: *std.Io.Writer,
    ) !void {
        const project_id = parseOptionalString(args, "project_id") catch {
            try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: 'project_id' must be a string");
            return;
        };

        const status_raw = parseOptionalString(args, "status") catch {
            try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: 'status' must be 'active' or 'superseded'");
            return;
        };
        const status_filter: ?types.TraceStatus = if (status_raw) |s|
            types.TraceStatus.fromText(s) orelse {
                try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.invalid_params, "Invalid params: 'status' must be 'active' or 'superseded'");
                return;
            }
        else
            null;

        const only_public = self.config.force_public_only;
        const traces = storage.graph_repo.getDecisionTracesAlloc(self.database, req_arena, project_id, status_filter, only_public) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.internal_error, "Database decision_traces lookup failed");
                return;
            },
        };

        if (only_public) {
            for (traces) |tr| {
                if (tr.visibility != .public) {
                    try jsonrpc.writeError(writer, id, jsonrpc.ErrorCode.internal_error, "Privacy gate violation");
                    return;
                }
            }
        }

        var payload: std.Io.Writer.Allocating = .init(req_arena);
        var jw: std.json.Stringify = .{ .writer = &payload.writer };
        try jw.beginObject();
        try jw.objectField("project_id");
        try jw.write(project_id);
        try jw.objectField("status");
        try jw.write(if (status_filter) |sf| sf.asSqlText() else null);
        try jw.objectField("public_only");
        try jw.write(only_public);
        try jw.objectField("count");
        try jw.write(traces.len);
        try jw.objectField("traces");
        try jw.beginArray();
        for (traces) |tr| {
            try jw.beginObject();
            try jw.objectField("trace_id");
            try jw.write(tr.trace_id);
            try jw.objectField("node_id");
            try jw.write(tr.node_id);
            try jw.objectField("project_id");
            try jw.write(tr.project_id);
            try jw.objectField("input_snapshot");
            try jw.write(tr.input_snapshot);
            try jw.objectField("agent_proposal");
            try jw.write(tr.agent_proposal);
            try jw.objectField("verdict");
            try jw.write(tr.verdict.asSqlText());
            try jw.objectField("rationale");
            try jw.write(tr.rationale);
            try jw.objectField("error_weight");
            try jw.write(tr.error_weight);
            try jw.objectField("status");
            try jw.write(tr.status.asSqlText());
            try jw.objectField("superseded_by");
            try jw.write(tr.superseded_by);
            try jw.objectField("visibility");
            try jw.write(tr.visibility.asText());
            try jw.objectField("created_at");
            try jw.write(tr.created_at);
            try jw.endObject();
        }
        try jw.endArray();
        try jw.endObject();

        try writeToolEnvelope(req_arena, writer, id, payload.written(), false);
    }
};

fn writeToolEnvelope(
    req_arena: std.mem.Allocator,
    writer: *std.Io.Writer,
    id: jsonrpc.RpcId,
    text_payload: []const u8,
    is_error: bool,
) !void {
    var env_buf: std.Io.Writer.Allocating = .init(req_arena);
    var jw: std.json.Stringify = .{ .writer = &env_buf.writer };
    try jw.beginObject();
    try jw.objectField("content");
    try jw.beginArray();
    try jw.beginObject();
    try jw.objectField("type");
    try jw.write("text");
    try jw.objectField("text");
    try jw.write(text_payload);
    try jw.endObject();
    try jw.endArray();
    try jw.objectField("isError");
    try jw.write(is_error);
    try jw.endObject();

    try jsonrpc.writeResultRaw(writer, id, env_buf.written());
}

fn parseRequiredNonEmptyString(args: std.json.ObjectMap, key: []const u8) types.LaticoreError![]const u8 {
    const val = args.get(key) orelse return types.LaticoreError.McpInvalidParams;
    const raw = switch (val) {
        .string => |s| s,
        else => return types.LaticoreError.McpInvalidParams,
    };
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return types.LaticoreError.McpInvalidParams;
    return trimmed;
}

fn parseOptionalString(args: std.json.ObjectMap, key: []const u8) types.LaticoreError!?[]const u8 {
    const val = args.get(key) orelse return null;
    return switch (val) {
        .null => null,
        .string => |s| blk: {
            const trimmed = std.mem.trim(u8, s, " \t\r\n");
            break :blk if (trimmed.len == 0) null else trimmed;
        },
        else => types.LaticoreError.McpInvalidParams,
    };
}

fn parseOptionalBool(args: std.json.ObjectMap, key: []const u8) types.LaticoreError!bool {
    const val = args.get(key) orelse return false;
    return switch (val) {
        .null => false,
        .bool => |b| b,
        else => types.LaticoreError.McpInvalidParams,
    };
}

fn logStderr(io: std.Io, msg: []const u8) void {
    var buf: [256]u8 = undefined;
    var stderr_w: std.Io.File.Writer = .initStreaming(.stderr(), io, &buf);
    stderr_w.interface.writeAll(msg) catch {};
    stderr_w.interface.flush() catch {};
}

// =============================================================================
// Unit, Contract, Fail-Closed Privacy & Smith Fuzz Tests
// =============================================================================

fn seedMcpFixtureDb(database: *storage.db.Database, allocator: std.mem.Allocator) !void {
    // 1. Public architecture spec node (links to pub_adr, priv_vault_note, and unresolved ghost_ref)
    {
        const node: types.NodeRecord = .{
            .node_id = "pub_arch_spec",
            .rel_path = "01_Projects/lati_core/SPEC.md",
            .title = "LatiCore Sovereign MCP Spec",
            .doc_type = "spec",
            .project_id = "lati_core",
            .para_bucket = "projects",
            .visibility = .public,
            .tags_json = "[\"laticore_v2\",\"zig_017\"]",
            .sha256_hash = "1111111111111111111111111111111111111111111111111111111111111111",
            .file_size = 256,
            .mtime_epoch = 1700000100,
            .raw_content = "# LatiCore Sovereign MCP Spec\n\nDeterministic hybrid lattice retrieval over stdio.",
            .indexed_at = 1700000100,
        };
        const chunks = [_]types.ChunkDraft{.{
            .chunk_index = 0,
            .title = node.title,
            .heading_path = "Overview",
            .tags_text = "laticore_v2 zig_017",
            .breadcrumb = "[doc: pub_arch_spec | project: lati_core]",
            .content = "Deterministic hybrid lattice retrieval over stdio with SQLite WAL.",
        }};
        const edges = [_]types.EdgeRecord{
            .{ .source_node_id = "pub_arch_spec", .target_node_id = "pub_adr_001", .relation_type = .depends_on, .is_resolved = false },
            .{ .source_node_id = "pub_arch_spec", .target_node_id = "priv_employer_note", .relation_type = .references, .is_resolved = false },
            .{ .source_node_id = "pub_arch_spec", .target_node_id = "ghost_unresolved", .relation_type = .references, .is_resolved = false },
        };
        const ids = try storage.graph_repo.upsertNodeBundle(database, allocator, node, &chunks, &edges, null);
        allocator.free(ids);
    }

    // 2. Public decision_trace node (`APPROVED`, `active`)
    {
        const node: types.NodeRecord = .{
            .node_id = "pub_adr_001",
            .rel_path = "01_Projects/lati_core/ADR_001.md",
            .title = "ADR 001 Read-Only MCP Stdio",
            .doc_type = "decision_trace",
            .project_id = "lati_core",
            .para_bucket = "projects",
            .visibility = .public,
            .tags_json = "[\"laticore_v2\",\"mcp\"]",
            .sha256_hash = "2222222222222222222222222222222222222222222222222222222222222222",
            .file_size = 180,
            .mtime_epoch = 1700000200,
            .raw_content = "# ADR 001\n\nExpose strictly read-only MCP tools over stdio.",
            .indexed_at = 1700000200,
        };
        const chunks = [_]types.ChunkDraft{.{
            .chunk_index = 0,
            .title = node.title,
            .heading_path = "Decision",
            .tags_text = "laticore_v2 mcp",
            .breadcrumb = "[doc: pub_adr_001 | project: lati_core]",
            .content = "Expose strictly read-only MCP tools over stdio with zero stdout contamination.",
        }};
        const trace: types.DecisionTraceDraft = .{
            .trace_id = "dt_pub_readonly_mcp",
            .input_snapshot = "Evaluate read-write vs read-only MCP surface.",
            .agent_proposal = "Restrict MCP server to SQLITE_OPEN_READONLY and 4 read tools.",
            .verdict = .approved,
            .rationale = "Prevents accidental vault corruption and guarantees lock-free WAL reads.",
            .error_weight = 2.0,
            .status = .active,
            .superseded_by = null,
        };
        const ids = try storage.graph_repo.upsertNodeBundle(database, allocator, node, &chunks, &.{}, trace);
        allocator.free(ids);
    }

    // 3. Private employer node (links incoming into pub_arch_spec; carries a private decision trace)
    {
        const node: types.NodeRecord = .{
            .node_id = "priv_employer_note",
            .rel_path = "02_Areas/external_role/CONFIDENTIAL.md",
            .title = "Confidential Employer Pricing",
            .doc_type = "decision_trace",
            .project_id = "lati_core",
            .para_bucket = "areas",
            .visibility = .private,
            .tags_json = "[\"confidential\"]",
            .sha256_hash = "3333333333333333333333333333333333333333333333333333333333333333",
            .file_size = 200,
            .mtime_epoch = 1700000300,
            .raw_content = "# Confidential\n\nSECRET_CANARY_ALPHA hybrid lattice employer salary schema.",
            .indexed_at = 1700000300,
        };
        const chunks = [_]types.ChunkDraft{.{
            .chunk_index = 0,
            .title = node.title,
            .heading_path = "Secret",
            .tags_text = "confidential",
            .breadcrumb = "[doc: priv_employer_note]",
            .content = "SECRET_CANARY_ALPHA hybrid lattice employer salary schema.",
        }};
        const edges = [_]types.EdgeRecord{
            .{ .source_node_id = "priv_employer_note", .target_node_id = "pub_arch_spec", .relation_type = .references, .is_resolved = false },
        };
        const trace: types.DecisionTraceDraft = .{
            .trace_id = "dt_priv_secret_trace",
            .input_snapshot = "SECRET_CANARY_TRACE confidential vendor contract.",
            .agent_proposal = "Publish vendor rates.",
            .verdict = .rejected,
            .rationale = "Three-Plane IP Firewall forbids leaking employer data.",
            .error_weight = 3.0,
            .status = .active,
            .superseded_by = null,
        };
        const ids = try storage.graph_repo.upsertNodeBundle(database, allocator, node, &chunks, &edges, trace);
        allocator.free(ids);
    }

    // 4. Second private node (`priv_diary`)
    {
        const node: types.NodeRecord = .{
            .node_id = "priv_diary",
            .rel_path = "01_Projects/lati_core/PRIVATE_LOG.md",
            .title = "Private Scratch Log",
            .doc_type = "note",
            .project_id = "lati_core",
            .para_bucket = "projects",
            .visibility = .private,
            .tags_json = "[\"private_scratch\"]",
            .sha256_hash = "4444444444444444444444444444444444444444444444444444444444444444",
            .file_size = 110,
            .mtime_epoch = 1700000400,
            .raw_content = "# Private Scratch\n\nSECRET_CANARY_BETA hybrid lattice personal journal.",
            .indexed_at = 1700000400,
        };
        const chunks = [_]types.ChunkDraft{.{
            .chunk_index = 0,
            .title = node.title,
            .heading_path = "Diary",
            .tags_text = "private_scratch",
            .breadcrumb = "[doc: priv_diary]",
            .content = "SECRET_CANARY_BETA hybrid lattice personal journal.",
        }};
        const ids = try storage.graph_repo.upsertNodeBundle(database, allocator, node, &chunks, &.{}, null);
        allocator.free(ids);
    }

    try storage.graph_repo.resolveAllEdges(database);
}

fn splitLinesAlloc(allocator: std.mem.Allocator, data: []const u8) ![][]const u8 {
    var lines: std.ArrayList([]const u8) = .empty;
    errdefer lines.deinit(allocator);
    var it = std.mem.splitScalar(u8, data, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        try lines.append(allocator, line);
    }
    return try lines.toOwnedSlice(allocator);
}

test "McpServer.init enforces read-only handle law on disk databases" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var dir_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buf);
    const db_path = try std.Io.Dir.path.join(allocator, &.{ dir_buf[0..dir_len], "mcp_ro_check.db" });
    defer allocator.free(db_path);

    var rw_db = try storage.db.Database.open(allocator, db_path, .read_write_create);
    defer rw_db.close();
    try rw_db.initSchema();

    // Writable disk handle MUST be rejected
    try std.testing.expectError(
        types.LaticoreError.VaultMutationForbidden,
        McpServer.init(&rw_db, .{}),
    );

    // Read-only disk handle MUST succeed
    var ro_db = try storage.db.Database.open(allocator, db_path, .read_only);
    defer ro_db.close();
    const srv = try McpServer.init(&ro_db, .{});
    try std.testing.expectEqual(storage.db.OpenMode.read_only, srv.database.mode);

    // Non-loopback embedding endpoint MUST be rejected by loopback privacy firewall
    try std.testing.expectError(
        types.LaticoreError.PrivacyGateViolation,
        McpServer.init(&ro_db, .{
            .enable_query_embeddings = true,
            .embedding_config = .{ .endpoint_url = "https://api.openai.com/v1/embeddings" },
        }),
    );
}

test "end-to-end MCP session transcript emits exactly 6 responses for 7 frames (0 bytes for notification)" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var database = try storage.db.Database.openInMemoryInitialized();
    defer database.close();
    try seedMcpFixtureDb(&database, allocator);

    var server = try McpServer.init(&database, .{ .force_public_only = false });

    const transcript =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"clientInfo\":{\"name\":\"test\",\"version\":\"1.0\"}}}\r\n" ++
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":\"q1\",\"method\":\"tools/call\",\"params\":{\"name\":\"search_lattice\",\"arguments\":{\"query\":\"hybrid lattice\",\"project_id\":\"lati_core\",\"limit\":10,\"mode\":\"lexical\"}}}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"get_node\",\"arguments\":{\"node_id\":\"pub_arch_spec\"}}}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"get_neighbors\",\"arguments\":{\"node_id\":\"pub_arch_spec\"}}}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"get_decision_traces\",\"arguments\":{\"project_id\":\"lati_core\",\"status\":\"active\"}}}\n";

    var read_buf: [128]u8 = undefined;
    var calls = [_]std.testing.Reader.Call{.{ .buffer = transcript }};
    var mock_reader = std.testing.Reader.init(&read_buf, &calls);
    mock_reader.artificial_limit = .limited(96);

    var out_alloc: std.Io.Writer.Allocating = .init(allocator);
    defer out_alloc.deinit();

    try server.serveStream(allocator, io, &mock_reader.interface, &out_alloc.writer);

    const lines = try splitLinesAlloc(allocator, out_alloc.written());
    defer allocator.free(lines);

    // 7 frames sent (including 1 notification) => EXACTLY 6 JSON-RPC responses!
    try std.testing.expectEqual(@as(usize, 6), lines.len);

    // 1. initialize
    {
        const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[0], .{});
        defer p.deinit();
        try std.testing.expectEqualStrings("2.0", p.value.object.get("jsonrpc").?.string);
        try std.testing.expectEqual(@as(i64, 1), p.value.object.get("id").?.integer);
        const res = p.value.object.get("result").?.object;
        try std.testing.expectEqualStrings(MCP_PROTOCOL_VERSION, res.get("protocolVersion").?.string);
        try std.testing.expectEqualStrings("laticore", res.get("serverInfo").?.object.get("name").?.string);
        const instructions = res.get("instructions").?.string;
        try std.testing.expect(instructions.len > 0);
        try std.testing.expect(std.mem.find(u8, instructions, "search_lattice") != null);
        try std.testing.expect(std.mem.find(u8, instructions, "04_Archive/") != null);
        try std.testing.expect(std.mem.find(u8, instructions, "C:\\LatiCore") != null);
    }

    // 2. tools/list -> all 4 tools, including search_lattice.include_archived boolean schema
    {
        const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[1], .{});
        defer p.deinit();
        try std.testing.expectEqual(@as(i64, 2), p.value.object.get("id").?.integer);
        const tools = p.value.object.get("result").?.object.get("tools").?.array.items;
        try std.testing.expectEqual(@as(usize, 4), tools.len);
        try std.testing.expectEqualStrings("search_lattice", tools[0].object.get("name").?.string);
        const search_props = tools[0].object.get("inputSchema").?.object.get("properties").?.object;
        const inc_arch_schema = search_props.get("include_archived").?.object;
        try std.testing.expectEqualStrings("boolean", inc_arch_schema.get("type").?.string);
        try std.testing.expectEqual(false, inc_arch_schema.get("default").?.bool);
        try std.testing.expectEqualStrings("get_node", tools[1].object.get("name").?.string);
        try std.testing.expectEqualStrings("get_neighbors", tools[2].object.get("name").?.string);
        try std.testing.expectEqualStrings("get_decision_traces", tools[3].object.get("name").?.string);
    }

    // 3. search_lattice -> returns both public & private matches in non-public-only mode
    {
        const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[2], .{});
        defer p.deinit();
        try std.testing.expectEqualStrings("q1", p.value.object.get("id").?.string);
        const res = p.value.object.get("result").?.object;
        try std.testing.expectEqual(false, res.get("isError").?.bool);
        const text = res.get("content").?.array.items[0].object.get("text").?.string;

        const payload = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
        defer payload.deinit();
        try std.testing.expectEqualStrings("lexical", payload.value.object.get("mode").?.string);
        try std.testing.expectEqual(false, payload.value.object.get("public_only").?.bool);
        try std.testing.expectEqual(@as(i64, 3), payload.value.object.get("count").?.integer);
    }

    // 4. get_node -> grounded pub_arch_spec record
    {
        const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[3], .{});
        defer p.deinit();
        try std.testing.expectEqual(@as(i64, 4), p.value.object.get("id").?.integer);
        const res = p.value.object.get("result").?.object;
        try std.testing.expectEqual(false, res.get("isError").?.bool);
        const text = res.get("content").?.array.items[0].object.get("text").?.string;

        const payload = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
        defer payload.deinit();
        try std.testing.expectEqualStrings("pub_arch_spec", payload.value.object.get("node_id").?.string);
        try std.testing.expectEqualStrings("public", payload.value.object.get("visibility").?.string);
        try std.testing.expectEqual(@as(usize, 2), payload.value.object.get("tags").?.array.items.len);
    }

    // 5. get_neighbors -> 4 edges (3 outgoing incl. unresolved + 1 incoming from priv_employer_note)
    {
        const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[4], .{});
        defer p.deinit();
        try std.testing.expectEqual(@as(i64, 5), p.value.object.get("id").?.integer);
        const res = p.value.object.get("result").?.object;
        try std.testing.expectEqual(false, res.get("isError").?.bool);
        const text = res.get("content").?.array.items[0].object.get("text").?.string;

        const payload = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
        defer payload.deinit();
        try std.testing.expectEqual(@as(i64, 4), payload.value.object.get("count").?.integer);
    }

    // 6. get_decision_traces -> both active traces returned in full private mode
    {
        const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[5], .{});
        defer p.deinit();
        try std.testing.expectEqual(@as(i64, 6), p.value.object.get("id").?.integer);
        const res = p.value.object.get("result").?.object;
        try std.testing.expectEqual(false, res.get("isError").?.bool);
        const text = res.get("content").?.array.items[0].object.get("text").?.string;

        const payload = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
        defer payload.deinit();
        try std.testing.expectEqual(@as(i64, 2), payload.value.object.get("count").?.integer);
    }
}

test "Fail-Closed force_public_only mode leaks zero private nodes, chunks, neighbors, or traces" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var database = try storage.db.Database.openInMemoryInitialized();
    defer database.close();
    try seedMcpFixtureDb(&database, allocator);

    var server = try McpServer.init(&database, .{ .force_public_only = true });

    const requests =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"search_lattice\",\"arguments\":{\"query\":\"hybrid lattice\"}}}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"search_lattice\",\"arguments\":{\"query\":\"SECRET_CANARY_ALPHA\"}}}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"get_node\",\"arguments\":{\"node_id\":\"priv_employer_note\"}}}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"get_node\",\"arguments\":{\"node_id\":\"pub_arch_spec\"}}}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"get_neighbors\",\"arguments\":{\"node_id\":\"pub_arch_spec\"}}}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"get_neighbors\",\"arguments\":{\"node_id\":\"priv_employer_note\"}}}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"get_decision_traces\",\"arguments\":{}}}\n";

    var read_buf: [256]u8 = undefined;
    var calls = [_]std.testing.Reader.Call{.{ .buffer = requests }};
    var mock_reader = std.testing.Reader.init(&read_buf, &calls);

    var out_alloc: std.Io.Writer.Allocating = .init(allocator);
    defer out_alloc.deinit();

    try server.serveStream(allocator, io, &mock_reader.interface, &out_alloc.writer);

    // Global zero-leak canary check across the entire stdout transcript!
    // (Note: request #2 intentionally passes "SECRET_CANARY_ALPHA" as query text, which is echoed in
    //  the `query` metadata field with `count: 0`; private body/title/path/trace canaries must NEVER appear.)
    const raw_out = out_alloc.written();
    try std.testing.expect(std.mem.find(u8, raw_out, "employer salary schema") == null);
    try std.testing.expect(std.mem.find(u8, raw_out, "SECRET_CANARY_BETA") == null);
    try std.testing.expect(std.mem.find(u8, raw_out, "SECRET_CANARY_TRACE") == null);
    try std.testing.expect(std.mem.find(u8, raw_out, "dt_priv_secret_trace") == null);
    try std.testing.expect(std.mem.find(u8, raw_out, "priv_diary") == null);
    try std.testing.expect(std.mem.find(u8, raw_out, "Confidential Employer Pricing") == null);
    try std.testing.expect(std.mem.find(u8, raw_out, "02_Areas") == null);
    try std.testing.expect(std.mem.find(u8, raw_out, "ghost_unresolved") == null);

    const lines = try splitLinesAlloc(allocator, raw_out);
    defer allocator.free(lines);
    try std.testing.expectEqual(@as(usize, 7), lines.len);

    // 1. search_lattice("hybrid lattice") -> ONLY pub_arch_spec (zero private hits)
    {
        try std.testing.expect(std.mem.find(u8, lines[0], "SECRET_CANARY_ALPHA") == null);
        try std.testing.expect(std.mem.find(u8, lines[0], "priv_employer_note") == null);
        const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[0], .{});
        defer p.deinit();
        const text = p.value.object.get("result").?.object.get("content").?.array.items[0].object.get("text").?.string;
        const payload = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
        defer payload.deinit();
        try std.testing.expectEqual(true, payload.value.object.get("public_only").?.bool);
        try std.testing.expectEqual(@as(i64, 1), payload.value.object.get("count").?.integer);
        const hit0 = payload.value.object.get("hits").?.array.items[0].object;
        try std.testing.expectEqualStrings("pub_arch_spec", hit0.get("node_id").?.string);
        try std.testing.expectEqualStrings("public", hit0.get("visibility").?.string);
    }

    // 2. search_lattice("SECRET_CANARY_ALPHA") -> 0 hits
    {
        try std.testing.expect(std.mem.find(u8, lines[1], "priv_employer_note") == null);
        const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[1], .{});
        defer p.deinit();
        const text = p.value.object.get("result").?.object.get("content").?.array.items[0].object.get("text").?.string;
        const payload = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
        defer payload.deinit();
        try std.testing.expectEqual(@as(i64, 0), payload.value.object.get("count").?.integer);
        try std.testing.expectEqual(@as(usize, 0), payload.value.object.get("hits").?.array.items.len);
    }

    // 3. get_node("priv_employer_note") -> isError: true with zero private metadata
    {
        try std.testing.expect(std.mem.find(u8, lines[2], "SECRET_CANARY_ALPHA") == null);
        const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[2], .{});
        defer p.deinit();
        const res = p.value.object.get("result").?.object;
        try std.testing.expectEqual(true, res.get("isError").?.bool);
        const text = res.get("content").?.array.items[0].object.get("text").?.string;
        const payload = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
        defer payload.deinit();
        try std.testing.expectEqualStrings("node_not_found", payload.value.object.get("error").?.string);
    }

    // 4. get_node("pub_arch_spec") -> isError: false
    {
        const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[3], .{});
        defer p.deinit();
        const res = p.value.object.get("result").?.object;
        try std.testing.expectEqual(false, res.get("isError").?.bool);
    }

    // 5. get_neighbors("pub_arch_spec") -> ONLY 1 public->public resolved edge (pub_adr_001)
    {
        const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[4], .{});
        defer p.deinit();
        const text = p.value.object.get("result").?.object.get("content").?.array.items[0].object.get("text").?.string;
        const payload = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
        defer payload.deinit();
        try std.testing.expectEqual(@as(i64, 1), payload.value.object.get("count").?.integer);
        const nb0 = payload.value.object.get("neighbors").?.array.items[0].object;
        try std.testing.expectEqualStrings("pub_adr_001", nb0.get("target_node_id").?.string);
        try std.testing.expectEqualStrings("DEPENDS_ON", nb0.get("relation_type").?.string);
    }

    // 6. get_neighbors("priv_employer_note") -> 0 edges
    {
        const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[5], .{});
        defer p.deinit();
        const text = p.value.object.get("result").?.object.get("content").?.array.items[0].object.get("text").?.string;
        const payload = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
        defer payload.deinit();
        try std.testing.expectEqual(@as(i64, 0), payload.value.object.get("count").?.integer);
    }

    // 7. get_decision_traces({}) -> ONLY dt_pub_readonly_mcp
    {
        const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[6], .{});
        defer p.deinit();
        const text = p.value.object.get("result").?.object.get("content").?.array.items[0].object.get("text").?.string;
        const payload = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
        defer payload.deinit();
        try std.testing.expectEqual(@as(i64, 1), payload.value.object.get("count").?.integer);
        const tr0 = payload.value.object.get("traces").?.array.items[0].object;
        try std.testing.expectEqualStrings("dt_pub_readonly_mcp", tr0.get("trace_id").?.string);
        try std.testing.expectEqualStrings("public", tr0.get("visibility").?.string);
    }
}

test "MCP protocol error codes (ping, -32700, -32600, -32601, -32602) and relation_type filter" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var database = try storage.db.Database.openInMemoryInitialized();
    defer database.close();
    try seedMcpFixtureDb(&database, allocator);

    var server = try McpServer.init(&database, .{});

    const frames =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n" ++
        "{broken json\n" ++
        "{\"jsonrpc\":\"1.0\",\"id\":2,\"method\":\"ping\"}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"unknown/method\"}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"delete_vault\",\"arguments\":{}}}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"search_lattice\",\"arguments\":{\"query\":\"x\",\"limit\":999}}}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"search_lattice\",\"arguments\":{\"query\":\"x\",\"mode\":\"magic\"}}}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":61,\"method\":\"tools/call\",\"params\":{\"name\":\"search_lattice\",\"arguments\":{\"query\":\"x\",\"include_archived\":\"yes\"}}}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"get_neighbors\",\"arguments\":{\"node_id\":\"pub_arch_spec\",\"relation_type\":\"INVALID\"}}}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\",\"params\":{\"name\":\"get_decision_traces\",\"arguments\":{\"status\":\"deleted\"}}}\n" ++
        "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":\"get_neighbors\",\"arguments\":{\"node_id\":\"pub_arch_spec\",\"relation_type\":\"DEPENDS_ON\"}}}\n";

    var read_buf: [256]u8 = undefined;
    var calls = [_]std.testing.Reader.Call{.{ .buffer = frames }};
    var mock_reader = std.testing.Reader.init(&read_buf, &calls);

    var out_alloc: std.Io.Writer.Allocating = .init(allocator);
    defer out_alloc.deinit();

    try server.serveStream(allocator, io, &mock_reader.interface, &out_alloc.writer);

    const lines = try splitLinesAlloc(allocator, out_alloc.written());
    defer allocator.free(lines);
    try std.testing.expectEqual(@as(usize, 11), lines.len);

    // 1. ping -> {}
    {
        const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[0], .{});
        defer p.deinit();
        try std.testing.expectEqual(@as(usize, 0), p.value.object.get("result").?.object.count());
    }

    const expected_codes = [_]i64{
        jsonrpc.ErrorCode.parse_error,
        jsonrpc.ErrorCode.invalid_request,
        jsonrpc.ErrorCode.method_not_found,
        jsonrpc.ErrorCode.invalid_params,
        jsonrpc.ErrorCode.invalid_params,
        jsonrpc.ErrorCode.invalid_params,
        jsonrpc.ErrorCode.invalid_params,
        jsonrpc.ErrorCode.invalid_params,
        jsonrpc.ErrorCode.invalid_params,
    };
    for (expected_codes, 0..) |code, idx| {
        const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[idx + 1], .{});
        defer p.deinit();
        try std.testing.expectEqual(code, p.value.object.get("error").?.object.get("code").?.integer);
    }

    // 11. get_neighbors filtered by DEPENDS_ON -> exactly 1 edge
    {
        const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[10], .{});
        defer p.deinit();
        const text = p.value.object.get("result").?.object.get("content").?.array.items[0].object.get("text").?.string;
        const payload = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
        defer payload.deinit();
        try std.testing.expectEqual(@as(i64, 1), payload.value.object.get("count").?.integer);
    }
}

fn fuzzCorpusEntry(comptime payload: []const u8) []const u8 {
    return std.mem.toBytes(std.mem.nativeToLittle(u32, @intCast(payload.len))) ++ payload;
}

fn fuzzHandleFrame(server: *McpServer, smith: *std.testing.Smith) !void {
    const allocator = std.testing.allocator;
    var buf: [4096]u8 = undefined;
    const len = smith.slice(&buf);
    const frame = buf[0..len];

    var req_arena: std.heap.ArenaAllocator = .init(allocator);
    defer req_arena.deinit();

    var out_alloc: std.Io.Writer.Allocating = .init(allocator);
    defer out_alloc.deinit();

    try server.handleFrame(req_arena.allocator(), std.testing.io, frame, &out_alloc.writer);

    const written = out_alloc.written();
    if (written.len == 0) return;

    // Output MUST be strictly a single newline-terminated valid JSON-RPC 2.0 object.
    try std.testing.expect(written[written.len - 1] == '\n');
    const line = written[0 .. written.len - 1];
    try std.testing.expect(std.mem.findScalar(u8, line, '\n') == null);

    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, line, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try std.testing.expectEqualStrings("2.0", obj.get("jsonrpc").?.string);
    try std.testing.expect(obj.get("result") != null or obj.get("error") != null);
    // Privacy invariant: server is configured force_public_only = true -> zero private DB content ever emitted!
    if (std.mem.find(u8, frame, "SECRET_CANARY") == null) {
        try std.testing.expect(std.mem.find(u8, line, "SECRET_CANARY") == null);
    }
    if (std.mem.find(u8, frame, "employer salary schema") == null) {
        try std.testing.expect(std.mem.find(u8, line, "employer salary schema") == null);
    }
    if (std.mem.find(u8, frame, "Confidential Employer Pricing") == null) {
        try std.testing.expect(std.mem.find(u8, line, "Confidential Employer Pricing") == null);
    }
    if (std.mem.find(u8, frame, "dt_priv_secret_trace") == null) {
        try std.testing.expect(std.mem.find(u8, line, "dt_priv_secret_trace") == null);
    }
}

test "Smith fuzz McpServer.handleFrame with adversarial frames under force_public_only" {
    const allocator = std.testing.allocator;
    var database = try storage.db.Database.openInMemoryInitialized();
    defer database.close();
    try seedMcpFixtureDb(&database, allocator);

    var server = try McpServer.init(&database, .{ .force_public_only = true });

    try std.testing.fuzz(&server, fuzzHandleFrame, .{
        .corpus = &.{
            fuzzCorpusEntry(""),
            fuzzCorpusEntry("{bad"),
            fuzzCorpusEntry("[]"),
            fuzzCorpusEntry("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"),
            fuzzCorpusEntry("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}"),
            fuzzCorpusEntry("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}"),
            fuzzCorpusEntry("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":123}"),
            fuzzCorpusEntry("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"search_lattice\",\"arguments\":{\"query\":\"SECRET_CANARY_ALPHA\"}}}"),
            fuzzCorpusEntry("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"get_node\",\"arguments\":{\"node_id\":\"priv_employer_note\"}}}"),
            fuzzCorpusEntry("{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"get_neighbors\",\"arguments\":{\"node_id\":\"pub_arch_spec\",\"relation_type\":99}}}"),
            fuzzCorpusEntry("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"get_decision_traces\",\"arguments\":{\"status\":\"active\"}}}"),
        },
    });
}

test "MCP search_lattice excludes 04_Archive by default, supports include_archived opt-in, and blocks private archives under force_public_only" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var database = try storage.db.Database.openInMemoryInitialized();
    defer database.close();
    try seedMcpFixtureDb(&database, allocator);

    // Seed 1 public archived node and 1 private archived node sharing token "legacy_archive_token"
    {
        const node: types.NodeRecord = .{
            .node_id = "arch_pub_legacy",
            .rel_path = "04_Archive/legacy_public.md",
            .title = "Legacy Public Handshake",
            .doc_type = "note",
            .project_id = "lati_core",
            .para_bucket = "archive",
            .visibility = .public,
            .tags_json = "[\"legacy\"]",
            .sha256_hash = "5555555555555555555555555555555555555555555555555555555555555555",
            .file_size = 120,
            .mtime_epoch = 1700000500,
            .raw_content = "# Legacy Public\n\nlegacy_archive_token public historical record.",
            .indexed_at = 1700000500,
        };
        const chunks = [_]types.ChunkDraft{.{
            .chunk_index = 0,
            .title = node.title,
            .heading_path = "Archive",
            .tags_text = "legacy",
            .breadcrumb = "[doc: arch_pub_legacy]",
            .content = "legacy_archive_token public historical record.",
        }};
        const ids = try storage.graph_repo.upsertNodeBundle(&database, allocator, node, &chunks, &.{}, null);
        allocator.free(ids);
    }
    {
        const node: types.NodeRecord = .{
            .node_id = "arch_priv_legacy",
            .rel_path = "04_Archive/legacy_private.md",
            .title = "Legacy Private Handshake",
            .doc_type = "note",
            .project_id = "lati_core",
            .para_bucket = "archive",
            .visibility = .private,
            .tags_json = "[\"legacy_private\"]",
            .sha256_hash = "6666666666666666666666666666666666666666666666666666666666666666",
            .file_size = 120,
            .mtime_epoch = 1700000600,
            .raw_content = "# Legacy Private\n\nlegacy_archive_token ARCHIVE_SECRET_CANARY confidential log.",
            .indexed_at = 1700000600,
        };
        const chunks = [_]types.ChunkDraft{.{
            .chunk_index = 0,
            .title = node.title,
            .heading_path = "Private Archive",
            .tags_text = "legacy_private",
            .breadcrumb = "[doc: arch_priv_legacy]",
            .content = "legacy_archive_token ARCHIVE_SECRET_CANARY confidential log.",
        }};
        const ids = try storage.graph_repo.upsertNodeBundle(&database, allocator, node, &chunks, &.{}, null);
        allocator.free(ids);
    }

    // 1. Standard mode (force_public_only = false): default excludes archive, include_archived=true returns both, get_node works directly
    {
        var server = try McpServer.init(&database, .{ .force_public_only = false });
        const frames =
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"search_lattice\",\"arguments\":{\"query\":\"legacy_archive_token\"}}}\n" ++
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"search_lattice\",\"arguments\":{\"query\":\"legacy_archive_token\",\"include_archived\":true}}}\n" ++
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"get_node\",\"arguments\":{\"node_id\":\"arch_pub_legacy\"}}}\n";

        var read_buf: [256]u8 = undefined;
        var calls = [_]std.testing.Reader.Call{.{ .buffer = frames }};
        var mock_reader = std.testing.Reader.init(&read_buf, &calls);
        var out_alloc: std.Io.Writer.Allocating = .init(allocator);
        defer out_alloc.deinit();

        try server.serveStream(allocator, io, &mock_reader.interface, &out_alloc.writer);
        const lines = try splitLinesAlloc(allocator, out_alloc.written());
        defer allocator.free(lines);
        try std.testing.expectEqual(@as(usize, 3), lines.len);

        // Default: 0 hits
        {
            const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[0], .{});
            defer p.deinit();
            const text = p.value.object.get("result").?.object.get("content").?.array.items[0].object.get("text").?.string;
            const payload = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
            defer payload.deinit();
            try std.testing.expectEqual(false, payload.value.object.get("include_archived").?.bool);
            try std.testing.expectEqual(@as(i64, 0), payload.value.object.get("count").?.integer);
        }

        // include_archived: true -> 2 hits (public + private archived)
        {
            const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[1], .{});
            defer p.deinit();
            const text = p.value.object.get("result").?.object.get("content").?.array.items[0].object.get("text").?.string;
            const payload = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
            defer payload.deinit();
            try std.testing.expectEqual(true, payload.value.object.get("include_archived").?.bool);
            try std.testing.expectEqual(@as(i64, 2), payload.value.object.get("count").?.integer);
        }

        // Direct get_node still retrieves archived node
        {
            const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[2], .{});
            defer p.deinit();
            const res = p.value.object.get("result").?.object;
            try std.testing.expectEqual(false, res.get("isError").?.bool);
            const text = res.get("content").?.array.items[0].object.get("text").?.string;
            const payload = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
            defer payload.deinit();
            try std.testing.expectEqualStrings("archive", payload.value.object.get("para_bucket").?.string);
        }
    }

    // 2. Fail-Closed mode (force_public_only = true): include_archived=true MUST still block private archived nodes
    {
        var pub_server = try McpServer.init(&database, .{ .force_public_only = true });
        const frames =
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"search_lattice\",\"arguments\":{\"query\":\"legacy_archive_token\",\"include_archived\":true}}}\n" ++
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"search_lattice\",\"arguments\":{\"query\":\"arch_priv_legacy\",\"include_archived\":true}}}\n";

        var read_buf: [256]u8 = undefined;
        var calls = [_]std.testing.Reader.Call{.{ .buffer = frames }};
        var mock_reader = std.testing.Reader.init(&read_buf, &calls);
        var out_alloc: std.Io.Writer.Allocating = .init(allocator);
        defer out_alloc.deinit();

        try pub_server.serveStream(allocator, io, &mock_reader.interface, &out_alloc.writer);
        const raw_out = out_alloc.written();
        try std.testing.expect(std.mem.find(u8, raw_out, "ARCHIVE_SECRET_CANARY") == null);
        try std.testing.expect(std.mem.find(u8, raw_out, "Legacy Private Handshake") == null);

        const lines = try splitLinesAlloc(allocator, raw_out);
        defer allocator.free(lines);
        try std.testing.expectEqual(@as(usize, 2), lines.len);

        // Only arch_pub_legacy returned
        {
            const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[0], .{});
            defer p.deinit();
            const text = p.value.object.get("result").?.object.get("content").?.array.items[0].object.get("text").?.string;
            const payload = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
            defer payload.deinit();
            try std.testing.expectEqual(true, payload.value.object.get("public_only").?.bool);
            try std.testing.expectEqual(true, payload.value.object.get("include_archived").?.bool);
            try std.testing.expectEqual(@as(i64, 1), payload.value.object.get("count").?.integer);
            const hit0 = payload.value.object.get("hits").?.array.items[0].object;
            try std.testing.expectEqualStrings("arch_pub_legacy", hit0.get("node_id").?.string);
            try std.testing.expectEqualStrings("public", hit0.get("visibility").?.string);
        }

        // Exact private archived node_id returns 0 hits
        {
            const p = try std.json.parseFromSlice(std.json.Value, allocator, lines[1], .{});
            defer p.deinit();
            const text = p.value.object.get("result").?.object.get("content").?.array.items[0].object.get("text").?.string;
            const payload = try std.json.parseFromSlice(std.json.Value, allocator, text, .{});
            defer payload.deinit();
            try std.testing.expectEqual(@as(i64, 0), payload.value.object.get("count").?.integer);
        }
    }
}
