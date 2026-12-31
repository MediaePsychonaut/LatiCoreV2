// =============================================================================
// [MODULE_NAME]: embeddings.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Local Embeddings HTTP Client
// [INTENT]: Decoupled on-device /v1/embeddings HTTP client with loopback firewall, 512d MRL L2 normalization, and lattice_meta locking.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");
const common = @import("common");
const c = @import("c_bindings");
const storage = @import("storage");
const sync = @import("sync.zig");
const types = common.types;

pub const DEFAULT_EMBED_URL: []const u8 = "http://127.0.0.1:11434/v1/embeddings";
pub const DEFAULT_EMBED_MODEL: []const u8 = "qwen3-embedding:0.6b";

pub const EmbeddingConfig = struct {
    endpoint_url: []const u8 = DEFAULT_EMBED_URL,
    model_name: []const u8 = DEFAULT_EMBED_MODEL,
    batch_size: u32 = 16,
    allow_offline_fallback: bool = true,
    require_loopback: bool = true,
};

pub const EmbeddingAdapter = struct {
    config: EmbeddingConfig,
    offline_tripped: bool = false,
    meta_verified: bool = false,
    reset_existing: bool = false,

    /// [INTENT]: Initializes an `EmbeddingAdapter` after enforcing the on-device loopback privacy boundary.
    /// [ASSUMES]: `config.endpoint_url` and `config.model_name` outlive the returned `EmbeddingAdapter`.
    /// [ASSERTS]: Rejects non-loopback URLs with `LaticoreError.PrivacyGateViolation` when `config.require_loopback == true` and rejects empty/`"none"` model names.
    /// [RETURNS]: Validated `EmbeddingAdapter` ready for `syncHook`, `embedMissingChunks`, or `embedQuery`.
    pub fn init(config: EmbeddingConfig) !EmbeddingAdapter {
        if (config.require_loopback and !isLoopbackUrl(config.endpoint_url)) {
            return types.LaticoreError.PrivacyGateViolation;
        }
        const trimmed_model = std.mem.trim(u8, config.model_name, " \t\r\n");
        if (trimmed_model.len == 0 or std.mem.eql(u8, trimmed_model, "none")) {
            return types.LaticoreError.InvalidCliUsage;
        }
        return .{
            .config = .{
                .endpoint_url = config.endpoint_url,
                .model_name = trimmed_model,
                .batch_size = if (config.batch_size == 0) 1 else config.batch_size,
                .allow_offline_fallback = config.allow_offline_fallback,
                .require_loopback = config.require_loopback,
            },
        };
    }

    /// [INTENT]: Conforms to `sync.EmbedBatchHook` to vectorize upserted chunks in bounded batches and persist 512d vectors into `chunks_vec`.
    /// [ASSUMES]: `ctx` points to a live `*EmbeddingAdapter`, `database` is writable, and `chunks.len == upserted_ids.len`.
    /// [ASSERTS]: Enforces `lattice_meta` consistency before HTTP traffic, locks `embedding_model` on first vector write, and trips the offline circuit breaker once on unreachable endpoints when `allow_offline_fallback == true`.
    /// [RETURNS]: Number of 512d vectors written to `chunks_vec` for this batch.
    pub fn syncHook(
        ctx: *anyopaque,
        database: *storage.db.Database,
        allocator: std.mem.Allocator,
        io: std.Io,
        chunks: []const types.ChunkDraft,
        upserted_ids: []const storage.graph_repo.UpsertedChunkId,
    ) anyerror!u32 {
        const self: *EmbeddingAdapter = @ptrCast(@alignCast(ctx));
        if (self.offline_tripped or chunks.len == 0) return 0;
        if (chunks.len != upserted_ids.len) return types.LaticoreError.EmbeddingMalformedResponse;

        if (!self.meta_verified) {
            try checkEmbeddingMetaReadable(database, allocator, self.config.model_name, self.reset_existing);
        }

        const batch_cap: usize = @min(chunks.len, @as(usize, @max(self.config.batch_size, 1)));
        const batch_inputs = try allocator.alloc([]const u8, batch_cap);
        defer allocator.free(batch_inputs);

        const batch_vecs = try allocator.alloc([types.EMBEDDING_DIM]f32, batch_cap);
        defer allocator.free(batch_vecs);

        var written: u32 = 0;
        var offset: usize = 0;
        while (offset < chunks.len) {
            const batch_len = @min(batch_cap, chunks.len - offset);
            for (0..batch_len) |j| {
                batch_inputs[j] = chunks[offset + j].content;
            }

            embedTextsBatch(
                allocator,
                io,
                self.config,
                batch_inputs[0..batch_len],
                batch_vecs[0..batch_len],
            ) catch |err| switch (err) {
                types.LaticoreError.EmbeddingEndpointOffline => {
                    if (self.config.allow_offline_fallback) {
                        self.tripOffline(io);
                        return written;
                    }
                    return types.LaticoreError.EmbeddingEndpointOffline;
                },
                else => return err,
            };

            if (!self.meta_verified) {
                try verifyOrLockEmbeddingMeta(database, allocator, self.config.model_name, self.reset_existing);
                self.meta_verified = true;
                self.reset_existing = false;
            }

            for (0..batch_len) |j| {
                try storage.search_repo.upsertChunkEmbedding(database, upserted_ids[offset + j].rowid, &batch_vecs[j]);
                written += 1;
            }
            offset += batch_len;
        }

        return written;
    }

    /// [INTENT]: Embeds a single search query into `out_vec` using the configured local `/v1/embeddings` endpoint.
    /// [ASSUMES]: `out_vec` points to caller-owned storage for `EMBEDDING_DIM` (`512`) `f32` lanes.
    /// [ASSERTS]: Leaves `out_vec` untouched on error or offline fallback, and emits at most one `stderr` diagnostic when `allow_offline_fallback == true`.
    /// [RETURNS]: `true` when `out_vec` was populated, `false` when gracefully falling back to lexical mode.
    pub fn embedQuery(
        self: *EmbeddingAdapter,
        allocator: std.mem.Allocator,
        io: std.Io,
        query_text: []const u8,
        out_vec: *[types.EMBEDDING_DIM]f32,
    ) !bool {
        if (self.offline_tripped) return false;

        const inputs = [_][]const u8{query_text};
        var out_batch: [1][types.EMBEDDING_DIM]f32 = undefined;

        embedTextsBatch(allocator, io, self.config, &inputs, &out_batch) catch |err| switch (err) {
            types.LaticoreError.EmbeddingEndpointOffline => {
                if (self.config.allow_offline_fallback) {
                    self.tripOffline(io);
                    return false;
                }
                return types.LaticoreError.EmbeddingEndpointOffline;
            },
            else => return err,
        };

        out_vec.* = out_batch[0];
        return true;
    }

    /// [INTENT]: Backfills missing (or reset-requested) `chunks_vec` embeddings for existing `lattice_chunks` rows not touched by incremental file sync.
    /// [ASSUMES]: `database` is open in writable mode and schema-initialized; `self` is initialized.
    /// [ASSERTS]: Performs zero HTTP calls and zero SQLite writes when all chunks already have vectors (unless `self.reset_existing == true`); preserves existing vectors if endpoint is offline before reset.
    /// [RETURNS]: Number of 512d vectors persisted into `chunks_vec`.
    pub fn embedMissingChunks(
        self: *EmbeddingAdapter,
        database: *storage.db.Database,
        allocator: std.mem.Allocator,
        io: std.Io,
    ) !u32 {
        if (self.offline_tripped) return 0;

        if (!self.meta_verified) {
            try checkEmbeddingMetaReadable(database, allocator, self.config.model_name, self.reset_existing);
        }

        const PendingChunk = struct {
            rowid: i64,
            content: []u8,
        };

        var pending: std.ArrayList(PendingChunk) = .empty;
        defer {
            for (pending.items) |item| allocator.free(item.content);
            pending.deinit(allocator);
        }

        const reindex_all = self.reset_existing and !self.meta_verified;
        const select_sql: []const u8 = if (reindex_all)
            "SELECT rowid, content FROM lattice_chunks ORDER BY rowid ASC;"
        else
            "SELECT rowid, content FROM lattice_chunks WHERE rowid NOT IN (SELECT chunk_rowid FROM chunks_vec) ORDER BY rowid ASC;";

        {
            var raw_stmt: ?*c.sqlite3_stmt = null;
            if (c.sqlite3_prepare_v2(database.handle, select_sql.ptr, @intCast(select_sql.len), &raw_stmt, null) != c.SQLITE_OK or raw_stmt == null) {
                return types.LaticoreError.SqlitePrepareFailed;
            }
            const stmt = raw_stmt.?;
            defer _ = c.sqlite3_finalize(stmt);

            while (true) {
                const rc = c.sqlite3_step(stmt);
                if (rc == c.SQLITE_DONE) break;
                if (rc != c.SQLITE_ROW) return types.LaticoreError.SqliteStepFailed;

                const rowid = c.sqlite3_column_int64(stmt, 0);
                const text = c.columnTextSlice(stmt, 1) orelse "";
                const owned_content = try allocator.dupe(u8, text);
                errdefer allocator.free(owned_content);
                try pending.append(allocator, .{ .rowid = rowid, .content = owned_content });
            }
        }

        if (pending.items.len == 0) {
            if (reindex_all) {
                try verifyOrLockEmbeddingMeta(database, allocator, self.config.model_name, true);
                self.meta_verified = true;
                self.reset_existing = false;
            }
            return 0;
        }

        const batch_cap: usize = @min(pending.items.len, @as(usize, @max(self.config.batch_size, 1)));
        const batch_inputs = try allocator.alloc([]const u8, batch_cap);
        defer allocator.free(batch_inputs);

        const batch_vecs = try allocator.alloc([types.EMBEDDING_DIM]f32, batch_cap);
        defer allocator.free(batch_vecs);

        var tx_open = false;
        errdefer if (tx_open) storage.graph_repo.rollbackNoError(database);

        var written: u32 = 0;
        var offset: usize = 0;
        while (offset < pending.items.len) {
            const batch_len = @min(batch_cap, pending.items.len - offset);
            for (0..batch_len) |j| {
                batch_inputs[j] = pending.items[offset + j].content;
            }

            embedTextsBatch(
                allocator,
                io,
                self.config,
                batch_inputs[0..batch_len],
                batch_vecs[0..batch_len],
            ) catch |err| switch (err) {
                types.LaticoreError.EmbeddingEndpointOffline => {
                    if (self.config.allow_offline_fallback) {
                        self.tripOffline(io);
                        break;
                    }
                    return types.LaticoreError.EmbeddingEndpointOffline;
                },
                else => return err,
            };

            if (!tx_open) {
                try storage.graph_repo.beginImmediate(database);
                tx_open = true;
            }

            if (!self.meta_verified) {
                try verifyOrLockEmbeddingMeta(database, allocator, self.config.model_name, self.reset_existing);
                self.meta_verified = true;
                self.reset_existing = false;
            }

            for (0..batch_len) |j| {
                try storage.search_repo.upsertChunkEmbedding(database, pending.items[offset + j].rowid, &batch_vecs[j]);
                written += 1;
            }
            offset += batch_len;
        }

        if (tx_open) {
            try storage.graph_repo.commit(database);
            tx_open = false;
        }
        return written;
    }

    fn tripOffline(self: *EmbeddingAdapter, io: std.Io) void {
        if (self.offline_tripped) return;
        self.offline_tripped = true;
        var stderr_buf: [512]u8 = undefined;
        var stderr_w: std.Io.File.Writer = .initStreaming(.stderr(), io, &stderr_buf);
        stderr_w.interface.print(
            "laticore: embeddings endpoint unreachable ({s}); continuing in lexical FTS5-only mode\n",
            .{self.config.endpoint_url},
        ) catch {};
        stderr_w.interface.flush() catch {};
    }
};

/// [INTENT]: Checks whether `url` targets an on-device HTTP(S) loopback host.
/// [ASSUMES]: `url` is an arbitrary UTF-8 string slice.
/// [ASSERTS]: Returns `true` ONLY when `std.Uri.parse` succeeds, scheme is `http` or `https`, and decoded host equals `127.0.0.1`, `localhost`, `[::1]`, or `::1`.
/// [RETURNS]: `true` for loopback HTTP(S) URLs, `false` for remote, malformed, or non-HTTP(S) URLs.
pub fn isLoopbackUrl(url: []const u8) bool {
    const uri = std.Uri.parse(url) catch return false;
    if (!std.ascii.eqlIgnoreCase(uri.scheme, "http") and !std.ascii.eqlIgnoreCase(uri.scheme, "https")) {
        return false;
    }

    const host_component = uri.host orelse return false;
    var host_buf: [std.Io.net.HostName.max_len]u8 = undefined;
    const raw_host = host_component.toRaw(&host_buf) catch return false;
    if (raw_host.len == 0) return false;

    return std.mem.eql(u8, raw_host, "127.0.0.1") or
        std.ascii.eqlIgnoreCase(raw_host, "localhost") or
        std.mem.eql(u8, raw_host, "[::1]") or
        std.mem.eql(u8, raw_host, "::1");
}

/// [INTENT]: Normalizes a 512-dimensional `f32` embedding vector to unit L2 norm in place.
/// [ASSUMES]: `vec` points to a valid `[EMBEDDING_DIM]f32` array.
/// [ASSERTS]: Accumulates squared norm in `f64` for numerical stability and leaves all-zero or non-finite vectors unchanged without NaN or division by zero.
/// [RETURNS]: `void`.
pub fn normalizeL2InPlace(vec: *[types.EMBEDDING_DIM]f32) void {
    var sum_sq: f64 = 0.0;
    for (vec.*) |lane| {
        const d: f64 = lane;
        sum_sq += d * d;
    }
    if (sum_sq <= 0.0 or !std.math.isFinite(sum_sq)) return;

    const inv_norm: f64 = 1.0 / @sqrt(sum_sq);
    if (!std.math.isFinite(inv_norm)) return;

    for (vec) |*lane| {
        lane.* = @floatCast(@as(f64, lane.*) * inv_norm);
    }
}

/// [INTENT]: Enforces `lattice_meta` embedding dimension (`512`) and model-space locking prior to persisting vectors.
/// [ASSUMES]: `database` is writable with `lattice_meta` and `chunks_vec` initialized.
/// [ASSERTS]: Fails closed with `EmbeddingDimMismatch` if `embedding_dim != "512"`, locks `embedding_model` on `"none"`, rejects cross-model drift with `EmbeddingModelMismatch` unless `reset_existing == true`, and atomically clears `chunks_vec` on reset.
/// [RETURNS]: `void` on lock/validation success, or `LaticoreError`.
pub fn verifyOrLockEmbeddingMeta(
    database: *storage.db.Database,
    allocator: std.mem.Allocator,
    requested_model: []const u8,
    reset_existing: bool,
) !void {
    const trimmed_model = std.mem.trim(u8, requested_model, " \t\r\n");
    if (trimmed_model.len == 0 or std.mem.eql(u8, trimmed_model, "none")) {
        return types.LaticoreError.EmbeddingModelMismatch;
    }

    const dim_opt = try database.getMetaAlloc(allocator, "embedding_dim");
    defer if (dim_opt) |d| allocator.free(d);
    const dim_str = dim_opt orelse return types.LaticoreError.EmbeddingDimMismatch;
    if (!std.mem.eql(u8, dim_str, "512")) {
        return types.LaticoreError.EmbeddingDimMismatch;
    }

    const model_opt = try database.getMetaAlloc(allocator, "embedding_model");
    defer if (model_opt) |m| allocator.free(m);
    const current_model: []const u8 = model_opt orelse "none";

    if (std.mem.eql(u8, current_model, "none")) {
        try database.execSql("SAVEPOINT laticore_meta_lock;");
        errdefer {
            database.execSql("ROLLBACK TO SAVEPOINT laticore_meta_lock;") catch {};
            database.execSql("RELEASE SAVEPOINT laticore_meta_lock;") catch {};
        }
        if (reset_existing) {
            try database.execSql("DELETE FROM chunks_vec;");
        }
        try database.setMeta("embedding_model", trimmed_model);
        try database.execSql("RELEASE SAVEPOINT laticore_meta_lock;");
        return;
    }

    if (std.mem.eql(u8, current_model, trimmed_model)) {
        if (reset_existing) {
            try database.execSql("DELETE FROM chunks_vec;");
        }
        return;
    }

    if (!reset_existing) {
        return types.LaticoreError.EmbeddingModelMismatch;
    }

    try database.execSql("SAVEPOINT laticore_meta_lock;");
    errdefer {
        database.execSql("ROLLBACK TO SAVEPOINT laticore_meta_lock;") catch {};
        database.execSql("RELEASE SAVEPOINT laticore_meta_lock;") catch {};
    }
    try database.execSql("DELETE FROM chunks_vec;");
    try database.setMeta("embedding_model", trimmed_model);
    try database.execSql("RELEASE SAVEPOINT laticore_meta_lock;");
}

/// [INTENT]: Resolves and validates the query embedding model against a read-only `lattice_meta` table for hybrid search.
/// [ASSUMES]: `database` is open (read-only or read-write) with `lattice_meta` initialized.
/// [ASSERTS]: Rejects `embedding_dim != "512"` with `EmbeddingDimMismatch` and rejects explicit model overrides that conflict with a non-`"none"` locked DB model.
/// [RETURNS]: Caller-owned model name slice allocated with `allocator`.
pub fn resolveReadOnlyEmbeddingModelAlloc(
    database: *storage.db.Database,
    allocator: std.mem.Allocator,
    explicit_model: ?[]const u8,
) ![]u8 {
    const dim_opt = try database.getMetaAlloc(allocator, "embedding_dim");
    defer if (dim_opt) |d| allocator.free(d);
    const dim_str = dim_opt orelse return types.LaticoreError.EmbeddingDimMismatch;
    if (!std.mem.eql(u8, dim_str, "512")) {
        return types.LaticoreError.EmbeddingDimMismatch;
    }

    const model_opt = try database.getMetaAlloc(allocator, "embedding_model");
    defer if (model_opt) |m| allocator.free(m);
    const stored_model: []const u8 = model_opt orelse "none";

    if (explicit_model) |raw_override| {
        const trimmed = std.mem.trim(u8, raw_override, " \t\r\n");
        if (trimmed.len == 0 or std.mem.eql(u8, trimmed, "none")) {
            return types.LaticoreError.InvalidCliUsage;
        }
        if (!std.mem.eql(u8, stored_model, "none") and !std.mem.eql(u8, stored_model, trimmed)) {
            return types.LaticoreError.EmbeddingModelMismatch;
        }
        return try allocator.dupe(u8, trimmed);
    }

    if (!std.mem.eql(u8, stored_model, "none")) {
        return try allocator.dupe(u8, stored_model);
    }
    return try allocator.dupe(u8, DEFAULT_EMBED_MODEL);
}

/// [INTENT]: Sends a batched OpenAI-compatible `POST /v1/embeddings` request via `std.http.Client` and fills caller-owned 512d L2-normalized MRL vectors.
/// [ASSUMES]: `allocator` is thread-safe, `inputs.len == out_vectors.len`, and `config.endpoint_url` targets an HTTP(S) `/v1/embeddings` endpoint.
/// [ASSERTS]: Enforces `require_loopback`, frees all transient JSON/HTTP allocations before returning, truncates `>=512d` vectors to the leading 512 MRL floats + L2 unit norm, and rejects `<512d` vectors with `EmbeddingDimMismatch`.
/// [RETURNS]: `void` on success, or `LaticoreError` (`PrivacyGateViolation`, `EmbeddingEndpointOffline`, `EmbeddingHttpFailed`, `EmbeddingMalformedResponse`, `EmbeddingDimMismatch`).
pub fn embedTextsBatch(
    allocator: std.mem.Allocator,
    io: std.Io,
    config: EmbeddingConfig,
    inputs: []const []const u8,
    out_vectors: [][types.EMBEDDING_DIM]f32,
) !void {
    if (config.require_loopback and !isLoopbackUrl(config.endpoint_url)) {
        return types.LaticoreError.PrivacyGateViolation;
    }
    if (inputs.len != out_vectors.len) {
        return types.LaticoreError.EmbeddingMalformedResponse;
    }
    if (inputs.len == 0) return;

    var batch_arena: std.heap.ArenaAllocator = .init(allocator);
    defer batch_arena.deinit();
    const batch_alloc = batch_arena.allocator();

    const EmbedRequest = struct {
        model: []const u8,
        input: []const []const u8,
        dimensions: usize,
    };

    var req_buf: std.Io.Writer.Allocating = .init(batch_alloc);
    try std.json.Stringify.value(EmbedRequest{
        .model = config.model_name,
        .input = inputs,
        .dimensions = types.EMBEDDING_DIM,
    }, .{}, &req_buf.writer);

    var client: std.http.Client = .{ .allocator = allocator, .io = io };
    defer client.deinit();

    var resp_buf: std.Io.Writer.Allocating = .init(batch_alloc);
    const res = client.fetch(.{
        .location = .{ .url = config.endpoint_url },
        .method = .POST,
        .payload = req_buf.written(),
        .headers = .{
            .content_type = .{ .override = "application/json" },
        },
        .response_writer = &resp_buf.writer,
        .keep_alive = false,
    }) catch |err| return mapFetchError(err);

    if (res.status != .ok) {
        return types.LaticoreError.EmbeddingHttpFailed;
    }

    const EmbedDataItem = struct {
        index: ?usize = null,
        embedding: []const f64,
    };
    const EmbedResponse = struct {
        data: []const EmbedDataItem,
    };

    const parsed = std.json.parseFromSliceLeaky(EmbedResponse, batch_alloc, resp_buf.written(), .{
        .ignore_unknown_fields = true,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return types.LaticoreError.EmbeddingMalformedResponse,
    };

    if (parsed.data.len != inputs.len) {
        return types.LaticoreError.EmbeddingMalformedResponse;
    }

    const filled = try batch_alloc.alloc(bool, inputs.len);
    @memset(filled, false);

    for (parsed.data, 0..) |item, pos| {
        const target_idx = item.index orelse pos;
        if (target_idx >= inputs.len or filled[target_idx]) {
            return types.LaticoreError.EmbeddingMalformedResponse;
        }
        if (item.embedding.len < types.EMBEDDING_DIM) {
            return types.LaticoreError.EmbeddingDimMismatch;
        }

        var vec: [types.EMBEDDING_DIM]f32 = undefined;
        for (0..types.EMBEDDING_DIM) |dim_i| {
            const raw_val = item.embedding[dim_i];
            if (!std.math.isFinite(raw_val)) {
                return types.LaticoreError.EmbeddingMalformedResponse;
            }
            vec[dim_i] = @floatCast(raw_val);
        }
        normalizeL2InPlace(&vec);
        out_vectors[target_idx] = vec;
        filled[target_idx] = true;
    }

    for (filled) |ok| {
        if (!ok) return types.LaticoreError.EmbeddingMalformedResponse;
    }
}

fn checkEmbeddingMetaReadable(
    database: *storage.db.Database,
    allocator: std.mem.Allocator,
    requested_model: []const u8,
    reset_existing: bool,
) !void {
    const dim_opt = try database.getMetaAlloc(allocator, "embedding_dim");
    defer if (dim_opt) |d| allocator.free(d);
    const dim_str = dim_opt orelse return types.LaticoreError.EmbeddingDimMismatch;
    if (!std.mem.eql(u8, dim_str, "512")) {
        return types.LaticoreError.EmbeddingDimMismatch;
    }

    const model_opt = try database.getMetaAlloc(allocator, "embedding_model");
    defer if (model_opt) |m| allocator.free(m);
    const current_model: []const u8 = model_opt orelse "none";

    if (!reset_existing and !std.mem.eql(u8, current_model, "none") and !std.mem.eql(u8, current_model, requested_model)) {
        return types.LaticoreError.EmbeddingModelMismatch;
    }
}

fn mapFetchError(err: anyerror) anyerror {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.ConnectionRefused,
        error.ConnectionResetByPeer,
        error.HostUnreachable,
        error.NetworkUnreachable,
        error.NetworkDown,
        error.Timeout,
        error.AddressUnavailable,
        error.UnknownHostName,
        error.NameServerFailure,
        error.NoAddressReturned,
        error.AccessDenied,
        => types.LaticoreError.EmbeddingEndpointOffline,
        else => types.LaticoreError.EmbeddingHttpFailed,
    };
}

// =============================================================================
// Unit & Ephemeral Loopback Mock HTTP Server Tests
// =============================================================================

const MockServerState = struct {
    allocator: std.mem.Allocator,
    expected_requests: usize,
    requests_handled: usize = 0,
    total_inputs_seen: usize = 0,
    last_dimensions_seen: usize = 0,
    saw_model_mismatch: bool = false,
    expected_model: []const u8 = DEFAULT_EMBED_MODEL,
};

fn runMockEmbeddingsServer(server: *std.Io.net.Server, io: std.Io, state: *MockServerState) void {
    var handled: usize = 0;
    while (handled < state.expected_requests) : (handled += 1) {
        var stream = server.accept(io) catch return;
        defer stream.close(io);

        var read_buf: [8192]u8 = undefined;
        var write_buf: [8192]u8 = undefined;
        var sr = stream.reader(io, &read_buf);
        var sw = stream.writer(io, &write_buf);
        var http_server = std.http.Server.init(&sr.interface, &sw.interface);

        var req = http_server.receiveHead() catch return;

        // Copy target before readerExpectContinue invalidates req.head slices.
        var target_storage: [128]u8 = undefined;
        const target_len = @min(req.head.target.len, target_storage.len);
        @memcpy(target_storage[0..target_len], req.head.target[0..target_len]);
        const target = target_storage[0..target_len];

        var req_arena: std.heap.ArenaAllocator = .init(state.allocator);
        defer req_arena.deinit();
        const arena = req_arena.allocator();

        var body_read_buf: [4096]u8 = undefined;
        const body_reader = req.readerExpectContinue(&body_read_buf) catch return;
        var body_buf: std.Io.Writer.Allocating = .init(arena);
        _ = body_reader.streamRemaining(&body_buf.writer) catch return;

        const IncomingReq = struct {
            model: []const u8,
            input: []const []const u8,
            dimensions: usize = 0,
        };
        const parsed_req = std.json.parseFromSliceLeaky(IncomingReq, arena, body_buf.written(), .{
            .ignore_unknown_fields = true,
        }) catch {
            req.respond("{\"error\":\"bad request\"}", .{
                .status = .bad_request,
                .keep_alive = false,
            }) catch {};
            continue;
        };

        state.requests_handled += 1;
        state.total_inputs_seen += parsed_req.input.len;
        state.last_dimensions_seen = parsed_req.dimensions;
        if (!std.mem.eql(u8, parsed_req.model, state.expected_model)) {
            state.saw_model_mismatch = true;
        }

        if (std.mem.eql(u8, target, "/v1/error")) {
            req.respond("{\"error\":\"upstream failure\"}", .{
                .status = .internal_server_error,
                .keep_alive = false,
            }) catch {};
            continue;
        }

        if (std.mem.eql(u8, target, "/v1/badjson")) {
            req.respond("{\"data\":\"not-an-array\"}", .{
                .status = .ok,
                .keep_alive = false,
            }) catch {};
            continue;
        }

        const out_dim: usize = if (std.mem.eql(u8, target, "/v1/short"))
            256
        else if (std.mem.eql(u8, target, "/v1/embeddings-1024"))
            1024
        else
            768;

        var resp_buf: std.Io.Writer.Allocating = .init(arena);
        var jw: std.json.Stringify = .{ .writer = &resp_buf.writer };
        jw.beginObject() catch return;
        jw.objectField("object") catch return;
        jw.write("list") catch return;
        jw.objectField("data") catch return;
        jw.beginArray() catch return;

        // Emit items in reverse order to also verify index-based ordering reconstruction.
        var rev_i: usize = parsed_req.input.len;
        while (rev_i > 0) {
            rev_i -= 1;
            const input_text = parsed_req.input[rev_i];
            jw.beginObject() catch return;
            jw.objectField("object") catch return;
            jw.write("embedding") catch return;
            jw.objectField("index") catch return;
            jw.write(rev_i) catch return;
            jw.objectField("embedding") catch return;
            jw.beginArray() catch return;

            for (0..out_dim) |dim_i| {
                const val: f64 = deterministicMockLane(input_text, dim_i);
                jw.write(val) catch return;
            }
            jw.endArray() catch return;
            jw.endObject() catch return;
        }

        jw.endArray() catch return;
        jw.objectField("model") catch return;
        jw.write(parsed_req.model) catch return;
        jw.endObject() catch return;

        req.respond(resp_buf.written(), .{
            .status = .ok,
            .keep_alive = false,
            .extra_headers = &.{
                .{ .name = "content-type", .value = "application/json" },
            },
        }) catch {};
    }
}

fn deterministicMockLane(text: []const u8, dim_i: usize) f64 {
    // Deliberately place large tail noise in dims >= 512 so MRL 512d truncation
    // MUST happen BEFORE L2 normalization; otherwise leading lanes would collapse to ~0.
    if (dim_i >= types.EMBEDDING_DIM) return 500.0;

    if (std.mem.find(u8, text, "employer_secret_vector_match") != null) {
        if (dim_i == 0) return 4.0;
        if (dim_i == 1) return 0.0;
        return 0.0;
    }
    if (std.mem.find(u8, text, "matryoshka_hybrid_target") != null) {
        if (dim_i == 0) return 3.0;
        if (dim_i == 1) return 4.0;
        return 0.0;
    }
    if (std.mem.find(u8, text, "semantic_bridge_only") != null) {
        if (dim_i == 0) return 3.5;
        if (dim_i == 1) return 3.5;
        return 0.0;
    }
    if (dim_i == 0) return 1.0;
    if (dim_i == 2) return 2.0;
    return 0.0;
}

fn writeTestVaultFile(dir: std.Io.Dir, io: std.Io, sub_path: []const u8, content: []const u8) !void {
    if (std.Io.Dir.path.dirname(sub_path)) |parent| {
        if (parent.len > 0) {
            try dir.createDirPath(io, parent);
        }
    }
    var file = try dir.createFile(io, sub_path, .{ .truncate = true });
    defer file.close(io);
    try file.writeStreamingAll(io, content);
}

test "loopback privacy firewall allows local endpoints and rejects remote URLs" {
    try std.testing.expect(isLoopbackUrl("http://127.0.0.1:11434/v1/embeddings"));
    try std.testing.expect(isLoopbackUrl("http://localhost:8080/v1/embeddings"));
    try std.testing.expect(isLoopbackUrl("http://LOCALHOST:11434/v1/embeddings"));
    try std.testing.expect(isLoopbackUrl("http://[::1]:11434/v1/embeddings"));
    try std.testing.expect(isLoopbackUrl("https://127.0.0.1:8443/v1/embeddings"));

    try std.testing.expect(!isLoopbackUrl("https://example.com/v1/embeddings"));
    try std.testing.expect(!isLoopbackUrl("https://api.openai.com/v1/embeddings"));
    try std.testing.expect(!isLoopbackUrl("http://127.0.0.1.evil.com/v1/embeddings"));
    try std.testing.expect(!isLoopbackUrl("http://localhost.attacker.local/v1/embeddings"));
    try std.testing.expect(!isLoopbackUrl("http://192.168.1.10:11434/v1/embeddings"));
    try std.testing.expect(!isLoopbackUrl("ftp://127.0.0.1/v1/embeddings"));
    try std.testing.expect(!isLoopbackUrl("not-a-url"));

    try std.testing.expectError(
        types.LaticoreError.PrivacyGateViolation,
        EmbeddingAdapter.init(.{ .endpoint_url = "https://example.com/v1/embeddings" }),
    );
    try std.testing.expectError(
        types.LaticoreError.PrivacyGateViolation,
        EmbeddingAdapter.init(.{ .endpoint_url = "https://api.openai.com/v1/embeddings" }),
    );

    const local_adapter = try EmbeddingAdapter.init(.{});
    try std.testing.expectEqualStrings(DEFAULT_EMBED_URL, local_adapter.config.endpoint_url);
    try std.testing.expectEqualStrings(DEFAULT_EMBED_MODEL, local_adapter.config.model_name);
}

test "normalizeL2InPlace produces unit norm and preserves zero vectors without NaN" {
    var zero_vec: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    normalizeL2InPlace(&zero_vec);
    for (zero_vec) |v| {
        try std.testing.expect(!std.math.isNan(v));
        try std.testing.expectEqual(@as(f32, 0.0), v);
    }

    var v34: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    v34[0] = 3.0;
    v34[1] = 4.0;
    normalizeL2InPlace(&v34);

    try std.testing.expectApproxEqAbs(@as(f32, 0.6), v34[0], 1e-6);
    try std.testing.expectApproxEqAbs(@as(f32, 0.8), v34[1], 1e-6);

    var norm_sq: f64 = 0.0;
    for (v34) |lane| norm_sq += @as(f64, lane) * @as(f64, lane);
    try std.testing.expectApproxEqAbs(@as(f64, 1.0), @sqrt(norm_sq), 1e-6);
}

test "lattice_meta space lock enforces embedding_dim, model consistency, and reindex reset" {
    const allocator = std.testing.allocator;
    var database = try storage.db.Database.openInMemoryInitialized();
    defer database.close();

    try database.execSql(
        \\INSERT INTO lattice_nodes (node_id, rel_path, title, para_bucket, visibility, sha256_hash, file_size, mtime_epoch, raw_content, indexed_at)
        \\VALUES ('n1', '01_Projects/lati_core/n1.md', 'N1', 'projects', 'public', 'aaaa', 10, 1, 'body', 1);
        \\INSERT INTO lattice_chunks (chunk_id, node_id, chunk_index, title, heading_path, tags_text, breadcrumb, content, visibility)
        \\VALUES ('n1#0', 'n1', 0, 'N1', 'root', '', '[doc: n1]', 'body', 'public');
    );
    var seed_vec: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    seed_vec[0] = 1.0;
    try storage.search_repo.upsertChunkEmbedding(&database, 1, &seed_vec);

    // 1. First lock transitions "none" -> "qwen3-embedding:0.6b".
    try verifyOrLockEmbeddingMeta(&database, allocator, "qwen3-embedding:0.6b", false);
    {
        const locked = (try database.getMetaAlloc(allocator, "embedding_model")).?;
        defer allocator.free(locked);
        try std.testing.expectEqualStrings("qwen3-embedding:0.6b", locked);
        const counts = try storage.graph_repo.getLatticeCounts(&database);
        try std.testing.expectEqual(@as(u32, 1), counts.chunks_vec_total);
    }

    // 2. Read-only search model resolution matches locked model and rejects mismatches.
    {
        const auto_model = try resolveReadOnlyEmbeddingModelAlloc(&database, allocator, null);
        defer allocator.free(auto_model);
        try std.testing.expectEqualStrings("qwen3-embedding:0.6b", auto_model);

        try std.testing.expectError(
            types.LaticoreError.EmbeddingModelMismatch,
            resolveReadOnlyEmbeddingModelAlloc(&database, allocator, "embeddinggemma"),
        );
    }

    // 3. Different model with reset_existing = false fails closed.
    try std.testing.expectError(
        types.LaticoreError.EmbeddingModelMismatch,
        verifyOrLockEmbeddingMeta(&database, allocator, "embeddinggemma", false),
    );

    // 4. Different model with reset_existing = true wipes chunks_vec and updates embedding_model.
    try verifyOrLockEmbeddingMeta(&database, allocator, "embeddinggemma", true);
    {
        const updated = (try database.getMetaAlloc(allocator, "embedding_model")).?;
        defer allocator.free(updated);
        try std.testing.expectEqualStrings("embeddinggemma", updated);
        const counts = try storage.graph_repo.getLatticeCounts(&database);
        try std.testing.expectEqual(@as(u32, 0), counts.chunks_vec_total);
    }

    // 5. Corrupted embedding_dim fails closed with EmbeddingDimMismatch.
    try database.setMeta("embedding_dim", "768");
    try std.testing.expectError(
        types.LaticoreError.EmbeddingDimMismatch,
        verifyOrLockEmbeddingMeta(&database, allocator, "embeddinggemma", false),
    );
}

test "ephemeral loopback /v1/embeddings batching, MRL 768d/1024d truncation, short-vector rejection, and hybrid RRF with Fail-Closed privacy" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    const listen_addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var tcp_server = try listen_addr.listen(io, .{});
    defer tcp_server.deinit(io);
    const port = tcp_server.socket.address.getPort();

    // Expected HTTP requests across this test:
    // 1. Direct batch test (1024d -> 512d MRL + L2 norm, 3 inputs)
    // 2. Short vector route (256d -> EmbeddingDimMismatch)
    // 3. HTTP 500 route (-> EmbeddingHttpFailed)
    // 4. Malformed JSON route (-> EmbeddingMalformedResponse)
    // 5-6. syncVault on 3-chunk doc (batch_size=2 -> 2 HTTP requests: 2 + 1)
    // 7. syncVault on 02_Areas private doc (1 chunk -> 1 HTTP request)
    // 8. embedQuery for hybrid RRF search (1 HTTP request)
    var mock_state: MockServerState = .{
        .allocator = allocator,
        .expected_requests = 8,
    };

    var server_future = try io.concurrent(runMockEmbeddingsServer, .{ &tcp_server, io, &mock_state });
    defer server_future.await(io);

    const url_768 = try allocator.print("http://127.0.0.1:{d}/v1/embeddings", .{port});
    defer allocator.free(url_768);
    const url_1024 = try allocator.print("http://127.0.0.1:{d}/v1/embeddings-1024", .{port});
    defer allocator.free(url_1024);
    const url_short = try allocator.print("http://127.0.0.1:{d}/v1/short", .{port});
    defer allocator.free(url_short);
    const url_err = try allocator.print("http://127.0.0.1:{d}/v1/error", .{port});
    defer allocator.free(url_err);
    const url_badjson = try allocator.print("http://127.0.0.1:{d}/v1/badjson", .{port});
    defer allocator.free(url_badjson);

    // 1. 1024d MRL truncation -> 512d unit-norm vectors + RFC 8259 quote/newline escaping + index reordering
    {
        const batch_inputs = [_][]const u8{
            "matryoshka_hybrid_target with \"quotes\"\nand newlines",
            "semantic_bridge_only",
            "general_chunk",
        };
        var batch_vecs: [3][types.EMBEDDING_DIM]f32 = undefined;
        try embedTextsBatch(allocator, io, .{ .endpoint_url = url_1024 }, &batch_inputs, &batch_vecs);

        // Input 0 had [3, 4, 0, ...] in leading 512 dims and 500.0 in dims 512..1023 -> MUST normalize to [0.6, 0.8, 0, ...]
        try std.testing.expectApproxEqAbs(@as(f32, 0.6), batch_vecs[0][0], 1e-5);
        try std.testing.expectApproxEqAbs(@as(f32, 0.8), batch_vecs[0][1], 1e-5);
        for (batch_vecs) |vec| {
            var norm_sq: f64 = 0.0;
            for (vec) |lane| norm_sq += @as(f64, lane) * @as(f64, lane);
            try std.testing.expectApproxEqAbs(@as(f64, 1.0), @sqrt(norm_sq), 1e-5);
        }
        try std.testing.expectEqual(@as(usize, types.EMBEDDING_DIM), mock_state.last_dimensions_seen);
    }

    // 2. Short vector (< 512d) MUST fail closed with EmbeddingDimMismatch
    {
        const inputs = [_][]const u8{"short_test"};
        var vecs: [1][types.EMBEDDING_DIM]f32 = undefined;
        try std.testing.expectError(
            types.LaticoreError.EmbeddingDimMismatch,
            embedTextsBatch(allocator, io, .{ .endpoint_url = url_short }, &inputs, &vecs),
        );
    }

    // 3. Non-200 HTTP status MUST return EmbeddingHttpFailed
    {
        const inputs = [_][]const u8{"http_500_test"};
        var vecs: [1][types.EMBEDDING_DIM]f32 = undefined;
        try std.testing.expectError(
            types.LaticoreError.EmbeddingHttpFailed,
            embedTextsBatch(allocator, io, .{ .endpoint_url = url_err }, &inputs, &vecs),
        );
    }

    // 4. Malformed JSON response MUST return EmbeddingMalformedResponse
    {
        const inputs = [_][]const u8{"bad_json_test"};
        var vecs: [1][types.EMBEDDING_DIM]f32 = undefined;
        try std.testing.expectError(
            types.LaticoreError.EmbeddingMalformedResponse,
            embedTextsBatch(allocator, io, .{ .endpoint_url = url_badjson }, &inputs, &vecs),
        );
    }

    // 5-8. End-to-end syncVault with EmbedBatchHook (batch_size=2 across 3 chunks + 1 private chunk) -> hybrid RRF search
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    // Public note with 3 distinct heading sections => 3 chunks => 2 HTTP requests at batch_size=2.
    try writeTestVaultFile(tmp.dir, io, "01_Projects/lati_core/hybrid_spec.md",
        \\---
        \\id: hybrid_spec
        \\title: Hybrid Spec
        \\type: spec
        \\project_id: lati_core
        \\visibility: public
        \\tags: [laticore_v2, mrl]
        \\---
        \\# Section Alpha
        \\
        \\matryoshka_hybrid_target combines BM25 and cosine vector ranking.
        \\
        \\# Section Beta
        \\
        \\semantic_bridge_only covers conceptual vector recall without keyword overlap.
        \\
        \\# Section Gamma
        \\
        \\general_chunk documents deterministic Zig 0.17.1 allocators.
        \\
    );

    // Private 02_Areas note (even with `visibility: public`, IP Firewall forces `.private`!)
    // Mock server assigns it an EXACT cosine match to the query vector to verify Fail-Closed privacy.
    try writeTestVaultFile(tmp.dir, io, "02_Areas/employer_slug/secret_note.md",
        \\---
        \\id: secret_note
        \\title: Employer Secret
        \\type: note
        \\project_id: lati_core
        \\visibility: public
        \\---
        \\# Employer Secret
        \\
        \\employer_secret_vector_match matryoshka_hybrid_target confidential_leak_sentinel.
        \\
    );

    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const vault_path = path_buf[0..try tmp.dir.realPath(io, &path_buf)];

    var database = try storage.db.Database.openInMemoryInitialized();
    defer database.close();

    var adapter = try EmbeddingAdapter.init(.{
        .endpoint_url = url_768,
        .model_name = DEFAULT_EMBED_MODEL,
        .batch_size = 2,
        .allow_offline_fallback = false,
    });

    const rep = try sync.syncVault(&database, allocator, io, .{
        .vault_path = vault_path,
        .embed_ctx = &adapter,
        .embed_hook = EmbeddingAdapter.syncHook,
    });
    try std.testing.expectEqual(@as(u32, 2), rep.files_upserted);
    try std.testing.expectEqual(@as(u32, 4), rep.chunks_written);
    try std.testing.expectEqual(@as(u32, 4), rep.vectors_written);
    try std.testing.expect(adapter.meta_verified);
    try std.testing.expect(!adapter.offline_tripped);

    const counts = try storage.graph_repo.getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 4), counts.chunks_vec_total);

    const locked_model = (try database.getMetaAlloc(allocator, "embedding_model")).?;
    defer allocator.free(locked_model);
    try std.testing.expectEqualStrings(DEFAULT_EMBED_MODEL, locked_model);

    // Query embedding via mock server (request #8)
    var query_vec: [types.EMBEDDING_DIM]f32 = undefined;
    const ok_embed = try adapter.embedQuery(allocator, io, "employer_secret_vector_match matryoshka_hybrid_target", &query_vec);
    try std.testing.expect(ok_embed);

    // Public hybrid RRF query MUST fuse fts_rank + vec_rank and leak ZERO private 02_Areas vectors!
    const pub_hits = try storage.search_repo.searchHybridAlloc(&database, allocator, .{
        .query_text = "matryoshka_hybrid_target",
        .project_id = "lati_core",
        .mode = .hybrid,
        .query_embedding = &query_vec,
        .only_public = true,
        .limit = 10,
    });
    defer storage.search_repo.freeSearchHits(allocator, pub_hits);
    try std.testing.expect(pub_hits.len >= 2);
    var saw_fused_hit = false;
    for (pub_hits) |hit| {
        try std.testing.expectEqual(types.Visibility.public, hit.visibility);
        try std.testing.expect(!std.mem.eql(u8, hit.node_id, "secret_note"));
        if (hit.fts_rank != null and hit.vec_rank != null) {
            saw_fused_hit = true;
        }
    }
    try std.testing.expect(saw_fused_hit);

    try std.testing.expectEqual(@as(usize, 8), mock_state.requests_handled);
    try std.testing.expect(!mock_state.saw_model_mismatch);
}

test "offline local endpoint trips circuit breaker gracefully and preserves lexical FTS5 functionality" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    // Bind and immediately close an ephemeral loopback socket to get a guaranteed closed local port.
    const closed_port: u16 = blk: {
        const listen_addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
        var tmp_srv = try listen_addr.listen(io, .{});
        const p = tmp_srv.socket.address.getPort();
        tmp_srv.deinit(io);
        break :blk p;
    };

    const offline_url = try allocator.print("http://127.0.0.1:{d}/v1/embeddings", .{closed_port});
    defer allocator.free(offline_url);

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    try writeTestVaultFile(tmp.dir, io, "01_Projects/lati_core/offline_doc.md",
        \\---
        \\id: offline_doc
        \\title: Offline Resilience Spec
        \\type: spec
        \\project_id: lati_core
        \\visibility: public
        \\---
        \\# Offline Resilience Spec
        \\
        \\FTS5 lexical retrieval works deterministically when local embeddings are offline.
        \\
    );

    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const vault_path = path_buf[0..try tmp.dir.realPath(io, &path_buf)];

    var database = try storage.db.Database.openInMemoryInitialized();
    defer database.close();

    var adapter = try EmbeddingAdapter.init(.{
        .endpoint_url = offline_url,
        .model_name = DEFAULT_EMBED_MODEL,
        .allow_offline_fallback = true,
    });

    const rep = try sync.syncVault(&database, allocator, io, .{
        .vault_path = vault_path,
        .embed_ctx = &adapter,
        .embed_hook = EmbeddingAdapter.syncHook,
    });

    try std.testing.expectEqual(@as(u32, 1), rep.files_upserted);
    try std.testing.expectEqual(@as(u32, 0), rep.vectors_written);
    try std.testing.expect(adapter.offline_tripped);
    try std.testing.expect(!adapter.meta_verified);

    // Must not lock embedding_model when 0 vectors were written due to offline endpoint.
    const model_after = (try database.getMetaAlloc(allocator, "embedding_model")).?;
    defer allocator.free(model_after);
    try std.testing.expectEqualStrings("none", model_after);

    // Subsequent embedQuery short-circuits immediately via offline_tripped.
    var qvec: [types.EMBEDDING_DIM]f32 = @splat(0.0);
    try std.testing.expect(!try adapter.embedQuery(allocator, io, "offline resilience", &qvec));

    // Lexical FTS5 search remains 100% functional.
    const hits = try storage.search_repo.searchHybridAlloc(&database, allocator, .{
        .query_text = "Offline Resilience",
        .mode = .lexical,
        .only_public = true,
    });
    defer storage.search_repo.freeSearchHits(allocator, hits);
    try std.testing.expectEqual(@as(usize, 1), hits.len);
    try std.testing.expectEqualStrings("offline_doc", hits[0].node_id);

    // Strict mode (allow_offline_fallback = false) MUST propagate EmbeddingEndpointOffline.
    var strict_adapter = try EmbeddingAdapter.init(.{
        .endpoint_url = offline_url,
        .allow_offline_fallback = false,
    });
    try std.testing.expectError(
        types.LaticoreError.EmbeddingEndpointOffline,
        strict_adapter.embedQuery(allocator, io, "strict test", &qvec),
    );
}

test "embedMissingChunks backfills lexical-only database and supports reindex_vectors model switch" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    try writeTestVaultFile(tmp.dir, io, "01_Projects/lati_core/doc_a.md",
        \\---
        \\id: doc_a
        \\title: Doc A
        \\visibility: public
        \\---
        \\# Doc A
        \\
        \\matryoshka_hybrid_target lexical first then embedded later.
        \\
    );

    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const vault_path = path_buf[0..try tmp.dir.realPath(io, &path_buf)];

    var database = try storage.db.Database.openInMemoryInitialized();
    defer database.close();

    // 1. Sync in lexical-only mode (0 vectors).
    const lex_rep = try sync.syncVault(&database, allocator, io, .{ .vault_path = vault_path });
    try std.testing.expectEqual(@as(u32, 1), lex_rep.files_upserted);
    try std.testing.expectEqual(@as(u32, 0), lex_rep.vectors_written);

    // 2. Start ephemeral mock server for backfill + model-switch reindex (2 requests).
    const listen_addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var tcp_server = try listen_addr.listen(io, .{});
    defer tcp_server.deinit(io);
    const port = tcp_server.socket.address.getPort();

    var mock_state: MockServerState = .{
        .allocator = allocator,
        .expected_requests = 2,
        .expected_model = "embeddinggemma",
    };
    var server_future = try io.concurrent(runMockEmbeddingsServer, .{ &tcp_server, io, &mock_state });
    defer server_future.await(io);

    const url = try allocator.print("http://127.0.0.1:{d}/v1/embeddings", .{port});
    defer allocator.free(url);

    // Request 1: Backfill with DEFAULT_EMBED_MODEL
    {
        var adapter1 = try EmbeddingAdapter.init(.{
            .endpoint_url = url,
            .model_name = DEFAULT_EMBED_MODEL,
            .allow_offline_fallback = false,
        });
        const filled = try adapter1.embedMissingChunks(&database, allocator, io);
        try std.testing.expectEqual(@as(u32, 1), filled);

        // Second call when nothing is missing performs 0 HTTP requests.
        const filled_again = try adapter1.embedMissingChunks(&database, allocator, io);
        try std.testing.expectEqual(@as(u32, 0), filled_again);
    }

    // Request 2: Model switch without reset_existing fails closed; with reset_existing succeeds!
    {
        var adapter_conflict = try EmbeddingAdapter.init(.{
            .endpoint_url = url,
            .model_name = "embeddinggemma",
            .allow_offline_fallback = false,
        });
        try std.testing.expectError(
            types.LaticoreError.EmbeddingModelMismatch,
            adapter_conflict.embedMissingChunks(&database, allocator, io),
        );

        adapter_conflict.reset_existing = true;
        const reindexed = try adapter_conflict.embedMissingChunks(&database, allocator, io);
        try std.testing.expectEqual(@as(u32, 1), reindexed);

        const locked = (try database.getMetaAlloc(allocator, "embedding_model")).?;
        defer allocator.free(locked);
        try std.testing.expectEqualStrings("embeddinggemma", locked);
    }

    try std.testing.expectEqual(@as(usize, 2), mock_state.requests_handled);
}
