// =============================================================================
// [MODULE_NAME]: watch_win.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Windows NT Directory Watchdog
// [INTENT]: Native Windows NtNotifyChangeDirectoryFileEx recursive vault watcher with coalescing debounce and noise rejection.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");
const builtin = @import("builtin");
const storage = @import("storage");
const sync = @import("sync.zig");

pub const FILE_ACTION_ADDED: u32 = 0x00000001;
pub const FILE_ACTION_REMOVED: u32 = 0x00000002;
pub const FILE_ACTION_MODIFIED: u32 = 0x00000003;
pub const FILE_ACTION_RENAMED_OLD_NAME: u32 = 0x00000004;
pub const FILE_ACTION_RENAMED_NEW_NAME: u32 = 0x00000005;

pub const DEFAULT_DEBOUNCE_MS: u32 = 2500;
pub const MIN_CLI_DEBOUNCE_MS: u32 = 2000;
pub const MAX_CLI_DEBOUNCE_MS: u32 = 5000;

const NOTIFY_BUF_BYTES: usize = 16384;
/// Any UTF-16LE `FileName` inside a 16 KB `notify_buf` has at most `NOTIFY_BUF_BYTES / 2` code units,
/// which encodes to at most `(NOTIFY_BUF_BYTES / 2) * 3 = 24576` WTF-8 bytes on the stack.
const WTF8_PATH_SCRATCH_BYTES: usize = (NOTIFY_BUF_BYTES / 2) * 3;

pub const OnSyncCallback = *const fn (
    ctx: *anyopaque,
    report: sync.SyncReport,
    is_initial: bool,
) anyerror!void;

pub const WatchConfig = struct {
    sync_options: sync.SyncOptions,
    /// Coalescing quiet window in milliseconds (default 2500 ms within the 2000..5000 ms spec band;
    /// unit tests may set e.g. 150-180 ms for fast deterministic test execution).
    debounce_ms: u32 = DEFAULT_DEBOUNCE_MS,
    /// Perform an initial baseline `syncVault` immediately before entering the NT watch loop.
    run_initial_sync: bool = true,
    /// Optional bound for deterministic test termination after N triggered sync passes (`null` = run indefinitely).
    max_triggered_syncs: ?u32 = null,
    /// Optional maximum idle wait timeout in milliseconds for tests (`null` = infinite wait).
    max_idle_wait_ms: ?u32 = null,
    /// Optional callback context invoked after each completed sync pass.
    on_sync_ctx: ?*anyopaque = null,
    /// Optional callback invoked after each completed sync pass.
    on_sync_callback: ?OnSyncCallback = null,
};

pub const WatchStats = struct {
    initial_sync_ran: bool = false,
    raw_nt_events_seen: u32 = 0,
    ignored_noise_events: u32 = 0,
    triggered_sync_runs: u32 = 0,
};

/// [INTENT]: Determines deterministically whether a vault-relative notification path should arm an incremental sync.
/// [ASSUMES]: `rel_path` is a UTF-8/WTF-8 vault-relative path using either `\` or `/` separators.
/// [ASSERTS]: Rejects empty paths, non-`.md` files, hidden dotfiles, and any path traversing excluded directories (`00_Inbox`, `88_Directives`, `.obsidian`, `.git`, `.stfolder`, `.stversions`, etc.) with zero heap allocations.
/// [RETURNS]: `true` if the path represents a watched `.md` document outside excluded directories, otherwise `false`.
pub fn shouldTriggerSyncForRelPath(rel_path: []const u8) bool {
    var trimmed = rel_path;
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

    if (trimmed.len == 0) return false;
    const last_byte = trimmed[trimmed.len - 1];
    if (last_byte == '/' or last_byte == '\\') return false;

    var it = std.mem.tokenizeAny(u8, trimmed, "/\\");
    var last_segment: []const u8 = "";
    var has_segment = false;

    while (it.next()) |segment| {
        if (has_segment) {
            if (sync.isExcludedDir(last_segment)) {
                return false;
            }
        }
        last_segment = segment;
        has_segment = true;
    }

    if (!has_segment) return false;
    return isWatchedMarkdownFilename(last_segment);
}

fn isWatchedMarkdownFilename(basename: []const u8) bool {
    if (basename.len <= 3) return false;
    if (basename[0] == '.') return false;
    return std.ascii.eqlIgnoreCase(basename[basename.len - 3 ..], ".md");
}

fn isRelevantFileAction(action: u32) bool {
    return switch (action) {
        FILE_ACTION_ADDED,
        FILE_ACTION_REMOVED,
        FILE_ACTION_MODIFIED,
        FILE_ACTION_RENAMED_OLD_NAME,
        FILE_ACTION_RENAMED_NEW_NAME,
        => true,
        else => false,
    };
}

/// [INTENT]: Runs the native Windows `NtNotifyChangeDirectoryFileEx` event + coalescing debounce loop over `config.sync_options.vault_path`.
/// [ASSUMES]: `database` is open and schema-initialized (`initSchema()`), and `config.sync_options.vault_path` is an existing readable directory.
/// [ASSERTS]: Strictly read-only over the vault; cancels and drains any pending kernel I/O before returning (`NtCancelIoFileEx` + `NtWaitForSingleObject`); returns `error.UnsupportedPlatform` on non-Windows targets.
/// [RETURNS]: Populated `WatchStats` summarizing baseline sync, raw NT notifications, ignored noise events, and coalesced sync executions.
pub fn watchVault(
    database: *storage.db.Database,
    allocator: std.mem.Allocator,
    io: std.Io,
    config: WatchConfig,
) !WatchStats {
    if (comptime builtin.os.tag != .windows) {
        return error.UnsupportedPlatform;
    }
    return try watchVaultWindows(database, allocator, io, config);
}

const WinImpl = if (builtin.os.tag == .windows) struct {
    const windows = std.os.windows;

    const completion_filter: windows.FILE.NOTIFY.CHANGE = .{
        .FILE_NAME = true,
        .DIR_NAME = true,
        .SIZE = true,
        .LAST_WRITE = true,
        .CREATION = true,
    };

    const ArmResult = enum {
        pending,
        completed_sync,
    };

    fn openAsyncReadOnlyDirHandle(vault_dir: std.Io.Dir) !windows.HANDLE {
        // `std.Io.Dir.openDir` opens Windows directories with `FILE_SYNCHRONOUS_IO_NONALERT`.
        // Reopen the exact same directory object relative to `vault_dir.handle` with empty
        // `ObjectName` and `.IO = .ASYNCHRONOUS` + read-only list/traverse rights so
        // `NtNotifyChangeDirectoryFileEx` always supports asynchronous event completion
        // and deterministic `NtCancelIoFileEx` teardown.
        var watch_handle: windows.HANDLE = undefined;
        var open_iosb: windows.IO_STATUS_BLOCK = undefined;
        const obj_attr: windows.OBJECT.ATTRIBUTES = .{
            .RootDirectory = vault_dir.handle,
        };
        const open_rc = windows.ntdll.NtOpenFile(
            &watch_handle,
            .{
                .SPECIFIC = .{ .FILE_DIRECTORY = .{
                    .LIST = true,
                    .READ_ATTRIBUTES = true,
                    .TRAVERSE = true,
                } },
                .STANDARD = .{ .RIGHTS = .READ },
            },
            &obj_attr,
            &open_iosb,
            .VALID_FLAGS,
            .{
                .DIRECTORY_FILE = true,
                .IO = .ASYNCHRONOUS,
                .OPEN_FOR_BACKUP_INTENT = true,
            },
        );
        if (open_rc != .SUCCESS) return error.SystemResources;
        return watch_handle;
    }

    fn armDirectoryWatch(
        watch_handle: windows.HANDLE,
        event_handle: windows.HANDLE,
        iosb: *windows.IO_STATUS_BLOCK,
        notify_buf: []align(@alignOf(windows.FILE.NOTIFY.INFORMATION)) u8,
    ) !ArmResult {
        var zero_timeout: windows.LARGE_INTEGER = 0;
        _ = windows.ntdll.NtWaitForSingleObject(event_handle, .FALSE, &zero_timeout);

        iosb.* = std.mem.zeroes(windows.IO_STATUS_BLOCK);
        const rc = windows.ntdll.NtNotifyChangeDirectoryFileEx(
            watch_handle,
            event_handle,
            null,
            null,
            iosb,
            @ptrCast(notify_buf.ptr),
            @intCast(notify_buf.len),
            completion_filter,
            .TRUE,
            .Notify,
        );
        return switch (rc) {
            .PENDING => .pending,
            .SUCCESS => .completed_sync,
            else => error.SystemResources,
        };
    }

    fn cancelPendingWatchIo(
        watch_handle: windows.HANDLE,
        event_handle: windows.HANDLE,
        iosb: *windows.IO_STATUS_BLOCK,
    ) void {
        var cancel_iosb: windows.IO_STATUS_BLOCK = undefined;
        const cancel_rc = windows.ntdll.NtCancelIoFileEx(watch_handle, iosb, &cancel_iosb);
        switch (cancel_rc) {
            .SUCCESS, .PENDING, .NOT_FOUND => {
                // Drain until the kernel finishes writing `iosb` and `notify_buf` and signals `event_handle`.
                _ = windows.ntdll.NtWaitForSingleObject(event_handle, .FALSE, null);
            },
            else => {},
        }
    }

    fn processNotifyBuffer(
        notify_buf: []align(@alignOf(windows.FILE.NOTIFY.INFORMATION)) u8,
        iosb: *const windows.IO_STATUS_BLOCK,
        stats: *WatchStats,
    ) bool {
        if (iosb.u.Status == .NOTIFY_ENUM_DIR or iosb.Information == 0) {
            // Kernel buffer overflow or empty overflow signal: treat vault as dirty so zero edits are missed.
            stats.raw_nt_events_seen += 1;
            return true;
        }
        if (iosb.u.Status != .SUCCESS) {
            return false;
        }

        const valid_len: usize = @min(@as(usize, @intCast(iosb.Information)), notify_buf.len);
        var it: windows.FileInformationIterator(windows.FILE.NOTIFY.INFORMATION) = .{
            .buf = notify_buf[0..valid_len],
        };
        var path_buf: [WTF8_PATH_SCRATCH_BYTES]u8 = undefined;
        var saw_relevant = false;

        while (it.next()) |info| {
            stats.raw_nt_events_seen += 1;
            if (!isRelevantFileAction(info.Action)) {
                stats.ignored_noise_events += 1;
                continue;
            }

            const name_w = info.fileName();
            if (name_w.len == 0) {
                stats.ignored_noise_events += 1;
                continue;
            }
            if (name_w.len * 3 > path_buf.len) {
                // Fail-safe on abnormally long path: arm sync rather than dropping an event.
                saw_relevant = true;
                continue;
            }

            const wtf8_len = std.unicode.wtf16LeToWtf8(&path_buf, name_w);
            const rel_path = path_buf[0..wtf8_len];
            if (shouldTriggerSyncForRelPath(rel_path)) {
                saw_relevant = true;
            } else {
                stats.ignored_noise_events += 1;
            }
        }

        return saw_relevant;
    }

    fn runWatchLoop(
        database: *storage.db.Database,
        allocator: std.mem.Allocator,
        io: std.Io,
        config: WatchConfig,
    ) !WatchStats {
        var stats: WatchStats = .{};
        const effective_debounce_ms: u32 = @max(config.debounce_ms, 1);

        var vault_dir = try std.Io.Dir.cwd().openDir(io, config.sync_options.vault_path, .{ .iterate = true });
        defer vault_dir.close(io);

        const watch_handle = try openAsyncReadOnlyDirHandle(vault_dir);
        defer windows.CloseHandle(watch_handle);

        var event_handle: windows.HANDLE = undefined;
        const desired_access: windows.ACCESS_MASK = .{ .GENERIC = .{ .ALL = true } };
        const create_rc = windows.ntdll.NtCreateEvent(
            &event_handle,
            desired_access,
            null,
            .Synchronization,
            .FALSE,
        );
        if (create_rc != .SUCCESS) return error.SystemResources;
        defer windows.CloseHandle(event_handle);

        var notify_buf: [NOTIFY_BUF_BYTES]u8 align(@alignOf(windows.FILE.NOTIFY.INFORMATION)) = undefined;
        var iosb: windows.IO_STATUS_BLOCK = undefined;
        var watch_armed: bool = false;
        defer if (watch_armed) {
            cancelPendingWatchIo(watch_handle, event_handle, &iosb);
        };

        // Arm the async NT directory watch BEFORE running the optional baseline sync so no
        // mutations occurring while the initial scan executes can fall between scan and watch.
        var pending_dirty: bool = false;
        const debounce_dur: std.Io.Duration = .fromMilliseconds(@intCast(effective_debounce_ms));
        var debounce_deadline: std.Io.Timestamp = std.Io.Clock.awake.now(io);

        switch (try armDirectoryWatch(watch_handle, event_handle, &iosb, &notify_buf)) {
            .pending => watch_armed = true,
            .completed_sync => {
                watch_armed = false;
                if (processNotifyBuffer(&notify_buf, &iosb, &stats)) {
                    pending_dirty = true;
                    debounce_deadline = std.Io.Clock.awake.now(io).addDuration(debounce_dur);
                }
            },
        }

        if (config.run_initial_sync) {
            const init_report = try sync.syncVault(database, allocator, io, config.sync_options);
            stats.initial_sync_ran = true;
            if (config.on_sync_callback) |cb| {
                if (config.on_sync_ctx) |ctx| {
                    try cb(ctx, init_report, true);
                }
            }
        }

        if (config.max_triggered_syncs) |max_syncs| {
            if (max_syncs == 0) return stats;
        }

        var idle_deadline: ?std.Io.Timestamp = if (config.max_idle_wait_ms) |ms|
            std.Io.Clock.awake.now(io).addDuration(.fromMilliseconds(@intCast(ms)))
        else
            null;

        while (true) {
            if (pending_dirty) {
                const now = std.Io.Clock.awake.now(io);
                if (now.durationTo(debounce_deadline).toMilliseconds() <= 0) {
                    try executeTriggeredSync(database, allocator, io, config, &stats);
                    pending_dirty = false;
                    if (config.max_triggered_syncs) |max_syncs| {
                        if (stats.triggered_sync_runs >= max_syncs) break;
                    }
                    if (config.max_idle_wait_ms) |ms| {
                        idle_deadline = std.Io.Clock.awake.now(io).addDuration(.fromMilliseconds(@intCast(ms)));
                    }
                    continue;
                }
            }

            if (!watch_armed) {
                switch (try armDirectoryWatch(watch_handle, event_handle, &iosb, &notify_buf)) {
                    .pending => watch_armed = true,
                    .completed_sync => {
                        watch_armed = false;
                        if (processNotifyBuffer(&notify_buf, &iosb, &stats)) {
                            pending_dirty = true;
                            debounce_deadline = std.Io.Clock.awake.now(io).addDuration(debounce_dur);
                        }
                        continue;
                    },
                }
            }

            if (pending_dirty) {
                const now = std.Io.Clock.awake.now(io);
                const rem_ms = now.durationTo(debounce_deadline).toMilliseconds();
                if (rem_ms <= 0) {
                    try executeTriggeredSync(database, allocator, io, config, &stats);
                    pending_dirty = false;
                    if (config.max_triggered_syncs) |max_syncs| {
                        if (stats.triggered_sync_runs >= max_syncs) break;
                    }
                    if (config.max_idle_wait_ms) |ms| {
                        idle_deadline = std.Io.Clock.awake.now(io).addDuration(.fromMilliseconds(@intCast(ms)));
                    }
                    continue;
                }

                var rel_timeout: windows.LARGE_INTEGER = -10_000 * @as(i64, rem_ms);
                const wait_rc = windows.ntdll.NtWaitForSingleObject(event_handle, .FALSE, &rel_timeout);
                switch (wait_rc) {
                    .SUCCESS => {
                        watch_armed = false;
                        if (processNotifyBuffer(&notify_buf, &iosb, &stats)) {
                            // Coalesce burst writes by sliding the quiet-window deadline forward.
                            debounce_deadline = std.Io.Clock.awake.now(io).addDuration(debounce_dur);
                        }
                    },
                    .TIMEOUT => {
                        try executeTriggeredSync(database, allocator, io, config, &stats);
                        pending_dirty = false;
                        if (config.max_triggered_syncs) |max_syncs| {
                            if (stats.triggered_sync_runs >= max_syncs) break;
                        }
                        if (config.max_idle_wait_ms) |ms| {
                            idle_deadline = std.Io.Clock.awake.now(io).addDuration(.fromMilliseconds(@intCast(ms)));
                        }
                    },
                    else => return error.SystemResources,
                }
            } else {
                if (idle_deadline) |deadline| {
                    const now = std.Io.Clock.awake.now(io);
                    const rem_ms = now.durationTo(deadline).toMilliseconds();
                    if (rem_ms <= 0) break;

                    var rel_timeout: windows.LARGE_INTEGER = -10_000 * @as(i64, rem_ms);
                    const wait_rc = windows.ntdll.NtWaitForSingleObject(event_handle, .FALSE, &rel_timeout);
                    switch (wait_rc) {
                        .SUCCESS => {
                            watch_armed = false;
                            if (processNotifyBuffer(&notify_buf, &iosb, &stats)) {
                                pending_dirty = true;
                                debounce_deadline = std.Io.Clock.awake.now(io).addDuration(debounce_dur);
                            }
                        },
                        .TIMEOUT => break,
                        else => return error.SystemResources,
                    }
                } else {
                    const wait_rc = windows.ntdll.NtWaitForSingleObject(event_handle, .FALSE, null);
                    switch (wait_rc) {
                        .SUCCESS => {
                            watch_armed = false;
                            if (processNotifyBuffer(&notify_buf, &iosb, &stats)) {
                                pending_dirty = true;
                                debounce_deadline = std.Io.Clock.awake.now(io).addDuration(debounce_dur);
                            }
                        },
                        else => return error.SystemResources,
                    }
                }
            }
        }

        return stats;
    }

    fn executeTriggeredSync(
        database: *storage.db.Database,
        allocator: std.mem.Allocator,
        io: std.Io,
        config: WatchConfig,
        stats: *WatchStats,
    ) !void {
        const report = try sync.syncVault(database, allocator, io, config.sync_options);
        stats.triggered_sync_runs += 1;
        if (config.on_sync_callback) |cb| {
            if (config.on_sync_ctx) |ctx| {
                try cb(ctx, report, false);
            }
        }
    }
} else struct {};

fn watchVaultWindows(
    database: *storage.db.Database,
    allocator: std.mem.Allocator,
    io: std.Io,
    config: WatchConfig,
) !WatchStats {
    return try WinImpl.runWatchLoop(database, allocator, io, config);
}

// =============================================================================
// Unit & Integration Tests
// =============================================================================

fn writeTestFile(dir: std.Io.Dir, io: std.Io, sub_path: []const u8, content: []const u8) !void {
    if (std.Io.Dir.path.dirname(sub_path)) |parent| {
        if (parent.len > 0) {
            try dir.createDirPath(io, parent);
        }
    }
    var file = try dir.createFile(io, sub_path, .{ .truncate = true });
    defer file.close(io);
    try file.writeStreamingAll(io, content);
}

test "shouldTriggerSyncForRelPath accepts valid Markdown paths and rejects excluded directories and noise" {
    try std.testing.expect(shouldTriggerSyncForRelPath("01_Projects\\lati_core\\SPEC.MD"));
    try std.testing.expect(shouldTriggerSyncForRelPath("01_Projects/lati_core/spec.md"));
    try std.testing.expect(shouldTriggerSyncForRelPath("02_Areas\\career\\log.md"));
    try std.testing.expect(shouldTriggerSyncForRelPath("03_Resources/zig/notes.Md"));
    try std.testing.expect(shouldTriggerSyncForRelPath("99_Global_Specs\\03_SYSTEM_TOPOLOGY.md"));
    try std.testing.expect(shouldTriggerSyncForRelPath("root_note.md"));
    try std.testing.expect(shouldTriggerSyncForRelPath(".\\01_Projects\\p1\\doc.md"));

    // Excluded directories (both slash directions and nested)
    try std.testing.expect(!shouldTriggerSyncForRelPath(".obsidian\\workspace.json"));
    try std.testing.expect(!shouldTriggerSyncForRelPath(".obsidian\\plugins\\notes.md"));
    try std.testing.expect(!shouldTriggerSyncForRelPath("00_Inbox\\note.md"));
    try std.testing.expect(!shouldTriggerSyncForRelPath("00_inbox/deep/note.md"));
    try std.testing.expect(!shouldTriggerSyncForRelPath("88_Directives\\01_CYCLE.md"));
    try std.testing.expect(!shouldTriggerSyncForRelPath("88_directives/plan.md"));
    try std.testing.expect(!shouldTriggerSyncForRelPath(".git\\COMMIT_EDITMSG"));
    try std.testing.expect(!shouldTriggerSyncForRelPath(".git/refs/heads/main.md"));
    try std.testing.expect(!shouldTriggerSyncForRelPath(".stfolder\\sync.md"));
    try std.testing.expect(!shouldTriggerSyncForRelPath(".stversions\\old.md"));
    try std.testing.expect(!shouldTriggerSyncForRelPath("01_Projects\\.hidden\\secret.md"));
    try std.testing.expect(!shouldTriggerSyncForRelPath("01_Projects\\node_modules\\pkg\\README.md"));

    // Non-Markdown files, swap files, dotfiles, and bare directory paths
    try std.testing.expect(!shouldTriggerSyncForRelPath("01_Projects\\lati_core\\draft.tmp"));
    try std.testing.expect(!shouldTriggerSyncForRelPath("01_Projects\\lati_core\\notes.md.tmp"));
    try std.testing.expect(!shouldTriggerSyncForRelPath("01_Projects\\lati_core\\notes.md.swp"));
    try std.testing.expect(!shouldTriggerSyncForRelPath("01_Projects\\lati_core\\notes.md~"));
    try std.testing.expect(!shouldTriggerSyncForRelPath("01_Projects\\lati_core\\.hidden.md"));
    try std.testing.expect(!shouldTriggerSyncForRelPath("01_Projects\\lati_core\\.md"));
    try std.testing.expect(!shouldTriggerSyncForRelPath("01_Projects\\lati_core\\"));
    try std.testing.expect(!shouldTriggerSyncForRelPath(""));

    // Action helper sanity
    try std.testing.expect(isRelevantFileAction(FILE_ACTION_ADDED));
    try std.testing.expect(isRelevantFileAction(FILE_ACTION_REMOVED));
    try std.testing.expect(isRelevantFileAction(FILE_ACTION_MODIFIED));
    try std.testing.expect(isRelevantFileAction(FILE_ACTION_RENAMED_OLD_NAME));
    try std.testing.expect(isRelevantFileAction(FILE_ACTION_RENAMED_NEW_NAME));
    try std.testing.expect(!isRelevantFileAction(0));
}

test "watchVault live Windows NT detects create, modify, delete, coalesces burst, and tears down cleanly" {
    if (builtin.os.tag != .windows) return error.SkipZigTest;

    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    try writeTestFile(tmp.dir, io, "01_Projects/p1/doc1.md",
        \\---
        \\id: doc1
        \\title: Doc 1 Initial
        \\visibility: private
        \\---
        \\# Doc 1 Initial
        \\
        \\Baseline body token_initial_v1.
        \\
    );
    try writeTestFile(tmp.dir, io, "00_Inbox/ignored.md", "# Inbox Ignored\n");
    try writeTestFile(tmp.dir, io, ".obsidian/workspace.json", "{\"v\":0}");

    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const path_len = try tmp.dir.realPath(io, &path_buf);
    const vault_path = path_buf[0..path_len];

    var database = try storage.db.Database.openInMemoryInitialized();
    defer database.close();

    const Producer = struct {
        fn run(dir: std.Io.Dir, task_io: std.Io) anyerror!void {
            // Wait for watcher to arm & run baseline sync.
            try task_io.sleep(.fromMilliseconds(60), .awake);

            // Phase 1: excluded noise + non-.md swap files (must NOT trigger sync).
            try writeTestFile(dir, task_io, ".obsidian/workspace.json", "{\"v\":1}");
            try writeTestFile(dir, task_io, "00_Inbox/ignored.md", "# Inbox Ignored v2\n");
            try writeTestFile(dir, task_io, ".git/index.lock", "lock");
            try writeTestFile(dir, task_io, "01_Projects/p1/swap.md.tmp", "tmp");

            // Phase 2: rapid burst (modify doc1.md + create doc2.md) -> must coalesce into 1 sync!
            try writeTestFile(dir, task_io, "01_Projects/p1/doc1.md",
                \\---
                \\id: doc1
                \\title: Doc 1 Updated
                \\visibility: private
                \\---
                \\# Doc 1 Updated
                \\
                \\Burst update token_updated_v2.
                \\
            );
            try task_io.sleep(.fromMilliseconds(15), .awake);
            try writeTestFile(dir, task_io, "01_Projects/p1/doc2.md",
                \\---
                \\id: doc2
                \\title: Doc 2 Created
                \\visibility: public
                \\---
                \\# Doc 2 Created
                \\
                \\Created during burst token_created_doc2.
                \\
            );

            // Wait past the 160 ms quiet window so Sync #1 completes, then delete doc2.md for Sync #2.
            try task_io.sleep(.fromMilliseconds(320), .awake);
            try dir.deleteFile(task_io, "01_Projects/p1/doc2.md");
        }
    };

    var producer_future = try io.concurrent(Producer.run, .{ tmp.dir, io });
    defer _ = producer_future.cancel(io) catch {};

    const stats = try watchVault(&database, allocator, io, .{
        .sync_options = .{ .vault_path = vault_path },
        .debounce_ms = 160,
        .run_initial_sync = true,
        .max_triggered_syncs = 2,
        .max_idle_wait_ms = 4000,
    });

    try producer_future.await(io);

    try std.testing.expect(stats.initial_sync_ran);
    try std.testing.expectEqual(@as(u32, 2), stats.triggered_sync_runs);
    try std.testing.expect(stats.raw_nt_events_seen >= 3);
    try std.testing.expect(stats.ignored_noise_events >= 1);

    // After Sync #1 (create doc2 + update doc1) and Sync #2 (delete doc2), only updated doc1 remains.
    const counts = try storage.graph_repo.getLatticeCounts(&database);
    try std.testing.expectEqual(@as(u32, 1), counts.nodes_total);

    const updated_hits = try storage.search_repo.searchHybridAlloc(&database, allocator, .{
        .query_text = "token_updated_v2",
        .mode = .lexical,
        .only_public = false,
    });
    defer storage.search_repo.freeSearchHits(allocator, updated_hits);
    try std.testing.expectEqual(@as(usize, 1), updated_hits.len);
    try std.testing.expectEqualStrings("doc1", updated_hits[0].node_id);

    const deleted_hits = try storage.search_repo.searchHybridAlloc(&database, allocator, .{
        .query_text = "token_created_doc2",
        .mode = .lexical,
        .only_public = false,
    });
    defer storage.search_repo.freeSearchHits(allocator, deleted_hits);
    try std.testing.expectEqual(@as(usize, 0), deleted_hits.len);

    try storage.search_repo.integrityCheckFts(&database);
}

test "watchVault ignores pure excluded-directory noise and exits cleanly on idle timeout" {
    if (builtin.os.tag != .windows) return error.SkipZigTest;

    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    try writeTestFile(tmp.dir, io, "01_Projects/p1/base.md",
        \\---
        \\id: base
        \\title: Base
        \\visibility: private
        \\---
        \\# Base
        \\
    );

    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const path_len = try tmp.dir.realPath(io, &path_buf);
    const vault_path = path_buf[0..path_len];

    var database = try storage.db.Database.openInMemoryInitialized();
    defer database.close();

    const NoiseWriter = struct {
        fn run(dir: std.Io.Dir, task_io: std.Io) anyerror!void {
            try task_io.sleep(.fromMilliseconds(40), .awake);
            try writeTestFile(dir, task_io, ".obsidian/workspace.json", "{\"open\":true}");
            try writeTestFile(dir, task_io, "00_Inbox/scratch.md", "# Scratch\n");
            try writeTestFile(dir, task_io, "88_Directives/internal.md", "# Internal\n");
            try writeTestFile(dir, task_io, "01_Projects/p1/draft.tmp", "tmp");
        }
    };

    var noise_future = try io.concurrent(NoiseWriter.run, .{ tmp.dir, io });
    defer _ = noise_future.cancel(io) catch {};

    const stats = try watchVault(&database, allocator, io, .{
        .sync_options = .{ .vault_path = vault_path },
        .debounce_ms = 120,
        .run_initial_sync = true,
        .max_triggered_syncs = 1,
        .max_idle_wait_ms = 260,
    });

    try noise_future.await(io);

    try std.testing.expect(stats.initial_sync_ran);
    try std.testing.expectEqual(@as(u32, 0), stats.triggered_sync_runs);
    try std.testing.expect(stats.ignored_noise_events >= 1);
}
