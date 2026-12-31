// =============================================================================
// [MODULE_NAME]: sqlite3.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / C-ABI Interop
// [INTENT]: Hand-written C-ABI bindings and safe slice wrappers for static SQLite 3.53.4 and sqlite-vec v0.1.9.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");

pub const sqlite3 = opaque {};
pub const sqlite3_stmt = opaque {};
pub const sqlite3_api_routines = opaque {};
pub const DestructorType = ?*const fn (?*anyopaque) callconv(.c) void;

/// Equivalent to `((sqlite3_destructor_type)-1)` — instructs SQLite to copy transient Zig slices immediately.
pub const SQLITE_TRANSIENT: DestructorType = @ptrFromInt(std.math.maxInt(usize));
pub const SQLITE_STATIC: DestructorType = null;

pub const SQLITE_OK: c_int = 0;
pub const SQLITE_ERROR: c_int = 1;
pub const SQLITE_BUSY: c_int = 5;
pub const SQLITE_READONLY: c_int = 8;
pub const SQLITE_CONSTRAINT: c_int = 19;
pub const SQLITE_MISUSE: c_int = 21;
pub const SQLITE_ROW: c_int = 100;
pub const SQLITE_DONE: c_int = 101;

pub const SQLITE_OPEN_READONLY: c_int = 0x00000001;
pub const SQLITE_OPEN_READWRITE: c_int = 0x00000002;
pub const SQLITE_OPEN_CREATE: c_int = 0x00000004;
pub const SQLITE_OPEN_URI: c_int = 0x00000040;
pub const SQLITE_OPEN_MEMORY: c_int = 0x00000080;
pub const SQLITE_OPEN_NOMUTEX: c_int = 0x00008000;

pub const SQLITE_INTEGER: c_int = 1;
pub const SQLITE_FLOAT: c_int = 2;
pub const SQLITE_TEXT: c_int = 3;
pub const SQLITE_BLOB: c_int = 4;
pub const SQLITE_NULL: c_int = 5;

pub extern "c" fn sqlite3_libversion() [*:0]const u8;
pub extern "c" fn sqlite3_libversion_number() c_int;
pub extern "c" fn sqlite3_auto_extension(xEntryPoint: *const anyopaque) c_int;
pub extern "c" fn sqlite3_vec_init(
    db: ?*sqlite3,
    pzErrMsg: ?*[*:0]u8,
    pApi: ?*const sqlite3_api_routines,
) callconv(.c) c_int;

pub extern "c" fn sqlite3_open_v2(
    filename: [*:0]const u8,
    ppDb: *?*sqlite3,
    flags: c_int,
    zVfs: ?[*:0]const u8,
) c_int;
pub extern "c" fn sqlite3_close_v2(db: ?*sqlite3) c_int;
pub extern "c" fn sqlite3_errmsg(db: ?*sqlite3) [*:0]const u8;
pub extern "c" fn sqlite3_errcode(db: ?*sqlite3) c_int;
pub extern "c" fn sqlite3_extended_errcode(db: ?*sqlite3) c_int;
pub extern "c" fn sqlite3_free(ptr: ?*anyopaque) void;
pub extern "c" fn sqlite3_changes(db: ?*sqlite3) c_int;
pub extern "c" fn sqlite3_total_changes(db: ?*sqlite3) c_int;
pub extern "c" fn sqlite3_last_insert_rowid(db: ?*sqlite3) i64;

pub extern "c" fn sqlite3_exec(
    db: ?*sqlite3,
    sql: [*:0]const u8,
    callback: ?*const fn (?*anyopaque, c_int, [*]?[*:0]u8, [*]?[*:0]u8) callconv(.c) c_int,
    arg: ?*anyopaque,
    errmsg: ?*?[*:0]u8,
) c_int;

pub extern "c" fn sqlite3_prepare_v2(
    db: ?*sqlite3,
    zSql: [*]const u8,
    nByte: c_int,
    ppStmt: *?*sqlite3_stmt,
    pzTail: ?*[*]const u8,
) c_int;
pub extern "c" fn sqlite3_step(pStmt: ?*sqlite3_stmt) c_int;
pub extern "c" fn sqlite3_reset(pStmt: ?*sqlite3_stmt) c_int;
pub extern "c" fn sqlite3_clear_bindings(pStmt: ?*sqlite3_stmt) c_int;
pub extern "c" fn sqlite3_finalize(pStmt: ?*sqlite3_stmt) c_int;

pub extern "c" fn sqlite3_bind_int(pStmt: ?*sqlite3_stmt, index: c_int, value: c_int) c_int;
pub extern "c" fn sqlite3_bind_int64(pStmt: ?*sqlite3_stmt, index: c_int, value: i64) c_int;
pub extern "c" fn sqlite3_bind_double(pStmt: ?*sqlite3_stmt, index: c_int, value: f64) c_int;
pub extern "c" fn sqlite3_bind_null(pStmt: ?*sqlite3_stmt, index: c_int) c_int;
pub extern "c" fn sqlite3_bind_text(
    pStmt: ?*sqlite3_stmt,
    index: c_int,
    value: [*]const u8,
    nBytes: c_int,
    destructor: DestructorType,
) c_int;
pub extern "c" fn sqlite3_bind_blob(
    pStmt: ?*sqlite3_stmt,
    index: c_int,
    value: ?*const anyopaque,
    nBytes: c_int,
    destructor: DestructorType,
) c_int;

pub extern "c" fn sqlite3_column_type(pStmt: ?*sqlite3_stmt, iCol: c_int) c_int;
pub extern "c" fn sqlite3_column_count(pStmt: ?*sqlite3_stmt) c_int;
pub extern "c" fn sqlite3_column_int(pStmt: ?*sqlite3_stmt, iCol: c_int) c_int;
pub extern "c" fn sqlite3_column_int64(pStmt: ?*sqlite3_stmt, iCol: c_int) i64;
pub extern "c" fn sqlite3_column_double(pStmt: ?*sqlite3_stmt, iCol: c_int) f64;
pub extern "c" fn sqlite3_column_bytes(pStmt: ?*sqlite3_stmt, iCol: c_int) c_int;
pub extern "c" fn sqlite3_column_text(pStmt: ?*sqlite3_stmt, iCol: c_int) ?[*]const u8;
pub extern "c" fn sqlite3_column_blob(pStmt: ?*sqlite3_stmt, iCol: c_int) ?*const anyopaque;

pub const BindError = error{SqliteBindFailed};

/// [INTENT]: Binds a UTF-8 Zig slice to a 1-based SQLite parameter index using `SQLITE_TRANSIENT`.
/// [ASSUMES]: `stmt` is an active prepared `sqlite3_stmt` and `index >= 1`.
/// [ASSERTS]: Empty slices (`text.len == 0`) pass a non-null static `""` pointer so SQLite binds `""` instead of `NULL`.
/// [RETURNS]: `void` on `SQLITE_OK`, or `error.SqliteBindFailed` (coercible to `LaticoreError`).
pub fn bindText(stmt: *sqlite3_stmt, index: c_int, text: []const u8) BindError!void {
    if (text.len > @as(usize, @intCast(std.math.maxInt(c_int)))) {
        return error.SqliteBindFailed;
    }
    const ptr: [*]const u8 = if (text.len == 0) "" else text.ptr;
    const n_bytes: c_int = @intCast(text.len);
    const rc = sqlite3_bind_text(stmt, index, ptr, n_bytes, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) return error.SqliteBindFailed;
}

/// [INTENT]: Binds an optional UTF-8 Zig slice to a 1-based SQLite parameter index, binding `NULL` when `null`.
/// [ASSUMES]: `stmt` is an active prepared `sqlite3_stmt` and `index >= 1`.
/// [ASSERTS]: `null` maps strictly to `SQLITE_NULL`; non-null empty slices map strictly to `""`.
/// [RETURNS]: `void` on `SQLITE_OK`, or `error.SqliteBindFailed` (coercible to `LaticoreError`).
pub fn bindOptionalText(stmt: *sqlite3_stmt, index: c_int, maybe_text: ?[]const u8) BindError!void {
    if (maybe_text) |text| {
        return bindText(stmt, index, text);
    }
    const rc = sqlite3_bind_null(stmt, index);
    if (rc != SQLITE_OK) return error.SqliteBindFailed;
}

/// [INTENT]: Extracts a transient UTF-8 slice view of a result column on the current `SQLITE_ROW`.
/// [ASSUMES]: `stmt` most recently returned `SQLITE_ROW` and `col >= 0`.
/// [ASSERTS]: Invokes `sqlite3_column_text` prior to `sqlite3_column_bytes` per SQLite encoding conversion rules; returned slice is valid only until the next `step`/`reset`/`finalize`.
/// [RETURNS]: `?[]const u8` (`null` if `SQLITE_NULL`, otherwise exact UTF-8 byte slice).
pub fn columnTextSlice(stmt: *sqlite3_stmt, col: c_int) ?[]const u8 {
    if (sqlite3_column_type(stmt, col) == SQLITE_NULL) return null;
    const raw_ptr = sqlite3_column_text(stmt, col) orelse return "";
    const n_bytes = sqlite3_column_bytes(stmt, col);
    if (n_bytes <= 0) return "";
    return raw_ptr[0..@intCast(n_bytes)];
}

test "static SQLite 3.53.4 linkage and version invariants" {
    try std.testing.expect(sqlite3_libversion_number() >= 3053004);
    try std.testing.expectEqual(@as(c_int, 3053004), sqlite3_libversion_number());
    try std.testing.expectEqualStrings("3.53.4", std.mem.span(sqlite3_libversion()));
}

test "bindText empty-string vs bindOptionalText null round-trip" {
    var raw_db: ?*sqlite3 = null;
    const open_rc = sqlite3_open_v2(
        ":memory:",
        &raw_db,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
        null,
    );
    defer if (raw_db) |h| {
        _ = sqlite3_close_v2(h);
    };
    try std.testing.expectEqual(SQLITE_OK, open_rc);
    const db = raw_db.?;

    const sql = "SELECT ?1, ?2, ?3;";
    var raw_stmt: ?*sqlite3_stmt = null;
    const prep_rc = sqlite3_prepare_v2(db, sql.ptr, @intCast(sql.len), &raw_stmt, null);
    try std.testing.expectEqual(SQLITE_OK, prep_rc);
    const stmt = raw_stmt.?;
    defer _ = sqlite3_finalize(stmt);

    const empty_slice: []const u8 = ""[0..0];
    try bindText(stmt, 1, empty_slice);
    try bindOptionalText(stmt, 2, null);
    try bindOptionalText(stmt, 3, "sovereign_lattice");

    try std.testing.expectEqual(SQLITE_ROW, sqlite3_step(stmt));
    try std.testing.expectEqual(SQLITE_TEXT, sqlite3_column_type(stmt, 0));
    try std.testing.expectEqualStrings("", columnTextSlice(stmt, 0).?);
    try std.testing.expectEqual(@as(?[]const u8, null), columnTextSlice(stmt, 1));
    try std.testing.expectEqualStrings("sovereign_lattice", columnTextSlice(stmt, 2).?);
    try std.testing.expectEqual(SQLITE_DONE, sqlite3_step(stmt));
}
