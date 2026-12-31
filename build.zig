// =============================================================================
// [MODULE_NAME]: build.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Build Graph
// [INTENT]: Declarative Zig 0.17.1+ build DAG for static SQLite 3, sqlite-vec, and LatiCore v2 modules.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");

pub const SimdLevel = enum {
    sse42,
    avx2,
    native,
};

const sqlite_cflags: []const []const u8 = &.{
    "-std=c99",
    "-DSQLITE_CORE=1",
    "-DSQLITE_ENABLE_WAL=1",
    "-DSQLITE_ENABLE_FTS5=1",
    "-DSQLITE_ENABLE_COLUMN_METADATA=1",
    "-DSQLITE_DQS=0",
    "-DSQLITE_THREADSAFE=2",
    "-DSQLITE_TEMP_STORE=3",
    "-DSQLITE_DEFAULT_MEMSTATUS=0",
    "-DSQLITE_DEFAULT_CACHE_SIZE=-2000",
    "-DSQLITE_OMIT_DEPRECATED=1",
};

const vec_cflags_base: []const []const u8 = &.{
    "-std=c99",
    "-DSQLITE_CORE=1",
    "-DSQLITE_VEC_STATIC=1",
};

const vec_cflags_x86_sse42: []const []const u8 = &.{
    "-std=c99",
    "-DSQLITE_CORE=1",
    "-DSQLITE_VEC_STATIC=1",
    "-msse4.2",
    "-mpopcnt",
    "-DSQLITE_VEC_ENABLE_SSE42=1",
};

const vec_cflags_x86_avx2: []const []const u8 = &.{
    "-std=c99",
    "-DSQLITE_CORE=1",
    "-DSQLITE_VEC_STATIC=1",
    "-mavx",
    "-mavx2",
    "-mfma",
    "-mpopcnt",
    "-DSQLITE_VEC_ENABLE_AVX=1",
};

const vec_cflags_x86_native: []const []const u8 = &.{
    "-std=c99",
    "-DSQLITE_CORE=1",
    "-DSQLITE_VEC_STATIC=1",
    "-march=native",
    "-DSQLITE_VEC_ENABLE_AVX=1",
};

/// [INTENT]: Configures the declarative LatiCore v2 compilation, formatting, and test DAG.
/// [ASSUMES]: Invoked by Zig `0.17.1+` build runner inside the repository root.
/// [ASSERTS]: Zero host filesystem side effects during configure; every active module attaches to `test`.
/// [RETURNS]: `void`.
pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const simd = b.option(SimdLevel, "simd", "SIMD instruction set for sqlite-vec (default: sse42)") orelse .sse42;

    const sqlite3_c_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    sqlite3_c_mod.addIncludePath(b.path("vendor/sqlite3"));
    sqlite3_c_mod.addCSourceFile(.{
        .file = b.path("vendor/sqlite3/sqlite3.c"),
        .flags = sqlite_cflags,
    });

    const sqlite3_lib = b.addLibrary(.{
        .name = "sqlite3",
        .linkage = .static,
        .root_module = sqlite3_c_mod,
    });

    const vec_cflags: []const []const u8 = if (target.result.cpu.arch == .x86_64) switch (simd) {
        .sse42 => vec_cflags_x86_sse42,
        .avx2 => vec_cflags_x86_avx2,
        .native => vec_cflags_x86_native,
    } else vec_cflags_base;

    const sqlite_vec_c_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    sqlite_vec_c_mod.addIncludePath(b.path("vendor/sqlite3"));
    sqlite_vec_c_mod.addIncludePath(b.path("vendor/sqlite-vec"));
    sqlite_vec_c_mod.addCSourceFile(.{
        .file = b.path("vendor/sqlite-vec/sqlite-vec.c"),
        .flags = vec_cflags,
    });

    const sqlite_vec_lib = b.addLibrary(.{
        .name = "sqlite_vec",
        .linkage = .static,
        .root_module = sqlite_vec_c_mod,
    });

    const common_mod = b.createModule(.{
        .root_source_file = b.path("src/common/mod.zig"),
        .target = target,
        .optimize = optimize,
    });

    const c_bindings_mod = b.createModule(.{
        .root_source_file = b.path("src/c/sqlite3.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    c_bindings_mod.linkLibrary(sqlite3_lib);
    c_bindings_mod.linkLibrary(sqlite_vec_lib);

    const storage_mod = b.createModule(.{
        .root_source_file = b.path("src/storage/mod.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "common", .module = common_mod },
            .{ .name = "c_bindings", .module = c_bindings_mod },
        },
    });

    const parser_mod = b.createModule(.{
        .root_source_file = b.path("src/parser/mod.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "common", .module = common_mod },
        },
    });

    const indexer_mod = b.createModule(.{
        .root_source_file = b.path("src/indexer/mod.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "common", .module = common_mod },
            .{ .name = "c_bindings", .module = c_bindings_mod },
            .{ .name = "storage", .module = storage_mod },
            .{ .name = "parser", .module = parser_mod },
        },
    });

    const mcp_mod = b.createModule(.{
        .root_source_file = b.path("src/mcp/mod.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "common", .module = common_mod },
            .{ .name = "storage", .module = storage_mod },
            .{ .name = "indexer", .module = indexer_mod },
        },
    });

    const exporter_mod = b.createModule(.{
        .root_source_file = b.path("src/exporter/public_export.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "common", .module = common_mod },
            .{ .name = "c_bindings", .module = c_bindings_mod },
            .{ .name = "storage", .module = storage_mod },
        },
    });

    const laticore_mod = b.addModule("laticore", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "common", .module = common_mod },
            .{ .name = "c_bindings", .module = c_bindings_mod },
            .{ .name = "storage", .module = storage_mod },
            .{ .name = "parser", .module = parser_mod },
            .{ .name = "indexer", .module = indexer_mod },
            .{ .name = "mcp", .module = mcp_mod },
            .{ .name = "exporter", .module = exporter_mod },
        },
    });

    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "common", .module = common_mod },
            .{ .name = "c_bindings", .module = c_bindings_mod },
            .{ .name = "storage", .module = storage_mod },
            .{ .name = "parser", .module = parser_mod },
            .{ .name = "indexer", .module = indexer_mod },
            .{ .name = "mcp", .module = mcp_mod },
            .{ .name = "exporter", .module = exporter_mod },
            .{ .name = "laticore", .module = laticore_mod },
        },
    });

    const exe = b.addExecutable(.{
        .name = "laticore",
        .root_module = exe_mod,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();

    const run_step = b.step("run", "Run the laticore CLI");
    run_step.dependOn(&run_cmd.step);

    const fmt_check = b.addFmt(.{
        .paths = b.pathList(&.{ "src", "tests", "build.zig" }),
        .check = true,
    });
    const fmt_step = b.step("fmt-check", "Verify Zig source formatting without modifying files");
    fmt_step.dependOn(&fmt_check.step);

    const test_step = b.step("test", "Run unit and integration tests across all active modules");

    const common_tests = b.addTest(.{
        .name = "common_tests",
        .root_module = common_mod,
    });
    test_step.dependOn(&b.addRunArtifact(common_tests).step);

    const c_bindings_tests = b.addTest(.{
        .name = "c_bindings_tests",
        .root_module = c_bindings_mod,
    });
    test_step.dependOn(&b.addRunArtifact(c_bindings_tests).step);

    const storage_tests = b.addTest(.{
        .name = "storage_tests",
        .root_module = storage_mod,
    });
    test_step.dependOn(&b.addRunArtifact(storage_tests).step);

    const parser_tests = b.addTest(.{
        .name = "parser_tests",
        .root_module = parser_mod,
    });
    test_step.dependOn(&b.addRunArtifact(parser_tests).step);

    const indexer_tests = b.addTest(.{
        .name = "indexer_tests",
        .root_module = indexer_mod,
    });
    test_step.dependOn(&b.addRunArtifact(indexer_tests).step);

    const mcp_tests = b.addTest(.{
        .name = "mcp_tests",
        .root_module = mcp_mod,
    });
    test_step.dependOn(&b.addRunArtifact(mcp_tests).step);

    const exporter_tests = b.addTest(.{
        .name = "exporter_tests",
        .root_module = exporter_mod,
    });
    test_step.dependOn(&b.addRunArtifact(exporter_tests).step);

    const laticore_tests = b.addTest(.{
        .name = "laticore_tests",
        .root_module = laticore_mod,
    });
    test_step.dependOn(&b.addRunArtifact(laticore_tests).step);

    const exe_tests = b.addTest(.{
        .name = "exe_tests",
        .root_module = exe_mod,
    });
    test_step.dependOn(&b.addRunArtifact(exe_tests).step);

    const eval_harness_mod = b.createModule(.{
        .root_source_file = b.path("tests/eval_harness.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "laticore", .module = laticore_mod },
        },
    });
    const eval_harness_tests = b.addTest(.{
        .name = "eval_harness",
        .root_module = eval_harness_mod,
    });
    test_step.dependOn(&b.addRunArtifact(eval_harness_tests).step);
}
