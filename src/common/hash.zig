// =============================================================================
// [MODULE_NAME]: hash.zig
// [SYSTEM]: LatiCore v2
// [DOMAIN]: Systems / Cryptographic Digest
// [INTENT]: Zero-allocation stack SHA-256 binary ([32]u8) and lowercase hex ([64]u8) helpers.
// [ARCHITECTURE]: Zig 0.17.1+ / DOD / Explicit Allocator
// [VISIBILITY]: private
// =============================================================================

const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

/// [INTENT]: Computes a raw 32-byte SHA-256 binary digest over `bytes` with zero heap allocations.
/// [ASSUMES]: `bytes` is any valid byte slice (including empty `""`).
/// [ASSERTS]: Deterministic FIPS 180-4 SHA-256 output of exact length `Sha256.digest_length` (`32`).
/// [RETURNS]: Stack-allocated `[32]u8` binary digest.
pub fn sha256Digest(bytes: []const u8) [32]u8 {
    var out: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(bytes, &out, .{});
    return out;
}

/// [INTENT]: Computes a 64-byte lowercase ASCII hexadecimal SHA-256 digest over `bytes` with zero heap allocations.
/// [ASSUMES]: `bytes` is any valid byte slice (including empty `""`).
/// [ASSERTS]: Output contains strictly lowercase hex characters `[0-9a-f]` on the stack.
/// [RETURNS]: Stack-allocated `[64]u8` lowercase hexadecimal digest.
pub fn sha256Hex(bytes: []const u8) [64]u8 {
    const digest = sha256Digest(bytes);
    return std.fmt.bytesToHex(digest, .lower);
}

test "NIST FIPS 180-4 SHA-256 empty, short, and multi-kilobyte vectors" {
    const empty_hex = sha256Hex("");
    try std.testing.expectEqualStrings(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        &empty_hex,
    );

    const abc_hex = sha256Hex("abc");
    try std.testing.expectEqualStrings(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        &abc_hex,
    );

    const allocator = std.testing.allocator;
    const million_a = try allocator.alloc(u8, 1_000_000);
    defer allocator.free(million_a);
    @memset(million_a, 'a');

    const million_hex = sha256Hex(million_a);
    try std.testing.expectEqualStrings(
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
        &million_hex,
    );
}
