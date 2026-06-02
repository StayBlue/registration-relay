// Copyright (c) 2026 StayBlue
// SPDX-License-Identifier: MIT

const std = @import("std");

const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

/// Excludes 0/1/I/O to avoid visual ambiguity. 32 chars => 5 bits each.
pub const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

pub const code_len = 19; // "XXXX-XXXX-XXXX-XXXX"
pub const secret_len = HmacSha256.mac_length;

pub fn generateProviderCode(random_bytes: [16]u8) [code_len]u8 {
    var out: [code_len]u8 = undefined;
    var pos: usize = 0;
    for (random_bytes, 0..) |byte, n| {
        if (n != 0 and n % 4 == 0) {
            out[pos] = '-';
            pos += 1;
        }
        out[pos] = alphabet[byte & 0x1f];
        pos += 1;
    }
    std.debug.assert(pos == code_len);
    return out;
}

/// Derive the secret for a code: HMAC-SHA256(global_secret, code).
pub fn deriveSecret(global_secret: []const u8, code: []const u8) [secret_len]u8 {
    var out: [secret_len]u8 = undefined;
    HmacSha256.create(&out, code, global_secret);
    return out;
}

/// Constant-time check that `provided` matches the derived secret for `code`.
pub fn verifySecret(global_secret: []const u8, code: []const u8, provided: []const u8) bool {
    if (provided.len != secret_len) return false;
    const expected = deriveSecret(global_secret, code);
    return std.crypto.timing_safe.eql([secret_len]u8, expected, provided[0..secret_len].*);
}

test "generated code is well shaped" {
    var seed: [16]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @intCast(i);
    const code = generateProviderCode(seed);
    try std.testing.expectEqual(@as(usize, code_len), code.len);
    try std.testing.expectEqual(@as(u8, '-'), code[4]);
    try std.testing.expectEqual(@as(u8, '-'), code[9]);
    try std.testing.expectEqual(@as(u8, '-'), code[14]);
    for (code, 0..) |c, idx| {
        if (idx == 4 or idx == 9 or idx == 14) continue;
        try std.testing.expect(std.mem.indexOfScalar(u8, alphabet, c) != null);
    }
}

test "derive then verify round-trips, rejects tampering" {
    const global = "0123456789abcdef0123456789abcdef";
    const code = "ABCD-EFGH-JKLM-NPQR";
    const secret = deriveSecret(global, code);
    try std.testing.expect(verifySecret(global, code, &secret));

    var bad = secret;
    bad[0] +%= 1;
    try std.testing.expect(!verifySecret(global, code, &bad));
}
