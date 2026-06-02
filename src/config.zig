// Copyright (c) 2026 StayBlue
// SPDX-License-Identifier: MIT

const std = @import("std");

const Io = std.Io;

const secret_len = 32;

pub const Config = struct {
    /// 32-byte global secret used to derive/verify per-provider secrets.
    secret: [secret_len]u8,
    /// Address the public (provider WebSocket + bridge HTTP) listener binds to.
    listen: Io.net.IpAddress,

    pub const Error = error{
        MissingSecret,
        InvalidSecret,
        InvalidListenAddr,
    };

    /// REGISTRATION_RELAY_SECRET (required) - 32 bytes as standard base64.
    /// REGISTRATION_RELAY_LISTEN  (default ":8000") - host:port to bind.
    pub fn loadFromEnv(env: *std.process.Environ.Map) Error!Config {
        const secret_b64 = env.get("REGISTRATION_RELAY_SECRET") orelse
            return error.MissingSecret;
        const secret = decodeSecret(secret_b64) catch return error.InvalidSecret;

        const listen_str = env.get("REGISTRATION_RELAY_LISTEN") orelse ":8000";
        const listen = parseListen(listen_str) catch return error.InvalidListenAddr;

        return .{ .secret = secret, .listen = listen };
    }
};

fn decodeSecret(b64: []const u8) ![secret_len]u8 {
    const decoder = std.base64.standard.Decoder;
    const n = try decoder.calcSizeForSlice(b64);
    if (n != secret_len) return error.InvalidSecret;
    var out: [secret_len]u8 = undefined;
    try decoder.decode(&out, b64);
    return out;
}

/// Parse a "host:port" listen string. Empty host => 0.0.0.0.
fn parseListen(s: []const u8) !Io.net.IpAddress {
    const colon = std.mem.lastIndexOfScalar(u8, s, ':') orelse return error.InvalidListenAddr;
    const host = if (colon == 0) "0.0.0.0" else s[0..colon];
    const port = try std.fmt.parseInt(u16, s[colon + 1 ..], 10);
    return Io.net.IpAddress.parse(host, port);
}

test "decode 32-byte base64 secret" {
    // 32 zero bytes, standard base64.
    const z = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const secret = try decodeSecret(z);
    try std.testing.expectEqual(@as(usize, 32), secret.len);
    for (secret) |b| try std.testing.expectEqual(@as(u8, 0), b);
}

test "reject wrong-length secret" {
    try std.testing.expectError(error.InvalidSecret, decodeSecret("AAAA"));
}

test "parse listen addresses" {
    const a = try parseListen(":8000");
    try std.testing.expectEqual(@as(u16, 8000), a.getPort());
    const b = try parseListen("127.0.0.1:5000");
    try std.testing.expectEqual(@as(u16, 5000), b.getPort());
}
