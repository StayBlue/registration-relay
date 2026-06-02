// Copyright (c) 2026 StayBlue
// SPDX-License-Identifier: MIT

const std = @import("std");

/// Provider hardware/build metadata sent on register. The relay ignores it.
pub const Versions = struct {
    hardware_version: []const u8 = "",
};

/// `data` payload of a `register` command sent by a provider.
/// Empty `code` => first registration (relay mints code+secret).
/// Non-empty `code`+`secret` => reconnect (relay verifies the HMAC).
pub const RegisterData = struct {
    code: []const u8 = "",
    secret: []const u8 = "",
    commit: []const u8 = "",
    versions: Versions = .{},
};

/// `data` payload returned when a command fails.
pub const ErrorData = struct {
    @"error": []const u8,
};

/// Captures a value's verbatim JSON bytes during parsing instead of building a
/// tree, so a response payload can be forwarded without a re-serialization
/// round trip. The slice aliases the parser input and is valid only until that
/// buffer is reused — copy it before the next read.
pub const RawJson = struct {
    bytes: []const u8 = "",

    pub fn jsonParse(
        allocator: std.mem.Allocator,
        source: anytype,
        options: std.json.ParseOptions,
    ) !RawJson {
        _ = allocator;
        _ = options;
        _ = try source.peekNextTokenType();
        const start = source.cursor;
        try source.skipValue();
        return .{ .bytes = source.input[start..source.cursor] };
    }
};

/// Incoming envelope; `data` keeps the verbatim bytes of its JSON payload so the
/// command can be dispatched before the payload is interpreted.
pub const Envelope = struct {
    command: []const u8,
    id: i64 = 0,
    data: RawJson = .{},
};

pub const RegisterResult = struct {
    code: []const u8,
    secret: []const u8,
};

pub const Response = struct {
    command: []const u8 = "response",
    id: i64,
    data: RegisterResult,
};

pub const ErrorResponse = struct {
    command: []const u8 = "response",
    id: i64,
    data: ErrorData,
};

pub const Pong = struct {
    command: []const u8 = "pong",
    id: i64,
};

/// A command forwarded from the bridge to the provider.
pub const Command = struct {
    command: []const u8,
    id: i64,
};

test "parse register envelope" {
    const json =
        \\{"command":"register","id":7,"data":{"code":"","secret":"","commit":"abc"}}
    ;
    const parsed = try std.json.parseFromSlice(Envelope, std.testing.allocator, json, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("register", parsed.value.command);
    try std.testing.expectEqual(@as(i64, 7), parsed.value.id);
    try std.testing.expectEqualStrings(
        \\{"code":"","secret":"","commit":"abc"}
    , parsed.value.data.bytes);
}

test "RawJson captures nested data verbatim" {
    const json =
        \\{"command":"response","id":3,"data":{"a":[1,2,3],"b":{"c":true}}}
    ;
    const parsed = try std.json.parseFromSlice(Envelope, std.testing.allocator, json, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("response", parsed.value.command);
    try std.testing.expectEqualStrings(
        \\{"a":[1,2,3],"b":{"c":true}}
    , parsed.value.data.bytes);
}

test "RawJson ignores field order and whitespace" {
    const json =
        \\{"data": {"x": 1} , "command":"response","id":9}
    ;
    const parsed = try std.json.parseFromSlice(Envelope, std.testing.allocator, json, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("{\"x\": 1}", parsed.value.data.bytes);
}

test "Envelope without data is empty" {
    const json =
        \\{"command":"ping","id":5}
    ;
    const parsed = try std.json.parseFromSlice(Envelope, std.testing.allocator, json, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(usize, 0), parsed.value.data.bytes.len);
}

test "RawJson captures scalar data exactly" {
    {
        const json =
            \\{"command":"response","id":1,"data":42}
        ;
        const parsed = try std.json.parseFromSlice(Envelope, std.testing.allocator, json, .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("42", parsed.value.data.bytes);
    }
    {
        const json =
            \\{"command":"response","id":1,"data":"hi"}
        ;
        const parsed = try std.json.parseFromSlice(Envelope, std.testing.allocator, json, .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("\"hi\"", parsed.value.data.bytes);
    }
}
