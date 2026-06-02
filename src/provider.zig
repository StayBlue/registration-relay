// Copyright (c) 2026 StayBlue
// SPDX-License-Identifier: MIT

const std = @import("std");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const http = std.http;

const codes = @import("codes.zig");
const protocol = @import("protocol.zig");
const Registry = @import("registry.zig").Registry;

const log = std.log.scoped(.provider);

// Bounds both the HTTP header and any single WebSocket message: readSmallMessage
// rejects payloads larger than the input buffer.
pub const input_buffer_len = 64 * 1024;
pub const output_buffer_len = 16 * 1024;

fn timeoutFrom(d: Io.Duration) Io.Timeout {
    return .{ .duration = .{ .raw = d, .clock = .awake } };
}

pub const request_timeout: Io.Timeout = timeoutFrom(.fromSeconds(60));

/// One connection. Heap-allocated and reference-counted so a bridge task holding
/// a pointer (via Registry.get) can safely use the WebSocket even if the read
/// loop's task tears down concurrently. The connection task holds the initial
/// reference; the last unref frees the struct and closes the socket.
pub const Provider = struct {
    gpa: Allocator,
    io: Io,
    registry: *Registry,
    global_secret: *const [32]u8,

    ref_count: std.atomic.Value(u32) = .init(1),

    in_buf: [input_buffer_len]u8 = undefined,
    out_buf: [output_buffer_len]u8 = undefined,
    stream: Io.net.Stream,
    reader: Io.net.Stream.Reader = undefined,
    writer: Io.net.Stream.Writer = undefined,
    http_server: http.Server = undefined,
    ws: http.Server.WebSocket = undefined,

    write_mutex: Io.Mutex = .init,
    cmd_mutex: Io.Mutex = .init,
    registered: bool = false,
    req_id: i64 = 1,

    code_buf: [codes.code_len]u8 = undefined,
    code_len: usize = 0,

    response_slot: [1][]u8 = undefined,
    responses: Io.Queue([]u8) = undefined,

    pub fn create(
        gpa: Allocator,
        io: Io,
        registry: *Registry,
        global_secret: *const [32]u8,
        stream: Io.net.Stream,
    ) !*Provider {
        const self = try gpa.create(Provider);
        self.* = .{
            .gpa = gpa,
            .io = io,
            .registry = registry,
            .global_secret = global_secret,
            .stream = stream,
        };
        // Pin reader/writer/server to this struct's final address.
        self.reader = self.stream.reader(io, &self.in_buf);
        self.writer = self.stream.writer(io, &self.out_buf);
        self.http_server = http.Server.init(&self.reader.interface, &self.writer.interface);
        return self;
    }

    pub fn ref(self: *Provider) void {
        _ = self.ref_count.fetchAdd(1, .monotonic);
    }

    pub fn unref(self: *Provider) void {
        if (self.ref_count.fetchSub(1, .release) == 1) {
            _ = self.ref_count.load(.acquire);
            self.stream.close(self.io);
            self.gpa.destroy(self);
        }
    }

    pub fn code(self: *const Provider) []const u8 {
        return self.code_buf[0..self.code_len];
    }

    /// First group of the code only — the full code is a bridge bearer token.
    fn codePrefix(self: *const Provider) []const u8 {
        return self.code_buf[0..@min(self.code_len, 4)];
    }

    /// Force the read loop to exit (used to evict a provider on code takeover).
    pub fn requestClose(self: *Provider) void {
        self.stream.shutdown(self.io, .both) catch |err|
            log.debug("shutdown failed: {s}", .{@errorName(err)});
    }

    pub fn websocketLoop(self: *Provider) void {
        self.responses = .init(&self.response_slot);
        defer if (self.code_len > 0) self.registry.remove(self.code(), self);
        defer self.drainResponses();

        while (true) {
            const msg = self.ws.readSmallMessage() catch |err| {
                log.debug("ws read ended: {s}", .{@errorName(err)});
                return;
            };
            switch (msg.opcode) {
                .text, .binary => self.handleMessage(msg.data) catch |err| {
                    log.debug("message handling failed: {s}", .{@errorName(err)});
                    return;
                },
                .ping => self.writeFrame(msg.data, .pong) catch return,
                else => return,
            }
        }
    }

    fn handleMessage(self: *Provider, data: []const u8) !void {
        const parsed = try std.json.parseFromSlice(protocol.Envelope, self.gpa, data, .{
            .ignore_unknown_fields = true,
        });
        defer parsed.deinit();
        const env = parsed.value;

        if (std.mem.eql(u8, env.command, "register")) {
            try self.register(env.id, env.data.bytes);
        } else if (std.mem.eql(u8, env.command, "ping")) {
            const pong: protocol.Pong = .{ .id = env.id };
            try self.sendJson(pong);
        } else if (std.mem.eql(u8, env.command, "response")) {
            self.deliverResponse(env.data.bytes);
        } else {
            log.warn("unknown command: {s}", .{env.command});
        }
    }

    fn register(self: *Provider, id: i64, data_json: []const u8) !void {
        // Re-registering would strand the previous code's registry entry.
        if (self.registered) return error.AlreadyRegistered;

        const parsed = try std.json.parseFromSlice(protocol.RegisterData, self.gpa, data_json, .{
            .ignore_unknown_fields = true,
        });
        defer parsed.deinit();
        const data = parsed.value;

        if (data.code.len == 0) {
            var random_bytes: [16]u8 = undefined;
            self.io.random(&random_bytes);
            const new_code = codes.generateProviderCode(random_bytes);
            @memcpy(&self.code_buf, &new_code);
            self.code_len = new_code.len;

            const secret_raw = codes.deriveSecret(self.global_secret, self.code());
            var secret_buf: [64]u8 = undefined;
            const secret_b64 = std.base64.standard_no_pad.Encoder.encode(&secret_buf, &secret_raw);

            try self.registry.put(self.code(), self);
            const response: protocol.Response = .{
                .id = id,
                .data = .{ .code = self.code(), .secret = secret_b64 },
            };
            try self.sendJson(response);
            self.registered = true;
            log.info("provider registered: {s}...", .{self.codePrefix()});
            return;
        }

        // Reconnect: prove ownership of an existing code via its HMAC secret.
        if (data.code.len != codes.code_len) return self.rejectRegister(id);
        const dec = std.base64.standard_no_pad.Decoder;
        const decoded_len = dec.calcSizeForSlice(data.secret) catch return self.rejectRegister(id);
        if (decoded_len != codes.secret_len) return self.rejectRegister(id);
        var secret_raw: [codes.secret_len]u8 = undefined;
        dec.decode(&secret_raw, data.secret) catch return self.rejectRegister(id);
        if (!codes.verifySecret(self.global_secret, data.code, &secret_raw)) {
            return self.rejectRegister(id);
        }

        @memcpy(self.code_buf[0..data.code.len], data.code);
        self.code_len = data.code.len;
        try self.registry.put(self.code(), self);
        const response: protocol.Response = .{
            .id = id,
            .data = .{ .code = self.code(), .secret = data.secret },
        };
        try self.sendJson(response);
        self.registered = true;
        log.info("provider reconnected: {s}...", .{self.codePrefix()});
    }

    fn rejectRegister(self: *Provider, id: i64) !void {
        const err_resp: protocol.ErrorResponse = .{
            .id = id,
            .data = .{ .@"error" = "invalid token" },
        };
        self.sendJson(err_resp) catch |err|
            log.debug("failed to send rejection: {s}", .{@errorName(err)});
        return error.InvalidRegistration;
    }

    /// Forward `command` to the provider and return its raw JSON response.
    /// Caller owns the returned slice. One command in flight at a time; on
    /// timeout the socket is shut down to force the provider to reconnect.
    pub fn executeCommand(self: *Provider, command: []const u8) ![]u8 {
        if (!self.registered) return error.NotRegistered;

        try self.cmd_mutex.lock(self.io);
        defer self.cmd_mutex.unlock(self.io);

        // Discard any stale response left by a prior timed-out command.
        self.drainResponses();

        self.req_id += 1;
        const request: protocol.Command = .{ .command = command, .id = self.req_id };
        try self.sendJson(request);

        if (awaitResponse(self.gpa, self.io, &self.responses, request_timeout)) |bytes| {
            return bytes;
        }
        self.stream.shutdown(self.io, .both) catch |err|
            log.debug("shutdown after timeout failed: {s}", .{@errorName(err)});
        return error.Timeout;
    }

    fn deliverResponse(self: *Provider, data_json: []const u8) void {
        // data_json aliases the WS read buffer; copy it before the next read.
        const bytes = self.gpa.dupe(u8, data_json) catch return;
        // Non-blocking offer; drop the copy if no command is waiting.
        const added = self.responses.put(self.io, &.{bytes}, 0) catch {
            self.gpa.free(bytes);
            return;
        };
        if (added == 0) self.gpa.free(bytes);
    }

    fn drainResponses(self: *Provider) void {
        var buf: [1][]u8 = undefined;
        const n = self.responses.get(self.io, &buf, 0) catch return;
        if (n == 1) self.gpa.free(buf[0]);
    }

    fn sendJson(self: *Provider, value: anytype) !void {
        var aw: Io.Writer.Allocating = .init(self.gpa);
        defer aw.deinit();
        var js: std.json.Stringify = .{ .writer = &aw.writer };
        try js.write(value);
        try self.writeFrame(aw.written(), .text);
    }

    fn writeFrame(self: *Provider, bytes: []const u8, op: http.Server.WebSocket.Opcode) !void {
        try self.write_mutex.lock(self.io);
        defer self.write_mutex.unlock(self.io);
        try self.ws.writeMessage(bytes, op);
    }
};

const ResponseOutcome = union(enum) {
    response: ?[]u8,
    timeout: void,
};

fn selectGetResponse(io: Io, responses: *Io.Queue([]u8)) ?[]u8 {
    return responses.getOne(io) catch null;
}

fn selectTimeout(io: Io, timeout: Io.Timeout) void {
    // Canceled when the response arrives first; nothing to do.
    timeout.sleep(io) catch |err| switch (err) {
        error.Canceled => {},
    };
}

/// Race a queued response against the timeout. Returns the owned response
/// bytes, or null on timeout. Caller owns a non-null result.
fn awaitResponse(gpa: Allocator, io: Io, responses: *Io.Queue([]u8), timeout: Io.Timeout) ?[]u8 {
    var buf: [2]ResponseOutcome = undefined;
    var sel = Io.Select(ResponseOutcome).init(io, &buf);
    sel.async(.response, selectGetResponse, .{ io, responses });
    sel.async(.timeout, selectTimeout, .{ io, timeout });

    const first = sel.await() catch ResponseOutcome{ .timeout = {} };
    // Cancel the loser; a response may still surface mid-cancelation, so free it.
    while (sel.cancel()) |leftover| switch (leftover) {
        .response => |maybe| if (maybe) |bytes| gpa.free(bytes),
        .timeout => {},
    };
    return switch (first) {
        .response => |maybe| maybe,
        .timeout => null,
    };
}

test "awaitResponse returns a queued response" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var slot: [1][]u8 = undefined;
    var responses: Io.Queue([]u8) = .init(&slot);

    const payload = try gpa.dupe(u8, "{\"ok\":true}");
    try responses.putOne(io, payload);

    const got = awaitResponse(gpa, io, &responses, timeoutFrom(.fromSeconds(5)));
    try std.testing.expect(got != null);
    defer gpa.free(got.?);
    try std.testing.expectEqualStrings("{\"ok\":true}", got.?);
}

test "awaitResponse times out on empty queue" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var slot: [1][]u8 = undefined;
    var responses: Io.Queue([]u8) = .init(&slot);

    const got = awaitResponse(gpa, io, &responses, timeoutFrom(.fromMilliseconds(20)));
    try std.testing.expect(got == null);
}
