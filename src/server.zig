// Copyright (c) 2026 StayBlue
// SPDX-License-Identifier: MIT

const std = @import("std");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const http = std.http;

const Config = @import("config.zig").Config;
const Registry = @import("registry.zig").Registry;
const Provider = @import("provider.zig").Provider;

const log = std.log.scoped(.server);

const bridge_prefix = "/api/v1/bridge/";

// Grace period for in-flight bridge commands to finish on shutdown.
const shutdown_drain_ms = 5_000;

// Cap on concurrent connections (~80 KiB each) to bound memory under a flood.
const max_connections = 16_384;

const Route = union(enum) {
    health,
    provider,
    bridge: []const u8,
    not_found,
};

fn classify(method: http.Method, target: []const u8) Route {
    const path = target[0 .. std.mem.indexOfScalar(u8, target, '?') orelse target.len];

    if (method == .GET and std.mem.eql(u8, path, "/health")) return .health;
    if (method == .GET and std.mem.eql(u8, path, "/api/v1/provider")) return .provider;
    if (method == .POST and std.mem.startsWith(u8, path, bridge_prefix)) {
        return .{ .bridge = path[bridge_prefix.len..] };
    }
    return .not_found;
}

pub const Server = struct {
    gpa: Allocator,
    io: Io,
    config: Config,
    registry: Registry,
    in_flight: std.atomic.Value(u32) = .init(0),
    active_conns: std.atomic.Value(u32) = .init(0),

    pub fn init(gpa: Allocator, io: Io, config: Config) Server {
        return .{
            .gpa = gpa,
            .io = io,
            .config = config,
            .registry = Registry.init(gpa, io),
        };
    }

    pub fn deinit(self: *Server) void {
        self.registry.deinit();
        self.* = undefined;
    }

    /// Bind and accept connections, each served in its own concurrent task,
    /// until `shutdown` is set. The accept loop runs as a cancelable task so a
    /// signal (which only flips `shutdown`) can unblock a parked `accept`.
    pub fn serve(self: *Server, shutdown: *std.atomic.Value(bool)) !void {
        var addr = self.config.listen;
        var listener = try addr.listen(self.io, .{ .reuse_address = true });
        defer listener.deinit(self.io);

        var conns: Io.Group = .init;
        defer conns.cancel(self.io);

        log.info("listening on port {d}", .{addr.getPort()});

        var accept_future = try self.io.concurrent(acceptLoop, .{ self, &listener, &conns });

        while (!shutdown.load(.seq_cst)) {
            std.Io.sleep(self.io, .fromMilliseconds(100), .awake) catch break;
        }

        log.info("shutting down", .{});
        _ = accept_future.cancel(self.io);

        // Let in-flight bridge commands finish before cancelling connections, so a
        // restart doesn't abort active requests.
        var waited_ms: u64 = 0;
        while (self.in_flight.load(.seq_cst) > 0 and waited_ms < shutdown_drain_ms) {
            std.Io.sleep(self.io, .fromMilliseconds(50), .awake) catch break;
            waited_ms += 50;
        }
    }

    fn acceptLoop(self: *Server, listener: *Io.net.Server, conns: *Io.Group) void {
        // Back off on persistent accept errors (e.g. fd exhaustion) instead of spinning.
        var backoff_ms: i64 = 0;
        while (true) {
            const stream = listener.accept(self.io) catch |err| {
                if (err == error.Canceled) return;
                log.err("accept failed: {s}", .{@errorName(err)});
                backoff_ms = if (backoff_ms == 0) 5 else @min(backoff_ms * 2, 1000);
                std.Io.sleep(self.io, .fromMilliseconds(backoff_ms), .awake) catch return;
                continue;
            };
            backoff_ms = 0;
            if (self.active_conns.load(.monotonic) >= max_connections) {
                log.debug("connection limit reached; rejecting", .{});
                stream.close(self.io);
                continue;
            }
            _ = self.active_conns.fetchAdd(1, .monotonic);
            conns.concurrent(self.io, connectionTask, .{ self, stream }) catch |err| {
                log.err("failed to spawn connection: {s}", .{@errorName(err)});
                _ = self.active_conns.fetchSub(1, .monotonic);
                stream.close(self.io);
            };
        }
    }

    fn connectionTask(self: *Server, stream: Io.net.Stream) void {
        defer _ = self.active_conns.fetchSub(1, .monotonic);
        const conn = Provider.create(self.gpa, self.io, &self.registry, &self.config.secret, stream) catch {
            stream.close(self.io);
            return;
        };
        defer conn.unref();
        self.handleConnection(conn);
    }

    fn handleConnection(self: *Server, conn: *Provider) void {
        while (true) {
            var request = conn.http_server.receiveHead() catch |err| switch (err) {
                error.HttpConnectionClosing => return,
                else => {
                    log.debug("receiveHead: {s}", .{@errorName(err)});
                    return;
                },
            };
            switch (classify(request.head.method, request.head.target)) {
                .provider => {
                    handleProvider(conn, &request) catch |err|
                        log.debug("provider handling failed: {s}", .{@errorName(err)});
                    return;
                },
                .health => reply(&request, "OK\n", .ok, &.{}) catch return,
                .bridge => |command| self.handleBridge(&request, command) catch return,
                .not_found => reply(&request, "not found\n", .not_found, &.{}) catch return,
            }
        }
    }

    fn handleBridge(self: *Server, request: *http.Server.Request, command: []const u8) !void {
        const code = bearerToken(request) orelse
            return reply(request, "missing bearer token\n", .bad_request, &.{});

        const provider = self.registry.get(code) orelse
            return reply(request, "no provider for code\n", .not_found, &.{});
        defer provider.unref();

        _ = self.in_flight.fetchAdd(1, .seq_cst);
        defer _ = self.in_flight.fetchSub(1, .seq_cst);

        const response = provider.executeCommand(command) catch |err| {
            log.err("executeCommand failed: {s}", .{@errorName(err)});
            return reply(request, "command failed\n", .internal_server_error, &.{});
        };
        defer self.gpa.free(response);

        try reply(request, response, .ok, &.{.{ .name = "content-type", .value = "application/json" }});
    }
};

/// Upgrade `conn` to a WebSocket and run its provider read loop until close.
fn handleProvider(conn: *Provider, request: *http.Server.Request) !void {
    const key = switch (request.upgradeRequested()) {
        .websocket => |k| k orelse return reply(request, "missing websocket key\n", .bad_request, &.{}),
        else => return reply(request, "expected websocket upgrade\n", .upgrade_required, &.{}),
    };

    conn.ws = try request.respondWebSocket(.{ .key = key });
    // respondWebSocket buffers the 101; flush so the client can proceed.
    conn.ws.flush() catch return;
    conn.websocketLoop();
}

fn reply(
    request: *http.Server.Request,
    content: []const u8,
    status: http.Status,
    extra_headers: []const http.Header,
) !void {
    const head = request.head;
    const framed = head.transfer_encoding != .none or head.content_length != null;
    const keep_alive = framed or !head.method.requestHasBody();
    try request.respond(content, .{
        .status = status,
        .keep_alive = keep_alive,
        .extra_headers = extra_headers,
    });
}

fn bearerToken(request: *http.Server.Request) ?[]const u8 {
    var it = request.iterateHeaders();
    while (it.next()) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "authorization")) {
            if (std.mem.startsWith(u8, header.value, "Bearer ")) {
                return header.value["Bearer ".len..];
            }
            return null;
        }
    }
    return null;
}

test "classify routes" {
    try std.testing.expectEqual(Route.health, classify(.GET, "/health"));
    try std.testing.expectEqual(Route.provider, classify(.GET, "/api/v1/provider"));
    try std.testing.expectEqual(Route.not_found, classify(.POST, "/health"));
    try std.testing.expectEqual(Route.not_found, classify(.GET, "/unknown"));

    switch (classify(.POST, "/api/v1/bridge/get-version-info")) {
        .bridge => |cmd| try std.testing.expectEqualStrings("get-version-info", cmd),
        else => return error.TestUnexpectedRoute,
    }
    switch (classify(.POST, "/api/v1/bridge/cmd?x=1")) {
        .bridge => |cmd| try std.testing.expectEqualStrings("cmd", cmd),
        else => return error.TestUnexpectedRoute,
    }
}
