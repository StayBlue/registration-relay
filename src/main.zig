// Copyright (c) 2026 StayBlue
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");

const Config = @import("config.zig").Config;
const Server = @import("server.zig").Server;

const log = std.log.scoped(.relay);

/// Comptime log verbosity, wired to the -Ddebug-log build option.
pub const std_options: std.Options = .{
    .log_level = if (build_options.debug_log) .debug else .info,
};

var shutdown_requested = std.atomic.Value(bool).init(false);

pub fn main(init: std.process.Init) !void {
    const config = Config.loadFromEnv(init.environ_map) catch |err| {
        log.err("config error: {s}", .{@errorName(err)});
        return err;
    };

    installSignalHandlers();

    var server = Server.init(init.gpa, init.io, config);
    defer server.deinit();

    log.info("registration-relay starting", .{});
    try server.serve(&shutdown_requested);
    log.info("shutting down", .{});
}

fn installSignalHandlers() void {
    switch (builtin.os.tag) {
        .windows => return,
        else => {
            const act: std.posix.Sigaction = .{
                .handler = .{ .handler = shutdownSignalHandler },
                .mask = std.posix.sigemptyset(),
                .flags = 0,
            };
            std.posix.sigaction(.INT, &act, null);
            std.posix.sigaction(.TERM, &act, null);
        },
    }
}

fn shutdownSignalHandler(_: std.posix.SIG) callconv(.c) void {
    shutdown_requested.store(true, .seq_cst);
}

test {
    _ = @import("protocol.zig");
    _ = @import("codes.zig");
    _ = @import("config.zig");
    _ = @import("provider.zig");
    _ = @import("registry.zig");
    _ = @import("server.zig");
}
