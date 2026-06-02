// Copyright (c) 2026 StayBlue
// SPDX-License-Identifier: MIT

const std = @import("std");

const Io = std.Io;
const Allocator = std.mem.Allocator;

const Provider = @import("provider.zig").Provider;

pub const Registry = struct {
    gpa: Allocator,
    io: Io,
    rwlock: Io.RwLock = .init,
    map: std.StringHashMapUnmanaged(*Provider) = .empty,

    pub fn init(gpa: Allocator, io: Io) Registry {
        return .{ .gpa = gpa, .io = io };
    }

    pub fn deinit(self: *Registry) void {
        var it = self.map.keyIterator();
        while (it.next()) |key| self.gpa.free(key.*);
        self.map.deinit(self.gpa);
        self.* = undefined;
    }

    /// Look up the provider serving `code`, returning it with an added
    /// reference (taken under the lock, so it cannot be freed out from under
    /// the caller). The caller must `unref` it when done.
    pub fn get(self: *Registry, code: []const u8) ?*Provider {
        self.rwlock.lockShared(self.io) catch return null;
        defer self.rwlock.unlockShared(self.io);
        const provider = self.map.get(code) orelse return null;
        provider.ref();
        return provider;
    }

    /// Register a provider under `code`. If a provider already holds the code,
    /// it is evicted and told to close so its read loop exits. The map holds a
    /// borrowed pointer; the owning connection task keeps the base reference.
    pub fn put(self: *Registry, code: []const u8, provider: *Provider) !void {
        try self.rwlock.lock(self.io);
        defer self.rwlock.unlock(self.io);

        if (self.map.fetchRemove(code)) |old| {
            old.value.requestClose();
            self.gpa.free(old.key);
        }
        const owned = try self.gpa.dupe(u8, code);
        errdefer self.gpa.free(owned);
        try self.map.put(self.gpa, owned, provider);
    }

    /// Remove `code` only if `provider` still owns it (guards against deleting
    /// a slot a newer provider has taken over).
    pub fn remove(self: *Registry, code: []const u8, provider: *Provider) void {
        self.rwlock.lock(self.io) catch return;
        defer self.rwlock.unlock(self.io);

        if (self.map.getEntry(code)) |entry| {
            if (entry.value_ptr.* == provider) {
                const key = entry.key_ptr.*;
                _ = self.map.remove(code);
                self.gpa.free(key);
            }
        }
    }
};
