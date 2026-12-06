const std = @import("std");
const crypto_mod = @import("crypto.zig");

pub const TelemetryEvent = struct {
    event_id: [36]u8 = undefined,
    bot_id: [64]u8 = undefined,
    bot_id_len: u8 = 0,
    event_type: crypto_mod.EventType = .heartbeat,
    occurred_at: [40]u8 = undefined,
    occurred_at_len: u8 = 0,
    error_type: [80]u8 = undefined,
    error_type_len: u8 = 0,
    user_key: [64]u8 = undefined,
    has_user_key: bool = false,

    pub fn botId(self: *const TelemetryEvent) []const u8 {
        return self.bot_id[0..self.bot_id_len];
    }

    pub fn occurredAt(self: *const TelemetryEvent) []const u8 {
        return self.occurred_at[0..self.occurred_at_len];
    }

    pub fn errorType(self: *const TelemetryEvent) ?[]const u8 {
        if (self.error_type_len == 0) return null;
        return self.error_type[0..self.error_type_len];
    }

    pub fn setBotId(self: *TelemetryEvent, id: []const u8) error{InvalidBotId}!void {
        if (!crypto_mod.isValidBotId(id)) return error.InvalidBotId;
        @memcpy(self.bot_id[0..id.len], id);
        self.bot_id_len = @intCast(id.len);
    }

    pub fn setOccurredAt(self: *TelemetryEvent, ts: []const u8) error{TimestampTooLong}!void {
        if (ts.len == 0 or ts.len > self.occurred_at.len) return error.TimestampTooLong;
        @memcpy(self.occurred_at[0..ts.len], ts);
        self.occurred_at_len = @intCast(ts.len);
    }

    pub fn setErrorType(self: *TelemetryEvent, err_type: []const u8) error{InvalidErrorType}!void {
        if (!crypto_mod.isValidErrorType(err_type)) return error.InvalidErrorType;
        @memcpy(self.error_type[0..err_type.len], err_type);
        self.error_type_len = @intCast(err_type.len);
    }

    /// Serializes the event into a JSON payload matching `POST /api/events`.
    pub fn toJson(self: *const TelemetryEvent, buf: []u8) ![]const u8 {
        var fbs = std.Io.Writer.fixed(buf);
        try fbs.writeAll("{\"event_id\":\"");
        try fbs.writeAll(&self.event_id);
        try fbs.writeAll("\",\"bot_id\":\"");
        try fbs.writeAll(self.botId());
        try fbs.writeAll("\",\"event_type\":\"");
        try fbs.writeAll(self.event_type.asStr());
        try fbs.writeAll("\",\"occurred_at\":\"");
        try fbs.writeAll(self.occurredAt());
        try fbs.writeByte('"');

        if (self.errorType()) |err_type| {
            try fbs.writeAll(",\"error_type\":\"");
            try fbs.writeAll(err_type);
            try fbs.writeByte('"');
        }
        if (self.has_user_key) {
            try fbs.writeAll(",\"user_key\":\"");
            try fbs.writeAll(&self.user_key);
            try fbs.writeByte('"');
        }
        try fbs.writeByte('}');
        return fbs.buffered();
    }
};

pub const QueueStats = struct {
    depth: usize,
    capacity: usize,
    enqueued: u64,
    sent: u64,
    retried: u64,
    dropped_full: u64,
    dropped_rejected: u64,
};

pub const EventQueue = struct {
    mutex: std.Io.Mutex = .init,
    items: []TelemetryEvent,
    head: usize = 0,
    tail: usize = 0,
    count: usize = 0,

    enqueued: u64 = 0,
    sent: u64 = 0,
    retried: u64 = 0,
    dropped_full: u64 = 0,
    dropped_rejected: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, capacity: usize) !EventQueue {
        if (capacity == 0) return error.InvalidCapacity;
        return .{
            .items = try allocator.alloc(TelemetryEvent, capacity),
        };
    }

    pub fn deinit(self: *EventQueue, allocator: std.mem.Allocator) void {
        allocator.free(self.items);
    }

    pub fn push(self: *EventQueue, io: std.Io, event: TelemetryEvent) bool {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        if (self.count == self.items.len) {
            self.dropped_full += 1;
            return false;
        }
        self.items[self.tail] = event;
        self.tail = (self.tail + 1) % self.items.len;
        self.count += 1;
        self.enqueued += 1;
        return true;
    }

    pub fn pop(self: *EventQueue, io: std.Io) ?TelemetryEvent {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        if (self.count == 0) return null;
        const ev = self.items[self.head];
        self.head = (self.head + 1) % self.items.len;
        self.count -= 1;
        return ev;
    }

    pub fn requeueFront(self: *EventQueue, io: std.Io, event: TelemetryEvent) bool {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        self.retried += 1;
        if (self.count == self.items.len) {
            self.dropped_full += 1;
            return false;
        }
        self.head = if (self.head == 0) self.items.len - 1 else self.head - 1;
        self.items[self.head] = event;
        self.count += 1;
        return true;
    }

    pub fn recordSent(self: *EventQueue, io: std.Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.sent += 1;
    }

    pub fn recordRejected(self: *EventQueue, io: std.Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.dropped_rejected += 1;
    }

    pub fn stats(self: *EventQueue, io: std.Io) QueueStats {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return .{
            .depth = self.count,
            .capacity = self.items.len,
            .enqueued = self.enqueued,
            .sent = self.sent,
            .retried = self.retried,
            .dropped_full = self.dropped_full,
            .dropped_rejected = self.dropped_rejected,
        };
    }
};

test "EventQueue FIFO, capacity bound, and requeueFront" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var q = try EventQueue.init(gpa, 2);
    defer q.deinit(gpa);

    var ev1 = TelemetryEvent{ .event_type = .start };
    try ev1.setBotId("bot-a");
    ev1.event_id = "11111111-1111-4111-8111-111111111111".*;
    try ev1.setOccurredAt("2026-12-06T12:00:00Z");

    var ev2 = TelemetryEvent{ .event_type = .heartbeat };
    try ev2.setBotId("bot-b");
    ev2.event_id = "22222222-2222-4222-8222-222222222222".*;
    try ev2.setOccurredAt("2026-12-06T12:00:01Z");

    try std.testing.expect(q.push(io, ev1));
    try std.testing.expect(q.push(io, ev2));
    try std.testing.expect(!q.push(io, ev1));

    const first = q.pop(io).?;
    try std.testing.expectEqualStrings("bot-a", first.botId());

    // Requeue front preserves retry order.
    try std.testing.expect(q.requeueFront(io, first));
    const retried = q.pop(io).?;
    try std.testing.expectEqualStrings("bot-a", retried.botId());

    const second = q.pop(io).?;
    try std.testing.expectEqualStrings("bot-b", second.botId());
    try std.testing.expect(q.pop(io) == null);

    const s = q.stats(io);
    try std.testing.expectEqual(@as(u64, 2), s.enqueued);
    try std.testing.expectEqual(@as(u64, 1), s.retried);
    try std.testing.expectEqual(@as(u64, 1), s.dropped_full);
}

test "TelemetryEvent.toJson produces valid dashboard payload" {
    var ev = TelemetryEvent{ .event_type = .error_event };
    ev.event_id = "244f1ed2-70c5-4588-ae41-a03d7c788c85".*;
    try ev.setBotId("bot-a");
    try ev.setOccurredAt("2026-12-06T12:00:00Z");
    try ev.setErrorType("database_timeout");

    var buf: [512]u8 = undefined;
    const json = try ev.toJson(&buf);
    try std.testing.expectEqualStrings(
        "{\"event_id\":\"244f1ed2-70c5-4588-ae41-a03d7c788c85\",\"bot_id\":\"bot-a\",\"event_type\":\"error\",\"occurred_at\":\"2026-12-06T12:00:00Z\",\"error_type\":\"database_timeout\"}",
        json,
    );
}
