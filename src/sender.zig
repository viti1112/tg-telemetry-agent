const std = @import("std");
const config_mod = @import("config.zig");
const crypto_mod = @import("crypto.zig");
const queue_mod = @import("queue.zig");

pub const SenderContext = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    config: *const config_mod.Config,
    queue: *queue_mod.EventQueue,
    running: *std.atomic.Value(bool),
};

pub fn senderLoop(ctx: *SenderContext) void {
    var client: std.http.Client = .{
        .allocator = ctx.allocator,
        .io = ctx.io,
    };
    defer client.deinit();

    const events_url = std.fmt.allocPrint(ctx.allocator, "{s}/api/events", .{ctx.config.dashboard_url}) catch |err| {
        std.log.err("sender failed to build events URL: {s}", .{@errorName(err)});
        return;
    };
    defer ctx.allocator.free(events_url);

    var backoff_ms: i64 = 500;
    var json_buf: [512]u8 = undefined;
    var auth_buf: [512]u8 = undefined;

    while (ctx.running.load(.acquire)) {
        const ev = ctx.queue.pop(ctx.io) orelse {
            ctx.io.sleep(std.Io.Duration.fromMilliseconds(@intCast(ctx.config.flush_interval_ms)), .awake) catch break;
            continue;
        };

        const bot = ctx.config.findBot(ev.botId()) orelse {
            std.log.warn("dropping event {s}: unknown bot_id {s}", .{ &ev.event_id, ev.botId() });
            ctx.queue.recordRejected(ctx.io);
            continue;
        };

        const payload = ev.toJson(&json_buf) catch |err| {
            std.log.warn("dropping event {s}: serialization error {s}", .{ &ev.event_id, @errorName(err) });
            ctx.queue.recordRejected(ctx.io);
            continue;
        };

        const auth_header = std.fmt.bufPrint(&auth_buf, "Bearer {s}", .{bot.token}) catch |err| {
            std.log.warn("dropping event {s}: auth header error {s}", .{ &ev.event_id, @errorName(err) });
            ctx.queue.recordRejected(ctx.io);
            continue;
        };

        const result = client.fetch(.{
            .location = .{ .url = events_url },
            .method = .POST,
            .payload = payload,
            .headers = .{
                .content_type = .{ .override = "application/json" },
                .authorization = .{ .override = auth_header },
            },
        }) catch |err| {
            std.log.warn("delivery failed for {s} ({s}): {s}; retrying in {d}ms", .{
                ev.botId(),
                &ev.event_id,
                @errorName(err),
                backoff_ms,
            });
            _ = ctx.queue.requeueFront(ctx.io, ev);
            ctx.io.sleep(std.Io.Duration.fromMilliseconds(backoff_ms), .awake) catch break;
            backoff_ms = @min(backoff_ms * 2, 30_000);
            continue;
        };

        const code = @intFromEnum(result.status);
        if (code == 200 or code == 202) {
            ctx.queue.recordSent(ctx.io);
            backoff_ms = 500;
        } else if (code == 429 or code >= 500) {
            std.log.warn("dashboard returned HTTP {d} for {s} ({s}); retrying in {d}ms", .{
                code,
                ev.botId(),
                &ev.event_id,
                backoff_ms,
            });
            _ = ctx.queue.requeueFront(ctx.io, ev);
            ctx.io.sleep(std.Io.Duration.fromMilliseconds(backoff_ms), .awake) catch break;
            backoff_ms = @min(backoff_ms * 2, 30_000);
        } else {
            std.log.warn("dashboard permanently rejected event {s} ({s}) with HTTP {d}", .{
                &ev.event_id,
                ev.botId(),
                code,
            });
            ctx.queue.recordRejected(ctx.io);
            backoff_ms = 500;
        }
    }
}

pub fn heartbeatLoop(ctx: *SenderContext) void {
    if (ctx.config.heartbeat_interval_sec == 0) return;

    while (ctx.running.load(.acquire)) {
        const now_sec = std.Io.Timestamp.now(ctx.io, .real).toSeconds();
        const ts = crypto_mod.formatRfc3339Utc(now_sec);

        for (ctx.config.bots) |bot| {
            var ev = queue_mod.TelemetryEvent{
                .event_type = .heartbeat,
                .event_id = crypto_mod.generateUuidV4(ctx.io),
            };
            ev.setBotId(bot.bot_id) catch continue;
            ev.setOccurredAt(&ts) catch continue;

            if (!ctx.queue.push(ctx.io, ev)) {
                std.log.warn("queue full, dropped heartbeat for {s}", .{bot.bot_id});
            }
        }

        ctx.io.sleep(std.Io.Duration.fromSeconds(@intCast(ctx.config.heartbeat_interval_sec)), .awake) catch break;
    }
}
