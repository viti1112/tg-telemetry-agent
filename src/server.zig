const std = @import("std");
const config_mod = @import("config.zig");
const crypto_mod = @import("crypto.zig");
const queue_mod = @import("queue.zig");

const IncomingPayload = struct {
    bot_id: []const u8,
    event_type: []const u8,
    telegram_user_id: ?u64 = null,
    user_key: ?[]const u8 = null,
    error_type: ?[]const u8 = null,
    event_id: ?[]const u8 = null,
    occurred_at: ?[]const u8 = null,
};

pub const CollectOutcome = struct {
    status: std.http.Status,
    body: []const u8,
    owned_body: bool = false,
};

pub fn processCollectPayload(
    allocator: std.mem.Allocator,
    io: std.Io,
    config: *const config_mod.Config,
    queue: *queue_mod.EventQueue,
    raw_body: []const u8,
) CollectOutcome {
    var parsed = std.json.parseFromSlice(IncomingPayload, allocator, raw_body, .{
        .ignore_unknown_fields = false,
    }) catch {
        return .{ .status = .unprocessable_entity, .body = "{\"detail\":\"Invalid request\"}" };
    };
    defer parsed.deinit();

    const p = parsed.value;
    const bot = config.findBot(p.bot_id) orelse {
        return .{ .status = .not_found, .body = "{\"detail\":\"Unknown bot_id\"}" };
    };
    const event_type = crypto_mod.EventType.fromSlice(p.event_type) orelse {
        return .{ .status = .unprocessable_entity, .body = "{\"detail\":\"Unsupported event_type\"}" };
    };

    var ev = queue_mod.TelemetryEvent{
        .event_type = event_type,
    };
    ev.setBotId(p.bot_id) catch {
        return .{ .status = .unprocessable_entity, .body = "{\"detail\":\"Invalid bot_id\"}" };
    };

    if (p.event_id) |eid| {
        if (!crypto_mod.isValidUuid(eid)) {
            return .{ .status = .unprocessable_entity, .body = "{\"detail\":\"Invalid event_id UUID\"}" };
        }
        @memcpy(&ev.event_id, eid);
    } else {
        ev.event_id = crypto_mod.generateUuidV4(io);
    }

    if (p.occurred_at) |ts| {
        ev.setOccurredAt(ts) catch {
            return .{ .status = .unprocessable_entity, .body = "{\"detail\":\"Invalid occurred_at\"}" };
        };
    } else {
        const now_sec = std.Io.Timestamp.now(io, .real).toSeconds();
        const ts = crypto_mod.formatRfc3339Utc(now_sec);
        ev.setOccurredAt(&ts) catch unreachable;
    }

    if (event_type == .error_event) {
        const err_type = p.error_type orelse {
            return .{ .status = .unprocessable_entity, .body = "{\"detail\":\"error_type required\"}" };
        };
        ev.setErrorType(err_type) catch {
            return .{ .status = .unprocessable_entity, .body = "{\"detail\":\"Invalid error_type\"}" };
        };
    } else if (p.error_type != null) {
        return .{ .status = .unprocessable_entity, .body = "{\"detail\":\"error_type only valid for error\"}" };
    }

    if (event_type.requiresUserKey()) {
        if (p.user_key) |uk| {
            if (!crypto_mod.isValidHex64(uk)) {
                return .{ .status = .unprocessable_entity, .body = "{\"detail\":\"Invalid user_key\"}" };
            }
            @memcpy(&ev.user_key, uk);
            ev.has_user_key = true;
        } else if (p.telegram_user_id) |uid| {
            const secret = bot.hmac_secret orelse {
                return .{ .status = .unprocessable_entity, .body = "{\"detail\":\"No HMAC secret configured for bot\"}" };
            };
            ev.user_key = crypto_mod.hmacUserKey(uid, secret) catch {
                return .{ .status = .unprocessable_entity, .body = "{\"detail\":\"Invalid telegram_user_id\"}" };
            };
            ev.has_user_key = true;
        } else {
            return .{ .status = .unprocessable_entity, .body = "{\"detail\":\"telegram_user_id or user_key required\"}" };
        }
    } else if (p.user_key != null or p.telegram_user_id != null) {
        return .{ .status = .unprocessable_entity, .body = "{\"detail\":\"user identifier only valid for start/command/button\"}" };
    }

    if (!queue.push(io, ev)) {
        return .{ .status = .service_unavailable, .body = "{\"detail\":\"Queue full\"}" };
    }

    const resp_body = std.fmt.allocPrint(allocator, "{{\"accepted\":true,\"event_id\":\"{s}\"}}", .{&ev.event_id}) catch {
        return .{ .status = .accepted, .body = "{\"accepted\":true}" };
    };
    return .{ .status = .accepted, .body = resp_body, .owned_body = true };
}

pub fn serve(
    allocator: std.mem.Allocator,
    io: std.Io,
    config: *const config_mod.Config,
    queue: *queue_mod.EventQueue,
    running: *std.atomic.Value(bool),
) !void {
    const addr = try std.Io.net.IpAddress.parseIp4(config.bind_host, config.port);
    var tcp_server = try addr.listen(io, .{ .reuse_address = true });
    defer tcp_server.deinit(io);

    std.log.info("listening on http://{s}:{d} -> forwarding to {s}", .{
        config.bind_host,
        config.port,
        config.dashboard_url,
    });

    while (running.load(.acquire)) {
        var stream = tcp_server.accept(io) catch |err| {
            std.log.warn("accept error: {s}", .{@errorName(err)});
            continue;
        };
        defer stream.close(io);

        handleConnection(allocator, io, config, queue, &stream);
    }
}

fn handleConnection(
    allocator: std.mem.Allocator,
    io: std.Io,
    config: *const config_mod.Config,
    queue: *queue_mod.EventQueue,
    stream: *std.Io.net.Stream,
) void {
    var read_buf: [8192]u8 = undefined;
    var write_buf: [4096]u8 = undefined;
    var stream_reader = stream.reader(io, &read_buf);
    var stream_writer = stream.writer(io, &write_buf);
    var http_server = std.http.Server.init(&stream_reader.interface, &stream_writer.interface);

    while (true) {
        var req = http_server.receiveHead() catch return;
        const json_header: []const std.http.Header = &.{
            .{ .name = "content-type", .value = "application/json" },
        };

        if (req.head.method == .GET and std.mem.eql(u8, req.head.target, "/healthz")) {
            const s = queue.stats(io);
            var buf: [512]u8 = undefined;
            const body = std.fmt.bufPrint(
                &buf,
                "{{\"status\":\"ok\",\"queue_depth\":{d},\"queue_capacity\":{d},\"enqueued\":{d},\"sent\":{d},\"retried\":{d},\"dropped_full\":{d},\"dropped_rejected\":{d}}}",
                .{ s.depth, s.capacity, s.enqueued, s.sent, s.retried, s.dropped_full, s.dropped_rejected },
            ) catch "{\"status\":\"ok\"}";
            req.respond(body, .{ .status = .ok, .extra_headers = json_header }) catch return;
        } else if (req.head.method == .POST and (std.mem.eql(u8, req.head.target, "/collect") or std.mem.eql(u8, req.head.target, "/events"))) {
            var body_transfer: [4096]u8 = undefined;
            const body_reader = req.readerExpectNone(&body_transfer);
            const raw_body = body_reader.allocRemaining(allocator, .limited(16 * 1024)) catch {
                req.respond("{\"detail\":\"Body too large\"}", .{ .status = .payload_too_large, .extra_headers = json_header }) catch return;
                continue;
            };
            defer allocator.free(raw_body);

            const outcome = processCollectPayload(allocator, io, config, queue, raw_body);
            defer if (outcome.owned_body) allocator.free(outcome.body);

            req.respond(outcome.body, .{ .status = outcome.status, .extra_headers = json_header }) catch return;
        } else {
            req.respond("{\"detail\":\"Not found\"}", .{ .status = .not_found, .extra_headers = json_header }) catch return;
        }

        if (!req.head.keep_alive) break;
    }
}

test "processCollectPayload computes HMAC and enqueues valid event" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    try env.put("BOT_TOKENS", "{\"bot-a\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}");
    try env.put("BOT_USER_HMAC_SECRET", "0123456789abcdef0123456789abcdef");

    var cfg = try config_mod.Config.fromEnvMap(gpa, &env);
    defer cfg.deinit(gpa);

    var q = try queue_mod.EventQueue.init(gpa, 8);
    defer q.deinit(gpa);

    const outcome = processCollectPayload(
        gpa,
        io,
        &cfg,
        &q,
        "{\"bot_id\":\"bot-a\",\"event_type\":\"start\",\"telegram_user_id\":123456789}",
    );
    defer if (outcome.owned_body) gpa.free(outcome.body);

    try std.testing.expectEqual(std.http.Status.accepted, outcome.status);
    const ev = q.pop(io).?;
    try std.testing.expectEqualStrings("bot-a", ev.botId());
    try std.testing.expect(ev.has_user_key);
    try std.testing.expect(crypto_mod.isValidHex64(&ev.user_key));
    try std.testing.expect(crypto_mod.isValidUuid(&ev.event_id));
}

test "processCollectPayload rejects unknown fields and missing error_type" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    try env.put("BOT_TOKENS", "{\"bot-a\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}");

    var cfg = try config_mod.Config.fromEnvMap(gpa, &env);
    defer cfg.deinit(gpa);

    var q = try queue_mod.EventQueue.init(gpa, 8);
    defer q.deinit(gpa);

    const unknown_field = processCollectPayload(
        gpa,
        io,
        &cfg,
        &q,
        "{\"bot_id\":\"bot-a\",\"event_type\":\"message_in\",\"message_text\":\"secret\"}",
    );
    try std.testing.expectEqual(std.http.Status.unprocessable_entity, unknown_field.status);

    const missing_err = processCollectPayload(
        gpa,
        io,
        &cfg,
        &q,
        "{\"bot_id\":\"bot-a\",\"event_type\":\"error\"}",
    );
    try std.testing.expectEqual(std.http.Status.unprocessable_entity, missing_err.status);
}
