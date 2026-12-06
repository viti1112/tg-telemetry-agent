const std = @import("std");
const crypto_mod = @import("crypto.zig");

pub const BotConfig = struct {
    bot_id: []const u8,
    token: []const u8,
    hmac_secret: ?[]const u8,
};

pub const Config = struct {
    bind_host: []const u8 = "127.0.0.1",
    port: u16 = 8090,
    dashboard_url: []const u8 = "http://127.0.0.1:8000",
    bots: []BotConfig,
    heartbeat_interval_sec: u64 = 60,
    queue_capacity: usize = 4096,
    flush_interval_ms: u64 = 200,

    pub fn deinit(self: *Config, allocator: std.mem.Allocator) void {
        for (self.bots) |bot| {
            allocator.free(bot.bot_id);
            allocator.free(bot.token);
            if (bot.hmac_secret) |s| allocator.free(s);
        }
        allocator.free(self.bots);
        allocator.free(self.bind_host);
        allocator.free(self.dashboard_url);
    }

    pub fn findBot(self: *const Config, bot_id: []const u8) ?BotConfig {
        for (self.bots) |bot| {
            if (std.mem.eql(u8, bot.bot_id, bot_id)) return bot;
        }
        return null;
    }

    pub fn fromEnvMap(allocator: std.mem.Allocator, env: *const std.process.Environ.Map) !Config {
        const bind_raw = env.get("AGENT_BIND") orelse "127.0.0.1";
        const port_raw = env.get("AGENT_PORT") orelse "8090";
        const dashboard_raw = env.get("DASHBOARD_URL") orelse "http://127.0.0.1:8000";
        const tokens_raw = env.get("BOT_TOKENS") orelse return error.MissingBotTokens;
        const hmac_map_raw = env.get("BOT_HMAC_SECRETS");
        const fallback_hmac = env.get("BOT_USER_HMAC_SECRET");
        const hb_raw = env.get("HEARTBEAT_INTERVAL_SEC") orelse "60";
        const cap_raw = env.get("QUEUE_CAPACITY") orelse "4096";
        const flush_raw = env.get("FLUSH_INTERVAL_MS") orelse "200";

        const port = try std.fmt.parseInt(u16, port_raw, 10);
        if (port == 0) return error.InvalidPort;

        const heartbeat_interval_sec = try std.fmt.parseInt(u64, hb_raw, 10);
        const queue_capacity = try std.fmt.parseInt(usize, cap_raw, 10);
        if (queue_capacity == 0) return error.InvalidQueueCapacity;
        const flush_interval_ms = try std.fmt.parseInt(u64, flush_raw, 10);
        if (flush_interval_ms == 0) return error.InvalidFlushInterval;

        if (fallback_hmac) |fh| {
            if (fh.len < 32) return error.HmacSecretTooShort;
        }

        const trimmed_url = std.mem.trimEnd(u8, dashboard_raw, "/");
        if (trimmed_url.len == 0) return error.InvalidDashboardUrl;

        // Parse BOT_TOKENS JSON object
        var parsed_tokens = try std.json.parseFromSlice(std.json.Value, allocator, tokens_raw, .{});
        defer parsed_tokens.deinit();
        if (parsed_tokens.value != .object) return error.InvalidBotTokens;
        if (parsed_tokens.value.object.count() == 0) return error.EmptyBotTokens;

        var parsed_hmacs: ?std.json.Parsed(std.json.Value) = null;
        defer if (parsed_hmacs) |*pm| pm.deinit();
        if (hmac_map_raw) |raw| {
            if (raw.len > 0) {
                parsed_hmacs = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
                if (parsed_hmacs.?.value != .object) return error.InvalidBotHmacSecrets;
            }
        }

        var bots_list: std.ArrayList(BotConfig) = .empty;
        errdefer {
            for (bots_list.items) |bot| {
                allocator.free(bot.bot_id);
                allocator.free(bot.token);
                if (bot.hmac_secret) |s| allocator.free(s);
            }
            bots_list.deinit(allocator);
        }

        var it = parsed_tokens.value.object.iterator();
        while (it.next()) |entry| {
            const bot_id = entry.key_ptr.*;
            if (!crypto_mod.isValidBotId(bot_id)) return error.InvalidBotId;
            if (entry.value_ptr.* != .string) return error.InvalidBotTokenValue;
            const token = entry.value_ptr.string;
            if (token.len < 32) return error.BotTokenTooShort;

            var hmac_secret_slice: ?[]const u8 = null;
            if (parsed_hmacs) |pm| {
                if (pm.value.object.get(bot_id)) |val| {
                    if (val != .string) return error.InvalidBotHmacSecrets;
                    if (val.string.len < 32) return error.HmacSecretTooShort;
                    hmac_secret_slice = val.string;
                }
            }
            if (hmac_secret_slice == null) {
                hmac_secret_slice = fallback_hmac;
            }

            try bots_list.append(allocator, .{
                .bot_id = try allocator.dupe(u8, bot_id),
                .token = try allocator.dupe(u8, token),
                .hmac_secret = if (hmac_secret_slice) |s| try allocator.dupe(u8, s) else null,
            });
        }

        return .{
            .bind_host = try allocator.dupe(u8, bind_raw),
            .port = port,
            .dashboard_url = try allocator.dupe(u8, trimmed_url),
            .bots = try bots_list.toOwnedSlice(allocator),
            .heartbeat_interval_sec = heartbeat_interval_sec,
            .queue_capacity = queue_capacity,
            .flush_interval_ms = flush_interval_ms,
        };
    }
};

test "Config.fromEnvMap parses valid bot tokens and hmac secrets" {
    const gpa = std.testing.allocator;
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();

    try env.put("AGENT_BIND", "127.0.0.1");
    try env.put("AGENT_PORT", "8095");
    try env.put("DASHBOARD_URL", "http://127.0.0.1:8000/");
    try env.put("BOT_TOKENS", "{\"bot-a\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"bot-b\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}");
    try env.put("BOT_HMAC_SECRETS", "{\"bot-a\":\"11111111111111111111111111111111\"}");
    try env.put("BOT_USER_HMAC_SECRET", "22222222222222222222222222222222");
    try env.put("HEARTBEAT_INTERVAL_SEC", "45");
    try env.put("QUEUE_CAPACITY", "1024");

    var cfg = try Config.fromEnvMap(gpa, &env);
    defer cfg.deinit(gpa);

    try std.testing.expectEqualStrings("127.0.0.1", cfg.bind_host);
    try std.testing.expectEqual(@as(u16, 8095), cfg.port);
    try std.testing.expectEqualStrings("http://127.0.0.1:8000", cfg.dashboard_url);
    try std.testing.expectEqual(@as(u64, 45), cfg.heartbeat_interval_sec);
    try std.testing.expectEqual(@as(usize, 1024), cfg.queue_capacity);

    const bot_a = cfg.findBot("bot-a").?;
    try std.testing.expectEqualStrings("11111111111111111111111111111111", bot_a.hmac_secret.?);

    const bot_b = cfg.findBot("bot-b").?;
    try std.testing.expectEqualStrings("22222222222222222222222222222222", bot_b.hmac_secret.?);
}
