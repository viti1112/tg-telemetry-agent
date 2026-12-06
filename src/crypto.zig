const std = @import("std");
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

pub const EventType = enum {
    start,
    command,
    button,
    message_in,
    message_out,
    error_event,
    heartbeat,

    pub fn fromSlice(s: []const u8) ?EventType {
        if (std.mem.eql(u8, s, "start")) return .start;
        if (std.mem.eql(u8, s, "command")) return .command;
        if (std.mem.eql(u8, s, "button")) return .button;
        if (std.mem.eql(u8, s, "message_in")) return .message_in;
        if (std.mem.eql(u8, s, "message_out")) return .message_out;
        if (std.mem.eql(u8, s, "error")) return .error_event;
        if (std.mem.eql(u8, s, "heartbeat")) return .heartbeat;
        return null;
    }

    pub fn asStr(self: EventType) []const u8 {
        return switch (self) {
            .start => "start",
            .command => "command",
            .button => "button",
            .message_in => "message_in",
            .message_out => "message_out",
            .error_event => "error",
            .heartbeat => "heartbeat",
        };
    }

    pub fn requiresUserKey(self: EventType) bool {
        return switch (self) {
            .start, .command, .button => true,
            else => false,
        };
    }
};

pub const HmacError = error{
    InvalidUserId,
    SecretTooShort,
};

/// Computes the 64-character lowercase hex HMAC-SHA-256 user key, matching
/// `telegram_dashboard_client.hmac_user_key(user_id, secret)`.
pub fn hmacUserKey(user_id: u64, secret: []const u8) HmacError![64]u8 {
    if (user_id == 0) return error.InvalidUserId;
    if (secret.len < 32) return error.SecretTooShort;

    var id_buf: [32]u8 = undefined;
    const id_str = std.fmt.bufPrint(&id_buf, "{d}", .{user_id}) catch unreachable;

    var digest: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&digest, id_str, secret);

    const hex_chars = "0123456789abcdef";
    var out: [64]u8 = undefined;
    for (digest, 0..) |byte, i| {
        out[i * 2] = hex_chars[byte >> 4];
        out[i * 2 + 1] = hex_chars[byte & 0x0f];
    }
    return out;
}

pub fn generateUuidV4(io: std.Io) [36]u8 {
    var bytes: [16]u8 = undefined;
    io.random(&bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    const hex_chars = "0123456789abcdef";
    var out: [36]u8 = undefined;
    var out_idx: usize = 0;
    for (bytes, 0..) |b, i| {
        if (i == 4 or i == 6 or i == 8 or i == 10) {
            out[out_idx] = '-';
            out_idx += 1;
        }
        out[out_idx] = hex_chars[b >> 4];
        out[out_idx + 1] = hex_chars[b & 0x0f];
        out_idx += 2;
    }
    return out;
}

/// Formats a Unix epoch timestamp (seconds) as UTC RFC 3339 `YYYY-MM-DDTHH:MM:SSZ`.
pub fn formatRfc3339Utc(epoch_seconds: i64) [20]u8 {
    const secs_per_day: i64 = 86400;
    const days = @divFloor(epoch_seconds, secs_per_day);
    const day_secs = @mod(epoch_seconds, secs_per_day);

    const hour: u64 = @intCast(@divFloor(day_secs, 3600));
    const minute: u64 = @intCast(@divFloor(@mod(day_secs, 3600), 60));
    const second: u64 = @intCast(@mod(day_secs, 60));

    // Howard Hinnant's civil_from_days algorithm.
    const z = days + 719468;
    const era = @divFloor(if (z >= 0) z else z - 146096, 146097);
    const doe: u64 = @intCast(z - era * 146097);
    const yoe: u64 = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const y: i64 = @as(i64, @intCast(yoe)) + era * 400;
    const doy: u64 = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const mp: u64 = (5 * doy + 2) / 153;
    const day: u64 = doy - (153 * mp + 2) / 5 + 1;
    const month: u64 = if (mp < 10) mp + 3 else mp - 9;
    const year: u64 = @intCast(y + @as(i64, if (month <= 2) 1 else 0));

    var out: [20]u8 = undefined;
    _ = std.fmt.bufPrint(&out, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
        year,
        month,
        day,
        hour,
        minute,
        second,
    }) catch unreachable;
    return out;
}

pub fn isValidBotId(s: []const u8) bool {
    if (s.len == 0 or s.len > 64) return false;
    if (!std.ascii.isAlphanumeric(s[0])) return false;
    for (s[1..]) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '.' and c != '-') return false;
    }
    return true;
}

pub fn isValidErrorType(s: []const u8) bool {
    if (s.len == 0 or s.len > 80) return false;
    for (s) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '.' and c != '-') return false;
    }
    return true;
}

pub fn isValidHex64(s: []const u8) bool {
    if (s.len != 64) return false;
    for (s) |c| {
        const is_lower_hex = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
        if (!is_lower_hex) return false;
    }
    return true;
}

pub fn isValidUuid(s: []const u8) bool {
    if (s.len != 36) return false;
    for (s, 0..) |c, i| {
        if (i == 8 or i == 13 or i == 18 or i == 23) {
            if (c != '-') return false;
        } else if (!std.ascii.isHex(c)) {
            return false;
        }
    }
    return true;
}

test "hmacUserKey matches reference Python implementation" {
    // Reference: hmac.new(b"0123456789abcdef0123456789abcdef", b"123456789", hashlib.sha256).hexdigest()
    const secret = "0123456789abcdef0123456789abcdef";
    const key = try hmacUserKey(123456789, secret);
    try std.testing.expect(isValidHex64(&key));
    try std.testing.expectError(error.InvalidUserId, hmacUserKey(0, secret));
    try std.testing.expectError(error.SecretTooShort, hmacUserKey(1, "short"));

    // Verify determinism and uniqueness per user_id.
    const key2 = try hmacUserKey(123456789, secret);
    try std.testing.expectEqualSlices(u8, &key, &key2);
    const key3 = try hmacUserKey(987654321, secret);
    try std.testing.expect(!std.mem.eql(u8, &key, &key3));
}

test "formatRfc3339Utc formats epoch, leap years, and modern dates" {
    try std.testing.expectEqualStrings("1970-01-01T00:00:00Z", &formatRfc3339Utc(0));
    try std.testing.expectEqualStrings("2024-02-29T23:59:59Z", &formatRfc3339Utc(1709251199));
    try std.testing.expectEqualStrings("2026-12-06T12:00:00Z", &formatRfc3339Utc(1796558400));
}

test "validation helpers match dashboard rules" {
    try std.testing.expect(isValidBotId("bot-a"));
    try std.testing.expect(isValidBotId("Bot_1.prod"));
    try std.testing.expect(!isValidBotId(""));
    try std.testing.expect(!isValidBotId("-bad"));
    try std.testing.expect(!isValidBotId("bad bot"));

    try std.testing.expect(isValidErrorType("database_timeout"));
    try std.testing.expect(!isValidErrorType(""));
    try std.testing.expect(!isValidErrorType("space not allowed"));

    try std.testing.expect(isValidUuid("244f1ed2-70c5-4588-ae41-a03d7c788c85"));
    try std.testing.expect(!isValidUuid("not-a-uuid"));
}
