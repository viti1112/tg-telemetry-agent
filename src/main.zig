const std = @import("std");
const agent = @import("tg_telemetry_agent");

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const arena = init.arena.allocator();

    const args = try init.minimal.args.toSlice(arena);
    for (args[1..]) |arg| {
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            std.debug.print(
                \\tg_telemetry_agent - Local telemetry collector sidecar for Telegram bots
                \\
                \\Environment variables:
                \\  BOT_TOKENS              Required JSON object: {{"bot-a":"<32+ char token>"}}
                \\  DASHBOARD_URL           Dashboard base URL (default: http://127.0.0.1:8000)
                \\  AGENT_BIND              Local bind IPv4 address (default: 127.0.0.1)
                \\  AGENT_PORT              Local bind port (default: 8090)
                \\  BOT_HMAC_SECRETS        Optional JSON object: {{"bot-a":"<32+ char secret>"}}
                \\  BOT_USER_HMAC_SECRET    Optional fallback HMAC secret (32+ chars)
                \\  HEARTBEAT_INTERVAL_SEC  Auto-heartbeat interval in seconds, 0=off (default: 60)
                \\  QUEUE_CAPACITY          Max buffered events in memory (default: 4096)
                \\  FLUSH_INTERVAL_MS       Sender poll interval when idle (default: 200)
                \\
            , .{});
            return;
        }
        if (std.mem.eql(u8, arg, "--version") or std.mem.eql(u8, arg, "-v")) {
            std.debug.print("tg_telemetry_agent 0.1.0\n", .{});
            return;
        }
    }

    var cfg = agent.config.Config.fromEnvMap(gpa, init.environ_map) catch |err| {
        std.log.err("configuration error: {s} (run with --help)", .{@errorName(err)});
        std.process.exit(1);
    };
    defer cfg.deinit(gpa);

    var event_queue = try agent.queue.EventQueue.init(gpa, cfg.queue_capacity);
    defer event_queue.deinit(gpa);

    var running = std.atomic.Value(bool).init(true);
    var ctx = agent.sender.SenderContext{
        .allocator = gpa,
        .io = io,
        .config = &cfg,
        .queue = &event_queue,
        .running = &running,
    };

    const sender_thread = try std.Thread.spawn(.{}, agent.sender.senderLoop, .{&ctx});
    defer {
        running.store(false, .release);
        sender_thread.join();
    }

    const heartbeat_thread = try std.Thread.spawn(.{}, agent.sender.heartbeatLoop, .{&ctx});
    defer heartbeat_thread.join();

    try agent.server.serve(gpa, io, &cfg, &event_queue, &running);
}
