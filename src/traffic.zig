const std = @import("std");
const raw = @import("networkmanager-state");
const model = @import("model.zig");

pub const Target = union(enum) { default_route, device: model.DeviceId, connection: model.ConnectionId };
pub const Rate = struct { rx_bytes_per_sec: u64, tx_bytes_per_sec: u64 };
pub const Status = union(enum) { unavailable, sampling, ready: Rate };
pub const Options = struct { interval_ms: u32 = 1000 };

pub const Counters = struct {
    rx: u64,
    tx: u64,
    time_ms: u64,
    ifindex: u64,

    pub fn rate(before: Counters, after: Counters) Status {
        if (before.ifindex != after.ifindex or after.time_ms <= before.time_ms or after.rx < before.rx or after.tx < before.tx) return .sampling;
        const elapsed = after.time_ms - before.time_ms;
        return .{ .ready = .{
            .rx_bytes_per_sec = @intCast(@min(std.math.maxInt(u64), @as(u128, after.rx - before.rx) * 1000 / elapsed)),
            .tx_bytes_per_sec = @intCast(@min(std.math.maxInt(u64), @as(u128, after.tx - before.tx) * 1000 / elapsed)),
        } };
    }
};

pub const LinkKey = struct {
    device: model.DeviceId,
    connection: ?model.ConnectionId,
    interface_hash: u64,
};
pub const Interface = struct { name: []const u8, key: LinkKey };
pub fn resolve(snapshot: raw.Snapshot, generation: u64, target: Target) ?Interface {
    if (snapshot.availability != .available or snapshot.networking_enabled == false) return null;
    switch (target) {
        .device => |id| {
            for (snapshot.devices) |device| {
                if (model.identify(model.DeviceId, generation, device.path) == id)
                    return deviceInterface(device, generation, device.active_connection);
            }
        },
        .connection => |id| {
            for (snapshot.active_connections) |connection| {
                if (connection.state == 2 and model.identify(model.ConnectionId, generation, connection.path) == id)
                    return connectionInterface(snapshot.devices, generation, connection);
            }
        },
        .default_route => {
            // Prefer IPv4 when both address families have a default route.
            for (snapshot.active_connections) |connection| {
                if (connection.state == 2 and connection.default == true)
                    return connectionInterface(snapshot.devices, generation, connection);
            }
            for (snapshot.active_connections) |connection| {
                if (connection.state == 2 and connection.default6 == true)
                    return connectionInterface(snapshot.devices, generation, connection);
            }
        },
    }
    return null;
}

fn connectionInterface(devices: []const raw.Device, generation: u64, connection: raw.ActiveConnection) ?Interface {
    for (devices) |device| {
        if (std.mem.eql(u8, connection.path, device.active_connection orelse continue)) {
            if (deviceInterface(device, generation, connection.path)) |link| return link;
        }
    }
    // NetworkManager reports the VPN's carrier in Active.Devices. That device's
    // own ActiveConnection still points at the underlying network connection.
    if (connection.vpn == true) for (connection.devices.items) |path| {
        for (devices) |device| {
            if (std.mem.eql(u8, device.path, path)) {
                if (deviceInterface(device, generation, connection.path)) |link| return link;
            }
        }
    };
    return null;
}

fn deviceInterface(device: raw.Device, generation: u64, connection: ?[]const u8) ?Interface {
    if (device.state != 100) return null;
    const ip_name = device.ip_interface_name orelse "";
    const name = if (ip_name.len != 0) ip_name else device.interface_name orelse return null;
    if (name.len == 0) return null;
    return .{ .name = name, .key = .{
        .device = model.identify(model.DeviceId, generation, device.path),
        .connection = if (connection) |path| model.identify(model.ConnectionId, generation, path) else null,
        .interface_hash = std.hash.Wyhash.hash(0, name),
    } };
}

fn read(io: std.Io, name: []const u8, field: []const u8) !u64 {
    var path_buf: [128]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "/sys/class/net/{s}/{s}", .{ name, field });
    var buffer: [64]u8 = undefined;
    const data = try std.Io.Dir.cwd().readFile(io, path, &buffer);
    return std.fmt.parseInt(u64, std.mem.trim(u8, data, " \t\r\n"), 10);
}
pub fn sample(io: std.Io, name: []const u8, now: u64) !Counters {
    if (name.len == 0 or name.len > 15 or std.mem.indexOfScalar(u8, name, '/') != null or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.InvalidInterface;
    const index = try read(io, name, "ifindex");
    const rx = try read(io, name, "statistics/rx_bytes");
    const tx = try read(io, name, "statistics/tx_bytes");
    if (index != try read(io, name, "ifindex")) return error.InterfaceChanged;
    return .{ .rx = rx, .tx = tx, .ifindex = index, .time_ms = now };
}

test "default VPN uses its reported carrier and changes the sampling key" {
    var carriers: std.ArrayList([:0]const u8) = .empty;
    defer carriers.deinit(std.testing.allocator);
    try carriers.append(std.testing.allocator, "/carrier");
    const devices: []const raw.Device = &.{
        .{ .path = "/other", .interface_name = "eth0", .state = 100, .active_connection = "/other_link" },
        .{ .path = "/carrier", .interface_name = "wlan0", .state = 100, .active_connection = "/base" },
    };
    var state: raw.State = .{ .gpa = std.testing.allocator, .bus = undefined, .availability = .available };
    var connections = [_]raw.ActiveConnection{
        .{ .path = "/base", .state = 2, .default6 = true },
        .{ .path = "/vpn", .state = 2, .default = true, .vpn = true, .devices = carriers },
    };
    var snapshot = state.snapshot();
    snapshot.devices = devices;
    snapshot.active_connections = &connections;

    const route = resolve(snapshot, 1, .default_route).?;
    try std.testing.expectEqualStrings("wlan0", route.name);
    const vpn = model.identify(model.ConnectionId, 1, "/vpn");
    try std.testing.expectEqual(route, resolve(snapshot, 1, .{ .connection = vpn }).?);
    try std.testing.expectEqual(vpn, route.key.connection.?);

    snapshot.active_connections = connections[0..1];
    const base = resolve(snapshot, 1, .default_route).?;
    try std.testing.expectEqualStrings("wlan0", base.name);
    try std.testing.expectEqual(base.key.device, route.key.device);
    try std.testing.expect(base.key.connection != route.key.connection);
    try std.testing.expect(resolve(snapshot, 1, .{ .connection = vpn }) == null);
}

test "traffic distinguishes idle, rates and resets" {
    const first: Counters = .{ .rx = 300, .tx = 200, .time_ms = 100, .ifindex = 1 };
    const next: Counters = .{ .rx = 1300, .tx = 200, .time_ms = 600, .ifindex = 1 };
    try std.testing.expectEqual(Rate{ .rx_bytes_per_sec = 2000, .tx_bytes_per_sec = 0 }, first.rate(next).ready);
    try std.testing.expectEqual(.sampling, next.rate(first));
}
