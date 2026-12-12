const std = @import("std");
const raw = @import("networkmanager-state");

pub const Availability = raw.Availability;
pub const Persistence = raw.Persistence;
pub const Ssid = raw.Ssid;
pub const DeviceId = enum(u128) { _ };
pub const AccessPointId = enum(u128) { _ };
pub const ProfileId = enum(u128) { _ };
pub const ConnectionId = enum(u128) { _ };
pub const DeviceKind = enum(u32) { ethernet = 1, wifi = 2, _ };
pub const DeviceState = enum(u32) {
    disconnected = 30,
    preparing = 40,
    configuring = 50,
    needs_authentication = 60,
    configuring_ip = 70,
    checking_ip = 80,
    starting_secondary = 90,
    connected = 100,
    _,

    pub fn connecting(self: DeviceState) bool {
        return switch (self) {
            .preparing, .configuring, .needs_authentication, .configuring_ip, .checking_ip, .starting_secondary => true,
            else => false,
        };
    }
};
pub const NetworkState = enum(u32) { disconnected = 20, connecting = 40, _ };
pub const Connectivity = enum(u32) { unknown, none, portal, limited, full, _ };
pub const ConnectionState = enum(u32) { activating = 1, activated = 2, deactivating = 3, deactivated = 4, _ };
pub const Security = enum { open, psk, enterprise, unsupported, unknown };

pub const JoinRequest = struct {
    access_point: AccessPointId,
    credential: union(enum) { open, psk: []const u8 },
    persistence: Persistence,
};
pub const Activation = struct { profile: ProfileId, device: DeviceId, access_point: ?AccessPointId = null };

pub const Device = struct {
    id: DeviceId,
    name: ?[]const u8 = null,
    kind: ?DeviceKind = null,
    state: ?DeviceState = null,
    connection: ?ConnectionId = null,
    access_point: ?AccessPointId = null,
    busy: bool = false,
};
pub const AccessPoint = struct {
    id: AccessPointId,
    device: DeviceId,
    ssid: Ssid = .{},
    strength: ?u8 = null,
    security: Security = .unknown,
    saved_profile: ?ProfileId = null,
};
pub const Connection = struct {
    id: ConnectionId,
    name: ?[]const u8 = null,
    state: ?ConnectionState = null,
    default_route: bool = false,
    busy: bool = false,
};
pub const Profile = struct {
    id: ProfileId,
    name: ?raw.Text = null,
    ssid: Ssid = .{},
    preferred_device: ?DeviceId = null,
};
pub const Snapshot = struct {
    availability: Availability = .probing,
    networking_enabled: ?bool = null,
    wireless_enabled: ?bool = null,
    wireless_hardware_enabled: ?bool = null,
    state: ?NetworkState = null,
    connectivity: ?Connectivity = null,
    devices: []const Device = &.{},
    access_points: []const AccessPoint = &.{},
    active_connections: []const Connection = &.{},
    saved_profiles: ?[]const Profile = null,
    saved_profiles_loading: bool = false,
    operation_pending: bool = false,
    refresh_failed: bool = false,

    pub fn device(self: Snapshot, id: DeviceId) ?Device {
        for (self.devices) |item| if (item.id == id) return item;
        return null;
    }
    pub fn accessPoint(self: Snapshot, id: AccessPointId) ?AccessPoint {
        for (self.access_points) |item| if (item.id == id) return item;
        return null;
    }
    pub fn connected(self: Snapshot, ap: AccessPoint) bool {
        const adapter = self.device(ap.device) orelse return false;
        return adapter.state == .connected and adapter.access_point == ap.id;
    }
};

pub fn identify(comptime T: type, generation: u64, path: []const u8) T {
    const value = (@as(u128, generation) << 64) | std.hash.Wyhash.hash(0, path);
    return @fromBackingInt(value);
}
fn optionalId(comptime T: type, generation: u64, path: ?[]const u8) ?T {
    return identify(T, generation, path orelse return null);
}
fn decode(comptime T: type, value: ?u32) ?T {
    return @fromBackingInt(value orelse return null);
}
fn same(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
fn busy(s: raw.Snapshot, path: []const u8) bool {
    for (s.pending_actions) |item| if (same(item.target, path)) return true;
    return false;
}
fn securityFor(ap: raw.AccessPoint) Security {
    const flags = ap.flags orelse return .unknown;
    const wpa = ap.wpa_flags orelse return .unknown;
    const rsn = ap.rsn_flags orelse return .unknown;
    if ((wpa | rsn) & 0x200 != 0) return .enterprise;
    if ((wpa | rsn) & 0x100 != 0) return .psk;
    if (wpa == 0 and rsn == 0 and flags & 1 == 0) return .open;
    return .unsupported;
}
fn savedProfile(s: raw.Snapshot, ap: raw.AccessPoint, security: Security) ?[:0]const u8 {
    const profiles = s.saved_profiles orelse return null;
    if (!ap.ssid.known or ap.ssid.raw().len == 0) return null;
    for (s.devices) |device| {
        if (!same(device.path, ap.device_path)) continue;
        for (device.available_profiles) |path| for (profiles) |profile| {
            if (!same(path, profile.path) or !profile.ssid.known or !same(profile.ssid.raw(), ap.ssid.raw())) continue;
            const matches = switch (profile.security) {
                .open => security == .open,
                .psk => security == .psk,
                .enterprise => security == .enterprise,
                .other => false,
            };
            if (matches) return profile.path;
        };
        break;
    }
    return null;
}
fn preferredDevice(s: raw.Snapshot, profile: raw.SavedProfile) ?[:0]const u8 {
    for (s.active_connections) |active| if (same(active.profile_path orelse continue, profile.path)) return null;
    for (s.devices) |device| {
        if (device.device_type == 2 and (s.wireless_enabled != true or s.wireless_hardware_enabled != true)) continue;
        if (busy(s, device.path)) continue;
        for (device.available_profiles) |path| if (same(path, profile.path)) return device.path;
    }
    return null;
}

pub fn copy(a: std.mem.Allocator, s: raw.Snapshot, generation: u64) !Snapshot {
    const devices = try a.alloc(Device, s.devices.len);
    for (devices, s.devices) |*item, device| item.* = .{
        .id = identify(DeviceId, generation, device.path),
        .name = if (device.interface_name) |name| try a.dupe(u8, name) else null,
        .kind = decode(DeviceKind, device.device_type),
        .state = decode(DeviceState, device.state),
        .connection = optionalId(ConnectionId, generation, device.active_connection),
        .access_point = optionalId(AccessPointId, generation, device.active_access_point),
        .busy = busy(s, device.path),
    };
    const aps = try a.alloc(AccessPoint, s.access_points.len);
    for (aps, s.access_points) |*item, ap| {
        const security = securityFor(ap);
        item.* = .{
            .id = identify(AccessPointId, generation, ap.path),
            .device = identify(DeviceId, generation, ap.device_path),
            .ssid = ap.ssid,
            .strength = ap.strength,
            .security = security,
            .saved_profile = optionalId(ProfileId, generation, savedProfile(s, ap, security)),
        };
    }
    const connections = try a.alloc(Connection, s.active_connections.len);
    for (connections, s.active_connections) |*item, connection| item.* = .{
        .id = identify(ConnectionId, generation, connection.path),
        .name = if (connection.id) |name| try a.dupe(u8, name) else null,
        .state = decode(ConnectionState, connection.state),
        .default_route = connection.default == true or connection.default6 == true,
        .busy = busy(s, connection.path),
    };
    const profiles = if (s.saved_profiles) |saved| blk: {
        const items = try a.alloc(Profile, saved.len);
        for (items, saved) |*item, profile| item.* = .{
            .id = identify(ProfileId, generation, profile.path),
            .name = profile.name,
            .ssid = profile.ssid,
            .preferred_device = optionalId(DeviceId, generation, preferredDevice(s, profile)),
        };
        break :blk items;
    } else null;
    return .{
        .availability = s.availability,
        .networking_enabled = s.networking_enabled,
        .wireless_enabled = s.wireless_enabled,
        .wireless_hardware_enabled = s.wireless_hardware_enabled,
        .state = decode(NetworkState, s.state),
        .connectivity = decode(Connectivity, s.connectivity),
        .devices = devices,
        .access_points = aps,
        .active_connections = connections,
        .saved_profiles = profiles,
        .saved_profiles_loading = s.saved_profiles_loading,
        .operation_pending = s.pending_actions.len != 0,
        .refresh_failed = s.refresh_error != null,
    };
}
