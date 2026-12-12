//! Event-loop confined NetworkManager client. Snapshots borrow State storage and are
//! valid only until the next bus dispatch or State mutation. No secret retrieval.
const std = @import("std");
const dbus = @import("libdbus").Transport;
const d = dbus.native;
const Allocator = std.mem.Allocator;
const destination = "org.freedesktop.NetworkManager";
const root = "/org/freedesktop/NetworkManager";
const nm = destination;
const properties = "org.freedesktop.DBus.Properties";
const device_iface = nm ++ ".Device";
const wireless_iface = device_iface ++ ".Wireless";
const ap_iface = nm ++ ".AccessPoint";
const active_iface = nm ++ ".Connection.Active";
const settings_iface = nm ++ ".Settings";
const settings_path = root ++ "/Settings";
const profile_iface = settings_iface ++ ".Connection";
const max_profiles = 64;
const max_devices = 16;
const max_aps = 128;
const max_active = 16;
const max_pending = 192 + max_profiles;
const max_actions = 8;
const timeout_us = 15 * std.time.us_per_s;

pub const Availability = enum { probing, available, unavailable, failed };
pub const Persistence = enum { persistent, in_memory };
pub const Security = union(enum) { open, wpa_psk: []const u8, enterprise };
pub const JoinRequest = struct {
    device_path: [:0]const u8,
    access_point_path: [:0]const u8,
    ssid: []const u8,
    security: Security,
    persistence: Persistence,
};
pub const ActionKind = enum { enable, wireless_enabled, scan, activate_saved, deactivate, join };
pub const ActionStatus = enum { accepted, failed, cancelled, service_lost };
pub const Text = struct {
    bytes: [256]u8 = @splat(0),
    len: usize = 0,
    pub fn slice(self: *const Text) []const u8 {
        return self.bytes[0..self.len];
    }
    fn from(value: []const u8) Text {
        var result: Text = .{};
        result.len = @min(value.len, result.bytes.len);
        @memcpy(result.bytes[0..result.len], value[0..result.len]);
        return result;
    }
};
pub const ActionResult = struct {
    id: u64,
    kind: ActionKind,
    status: ActionStatus,
    error_name: ?Text = null,
};
pub const PendingAction = struct { id: u64, kind: ActionKind, target: []const u8 };

pub const Ssid = struct {
    bytes: [32]u8 = @splat(0),
    len: usize = 0,
    known: bool = false,
    rendered: [128]u8 = @splat(0),
    rendered_len: usize = 0,
    pub fn raw(self: *const Ssid) []const u8 {
        return self.bytes[0..self.len];
    }
    pub fn display(self: *const Ssid) []const u8 {
        return self.rendered[0..self.rendered_len];
    }
    pub fn from(raw_bytes: []const u8) !Ssid {
        if (raw_bytes.len > 32) return error.InvalidSsid;
        var result: Ssid = .{ .known = true, .len = raw_bytes.len };
        @memcpy(result.bytes[0..raw_bytes.len], raw_bytes);
        // Escape controls, invalid UTF-8 and backslashes without losing raw identity.
        const valid_utf8 = safeUtf8(raw_bytes);
        const hex = "0123456789abcdef";
        for (raw_bytes) |byte| {
            if (byte >= 0x20 and byte != 0x7f and byte != 0x5c and (byte < 0x80 or valid_utf8)) {
                result.rendered[result.rendered_len] = byte;
                result.rendered_len += 1;
            } else {
                const at = result.rendered_len;
                result.rendered[at..][0..4].* = .{ 0x5c, 'x', hex[byte >> 4], hex[byte & 15] };
                result.rendered_len += 4;
            }
        }
        return result;
    }
};
pub const Device = struct {
    path: [:0]const u8,
    interface_name: ?[:0]const u8 = null,
    ip_interface_name: ?[:0]const u8 = null,
    device_type: ?u32 = null,
    state: ?u32 = null,
    active_connection: ?[:0]const u8 = null,
    active_access_point: ?[:0]const u8 = null,
    last_scan: ?i64 = null,
    available_profiles: []const [:0]const u8 = &.{},
};
pub const AccessPoint = struct {
    path: [:0]const u8,
    device_path: [:0]const u8,
    ssid: Ssid = .{},
    strength: ?u8 = null,
    flags: ?u32 = null,
    wpa_flags: ?u32 = null,
    rsn_flags: ?u32 = null,
};
pub const ActiveConnection = struct {
    path: [:0]const u8,
    profile_path: ?[:0]const u8 = null,
    id: ?[:0]const u8 = null,
    state: ?u32 = null,
    default: ?bool = null,
    default6: ?bool = null,
    vpn: ?bool = null,
    devices: std.ArrayList([:0]const u8) = .empty,
};
pub const SavedProfile = struct {
    path: [:0]const u8,
    name: ?Text = null,
    ssid: Ssid = .{},
    security: enum { open, psk, enterprise, other } = .other,
};
pub const Snapshot = struct {
    availability: Availability,
    generation: u64,
    revision: u64,
    networking_enabled: ?bool,
    wireless_enabled: ?bool,
    wireless_hardware_enabled: ?bool,
    state: ?u32,
    connectivity: ?u32,
    devices: []const Device,
    access_points: []const AccessPoint,
    active_connections: []const ActiveConnection,
    saved_profiles: ?[]const SavedProfile = null,
    saved_profiles_loading: bool = false,
    pending_actions: []const PendingAction,
    refresh_error: ?Text,
};
const Query = enum { owner, root_properties, devices, device, wireless, ap, active, profiles, profile, action };
const Pending = struct {
    state: *State,
    generation: u64,
    query: Query,
    path: [:0]const u8,
    slot: ?*dbus.Request = null,
    dirty: bool = false,
    id: u64 = 0,
    action_kind: ActionKind = .enable,
};
const Paths = std.ArrayList([:0]const u8);

pub const State = struct {
    gpa: Allocator,
    bus: *dbus.Bus,
    availability: Availability = .probing,
    owner: ?[:0]const u8 = null,
    generation: u64 = 0,
    revision: u64 = 0,
    networking_enabled: ?bool = null,
    wireless_enabled: ?bool = null,
    wireless_hardware_enabled: ?bool = null,
    nm_state: ?u32 = null,
    connectivity: ?u32 = null,
    devices: std.ArrayList(Device) = .empty,
    aps: std.ArrayList(AccessPoint) = .empty,
    active: std.ArrayList(ActiveConnection) = .empty,
    profiles: std.ArrayList(SavedProfile) = .empty,
    profiles_loaded: bool = false,
    pending: [max_pending]?*Pending = @splat(null),
    matches: [6]?*dbus.SignalSubscription = @splat(null),
    installs_remaining: usize = 6,
    install_failed: bool = false,
    next_action: u64 = 1,
    action_view: [max_actions]PendingAction = undefined,
    action_history: [16]ActionResult = undefined,
    action_count: usize = 0,
    refresh_error: ?Text = null,

    /// Recent terminal outcomes, retained independently of snapshot polling cadence.
    pub fn actionResult(self: *const State, id: u64) ?ActionResult {
        for (self.action_history[0..self.action_count]) |outcome| if (outcome.id == id) return outcome;
        return null;
    }
    fn recordAction(self: *State, outcome: ActionResult) void {
        if (self.action_count == self.action_history.len) {
            std.mem.copyForwards(ActionResult, self.action_history[0..15], self.action_history[1..16]);
            self.action_count -= 1;
        }
        self.action_history[self.action_count] = outcome;
        self.action_count += 1;
    }

    pub fn init(gpa: Allocator, bus: *dbus.Bus) !*State {
        const self = try gpa.create(State);
        self.* = .{ .gpa = gpa, .bus = bus };
        errdefer self.deinit();
        const rules = [_]d.SignalMatch{
            .{ .sender = .{ .name = "org.freedesktop.DBus" }, .interface = "org.freedesktop.DBus", .member = "NameOwnerChanged", .arg0 = "org.freedesktop.NetworkManager" },
            .{ .sender = .{ .name = "org.freedesktop.NetworkManager" }, .interface = "org.freedesktop.DBus.Properties", .member = "PropertiesChanged", .path_namespace = "/org/freedesktop/NetworkManager" },
            .{ .sender = .{ .name = "org.freedesktop.NetworkManager" }, .interface = "org.freedesktop.NetworkManager", .path = "/org/freedesktop/NetworkManager" },
            .{ .sender = .{ .name = "org.freedesktop.NetworkManager" }, .interface = "org.freedesktop.NetworkManager.Device.Wireless", .path_namespace = "/org/freedesktop/NetworkManager/Devices" },
            .{ .sender = .{ .name = destination }, .interface = settings_iface, .path = settings_path },
            .{ .sender = .{ .name = destination }, .interface = profile_iface, .path_namespace = settings_path },
        };
        for (rules, 0..) |rule, i| self.matches[i] = try bus.addMatch(rule, signal, installed, self);
        return self;
    }

    pub fn deinit(self: *State) void {
        for (&self.matches) |*slot| {
            if (slot.*) |value| value.cancel();
            slot.* = null;
        }
        self.cancelPending(.cancelled);
        self.clearCache();
        if (self.owner) |owner| self.gpa.free(owner);
        const gpa = self.gpa;
        gpa.destroy(self);
    }

    pub fn snapshot(self: *State) Snapshot {
        var count: usize = 0;
        for (self.pending) |maybe| if (maybe) |pending| {
            if (pending.query == .action) {
                self.action_view[count] = .{ .id = pending.id, .kind = pending.action_kind, .target = pending.path };
                count += 1;
            }
        };
        return .{
            .availability = self.availability,
            .generation = self.generation,
            .revision = self.revision,
            .networking_enabled = self.networking_enabled,
            .wireless_enabled = self.wireless_enabled,
            .wireless_hardware_enabled = self.wireless_hardware_enabled,
            .state = self.nm_state,
            .connectivity = self.connectivity,
            .devices = self.devices.items,
            .access_points = self.aps.items,
            .active_connections = self.active.items,
            .saved_profiles = if (self.profiles_loaded) self.profiles.items else null,
            .saved_profiles_loading = for (self.pending) |entry| {
                if (entry) |pending| if (pending.query == .profiles or pending.query == .profile) break true;
            } else false,
            .pending_actions = self.action_view[0..count],
            .refresh_error = self.refresh_error,
        };
    }

    /// Retries owner discovery without starting an absent service.
    fn refresh(self: *State) !void {
        if (self.installs_remaining != 0 or self.install_failed) return error.SubscriptionsNotReady;
        if (self.owner == null) return self.queryOwner();
        try self.getAll(.root_properties, root, nm);
        try self.queryDevices();
        try self.queryProfiles();
    }

    pub fn enable(self: *State, enabled: bool) !u64 {
        var message = try self.method(root, nm, "Enable");
        defer message.deinit();
        var writer = message.writer();
        defer writer.deinit();
        try writer.write(enabled);
        try writer.finish();
        return self.startAction(&message, .enable, root);
    }

    pub fn setWirelessEnabled(self: *State, enabled: bool) !u64 {
        var message = try self.method(root, properties, "Set");
        defer message.deinit();
        var writer = message.writer();
        defer writer.deinit();
        try writer.write(d.String{ .bytes = nm });
        try writer.write(d.String{ .bytes = "WirelessEnabled" });
        var child: d.Writer = undefined;
        try writer.open(.variant, "b", &child);
        defer child.deinit();
        try child.write(enabled);
        try child.close();
        try writer.finish();
        return self.startAction(&message, .wireless_enabled, root);
    }

    /// Acceptance only. A later LastScan change denotes completion of scanning.
    pub fn requestScan(self: *State, device_path: [:0]const u8) !u64 {
        try self.requireWireless(device_path);
        var message = try self.method(device_path, wireless_iface, "RequestScan");
        defer message.deinit();
        var writer = message.writer();
        defer writer.deinit();
        var child: d.Writer = undefined;
        try writer.open(.array, "{sv}", &child);
        defer child.deinit();
        try child.close();
        try writer.finish();
        return self.startAction(&message, .scan, device_path);
    }

    pub fn activateSaved(self: *State, profile_path: [:0]const u8, device_path: [:0]const u8, ap_path: [:0]const u8) !u64 {
        try checkPath(profile_path);
        if (!std.mem.startsWith(u8, profile_path, root ++ "/Settings/")) return error.InvalidProfilePath;
        if (self.findDevice(device_path) == null) return error.UnknownDevice;
        if (!std.mem.eql(u8, ap_path, "/")) try self.requireAP(device_path, ap_path);
        var message = try self.method(root, nm, "ActivateConnection");
        defer message.deinit();
        var writer = message.writer();
        defer writer.deinit();
        try writer.write(d.ObjectPath{ .bytes = profile_path });
        try writer.write(d.ObjectPath{ .bytes = device_path });
        try writer.write(d.ObjectPath{ .bytes = ap_path });
        try writer.finish();
        return self.startAction(&message, .activate_saved, device_path);
    }

    pub fn deactivate(self: *State, active_path: [:0]const u8) !u64 {
        if (self.findActive(active_path) == null) return error.UnknownActiveConnection;
        var message = try self.method(root, nm, "DeactivateConnection");
        defer message.deinit();
        var writer = message.writer();
        defer writer.deinit();
        try writer.write(d.ObjectPath{ .bytes = active_path });
        try writer.finish();
        return self.startAction(&message, .deactivate, active_path);
    }

    pub fn join(self: *State, request: JoinRequest) !u64 {
        try self.requireWireless(request.device_path);
        try self.requireAP(request.device_path, request.access_point_path);
        const ap = self.aps.items[self.findAP(request.access_point_path).?];
        try validateJoin(request, ap);
        var message = try self.method(root, nm, "AddAndActivateConnection2");
        defer message.deinit();
        var writer = message.writer();
        defer writer.deinit();
        try appendProfile(self.gpa, &writer, request);
        try writer.write(d.ObjectPath{ .bytes = request.device_path });
        try writer.write(d.ObjectPath{ .bytes = request.access_point_path });
        try appendOptions(&writer, request.persistence);
        try writer.finish();
        return self.startAction(&message, .join, request.device_path);
    }

    fn method(self: *State, path: [:0]const u8, iface: [:0]const u8, member: [:0]const u8) !dbus.Message {
        const owner = self.owner orelse return error.ServiceUnavailable;
        if (self.availability != .available) return error.ServiceUnavailable;
        return dbus.Message.methodCall(.{ .destination = owner, .path = path, .interface = iface, .member = member, .auto_start = false });
    }

    fn begin(self: *State, message: *const dbus.Message, query: Query, path: [:0]const u8, kind: ActionKind) !*Pending {
        var index: ?usize = null;
        for (self.pending, 0..) |entry, i| if (entry == null) {
            index = i;
            break;
        };
        const i = index orelse return error.PendingLimit;
        const pending = try self.gpa.create(Pending);
        errdefer self.gpa.destroy(pending);
        const owned = try duplicatePath(self.gpa, path);
        errdefer self.gpa.free(owned);
        pending.* = .{ .state = self, .generation = self.generation, .query = query, .path = owned, .action_kind = kind };
        pending.slot = try self.bus.callAsync(message, timeout_us, completed, pending);
        self.pending[i] = pending;
        return pending;
    }

    fn startAction(self: *State, message: *const dbus.Message, kind: ActionKind, target: [:0]const u8) !u64 {
        var count: usize = 0;
        for (self.pending) |maybe| if (maybe) |pending| {
            if (pending.query != .action) continue;
            count += 1;
            if (conflicts(pending.action_kind, pending.path, kind, target)) return error.ActionPending;
        };
        if (count >= max_actions) return error.ActionLimit;
        const pending = try self.begin(message, .action, target, kind);
        pending.id = self.next_action;
        self.next_action +%= 1;
        if (self.next_action == 0) self.next_action = 1;
        self.revision +%= 1;
        return pending.id;
    }

    fn coalesce(self: *State, query: Query, path: []const u8) bool {
        for (self.pending) |maybe| if (maybe) |pending| {
            if (pending.query == query and std.mem.eql(u8, pending.path, path)) {
                pending.dirty = true;
                return true;
            }
        };
        return false;
    }

    fn queryOwner(self: *State) !void {
        if (self.coalesce(.owner, root)) return;
        var message = try dbus.Message.methodCall(.{ .destination = "org.freedesktop.DBus", .path = "/org/freedesktop/DBus", .interface = "org.freedesktop.DBus", .member = "GetNameOwner", .auto_start = false });
        defer message.deinit();
        var writer = message.writer();
        defer writer.deinit();
        try writer.write(d.String{ .bytes = destination });
        try writer.finish();
        _ = try self.begin(&message, .owner, root, .enable);
    }

    fn queryDevices(self: *State) !void {
        if (self.coalesce(.devices, root)) return;
        var message = try self.method(root, nm, "GetDevices");
        defer message.deinit();
        _ = try self.begin(&message, .devices, root, .enable);
    }

    fn queryProfiles(self: *State) !void {
        if (self.coalesce(.profiles, settings_path)) return;
        var message = try self.method(settings_path, settings_iface, "ListConnections");
        defer message.deinit();
        _ = try self.begin(&message, .profiles, settings_path, .enable);
    }

    fn queryProfile(self: *State, path: [:0]const u8) !void {
        if (self.coalesce(.profile, path)) return;
        var message = try self.method(path, profile_iface, "GetSettings");
        defer message.deinit();
        _ = try self.begin(&message, .profile, path, .enable);
    }

    fn readProfiles(self: *State, message: *const dbus.Message) !void {
        var body = message.iter();
        var paths: Paths = .empty;
        defer freePaths(self.gpa, &paths);
        try readPaths(self.gpa, &body, &paths, max_profiles, .truncate);
        try ensureEnd(&body);
        var next: std.ArrayList(SavedProfile) = .empty;
        errdefer {
            for (next.items) |profile| self.gpa.free(profile.path);
            next.deinit(self.gpa);
        }
        try next.ensureTotalCapacity(self.gpa, paths.items.len);
        for (paths.items) |path| {
            if (!std.mem.startsWith(u8, path, settings_path ++ "/")) return error.InvalidProfilePath;
            var next_profile = for (self.profiles.items) |profile| {
                if (eq(profile.path, path)) break profile;
            } else SavedProfile{ .path = path };
            next_profile.path = try duplicatePath(self.gpa, path);
            next.appendAssumeCapacity(next_profile);
        }
        for (self.profiles.items) |profile| {
            if (for (next.items) |entry| {
                if (eq(entry.path, profile.path)) break false;
            } else true) self.cancelForPath(profile.path, false);
            self.gpa.free(profile.path);
        }
        self.profiles.deinit(self.gpa);
        self.profiles = next;
        self.profiles_loaded = true;
        for (self.profiles.items) |profile| self.queryProfile(profile.path) catch {};
    }

    fn readProfile(self: *State, path: []const u8, message: *const dbus.Message) !void {
        for (self.profiles.items) |*profile| {
            if (eq(profile.path, path)) {
                profile.* = try readProfileSettings(profile.path, message);
                return;
            }
        }
    }

    fn getAll(self: *State, query: Query, path: [:0]const u8, iface: [:0]const u8) !void {
        if (self.coalesce(query, path)) return;
        var message = try self.method(path, properties, "GetAll");
        defer message.deinit();
        var writer = message.writer();
        defer writer.deinit();
        try writer.write(d.String{ .bytes = iface });
        try writer.finish();
        _ = try self.begin(&message, query, path, .enable);
    }

    fn release(self: *State, pending: *Pending) void {
        for (&self.pending) |*entry| if (entry.* == pending) {
            entry.* = null;
            break;
        };
        if (pending.slot) |slot| slot.cancel();
        self.gpa.free(pending.path);
        self.gpa.destroy(pending);
    }

    fn cancelPending(self: *State, status: ActionStatus) void {
        for (self.pending) |entry| if (entry) |pending| {
            if (pending.query == .action) self.recordAction(.{ .id = pending.id, .kind = pending.action_kind, .status = status });
            self.release(pending);
        };
    }

    fn clearCache(self: *State) void {
        for (self.devices.items) |*device| freeDevice(self.gpa, device);
        self.devices.deinit(self.gpa);
        self.devices = .empty;
        for (self.aps.items) |*ap| freeAP(self.gpa, ap);
        self.aps.deinit(self.gpa);
        self.aps = .empty;
        for (self.active.items) |*active| freeActive(self.gpa, active);
        self.active.deinit(self.gpa);
        self.active = .empty;
        for (self.profiles.items) |profile| self.gpa.free(profile.path);
        self.profiles.deinit(self.gpa);
        self.profiles = .empty;
        self.profiles_loaded = false;
        self.networking_enabled = null;
        self.wireless_enabled = null;
        self.wireless_hardware_enabled = null;
        self.nm_state = null;
        self.connectivity = null;
        self.refresh_error = null;
    }

    fn changeOwner(self: *State, new_owner: []const u8) !void {
        if (self.owner) |old| if (std.mem.eql(u8, old, new_owner)) return;
        if (new_owner.len > 255 or (new_owner.len != 0 and new_owner[0] != ':')) return error.InvalidOwner;
        self.generation +%= 1;
        self.cancelPending(.service_lost);
        self.clearCache();
        if (self.owner) |old| self.gpa.free(old);
        self.owner = null;
        self.availability = .unavailable;
        self.revision +%= 1;
        // Even allocation failure must not leave the departed owner's cache usable.
        const replacement = if (new_owner.len != 0) self.gpa.dupeSentinel(u8, new_owner, 0) catch |err| {
            self.availability = .failed;
            self.noteError(err);
            return err;
        } else null;
        self.owner = replacement;
        self.availability = if (replacement != null) .available else .unavailable;
        if (replacement != null and self.installs_remaining == 0 and !self.install_failed) {
            self.getAll(.root_properties, root, nm) catch |err| self.noteError(err);
            self.queryDevices() catch |err| self.noteError(err);
            self.queryProfiles() catch {};
        }
    }

    fn noteError(self: *State, err: anyerror) void {
        self.refresh_error = Text.from(@errorName(err));
        self.revision +%= 1;
    }

    fn requireWireless(self: *State, path: []const u8) !void {
        const i = self.findDevice(path) orelse return error.UnknownDevice;
        if (self.devices.items[i].device_type != 2) return error.NotWirelessDevice;
    }
    fn requireAP(self: *State, device_path: []const u8, path: []const u8) !void {
        const i = self.findAP(path) orelse return error.UnknownAccessPoint;
        if (!std.mem.eql(u8, self.aps.items[i].device_path, device_path)) return error.WrongDevice;
    }
    fn findDevice(self: *State, path: []const u8) ?usize {
        for (self.devices.items, 0..) |item, i| if (std.mem.eql(u8, item.path, path)) return i;
        return null;
    }
    fn findAP(self: *State, path: []const u8) ?usize {
        for (self.aps.items, 0..) |item, i| if (std.mem.eql(u8, item.path, path)) return i;
        return null;
    }
    fn findActive(self: *State, path: []const u8) ?usize {
        for (self.active.items, 0..) |item, i| if (std.mem.eql(u8, item.path, path)) return i;
        return null;
    }

    fn installed(userdata: ?*anyopaque, result: dbus.ReadyResult) anyerror!void {
        const self: *State = @ptrCast(@alignCast(userdata orelse return));
        result.get() catch {
            self.install_failed = true;
        };
        self.installs_remaining -= 1;
        if (self.installs_remaining == 0) {
            if (self.install_failed) {
                self.availability = .failed;
                self.noteError(error.SubscriptionFailed);
            } else self.refresh() catch |err| {
                self.availability = .failed;
                self.noteError(err);
            };
        }
    }

    fn completed(userdata: ?*anyopaque, result: dbus.CallResult) anyerror!void {
        const pending: *Pending = @ptrCast(@alignCast(userdata orelse return));
        const self = pending.state;
        pending.slot = null; // The request is retired before completion delivery.
        // Detach before owner transitions, which cancel every other generation.
        for (&self.pending) |*entry| if (entry.* == pending) {
            entry.* = null;
            break;
        };
        defer {
            if (pending.slot) |slot| slot.cancel();
            self.gpa.free(pending.path);
            self.gpa.destroy(pending);
        }
        if (!acceptGeneration(self.generation, pending.generation)) return;
        if (pending.dirty and pending.query != .action) {
            self.repeat(pending.query, pending.path) catch |err| self.noteError(err);
            return;
        }
        const message = result.get() catch |err| {
            if (pending.query == .action) {
                self.recordAction(.{ .id = pending.id, .kind = pending.action_kind, .status = .failed, .error_name = Text.from(@errorName(err)) });
            } else {
                if (pending.query == .owner) self.availability = .failed;
                if (pending.query != .profiles and pending.query != .profile) self.noteError(err);
            }
            return;
        };
        if (message.errorName()) |name| {
            if (pending.query == .owner) {
                if (std.mem.eql(u8, name, "org.freedesktop.DBus.Error.NameHasNoOwner")) {
                    try self.changeOwner("");
                } else {
                    self.availability = .failed;
                    self.refresh_error = Text.from(name);
                }
            } else if (pending.query == .action) {
                self.recordAction(.{ .id = pending.id, .kind = pending.action_kind, .status = .failed, .error_name = Text.from(name) });
            } else if (pending.query != .profiles and pending.query != .profile) self.refresh_error = Text.from(name);
            self.revision +%= 1;
            return;
        }
        self.consume(pending, message) catch |err| {
            if (pending.query == .action) {
                self.recordAction(.{ .id = pending.id, .kind = pending.action_kind, .status = .failed, .error_name = Text.from(@errorName(err)) });
            } else if (pending.query != .profiles and pending.query != .profile) self.noteError(err);
        };
        self.revision +%= 1;
    }

    fn repeat(self: *State, query: Query, path: [:0]const u8) !void {
        switch (query) {
            .owner => try self.queryOwner(),
            .root_properties => try self.getAll(query, root, nm),
            .devices => try self.queryDevices(),
            .device => if (self.findDevice(path) != null) {
                try self.getAll(query, path, device_iface);
            },
            .wireless => if (self.findDevice(path) != null) {
                try self.getAll(query, path, wireless_iface);
            },
            .ap => if (self.findAP(path) != null) {
                try self.getAll(query, path, ap_iface);
            },
            .active => if (self.findActive(path) != null) {
                try self.getAll(query, path, active_iface);
            },
            .profiles => try self.queryProfiles(),
            .profile => try self.queryProfile(path),
            .action => {},
        }
    }

    fn consume(self: *State, pending: *Pending, message: *const dbus.Message) !void {
        var body = message.iter();
        switch (pending.query) {
            .owner => {
                const owner = (try body.read(d.String)).bytes;
                try ensureEnd(&body);
                try self.changeOwner(owner);
            },
            .root_properties => try self.readRoot(message),
            .devices => try self.readDevices(message),
            .device => try self.readDevice(pending.path, message, false),
            .wireless => try self.readDevice(pending.path, message, true),
            .ap => try self.readAP(pending.path, message),
            .active => try self.readActive(pending.path, message),
            .profiles => try self.readProfiles(message),
            .profile => try self.readProfile(pending.path, message),
            .action => {
                switch (pending.action_kind) {
                    .activate_saved => _ = try body.read(d.ObjectPath),
                    .join => {
                        _ = (try body.read(d.ObjectPath)).bytes;
                        _ = try body.read(d.ObjectPath);
                        try requireSignature(&body, "a{sv}");
                        try body.skip();
                    },
                    else => {},
                }
                try ensureEnd(&body);
                self.recordAction(.{ .id = pending.id, .kind = pending.action_kind, .status = .accepted });
                self.getAll(.root_properties, root, nm) catch |err| self.noteError(err);
                self.queryDevices() catch |err| self.noteError(err);
                if (pending.action_kind == .scan) self.getAll(.wireless, pending.path, wireless_iface) catch |err| self.noteError(err);
            },
        }
    }

    fn signal(userdata: ?*anyopaque, message: *const dbus.Message) anyerror!bool {
        const self: *State = @ptrCast(@alignCast(userdata orelse return false));
        self.handleSignal(message) catch |err| self.noteError(err);
        return false;
    }

    fn handleSignal(self: *State, message: *const dbus.Message) !void {
        var body = message.iter();
        const iface = message.interface() orelse return;
        const member = message.member() orelse return;
        if (std.mem.eql(u8, iface, "org.freedesktop.DBus") and std.mem.eql(u8, member, "NameOwnerChanged")) {
            const sender = message.sender() orelse return;
            if (!std.mem.eql(u8, sender, "org.freedesktop.DBus")) return;
            if (!std.mem.eql(u8, (try body.read(d.String)).bytes, destination)) return;
            _ = (try body.read(d.String)).bytes;
            const new_owner = (try body.read(d.String)).bytes;
            try ensureEnd(&body);
            try self.changeOwner(new_owner);
            return;
        }
        const owner = self.owner orelse return;
        if (!std.mem.eql(u8, message.sender() orelse return, owner)) return;
        const path = message.path() orelse return;
        if (std.mem.eql(u8, iface, properties) and std.mem.eql(u8, member, "PropertiesChanged")) {
            const changed_iface = (try body.read(d.String)).bytes;
            // Bounded structural validation before applying invalidation or issuing IO.
            try validatePropertyDictionary(&body);
            var invalidated: [64]Text = undefined;
            var n: usize = 0;
            try requireSignature(&body, "as");
            var invalidated_values = try body.enter(.array);
            while (invalidated_values.peek() != null) {
                if (n == invalidated.len) return error.PropertyLimit;
                const key = (try invalidated_values.read(d.String)).bytes;
                if (key.len > 128) return error.InvalidProperty;
                invalidated[n] = Text.from(key);
                n += 1;
            }
            try invalidated_values.expectEnd();
            try ensureEnd(&body);
            self.invalidateProperties(path, changed_iface, invalidated[0..n]);
            if (std.mem.eql(u8, path, root) and std.mem.eql(u8, changed_iface, nm)) {
                try self.getAll(.root_properties, root, nm);
            } else if (self.findDevice(path) != null) {
                if (std.mem.eql(u8, changed_iface, device_iface)) try self.getAll(.device, path, device_iface);
                if (std.mem.eql(u8, changed_iface, wireless_iface)) try self.getAll(.wireless, path, wireless_iface);
            } else if (self.findAP(path) != null and std.mem.eql(u8, changed_iface, ap_iface)) {
                try self.getAll(.ap, path, ap_iface);
            } else if (self.findActive(path) != null and std.mem.eql(u8, changed_iface, active_iface)) {
                try self.getAll(.active, path, active_iface);
            }
        } else if (std.mem.eql(u8, iface, nm) and std.mem.eql(u8, path, root)) {
            if (!std.mem.eql(u8, member, "DeviceAdded") and !std.mem.eql(u8, member, "DeviceRemoved")) return;
            const changed = (try body.read(d.ObjectPath)).bytes;
            try checkPath(changed);
            try ensureEnd(&body);
            if (std.mem.eql(u8, member, "DeviceRemoved")) self.removeDevice(changed);
            try self.queryDevices();
        } else if (eq(iface, settings_iface) and eq(path, settings_path)) {
            if (!eq(member, "NewConnection") and !eq(member, "ConnectionRemoved")) return;
            const changed = (try body.read(d.ObjectPath)).bytes;
            try checkPath(changed);
            try ensureEnd(&body);
            try self.queryProfiles();
            try self.queryDevices();
        } else if (eq(iface, profile_iface)) {
            if (!eq(member, "Updated") and !eq(member, "Removed")) return;
            try ensureEnd(&body);
            try self.queryProfiles();
            try self.queryDevices();
        } else if (std.mem.eql(u8, iface, wireless_iface) and self.findDevice(path) != null) {
            if (!std.mem.eql(u8, member, "AccessPointAdded") and !std.mem.eql(u8, member, "AccessPointRemoved")) return;
            const changed = (try body.read(d.ObjectPath)).bytes;
            try checkPath(changed);
            try ensureEnd(&body);
            if (std.mem.eql(u8, member, "AccessPointRemoved")) self.removeAP(changed);
            try self.getAll(.wireless, path, wireless_iface);
        }
    }

    fn invalidateProperties(self: *State, path: []const u8, iface: []const u8, names: []const Text) void {
        for (names) |*name| {
            const key = name.slice();
            if (std.mem.eql(u8, path, root) and std.mem.eql(u8, iface, nm)) {
                if (eq(key, "NetworkingEnabled")) self.networking_enabled = null;
                if (eq(key, "WirelessEnabled")) self.wireless_enabled = null;
                if (eq(key, "WirelessHardwareEnabled")) self.wireless_hardware_enabled = null;
                if (eq(key, "State")) self.nm_state = null;
                if (eq(key, "Connectivity")) self.connectivity = null;
                if (eq(key, "ActiveConnections")) {
                    for (self.active.items) |*active| {
                        self.cancelForPath(active.path, false);
                        freeActive(self.gpa, active);
                    }
                    self.active.clearRetainingCapacity();
                }
            } else if (self.findDevice(path)) |i| {
                const device = &self.devices.items[i];
                if (eq(iface, device_iface)) {
                    if (eq(key, "Interface")) clearString(self.gpa, &device.interface_name);
                    if (eq(key, "IpInterface")) clearString(self.gpa, &device.ip_interface_name);
                    if (eq(key, "DeviceType")) device.device_type = null;
                    if (eq(key, "State")) device.state = null;
                    if (eq(key, "ActiveConnection")) clearString(self.gpa, &device.active_connection);
                    if (eq(key, "AvailableConnections")) clearDeviceProfiles(self.gpa, device);
                } else if (eq(iface, wireless_iface)) {
                    if (eq(key, "LastScan")) device.last_scan = null;
                    if (eq(key, "ActiveAccessPoint")) clearString(self.gpa, &device.active_access_point);
                    if (eq(key, "AccessPoints")) self.removeDeviceAPs(path);
                }
            } else if (self.findAP(path)) |i| {
                if (!eq(iface, ap_iface)) continue;
                const ap = &self.aps.items[i];
                if (eq(key, "Ssid")) ap.ssid = .{};
                if (eq(key, "Strength")) ap.strength = null;
                if (eq(key, "Flags")) ap.flags = null;
                if (eq(key, "WpaFlags")) ap.wpa_flags = null;
                if (eq(key, "RsnFlags")) ap.rsn_flags = null;
            } else if (self.findActive(path)) |i| {
                if (!eq(iface, active_iface)) continue;
                const active = &self.active.items[i];
                if (eq(key, "State")) active.state = null;
                if (eq(key, "Default")) active.default = null;
                if (eq(key, "Default6")) active.default6 = null;
                if (eq(key, "Vpn")) active.vpn = null;
                if (eq(key, "Devices")) {
                    freePaths(self.gpa, &active.devices);
                    active.devices = .empty;
                }
                if (eq(key, "Connection")) clearString(self.gpa, &active.profile_path);
                if (eq(key, "Id")) clearString(self.gpa, &active.id);
            }
        }
        self.revision +%= 1;
    }

    fn readRoot(self: *State, message: *const dbus.Message) !void {
        var body = message.iter();
        var enabled: ?bool = null;
        var wireless: ?bool = null;
        var hardware: ?bool = null;
        var state: ?u32 = null;
        var connectivity: ?u32 = null;
        var paths: Paths = .empty;
        defer freePaths(self.gpa, &paths);
        var dictionary = try Dictionary.init(&body);
        while (try dictionary.next()) |entry| {
            const key = entry.key;
            var property = entry.value;
            var value: d.Iter = undefined;
            if (eq(key, "NetworkingEnabled")) {
                value = try variant(&property, "b");
                enabled = try value.read(bool);
            } else if (eq(key, "WirelessEnabled")) {
                value = try variant(&property, "b");
                wireless = try value.read(bool);
            } else if (eq(key, "WirelessHardwareEnabled")) {
                value = try variant(&property, "b");
                hardware = try value.read(bool);
            } else if (eq(key, "State")) {
                value = try variant(&property, "u");
                state = try value.read(u32);
            } else if (eq(key, "Connectivity")) {
                value = try variant(&property, "u");
                connectivity = try value.read(u32);
            } else if (eq(key, "ActiveConnections")) {
                value = try variant(&property, "ao");
                try readPaths(self.gpa, &value, &paths, max_active, .reject);
            } else {
                try property.skip();
                continue;
            }
            try value.expectEnd();
            try property.expectEnd();
        }
        try ensureEnd(&body);
        try self.replaceActive(paths.items);
        self.networking_enabled = enabled;
        self.wireless_enabled = wireless;
        self.wireless_hardware_enabled = hardware;
        self.nm_state = state;
        self.connectivity = connectivity;
        for (self.active.items) |active| self.getAll(.active, active.path, active_iface) catch |err| self.noteError(err);
    }

    fn readDevices(self: *State, message: *const dbus.Message) !void {
        var body = message.iter();
        var paths: Paths = .empty;
        defer freePaths(self.gpa, &paths);
        try readPaths(self.gpa, &body, &paths, max_devices, .reject);
        try ensureEnd(&body);
        var next: std.ArrayList(Device) = .empty;
        errdefer {
            for (next.items) |*item| freeDevice(self.gpa, item);
            next.deinit(self.gpa);
        }
        for (paths.items) |path| {
            var item = if (self.findDevice(path)) |i| try cloneDevice(self.gpa, self.devices.items[i]) else Device{ .path = try duplicatePath(self.gpa, path) };
            next.append(self.gpa, item) catch |err| {
                freeDevice(self.gpa, &item);
                return err;
            };
        }
        for (self.devices.items) |*device| {
            if (!containsPath(paths.items, device.path)) self.cancelForPath(device.path, true);
            freeDevice(self.gpa, device);
        }
        self.devices.deinit(self.gpa);
        self.devices = next;
        var i: usize = 0;
        while (i < self.aps.items.len) {
            if (self.findDevice(self.aps.items[i].device_path) == null) {
                self.cancelForPath(self.aps.items[i].path, false);
                var removed = self.aps.orderedRemove(i);
                freeAP(self.gpa, &removed);
            } else i += 1;
        }
        for (self.devices.items) |device| self.getAll(.device, device.path, device_iface) catch |err| self.noteError(err);
    }

    fn readDevice(self: *State, path: []const u8, message: *const dbus.Message, wireless: bool) !void {
        var body = message.iter();
        const index = self.findDevice(path) orelse return;
        var next = try cloneDevice(self.gpa, self.devices.items[index]);
        errdefer freeDevice(self.gpa, &next);
        if (wireless) {
            clearString(self.gpa, &next.active_access_point);
            next.last_scan = null;
        } else {
            clearString(self.gpa, &next.interface_name);
            clearString(self.gpa, &next.ip_interface_name);
            clearString(self.gpa, &next.active_connection);
            clearDeviceProfiles(self.gpa, &next);
            next.state = null;
            next.device_type = null;
        }
        var paths: Paths = .empty;
        defer freePaths(self.gpa, &paths);
        var dictionary = try Dictionary.init(&body);
        while (try dictionary.next()) |entry| {
            const key = entry.key;
            var property = entry.value;
            var value: d.Iter = undefined;
            if (!wireless and eq(key, "Interface")) {
                value = try variant(&property, "s");
                try replaceString(self.gpa, &next.interface_name, (try value.read(d.String)).bytes);
            } else if (!wireless and eq(key, "IpInterface")) {
                value = try variant(&property, "s");
                try replaceString(self.gpa, &next.ip_interface_name, (try value.read(d.String)).bytes);
            } else if (!wireless and eq(key, "DeviceType")) {
                value = try variant(&property, "u");
                next.device_type = try value.read(u32);
            } else if (!wireless and eq(key, "State")) {
                value = try variant(&property, "u");
                next.state = try value.read(u32);
            } else if (!wireless and eq(key, "ActiveConnection")) {
                value = try variant(&property, "o");
                try replacePath(self.gpa, &next.active_connection, (try value.read(d.ObjectPath)).bytes);
            } else if (!wireless and eq(key, "AvailableConnections")) {
                value = try variant(&property, "ao");
                var profiles: Paths = .empty;
                defer freePaths(self.gpa, &profiles);
                try readPaths(self.gpa, &value, &profiles, max_profiles, .truncate);
                clearDeviceProfiles(self.gpa, &next);
                next.available_profiles = try profiles.toOwnedSlice(self.gpa);
            } else if (wireless and eq(key, "ActiveAccessPoint")) {
                value = try variant(&property, "o");
                try replacePath(self.gpa, &next.active_access_point, (try value.read(d.ObjectPath)).bytes);
            } else if (wireless and eq(key, "LastScan")) {
                value = try variant(&property, "x");
                next.last_scan = try value.read(i64);
            } else if (wireless and eq(key, "AccessPoints")) {
                value = try variant(&property, "ao");
                try readPaths(self.gpa, &value, &paths, max_aps, .reject);
            } else {
                try property.skip();
                continue;
            }
            try value.expectEnd();
            try property.expectEnd();
        }
        try ensureEnd(&body);
        if (wireless) try self.replaceAPs(next.path, paths.items);
        if (!wireless and next.device_type != 2) {
            self.removeDeviceAPs(next.path);
            clearString(self.gpa, &next.active_access_point);
            next.last_scan = null;
        }
        freeDevice(self.gpa, &self.devices.items[index]);
        self.devices.items[index] = next;
        if (!wireless and next.device_type == 2) self.getAll(.wireless, next.path, wireless_iface) catch |err| self.noteError(err);
        if (wireless) for (paths.items) |ap_path| self.getAll(.ap, ap_path, ap_iface) catch |err| self.noteError(err);
    }

    fn readAP(self: *State, path: []const u8, message: *const dbus.Message) !void {
        var body = message.iter();
        const i = self.findAP(path) orelse return;
        var next = self.aps.items[i];
        next.ssid = .{};
        next.strength = null;
        next.flags = null;
        next.wpa_flags = null;
        next.rsn_flags = null;
        var dictionary = try Dictionary.init(&body);
        while (try dictionary.next()) |entry| {
            const key = entry.key;
            var property = entry.value;
            var value: d.Iter = undefined;
            if (eq(key, "Ssid")) {
                value = try variant(&property, "ay");
                next.ssid = try readSsid(&value);
            } else if (eq(key, "Strength")) {
                value = try variant(&property, "y");
                const strength = try value.read(u8);
                if (strength > 100) return error.InvalidStrength;
                next.strength = strength;
            } else if (eq(key, "Flags")) {
                value = try variant(&property, "u");
                next.flags = try value.read(u32);
            } else if (eq(key, "WpaFlags")) {
                value = try variant(&property, "u");
                next.wpa_flags = try value.read(u32);
            } else if (eq(key, "RsnFlags")) {
                value = try variant(&property, "u");
                next.rsn_flags = try value.read(u32);
            } else {
                try property.skip();
                continue;
            }
            try value.expectEnd();
            try property.expectEnd();
        }
        try ensureEnd(&body);
        self.aps.items[i] = next;
    }

    fn readActive(self: *State, path: []const u8, message: *const dbus.Message) !void {
        var body = message.iter();
        const i = self.findActive(path) orelse return;
        var next: ActiveConnection = .{ .path = try duplicatePath(self.gpa, self.active.items[i].path) };
        errdefer freeActive(self.gpa, &next);
        var dictionary = try Dictionary.init(&body);
        while (try dictionary.next()) |entry| {
            const key = entry.key;
            var property = entry.value;
            var value: d.Iter = undefined;
            if (eq(key, "State")) {
                value = try variant(&property, "u");
                next.state = try value.read(u32);
            } else if (eq(key, "Default")) {
                value = try variant(&property, "b");
                next.default = try value.read(bool);
            } else if (eq(key, "Default6")) {
                value = try variant(&property, "b");
                next.default6 = try value.read(bool);
            } else if (eq(key, "Vpn")) {
                value = try variant(&property, "b");
                next.vpn = try value.read(bool);
            } else if (eq(key, "Devices")) {
                value = try variant(&property, "ao");
                try readPaths(self.gpa, &value, &next.devices, max_devices, .reject);
            } else if (eq(key, "Connection")) {
                value = try variant(&property, "o");
                try replacePath(self.gpa, &next.profile_path, (try value.read(d.ObjectPath)).bytes);
            } else if (eq(key, "Id")) {
                value = try variant(&property, "s");
                try replaceString(self.gpa, &next.id, (try value.read(d.String)).bytes);
            } else {
                try property.skip();
                continue;
            }
            try value.expectEnd();
            try property.expectEnd();
        }
        try ensureEnd(&body);
        freeActive(self.gpa, &self.active.items[i]);
        self.active.items[i] = next;
    }

    fn replaceActive(self: *State, paths: []const [:0]const u8) !void {
        var next: std.ArrayList(ActiveConnection) = .empty;
        errdefer {
            for (next.items) |*item| freeActive(self.gpa, item);
            next.deinit(self.gpa);
        }
        for (paths) |path| {
            var item = if (self.findActive(path)) |i| try cloneActive(self.gpa, self.active.items[i]) else ActiveConnection{ .path = try duplicatePath(self.gpa, path) };
            next.append(self.gpa, item) catch |err| {
                freeActive(self.gpa, &item);
                return err;
            };
        }
        for (self.active.items) |*item| {
            if (!containsPath(paths, item.path)) self.cancelForPath(item.path, false);
            freeActive(self.gpa, item);
        }
        self.active.deinit(self.gpa);
        self.active = next;
    }

    fn replaceAPs(self: *State, device_path: [:0]const u8, paths: []const [:0]const u8) !void {
        var next: std.ArrayList(AccessPoint) = .empty;
        errdefer {
            for (next.items) |*item| freeAP(self.gpa, item);
            next.deinit(self.gpa);
        }
        for (self.aps.items) |item| {
            if (std.mem.eql(u8, item.device_path, device_path)) continue;
            if (next.items.len == max_aps) return error.AccessPointLimit;
            var copy = try cloneAP(self.gpa, item);
            next.append(self.gpa, copy) catch |err| {
                freeAP(self.gpa, &copy);
                return err;
            };
        }
        for (paths) |path| {
            if (next.items.len == max_aps) return error.AccessPointLimit;
            if (self.findAP(path)) |i| if (!eq(self.aps.items[i].device_path, device_path)) return error.WrongDevice;
            var item = if (self.findAP(path)) |i| try cloneAP(self.gpa, self.aps.items[i]) else blk: {
                const owned_path = try duplicatePath(self.gpa, path);
                errdefer self.gpa.free(owned_path);
                break :blk AccessPoint{ .path = owned_path, .device_path = try duplicatePath(self.gpa, device_path) };
            };
            next.append(self.gpa, item) catch |err| {
                freeAP(self.gpa, &item);
                return err;
            };
        }
        for (self.aps.items) |*item| {
            if (eq(item.device_path, device_path) and !containsPath(paths, item.path)) self.cancelForPath(item.path, false);
            freeAP(self.gpa, item);
        }
        self.aps.deinit(self.gpa);
        self.aps = next;
    }

    fn removeDevice(self: *State, path: []const u8) void {
        self.cancelForPath(path, true);
        self.removeDeviceAPs(path);
        if (self.findDevice(path)) |i| {
            var removed = self.devices.orderedRemove(i);
            freeDevice(self.gpa, &removed);
        }
        self.revision +%= 1;
    }
    fn removeAP(self: *State, path: []const u8) void {
        self.cancelForPath(path, false);
        if (self.findAP(path)) |i| {
            var removed = self.aps.orderedRemove(i);
            freeAP(self.gpa, &removed);
        }
        self.revision +%= 1;
    }
    fn removeDeviceAPs(self: *State, path: []const u8) void {
        var i: usize = 0;
        while (i < self.aps.items.len) {
            if (eq(self.aps.items[i].device_path, path)) {
                self.cancelForPath(self.aps.items[i].path, false);
                var removed = self.aps.orderedRemove(i);
                freeAP(self.gpa, &removed);
            } else i += 1;
        }
    }
    fn cancelForPath(self: *State, path: []const u8, actions: bool) void {
        for (self.pending) |entry| if (entry) |pending| {
            if (!eq(pending.path, path)) continue;
            if (pending.query == .action) {
                if (!actions) continue;
                self.recordAction(.{ .id = pending.id, .kind = pending.action_kind, .status = .cancelled, .error_name = Text.from("ObjectRemoved") });
            }
            self.release(pending);
        };
    }
};

fn eq(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
fn containsPath(paths: []const [:0]const u8, path: []const u8) bool {
    for (paths) |existing| if (eq(existing, path)) return true;
    return false;
}
fn acceptGeneration(current: u64, reply: u64) bool {
    return current == reply;
}
fn conflicts(a: ActionKind, a_target: []const u8, b: ActionKind, b_target: []const u8) bool {
    if (a == .enable or b == .enable or a == .wireless_enabled or b == .wireless_enabled) return true;
    if (a == .deactivate or b == .deactivate) return true;
    return eq(a_target, b_target);
}
fn checkPath(path: []const u8) !void {
    if (path.len == 0 or path.len > 512 or path[0] != '/') return error.InvalidObjectPath;
    if (path.len == 1) return;
    var component = false;
    for (path[1..]) |byte| {
        if (byte == '/') {
            if (!component) return error.InvalidObjectPath;
            component = false;
        } else if (std.ascii.isAlphanumeric(byte) or byte == '_') {
            component = true;
        } else return error.InvalidObjectPath;
    }
    if (!component) return error.InvalidObjectPath;
}
fn duplicatePath(gpa: Allocator, path: []const u8) ![:0]const u8 {
    try checkPath(path);
    return gpa.dupeSentinel(u8, path, 0);
}
fn clearString(gpa: Allocator, value: *?[:0]const u8) void {
    if (value.*) |old| gpa.free(old);
    value.* = null;
}
fn replaceString(gpa: Allocator, value: *?[:0]const u8, text: []const u8) !void {
    if (text.len > 256) return error.StringLimit;
    const next = try gpa.dupeSentinel(u8, text, 0);
    clearString(gpa, value);
    value.* = next;
}
fn replacePath(gpa: Allocator, value: *?[:0]const u8, text: []const u8) !void {
    try checkPath(text);
    if (eq(text, "/")) {
        clearString(gpa, value);
        return;
    }
    const next = try gpa.dupeSentinel(u8, text, 0);
    clearString(gpa, value);
    value.* = next;
}
fn clearDeviceProfiles(gpa: Allocator, device: *Device) void {
    for (device.available_profiles) |path| gpa.free(path);
    gpa.free(device.available_profiles);
    device.available_profiles = &.{};
}

fn freeDevice(gpa: Allocator, device: *Device) void {
    clearDeviceProfiles(gpa, device);
    gpa.free(device.path);
    clearString(gpa, &device.interface_name);
    clearString(gpa, &device.ip_interface_name);
    clearString(gpa, &device.active_connection);
    clearString(gpa, &device.active_access_point);
}
fn cloneDevice(gpa: Allocator, source: Device) !Device {
    var result = source;
    result.path = try duplicatePath(gpa, source.path);
    result.interface_name = null;
    result.ip_interface_name = null;
    result.active_connection = null;
    result.active_access_point = null;
    result.available_profiles = &.{};
    errdefer freeDevice(gpa, &result);
    if (source.interface_name) |value| result.interface_name = try gpa.dupeSentinel(u8, value, 0);
    if (source.ip_interface_name) |value| result.ip_interface_name = try gpa.dupeSentinel(u8, value, 0);
    if (source.active_connection) |value| result.active_connection = try gpa.dupeSentinel(u8, value, 0);
    if (source.active_access_point) |value| result.active_access_point = try gpa.dupeSentinel(u8, value, 0);
    var profiles: Paths = .empty;
    defer freePaths(gpa, &profiles);
    try profiles.ensureTotalCapacity(gpa, source.available_profiles.len);
    for (source.available_profiles) |path| profiles.appendAssumeCapacity(try duplicatePath(gpa, path));
    result.available_profiles = try profiles.toOwnedSlice(gpa);
    return result;
}
fn freeAP(gpa: Allocator, ap: *AccessPoint) void {
    gpa.free(ap.path);
    gpa.free(ap.device_path);
}
fn cloneAP(gpa: Allocator, source: AccessPoint) !AccessPoint {
    var result = source;
    result.path = try duplicatePath(gpa, source.path);
    errdefer gpa.free(result.path);
    result.device_path = try duplicatePath(gpa, source.device_path);
    return result;
}
fn freeActive(gpa: Allocator, active: *ActiveConnection) void {
    gpa.free(active.path);
    clearString(gpa, &active.profile_path);
    clearString(gpa, &active.id);
    freePaths(gpa, &active.devices);
}
fn cloneActive(gpa: Allocator, source: ActiveConnection) !ActiveConnection {
    var result = source;
    result.path = try duplicatePath(gpa, source.path);
    result.profile_path = null;
    result.id = null;
    result.devices = .empty;
    errdefer freeActive(gpa, &result);
    if (source.profile_path) |value| result.profile_path = try gpa.dupeSentinel(u8, value, 0);
    if (source.id) |value| result.id = try gpa.dupeSentinel(u8, value, 0);
    try result.devices.ensureTotalCapacity(gpa, source.devices.items.len);
    for (source.devices.items) |path| result.devices.appendAssumeCapacity(try duplicatePath(gpa, path));
    return result;
}
fn freePaths(gpa: Allocator, paths: *Paths) void {
    for (paths.items) |path| gpa.free(path);
    paths.deinit(gpa);
}
fn requireSignature(iter: *const d.Iter, signature: []const u8) !void {
    if (!try (try iter.value()).hasSignature(signature)) return error.InvalidMessage;
}
fn readPaths(gpa: Allocator, iter: *d.Iter, paths: *Paths, limit: usize, overflow: enum { reject, truncate }) !void {
    try requireSignature(iter, "ao");
    var array = try iter.enter(.array);
    while (array.peek() != null) {
        if (paths.items.len >= limit and overflow == .reject) return error.PathLimit;
        const path = (try array.read(d.ObjectPath)).bytes;
        try checkPath(path);
        if (eq(path, "/")) return error.InvalidObjectPath;
        // Saved-profile enumeration is bounded without discarding unrelated device properties.
        if (paths.items.len >= limit) continue;
        for (paths.items) |existing| if (eq(existing, path)) return error.DuplicatePath;
        const owned = try duplicatePath(gpa, path);
        paths.append(gpa, owned) catch |err| {
            gpa.free(owned);
            return err;
        };
    }
}
fn readSsid(iter: *d.Iter) !Ssid {
    return Ssid.from(try iter.readBytes());
}
fn variant(iter: *d.Iter, signature: []const u8) !d.Iter {
    const value = try iter.enter(.variant);
    try requireSignature(&value, signature);
    return value;
}
fn ensureEnd(iter: *const d.Iter) !void {
    if (iter.peek() != null) return error.TrailingData;
}
const Dictionary = struct {
    array: d.Iter,
    count: usize = 0,
    keys: [128]Text = undefined,
    const Entry = struct { key: [:0]const u8, value: d.Iter };
    fn init(iter: *d.Iter) !Dictionary {
        try requireSignature(iter, "a{sv}");
        return .{ .array = try iter.enter(.array) };
    }
    fn next(self: *Dictionary) !?Entry {
        if (self.array.peek() == null) return null;
        if (self.count == self.keys.len) return error.PropertyLimit;
        var entry = try self.array.enter(.dict_entry);
        const key = (try entry.read(d.String)).bytes;
        if (key.len > 128) return error.InvalidProperty;
        for (self.keys[0..self.count]) |*existing| if (eq(existing.slice(), key)) return error.DuplicateProperty;
        self.keys[self.count] = Text.from(key);
        self.count += 1;
        const value = entry;
        try requireSignature(&entry, "v");
        try entry.skip();
        try entry.expectEnd();
        return .{ .key = key, .value = value };
    }
};
fn validatePropertyDictionary(iter: *d.Iter) !void {
    var dictionary = try Dictionary.init(iter);
    while (try dictionary.next()) |_| {}
}

fn readProfileSettings(path: [:0]const u8, message: *const dbus.Message) !SavedProfile {
    var body = message.iter();
    try requireSignature(&body, "a{sa{sv}}");
    var groups = try body.enter(.array);
    var profile: SavedProfile = .{ .path = path };
    var seen: struct { connection: bool = false, wifi: bool = false, security: bool = false } = .{};
    while (groups.peek() != null) {
        var group = try groups.enter(.dict_entry);
        const key = (try group.read(d.String)).bytes;
        const kind: enum { connection, wifi, security } = if (eq(key, "connection")) .connection else if (eq(key, "802-11-wireless")) .wifi else if (eq(key, "802-11-wireless-security")) .security else {
            try group.skip();
            try group.expectEnd();
            continue;
        };
        switch (kind) {
            inline else => |tag| {
                const visited = &@field(seen, @tagName(tag));
                if (visited.*) return error.DuplicateProperty;
                visited.* = true;
            },
        }
        var fields = try Dictionary.init(&group);
        while (try fields.next()) |entry| {
            var property = entry.value;
            switch (kind) {
                .connection => if (eq(entry.key, "id")) {
                    var value = try variant(&property, "s");
                    const id = (try value.read(d.String)).bytes;
                    try value.expectEnd();
                    if (id.len != 0) profile.name = Text.from(id);
                },
                .wifi => if (eq(entry.key, "ssid")) {
                    var value = try variant(&property, "ay");
                    profile.ssid = try readSsid(&value);
                    try value.expectEnd();
                },
                .security => if (eq(entry.key, "key-mgmt")) {
                    var value = try variant(&property, "s");
                    const mode = (try value.read(d.String)).bytes;
                    try value.expectEnd();
                    if (eq(mode, "wpa-psk")) profile.security = .psk;
                    if (eq(mode, "wpa-eap")) profile.security = .enterprise;
                },
            }
        }
        try group.expectEnd();
    }
    try body.expectEnd();
    if (seen.wifi and !seen.security) profile.security = .open;
    return profile;
}

test "native property dictionary retains duplicate and trailing-value checks" {
    var message = try dbus.Message.signal(root, properties, "PropertiesChanged");
    defer message.deinit();
    var writer = message.writer();
    defer writer.deinit();
    var props: d.Writer = undefined;
    try writer.open(.array, "{sv}", &props);
    defer props.deinit();
    try boolProperty(&props, "NetworkingEnabled", true);
    try boolProperty(&props, "NetworkingEnabled", false);
    try props.close();
    try writer.write(@as(u32, 42));
    try writer.finish();
    var body = message.iter();
    var dictionary = try Dictionary.init(&body);
    var entry = (try dictionary.next()).?;
    var value = try variant(&entry.value, "b");
    try std.testing.expect(try value.read(bool));
    try value.expectEnd();
    try entry.value.expectEnd();
    try std.testing.expectError(error.DuplicateProperty, dictionary.next());
    try std.testing.expectError(error.TrailingData, ensureEnd(&body));
    try std.testing.expectEqual(@as(u32, 42), try body.read(u32));
    try ensureEnd(&body);
}

fn validateJoin(request: JoinRequest, ap: AccessPoint) !void {
    if (request.security == .enterprise) return error.EnterpriseUnsupported;
    if (request.ssid.len == 0 or request.ssid.len > 32) return error.InvalidSsid;
    if (!ap.ssid.known or !eq(request.ssid, ap.ssid.raw())) return error.SsidMismatch;
    const flags = ap.flags orelse return error.SecurityUnknown;
    const wpa = ap.wpa_flags orelse return error.SecurityUnknown;
    const rsn = ap.rsn_flags orelse return error.SecurityUnknown;
    switch (request.security) {
        .open => if (flags & 1 != 0 or wpa != 0 or rsn != 0) return error.SecurityMismatch,
        .wpa_psk => |psk| {
            if ((wpa | rsn) & 0x100 == 0) return error.SecurityMismatch;
            try validatePsk(psk);
        },
        .enterprise => return error.EnterpriseUnsupported,
    }
}
fn validatePsk(psk: []const u8) !void {
    if (psk.len == 64) {
        for (psk) |byte| if (!std.ascii.isHex(byte)) return error.InvalidPsk;
    } else {
        if (psk.len < 8 or psk.len > 63) return error.InvalidPsk;
        for (psk) |byte| if (byte < 0x20 or byte > 0x7e) return error.InvalidPsk;
    }
}
fn stringProperty(writer: *d.Writer, key: [:0]const u8, value: [:0]const u8) !void {
    var entry: d.Writer = undefined;
    try writer.open(.dict_entry, null, &entry);
    defer entry.deinit();
    try entry.write(d.String{ .bytes = key });
    var val: d.Writer = undefined;
    try entry.open(.variant, "s", &val);
    defer val.deinit();
    try val.write(d.String{ .bytes = value });
    try val.close();
    try entry.close();
}
fn boolProperty(writer: *d.Writer, key: [:0]const u8, value: bool) !void {
    var entry: d.Writer = undefined;
    try writer.open(.dict_entry, null, &entry);
    defer entry.deinit();
    try entry.write(d.String{ .bytes = key });
    var val: d.Writer = undefined;
    try entry.open(.variant, "b", &val);
    defer val.deinit();
    try val.write(value);
    try val.close();
    try entry.close();
}
fn appendProfile(gpa: Allocator, writer: *d.Writer, request: JoinRequest) !void {
    if (request.ssid.len == 0 or request.ssid.len > 32) return error.InvalidSsid;
    switch (request.security) {
        .enterprise => return error.EnterpriseUnsupported,
        .wpa_psk => |psk| try validatePsk(psk),
        .open => {},
    }
    const ssid = try Ssid.from(request.ssid);
    const display = try gpa.dupeSentinel(u8, ssid.display(), 0);
    defer gpa.free(display);
    var settings: d.Writer = undefined;
    try writer.open(.array, "{sa{sv}}", &settings);
    defer settings.deinit();
    for ([_][:0]const u8{ "connection", "802-11-wireless", "802-11-wireless-security", "ipv4", "ipv6" }) |name| {
        if (eq(name, "802-11-wireless-security") and request.security != .wpa_psk) continue;
        var setting: d.Writer = undefined;
        try settings.open(.dict_entry, null, &setting);
        defer setting.deinit();
        try setting.write(d.String{ .bytes = name });
        var props: d.Writer = undefined;
        try setting.open(.array, "{sv}", &props);
        defer props.deinit();
        if (eq(name, "connection")) {
            try stringProperty(&props, "id", display);
            try stringProperty(&props, "type", "802-11-wireless");
            try boolProperty(&props, "autoconnect", false);
        } else if (eq(name, "802-11-wireless")) {
            var entry: d.Writer = undefined;
            try props.open(.dict_entry, null, &entry);
            defer entry.deinit();
            try entry.write(d.String{ .bytes = "ssid" });
            var value: d.Writer = undefined;
            try entry.open(.variant, "ay", &value);
            defer value.deinit();
            try value.writeBytes(request.ssid);
            try value.close();
            try entry.close();
            try stringProperty(&props, "mode", "infrastructure");
        } else if (eq(name, "802-11-wireless-security")) {
            try stringProperty(&props, "key-mgmt", "wpa-psk");
            const secret = try gpa.dupeSentinel(u8, request.security.wpa_psk, 0);
            defer {
                std.crypto.secureZero(u8, secret);
                gpa.free(secret);
            }
            try stringProperty(&props, "psk", secret);
        } else try stringProperty(&props, "method", "auto");
        try props.close();
        try setting.close();
    }
    try settings.close();
}
fn appendOptions(writer: *d.Writer, persistence: Persistence) !void {
    var options: d.Writer = undefined;
    try writer.open(.array, "{sv}", &options);
    defer options.deinit();
    try stringProperty(&options, "persist", if (persistence == .persistent) "disk" else "memory");
    try options.close();
}

test "raw SSID identity, invalid UTF-8 and controls are safely rendered" {
    const valid = try Ssid.from("cafe");
    try std.testing.expectEqualStrings("cafe", valid.display());
    const raw = [_]u8{ 'a', 0, 0xff, 0x5c, 0x0a };
    const invalid = try Ssid.from(&raw);
    try std.testing.expectEqualSlices(u8, &raw, invalid.raw());
    try std.testing.expectEqualStrings("a\\x00\\xff\\x5c\\x0a", invalid.display());
    try std.testing.expectError(error.InvalidSsid, Ssid.from("012345678901234567890123456789012"));
    const hidden = try Ssid.from("");
    try std.testing.expect(hidden.known);
    try std.testing.expectEqual(@as(usize, 0), hidden.raw().len);
}

test "owner generation rejects stale reply and duplicate action policy is bounded" {
    try std.testing.expect(acceptGeneration(42, 42));
    try std.testing.expect(!acceptGeneration(43, 42));
    try std.testing.expect(conflicts(.join, "/device1", .activate_saved, "/device1"));
    try std.testing.expect(conflicts(.enable, root, .scan, "/device1"));
    try std.testing.expect(!conflicts(.scan, "/device1", .scan, "/device2"));
    try std.testing.expectError(error.InvalidObjectPath, checkPath("/wrong//path"));
}

test "join rejects enterprise and mismatched or unknown security without exposing secret" {
    const ssid = try Ssid.from("test");
    const ap: AccessPoint = .{ .path = root ++ "/AccessPoint/1", .device_path = root ++ "/Devices/1", .ssid = ssid, .flags = 0, .wpa_flags = 0, .rsn_flags = 0 };
    var request: JoinRequest = .{ .device_path = ap.device_path, .access_point_path = ap.path, .ssid = "test", .security = .open, .persistence = .in_memory };
    try validateJoin(request, ap);
    request.security = .enterprise;
    try std.testing.expectError(error.EnterpriseUnsupported, validateJoin(request, ap));
    request.security = .{ .wpa_psk = "not-a-real-secret" };
    try std.testing.expectError(error.SecurityMismatch, validateJoin(request, ap));
    try std.testing.expectError(error.InvalidPsk, validatePsk("short"));
    try validatePsk("12345678");
}

test "new-network profile and persistence options have exact D-Bus container grammar" {
    const raw_ssid = [_]u8{ 't', 0xff, 0, 'x' };
    for ([_]Persistence{ .in_memory, .persistent }) |persistence| {
        const request: JoinRequest = .{ .device_path = root ++ "/Devices/1", .access_point_path = root ++ "/AccessPoint/1", .ssid = &raw_ssid, .security = if (persistence == .persistent) .{ .wpa_psk = "12345678" } else .open, .persistence = persistence };
        var message = try dbus.Message.methodCall(.{ .path = root, .interface = nm, .member = "AddAndActivateConnection2" });
        defer message.deinit();
        var writer = message.writer();
        defer writer.deinit();
        try appendProfile(std.testing.allocator, &writer, request);
        try writer.write(d.ObjectPath{ .bytes = request.device_path });
        try writer.write(d.ObjectPath{ .bytes = request.access_point_path });
        try appendOptions(&writer, persistence);
        try writer.finish();
        try std.testing.expectEqualStrings("a{sa{sv}}ooa{sv}", message.signature().bytes);
        var body = message.iter();
        var settings = try body.enter(.array);
        var saw_ssid = false;
        var saw_security = false;
        while (settings.peek() != null) {
            var setting = try settings.enter(.dict_entry);
            const name = (try setting.read(d.String)).bytes;
            if (eq(name, "802-11-wireless-security")) saw_security = true;
            var props = try Dictionary.init(&setting);
            while (try props.next()) |entry| {
                var property = entry.value;
                if (eq(name, "802-11-wireless") and eq(entry.key, "ssid")) {
                    var value = try variant(&property, "ay");
                    try std.testing.expectEqualSlices(u8, &raw_ssid, try value.readBytes());
                    try value.expectEnd();
                    saw_ssid = true;
                }
            }
            try setting.expectEnd();
        }
        try std.testing.expect(saw_ssid);
        try std.testing.expectEqual(persistence == .persistent, saw_security);
        try std.testing.expectEqualStrings(request.device_path, (try body.read(d.ObjectPath)).bytes);
        try std.testing.expectEqualStrings(request.access_point_path, (try body.read(d.ObjectPath)).bytes);
        var options = try Dictionary.init(&body);
        var option = (try options.next()).?;
        try std.testing.expectEqualStrings("persist", option.key);
        var value = try variant(&option.value, "s");
        try std.testing.expectEqualStrings(if (persistence == .persistent) "disk" else "memory", (try value.read(d.String)).bytes);
        try value.expectEnd();
        try std.testing.expect(try options.next() == null);
        try body.expectEnd();
    }
}

test "saved Wi-Fi profile settings keep the raw SSID and identify open and PSK networks" {
    const raw_ssid = [_]u8{ 't', 0xff, 0, 'x' };
    const path = settings_path ++ "/1";
    for ([_]Security{ .open, .{ .wpa_psk = "12345678" } }) |security| {
        var message = try dbus.Message.methodCall(.{ .path = path, .interface = profile_iface, .member = "GetSettings" });
        defer message.deinit();
        var writer = message.writer();
        defer writer.deinit();
        try appendProfile(std.testing.allocator, &writer, .{ .device_path = "/", .access_point_path = "/", .ssid = &raw_ssid, .security = security, .persistence = .persistent });
        try writer.finish();
        const profile = try readProfileSettings(path, &message);
        try std.testing.expectEqualStrings(path, profile.path);
        try std.testing.expectEqualStrings((try Ssid.from(&raw_ssid)).display(), profile.name.?.slice());
        try std.testing.expectEqualSlices(u8, &raw_ssid, profile.ssid.raw());
        try std.testing.expectEqual(if (security == .open) @as(@TypeOf(profile.security), .open) else .psk, profile.security);
    }
}

fn testPending(state: *State, query: Query, path: [:0]const u8, id: u64) !*Pending {
    const pending = try state.gpa.create(Pending);
    errdefer state.gpa.destroy(pending);
    pending.* = .{ .state = state, .generation = state.generation, .query = query, .path = try duplicatePath(state.gpa, path), .id = id, .action_kind = .join };
    for (&state.pending) |*entry| if (entry.* == null) {
        entry.* = pending;
        return pending;
    };
    state.gpa.free(pending.path);
    return error.PendingLimit;
}

test "service loss clears real owned records and cancels pending actions" {
    var state: State = .{ .gpa = std.testing.allocator, .bus = undefined, .availability = .available, .generation = 7 };
    state.owner = try state.gpa.dupeSentinel(u8, ":1.42", 0);
    try state.devices.append(state.gpa, .{ .path = try duplicatePath(state.gpa, root ++ "/Devices/1"), .state = 100, .device_type = 2 });
    try state.aps.append(state.gpa, .{ .path = try duplicatePath(state.gpa, root ++ "/AccessPoint/1"), .device_path = try duplicatePath(state.gpa, state.devices.items[0].path), .ssid = try Ssid.from("real") });
    state.networking_enabled = true;
    state.wireless_enabled = true;
    state.connectivity = 4;
    _ = try testPending(&state, .action, state.devices.items[0].path, 99);
    try state.changeOwner("");
    const snap = state.snapshot();
    try std.testing.expectEqual(Availability.unavailable, snap.availability);
    try std.testing.expectEqual(@as(u64, 8), snap.generation);
    try std.testing.expect(snap.connectivity == null and snap.state == null);
    try std.testing.expect(snap.networking_enabled == null and snap.wireless_enabled == null);
    try std.testing.expectEqual(@as(usize, 0), snap.devices.len);
    try std.testing.expectEqual(@as(usize, 0), snap.access_points.len);
    try std.testing.expectEqual(@as(usize, 0), snap.pending_actions.len);
    try std.testing.expectEqual(ActionStatus.service_lost, state.actionResult(99).?.status);
    try std.testing.expectError(error.ServiceUnavailable, state.enable(false));
    state.clearCache();
}

test "property invalidation and device removal do not retain stale snapshots" {
    var state: State = .{ .gpa = std.testing.allocator, .bus = undefined };
    defer state.clearCache();
    try state.devices.append(state.gpa, .{ .path = try duplicatePath(state.gpa, root ++ "/Devices/1"), .state = 100, .device_type = 2, .last_scan = 42 });
    const path = state.devices.items[0].path;
    _ = try testPending(&state, .device, path, 0);
    _ = try testPending(&state, .action, path, 7);
    const invalidated = [_]Text{Text.from("State")};
    state.invalidateProperties(path, device_iface, &invalidated);
    try std.testing.expect(state.devices.items[0].state == null);
    try std.testing.expectEqual(@as(?i64, 42), state.devices.items[0].last_scan);
    state.removeDevice(root ++ "/Devices/1");
    try std.testing.expectEqual(@as(usize, 0), state.devices.items.len);
    try std.testing.expectEqual(ActionStatus.cancelled, state.actionResult(7).?.status);
    for (state.pending) |entry| try std.testing.expect(entry == null);
}

test "absent service, failed action and stale completion are distinct" {
    var state: State = .{ .gpa = std.testing.allocator, .bus = undefined, .availability = .unavailable, .generation = 4 };
    defer {
        state.cancelPending(.cancelled);
        state.clearCache();
    }
    try std.testing.expectError(error.ServiceUnavailable, state.setWirelessEnabled(true));
    const failed = try testPending(&state, .action, root, 1);
    var call = try dbus.Message.methodCall(.{ .path = root, .member = "Test" });
    defer call.deinit();
    d.c.dbus_message_set_serial(call.raw(), 1);
    var failure = try dbus.Message.errorReply(&call, "org.freedesktop.DBus.Error.AccessDenied", "not copied or logged");
    defer failure.deinit();
    try State.completed(failed, .{ .reply = &failure });
    try std.testing.expectEqual(ActionStatus.failed, state.actionResult(1).?.status);
    try std.testing.expectEqualStrings("org.freedesktop.DBus.Error.AccessDenied", state.actionResult(1).?.error_name.?.slice());
    const stale = try testPending(&state, .action, root, 2);
    stale.generation = 3;
    try State.completed(stale, .{ .local_failure = error.Disconnected });
    try std.testing.expect(state.actionResult(2) == null);
}

fn safeUtf8(bytes: []const u8) bool {
    if (!std.unicode.utf8ValidateSlice(bytes)) return false;
    var iterator = std.unicode.Utf8View.initUnchecked(bytes).iterator();
    while (iterator.nextCodepoint()) |cp| {
        if ((cp >= 0x80 and cp <= 0x9f) or cp == 0xad or cp == 0x61c or
            (cp >= 0x200b and cp <= 0x200f) or (cp >= 0x2028 and cp <= 0x202e) or
            (cp >= 0x2060 and cp <= 0x206f) or cp == 0xfeff) return false;
    }
    return true;
}

test "SSID preserves normal Unicode but escapes directional and invisible controls" {
    const unicode = [_]u8{ 'c', 'a', 'f', 0xc3, 0xa9 };
    const normal = try Ssid.from(&unicode);
    try std.testing.expectEqualSlices(u8, &unicode, normal.display());
    const bidi = [_]u8{ 'x', 0xe2, 0x80, 0xae, 'y' };
    const escaped = try Ssid.from(&bidi);
    try std.testing.expectEqualStrings("x\\xe2\\x80\\xaey", escaped.display());
}

fn exerciseAPTransactions(gpa: Allocator) !void {
    var state: State = .{ .gpa = gpa, .bus = undefined };
    defer state.clearCache();
    try state.replaceAPs("/device1", &.{ "/ap1", "/ap2" });
    try state.replaceAPs("/device1", &.{ "/ap2", "/ap3" });
    try state.replaceAPs("/device2", &.{"/ap4"});
    try state.replaceAPs("/device1", &.{});
}

test "transactional AP replacement survives every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, exerciseAPTransactions, .{});
}

test "invalid AP ownership leaves both devices caches untouched" {
    var state: State = .{ .gpa = std.testing.allocator, .bus = undefined };
    defer state.clearCache();
    try state.replaceAPs("/device1", &.{"/ap1"});
    try state.replaceAPs("/device2", &.{"/ap2"});
    try std.testing.expectError(error.WrongDevice, state.replaceAPs("/device1", &.{"/ap2"}));
    try std.testing.expectEqual(@as(usize, 2), state.aps.items.len);
    try std.testing.expectEqualStrings("/device1", state.aps.items[state.findAP("/ap1").?].device_path);
    try std.testing.expectEqualStrings("/device2", state.aps.items[state.findAP("/ap2").?].device_path);
}

test "pending controls are bounded and completions remain available between snapshots" {
    var state: State = .{ .gpa = std.testing.allocator, .bus = undefined };
    defer {
        state.cancelPending(.cancelled);
        state.clearCache();
    }
    _ = try testPending(&state, .action, "/device1", 1);
    var message: dbus.Message = undefined;
    try std.testing.expectError(error.ActionPending, state.startAction(&message, .join, "/device1"));
    state.cancelPending(.cancelled);
    for (0..max_actions) |i| {
        var buffer: [32]u8 = undefined;
        const path = try std.fmt.bufPrintSentinel(&buffer, "/device{d}", .{i + 1}, 0);
        _ = try testPending(&state, .action, path, i + 2);
    }
    try std.testing.expectError(error.ActionLimit, state.startAction(&message, .scan, "/another"));
    state.cancelPending(.cancelled);
    try std.testing.expect(state.actionResult(1) != null);
    try std.testing.expect(state.actionResult(9) != null);
    for (10..30) |id| state.recordAction(.{ .id = id, .kind = .scan, .status = .accepted });
    try std.testing.expect(state.actionResult(1) == null);
    try std.testing.expectEqual(ActionStatus.accepted, state.actionResult(29).?.status);
}

test "owner replacement allocation failure still invalidates departed service" {
    var state: State = .{ .gpa = std.testing.allocator, .bus = undefined, .availability = .available, .generation = 9 };
    defer {
        state.cancelPending(.cancelled);
        state.clearCache();
        if (state.owner) |owner| state.gpa.free(owner);
    }
    state.owner = try state.gpa.dupeSentinel(u8, ":1.1", 0);
    state.connectivity = 4;
    _ = try testPending(&state, .action, root, 1);
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    state.gpa = failing.allocator();
    try std.testing.expectError(error.OutOfMemory, state.changeOwner(":1.2"));
    try std.testing.expect(state.owner == null and state.connectivity == null);
    try std.testing.expectEqual(Availability.failed, state.availability);
    try std.testing.expectEqual(@as(u64, 10), state.generation);
    try std.testing.expectEqual(ActionStatus.service_lost, state.actionResult(1).?.status);
}
