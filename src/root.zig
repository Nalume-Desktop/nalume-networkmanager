const std = @import("std");
const dbus = @import("libdbus").Transport;
const raw = @import("networkmanager-state");
const model = @import("model.zig");
const traffic = @import("traffic.zig");

pub const Availability = model.Availability;
pub const Persistence = model.Persistence;
pub const Ssid = model.Ssid;
pub const DeviceId = model.DeviceId;
pub const AccessPointId = model.AccessPointId;
pub const ProfileId = model.ProfileId;
pub const ConnectionId = model.ConnectionId;
pub const DeviceKind = model.DeviceKind;
pub const DeviceState = model.DeviceState;
pub const NetworkState = model.NetworkState;
pub const Connectivity = model.Connectivity;
pub const ConnectionState = model.ConnectionState;
pub const Security = model.Security;
pub const JoinRequest = model.JoinRequest;
pub const Activation = model.Activation;
pub const Device = model.Device;
pub const AccessPoint = model.AccessPoint;
pub const Connection = model.Connection;
pub const Profile = model.Profile;
pub const Snapshot = model.Snapshot;
pub const TrafficTarget = traffic.Target;
pub const TrafficOptions = traffic.Options;
pub const TrafficStatus = traffic.Status;
pub const TrafficRate = traffic.Rate;
pub const WatchId = enum(u64) { _ };
pub const OperationId = enum(u64) { _ };
pub const OperationResult = struct { id: OperationId, failure: ?anyerror };
pub const Wake = struct { context: *anyopaque, notify: *const fn (*anyopaque) void };
const command_capacity = 32;
const watch_capacity = 32;

fn Bounded(comptime T: type, comptime capacity: usize) type {
    return struct {
        items: [capacity]T = undefined,
        len: usize = 0,

        pub fn slice(self: *const @This()) []const T {
            return self.items[0..self.len];
        }
        fn appendAssumeCapacity(self: *@This(), item: T) void {
            self.items[self.len] = item;
            self.len += 1;
        }
    };
}

pub const Changes = struct {
    snapshot: bool = false,
    traffic_ids: Bounded(WatchId, watch_capacity) = .{},
    operations: Bounded(OperationResult, command_capacity) = .{},

    pub fn trafficChanged(self: *const Changes, id: WatchId) bool {
        for (self.traffic_ids.slice()) |changed| if (changed == id) return true;
        return false;
    }
};

pub const TrafficWatch = struct {
    client: *Client,
    id: WatchId,

    pub fn get(self: TrafficWatch) TrafficStatus {
        const client = self.client;
        client.mutex.lockUncancelable(client.io);
        defer client.mutex.unlock(client.io);
        for (client.watches) |entry| if (entry) |slot| {
            if (slot.id == self.id) return slot.status;
        };
        return .unavailable;
    }

    pub fn deinit(self: TrafficWatch) void {
        const client = self.client;
        client.mutex.lockUncancelable(client.io);
        for (&client.watches) |*entry| if (entry.*) |slot| {
            if (slot.id == self.id) {
                entry.* = null;
                break;
            }
        };
        client.mutex.unlock(client.io);
        client.kick();
    }
};

const Command = union(enum) {
    enable: bool,
    wireless: bool,
    scan: DeviceId,
    activate: Activation,
    deactivate: ConnectionId,
    join: JoinRequest,
};
const Request = struct {
    id: OperationId,
    command: Command,
    secret: ?[]u8 = null,

    fn deinit(self: Request, a: std.mem.Allocator) void {
        if (self.secret) |secret| {
            std.crypto.secureZero(u8, secret);
            a.free(secret);
        }
    }
};
const Active = struct { request: OperationId, business: u64, generation: u64 };
const Watch = struct {
    id: WatchId,
    target: TrafficTarget,
    interval: u32,
    status: TrafficStatus = .sampling,
    changed: bool = false,
    link_key: ?traffic.LinkKey = null,
    baseline: ?traffic.Counters = null,
    due: u64 = 0,
};
const Packet = struct {
    arena: std.heap.ArenaAllocator,
    snapshot: Snapshot = .{},

    fn destroy(self: *Packet, a: std.mem.Allocator) void {
        self.arena.deinit();
        a.destroy(self);
    }
};

/// One owner submits operations and consumes changes. The worker drives libdbus.
pub const Client = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    wake: ?Wake,
    command_fd: c_int,
    task: ?std.Io.Future(void) = null,
    mutex: std.Io.Mutex = .init,
    changed: std.Io.Event = .unset,
    stopping: bool = false,
    requests: Bounded(Request, command_capacity) = .{},
    results: Bounded(OperationResult, command_capacity) = .{},
    outstanding: usize = 0,
    watches: [watch_capacity]?Watch = @splat(null),
    next_id: u64 = 1,
    next_packet: ?*Packet = null,
    packet: ?*Packet = null,
    active: [command_capacity]?Active = @splat(null),
    generation: u64 = 0,
    raw_generation: ?u64 = null,
    publication: ?struct { generation: u64, revision: ?u64 } = null,

    /// The allocator must support concurrent use. The callback may run on the worker.
    pub fn create(a: std.mem.Allocator, io: std.Io, wake: ?Wake) !*Client {
        const self = try a.create(Client);
        errdefer a.destroy(self);
        const fd = std.c.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
        if (fd < 0) return error.WakeFd;
        errdefer _ = std.c.close(fd);
        self.* = .{ .allocator = a, .io = io, .wake = wake, .command_fd = fd };
        self.task = try io.concurrent(run, .{self});
        return self;
    }
    pub fn destroy(self: *Client) void {
        self.mutex.lockUncancelable(self.io);
        self.stopping = true;
        self.mutex.unlock(self.io);
        self.kick();
        if (self.task) |*task| task.await(self.io);
        for (self.requests.slice()) |request| request.deinit(self.allocator);
        if (self.packet) |packet| packet.destroy(self.allocator);
        if (self.next_packet) |packet| packet.destroy(self.allocator);
        _ = std.c.close(self.command_fd);
        self.allocator.destroy(self);
    }
    fn kick(self: *Client) void {
        const one: u64 = 1;
        while (true) {
            const n = std.c.write(self.command_fd, std.mem.asBytes(&one).ptr, @sizeOf(u64));
            if (std.posix.errno(n) != .INTR) return;
        }
    }
    fn notify(self: *Client) void {
        if (self.wake) |wake| wake.notify(wake.context);
    }
    /// Waits for changes to consume, or until this task is canceled.
    pub fn waitChanges(self: *Client) std.Io.Cancelable!void {
        try self.changed.wait(self.io);
    }
    /// Borrows the current snapshot until the next snapshot transfer.
    pub fn snapshot(self: *const Client) Snapshot {
        return if (self.packet) |packet| packet.snapshot else .{};
    }
    /// Adopts a new snapshot and consumes coalesced traffic IDs and each operation result.
    pub fn takeChanges(self: *Client) Changes {
        self.mutex.lockUncancelable(self.io);
        const next = self.next_packet;
        self.next_packet = null;
        var changes: Changes = .{ .snapshot = next != null, .operations = self.results };
        self.outstanding -= self.results.len;
        self.results.len = 0;
        for (&self.watches) |*entry| if (entry.*) |*watch| {
            if (watch.changed) changes.traffic_ids.appendAssumeCapacity(watch.id);
            watch.changed = false;
        };
        self.changed.reset();
        self.mutex.unlock(self.io);
        if (next) |packet| {
            if (self.packet) |old| old.destroy(self.allocator);
            self.packet = packet;
        }
        return changes;
    }
    pub fn watchTraffic(self: *Client, target: TrafficTarget, options: TrafficOptions) !TrafficWatch {
        if (options.interval_ms < 250) return error.InvalidSampleInterval;
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (&self.watches) |*entry| {
            if (entry.* != null) continue;
            const id: WatchId = @fromBackingInt(try self.reserveId());
            entry.* = .{ .id = id, .target = target, .interval = options.interval_ms };
            self.kick();
            return .{ .client = self, .id = id };
        }
        return error.Busy;
    }
    fn reserveId(self: *Client) !u64 {
        const id = self.next_id;
        self.next_id = std.math.add(u64, id, 1) catch return error.IdsExhausted;
        return id;
    }
    fn submit(self: *Client, command: Command) !OperationId {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.outstanding == command_capacity) return error.Busy;
        var request: Request = .{ .id = @fromBackingInt(try self.reserveId()), .command = command };
        if (command == .join and command.join.credential == .psk) {
            request.secret = try self.allocator.dupe(u8, command.join.credential.psk);
            request.command.join.credential = .{ .psk = request.secret.? };
        }
        self.requests.appendAssumeCapacity(request);
        self.outstanding += 1;
        self.kick();
        return request.id;
    }
    pub fn enable(self: *Client, value: bool) !OperationId {
        return self.submit(.{ .enable = value });
    }
    pub fn setWirelessEnabled(self: *Client, value: bool) !OperationId {
        return self.submit(.{ .wireless = value });
    }
    pub fn requestScan(self: *Client, device: DeviceId) !OperationId {
        return self.submit(.{ .scan = device });
    }
    pub fn activateSaved(self: *Client, activation: Activation) !OperationId {
        return self.submit(.{ .activate = activation });
    }
    pub fn deactivate(self: *Client, connection: ConnectionId) !OperationId {
        return self.submit(.{ .deactivate = connection });
    }
    pub fn join(self: *Client, request: JoinRequest) !OperationId {
        return self.submit(.{ .join = request });
    }
    fn pathFor(self: *Client, id: anytype, items: anytype) ![:0]const u8 {
        for (items) |item| if (model.identify(@TypeOf(id), self.generation, item.path) == id) return item.path;
        return error.StaleNetworkTarget;
    }
    fn execute(self: *Client, state: *raw.State, command: Command) !u64 {
        const s = state.snapshot();
        return switch (command) {
            .enable => |value| state.enable(value),
            .wireless => |value| state.setWirelessEnabled(value),
            .scan => |id| state.requestScan(try self.pathFor(id, s.devices)),
            .activate => |value| state.activateSaved(
                try self.pathFor(value.profile, s.saved_profiles orelse &.{}),
                try self.pathFor(value.device, s.devices),
                if (value.access_point) |id| try self.pathFor(id, s.access_points) else "/",
            ),
            .deactivate => |id| state.deactivate(try self.pathFor(id, s.active_connections)),
            .join => |value| for (s.access_points) |ap| {
                if (model.identify(AccessPointId, self.generation, ap.path) != value.access_point) continue;
                break state.join(.{
                    .device_path = ap.device_path,
                    .access_point_path = ap.path,
                    .ssid = ap.ssid.raw(),
                    .security = switch (value.credential) {
                        .open => .open,
                        .psk => |secret| .{ .wpa_psk = secret },
                    },
                    .persistence = value.persistence,
                });
            } else error.StaleNetworkTarget,
        };
    }
    fn finish(self: *Client, id: OperationId, failure: ?anyerror) void {
        self.mutex.lockUncancelable(self.io);
        self.results.appendAssumeCapacity(.{ .id = id, .failure = failure });
        const should_notify = self.signalChangesLocked();
        self.mutex.unlock(self.io);
        if (should_notify) self.notify();
    }
    fn complete(self: *Client, state: ?*raw.State) void {
        for (&self.active) |*entry| if (entry.*) |active| {
            const failure: ?anyerror = if (state != null and active.generation == self.generation) blk: {
                const result = state.?.actionResult(active.business) orelse continue;
                break :blk switch (result.status) {
                    .accepted => null,
                    .failed => error.NetworkActionFailed,
                    .cancelled => error.Cancelled,
                    .service_lost => error.Disconnected,
                };
            } else error.Disconnected;
            entry.* = null;
            self.finish(active.request, failure);
        };
    }
    fn publish(self: *Client, source: ?raw.Snapshot) !void {
        const revision = if (source) |s| s.revision else null;
        if (self.publication) |last| if (last.generation == self.generation and last.revision == revision) return;
        const packet = try self.allocator.create(Packet);
        packet.* = .{ .arena = .init(self.allocator) };
        errdefer packet.destroy(self.allocator);
        packet.snapshot = if (source) |s| try model.copy(packet.arena.allocator(), s, self.generation) else .{ .availability = .unavailable };
        self.mutex.lockUncancelable(self.io);
        const previous = self.next_packet;
        self.next_packet = packet;
        const should_notify = self.signalChangesLocked();
        self.mutex.unlock(self.io);
        if (previous) |old| old.destroy(self.allocator);
        self.publication = .{ .generation = self.generation, .revision = revision };
        if (should_notify) self.notify();
    }
    fn sampleTraffic(self: *Client, snapshot_value: ?raw.Snapshot, now: u64, comptime sampler: anytype) ?u64 {
        self.mutex.lockUncancelable(self.io);
        const watches = self.watches;
        self.mutex.unlock(self.io);
        var samples: [watch_capacity]struct { interface: []const u8, value: ?traffic.Counters } = undefined;
        var samples_len: usize = 0;
        var deadline: ?u64 = null;
        var should_notify = false;
        for (watches, 0..) |entry, index| {
            var watch = entry orelse continue;
            const interface = if (snapshot_value) |s| traffic.resolve(s, self.generation, watch.target) else null;
            const key = if (interface) |link| link.key else null;
            const previous = watch.status;
            if (!std.meta.eql(watch.link_key, key)) {
                watch.link_key = key;
                watch.baseline = null;
                watch.due = 0;
                watch.status = .sampling;
            }
            if (interface) |link| {
                if (now >= watch.due) {
                    const sample = for (samples[0..samples_len]) |cached| {
                        if (std.mem.eql(u8, cached.interface, link.name)) break cached.value;
                    } else blk: {
                        const value = sampler(self.io, link.name, now) catch null;
                        samples[samples_len] = .{ .interface = link.name, .value = value };
                        samples_len += 1;
                        break :blk value;
                    };
                    watch.status = if (sample) |counter| if (watch.baseline) |baseline| baseline.rate(counter) else .sampling else .unavailable;
                    watch.baseline = sample;
                    watch.due = now +| watch.interval;
                }
                deadline = @min(deadline orelse watch.due, watch.due);
            } else {
                watch.status = .unavailable;
            }
            const changed = !std.meta.eql(previous, watch.status);
            self.mutex.lockUncancelable(self.io);
            if (self.watches[index]) |current| if (current.id == watch.id) {
                watch.changed = current.changed or changed;
                self.watches[index] = watch;
                if (changed and self.signalChangesLocked()) should_notify = true;
            };
            self.mutex.unlock(self.io);
        }
        if (should_notify) self.notify();
        return deadline;
    }

    /// Called with the mutex held. Wake once until the owner drains pending changes.
    fn signalChangesLocked(self: *Client) bool {
        if (self.changed.isSet()) return false;
        self.changed.set(self.io);
        return true;
    }
    fn run(self: *Client) void {
        var bus: ?*dbus.Bus = null;
        var state: ?*raw.State = null;
        defer if (bus) |connection| connection.deinit();
        defer if (state) |network| network.deinit();
        var retry_at: u64 = 0;
        var retry_delay: u64 = 1000;
        while (true) {
            self.mutex.lockUncancelable(self.io);
            const stopping = self.stopping;
            const requests = self.requests;
            self.requests.len = 0;
            self.mutex.unlock(self.io);
            if (stopping) {
                for (requests.slice()) |request| request.deinit(self.allocator);
                return;
            }
            const now = monotonicMs(self.io);
            if (bus == null and now >= retry_at) {
                if (dbus.Bus.init(self.allocator, self.io, .system)) |connection| {
                    state = raw.State.init(self.allocator, connection) catch null;
                    if (state != null) {
                        bus = connection;
                        retry_delay = 1000;
                    } else connection.deinit();
                } else |_| {}
                if (bus == null) {
                    retry_at = now +| retry_delay;
                    retry_delay = @min(retry_delay * 2, 10000);
                }
            }
            var disconnected = false;
            var busy = false;
            if (bus) |connection| for (0..dbus.Bus.process_budget) |index| {
                const processed = connection.process() catch {
                    disconnected = true;
                    break;
                };
                _ = connection.takeCallbackError();
                if (!processed) break;
                if (index + 1 == dbus.Bus.process_budget) busy = true;
            };
            var source: ?dbus.PollSource = null;
            if (bus) |connection| if (!disconnected) {
                source = connection.pollSource() catch blk: {
                    disconnected = true;
                    break :blk null;
                };
            };
            // Preserve terminal replies already dispatched before owner or bus loss.
            self.complete(state);
            if (disconnected) {
                state.?.deinit();
                bus.?.deinit();
                state = null;
                bus = null;
                retry_at = now +| retry_delay;
            }
            const raw_generation = if (state) |network| network.snapshot().generation else null;
            if (self.raw_generation != raw_generation) {
                self.raw_generation = raw_generation;
                self.generation += 1;
            }
            self.complete(state);
            for (requests.slice()) |request| {
                defer request.deinit(self.allocator);
                const network = state orelse {
                    self.finish(request.id, error.Unavailable);
                    continue;
                };
                const id = self.execute(network, request.command) catch |err| {
                    self.finish(request.id, err);
                    continue;
                };
                for (&self.active) |*entry| {
                    if (entry.* != null) continue;
                    entry.* = .{ .request = request.id, .business = id, .generation = self.generation };
                    break;
                }
                busy = true;
            }
            const s = if (state) |network| network.snapshot() else null;
            var deadline = self.sampleTraffic(s, now, traffic.sample);
            self.publish(s) catch {
                deadline = @min(deadline orelse (now +| 1000), now +| 1000);
            };
            if (bus == null) deadline = @min(deadline orelse retry_at, retry_at);
            if (source) |poll_source| if (poll_source.deadline_ns) |ns| {
                deadline = @min(deadline orelse (ns / std.time.ns_per_ms), ns / std.time.ns_per_ms);
            };
            const timeout: i32 = if (busy) 0 else if (deadline) |due| @intCast(@min(due -| monotonicMs(self.io), std.math.maxInt(i32))) else -1;
            var fds = [_]std.posix.pollfd{
                .{ .fd = self.command_fd, .events = std.posix.POLL.IN, .revents = 0 },
                .{ .fd = if (source) |p| p.fd else -1, .events = if (source) |p| p.events else 0, .revents = 0 },
            };
            _ = std.c.poll(&fds, fds.len, timeout);
            if (fds[0].revents & std.posix.POLL.IN != 0) {
                var value: u64 = undefined;
                _ = std.c.read(self.command_fd, std.mem.asBytes(&value).ptr, @sizeOf(u64));
            }
        }
    }
};

fn monotonicMs(io: std.Io) u64 {
    return @intCast(@max(0, std.Io.Clock.awake.now(io).toMilliseconds()));
}

test "public interfaces compile and traffic math is tested" {
    std.testing.refAllDecls(Client);
    std.testing.refAllDecls(TrafficWatch);
    _ = traffic;
}

test "traffic watches cache rates and coalesce changes until drained" {
    const Test = struct {
        fn sample(_: std.Io, name: []const u8, now: u64) error{InvalidInterface}!traffic.Counters {
            if (!std.mem.eql(u8, name, "ip0")) return error.InvalidInterface;
            return .{ .rx = now * 2, .tx = now, .time_ms = now, .ifindex = 1 };
        }
        fn wake(context: *anyopaque) void {
            const count: *usize = @ptrCast(@alignCast(context));
            count.* += 1;
        }
    };
    var wakes: usize = 0;
    const fd = std.c.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
    try std.testing.expect(fd >= 0);
    defer _ = std.c.close(fd);
    var client: Client = .{
        .allocator = std.testing.allocator,
        .io = std.testing.io,
        .command_fd = fd,
        .wake = .{ .context = &wakes, .notify = Test.wake },
    };
    const route = try client.watchTraffic(.default_route, .{});
    const device_id = model.identify(DeviceId, 0, "/device");
    const device = try client.watchTraffic(.{ .device = device_id }, .{});
    const snapshot_value: raw.Snapshot = .{
        .availability = .available,
        .generation = 0,
        .revision = 0,
        .networking_enabled = true,
        .wireless_enabled = null,
        .wireless_hardware_enabled = null,
        .state = null,
        .connectivity = null,
        .devices = &.{.{ .path = "/device", .interface_name = "physical0", .ip_interface_name = "ip0", .state = 100, .active_connection = "/active" }},
        .access_points = &.{},
        .active_connections = &.{.{ .path = "/active", .state = 2, .default6 = true }},
        .saved_profiles = null,
        .saved_profiles_loading = false,
        .pending_actions = &.{},
        .refresh_error = null,
    };
    try std.testing.expectEqual(@as(?u64, 1000), client.sampleTraffic(snapshot_value, 0, Test.sample));
    try std.testing.expectEqual(.sampling, route.get());
    try std.testing.expectEqual(@as(usize, 0), wakes);
    _ = client.sampleTraffic(snapshot_value, 1000, Test.sample);
    try client.waitChanges();
    try std.testing.expectEqual(TrafficRate{ .rx_bytes_per_sec = 2000, .tx_bytes_per_sec = 1000 }, route.get().ready);
    try std.testing.expectEqual(route.get(), device.get());
    _ = client.sampleTraffic(null, 1100, Test.sample);
    try std.testing.expectEqual(@as(usize, 1), wakes);
    device.deinit();
    const changes = client.takeChanges();
    try std.testing.expectEqual(@as(usize, 1), changes.traffic_ids.len);
    try std.testing.expect(changes.trafficChanged(route.id));
    try std.testing.expectEqual(.unavailable, route.get());
    try std.testing.expect(!client.changed.isSet());
    _ = client.sampleTraffic(snapshot_value, 1200, Test.sample);
    try std.testing.expectEqual(.sampling, route.get());
    try std.testing.expectEqual(@as(usize, 2), wakes);
    route.deinit();
    try std.testing.expectEqual(@as(usize, 0), client.takeChanges().traffic_ids.len);
    try std.testing.expectEqual(null, client.sampleTraffic(snapshot_value, 5000, Test.sample));
}
