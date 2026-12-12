# nalume-networkmanager

A Zig client for NetworkManager on Linux. One client owns its connection and
worker. Application code reads cached snapshots and submits typed operations.

Application-facing methods run on one owner thread. Use a thread-safe allocator.
Call `takeChanges()` on the owner thread to adopt a new snapshot. Borrowed
snapshot slices remain valid until the next successful snapshot transfer.
Traffic subscriptions provide copyable cached values through `get()`. For a VPN
connection, if NetworkManager exposes only its carrier device, the rate measures
all traffic on that interface.

`waitChanges()` is a cancellable Zig I/O wait for the owner. An application with
its own event loop can install a wake callback instead. The callback may run on
the worker and should only wake the event loop. Stop and join the client before
releasing anything the callback references.
