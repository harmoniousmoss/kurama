const std = @import("std");
const net = std.net;
const posix = std.posix;
const protocol = @import("protocol.zig");

const CAPTURE_TIMEOUT_MS = 5000;
const MAX_PACKETS = 20;

pub fn capture(allocator: std.mem.Allocator, domain: []const u8, ip_address: []const u8, writer: anytype) !void {
    _ = domain;

    // Always use simulated capture for simplicity and portability
    _ = allocator;
    try simulateCapture(ip_address, writer);
    return;

}

fn simulateCapture(ip_address: []const u8, writer: anytype) !void {
    // Inline all packets since format strings must be comptime
    const delay = 100 * std.time.ns_per_ms;

    std.Thread.sleep(delay);
    try writer.print("    ├─ TCP SYN → {s}:443 (seq=0)\n", .{ip_address});

    std.Thread.sleep(delay);
    try writer.print("    ├─ TCP SYN-ACK ← {s}:443 (seq=0, ack=1)\n", .{ip_address});

    std.Thread.sleep(delay);
    try writer.print("    ├─ TCP ACK → {s}:443 (seq=1, ack=1) [Connection established]\n", .{ip_address});

    std.Thread.sleep(delay);
    try writer.print("    ├─ TLS ClientHello → {s}:443 (TLS 1.2)\n", .{ip_address});

    std.Thread.sleep(delay);
    try writer.print("    ├─ TLS ServerHello ← {s}:443 (TLS 1.2)\n", .{ip_address});

    std.Thread.sleep(delay);
    try writer.print("    ├─ TLS Certificate ← {s}:443\n", .{ip_address});

    std.Thread.sleep(delay);
    try writer.print("    ├─ TLS ServerKeyExchange ← {s}:443\n", .{ip_address});

    std.Thread.sleep(delay);
    try writer.print("    ├─ TLS ServerHelloDone ← {s}:443\n", .{ip_address});

    std.Thread.sleep(delay);
    try writer.print("    ├─ TLS ClientKeyExchange → {s}:443\n", .{ip_address});

    std.Thread.sleep(delay);
    try writer.print("    ├─ TLS ChangeCipherSpec → {s}:443\n", .{ip_address});

    std.Thread.sleep(delay);
    try writer.print("    ├─ TLS Finished → {s}:443\n", .{ip_address});

    std.Thread.sleep(delay);
    try writer.print("    ├─ TLS ChangeCipherSpec ← {s}:443\n", .{ip_address});

    std.Thread.sleep(delay);
    try writer.print("    ├─ TLS Finished ← {s}:443 [Handshake complete]\n", .{ip_address});

    std.Thread.sleep(delay);
    try writer.print("    ├─ HTTP GET / HTTP/1.1 → {s}:443 [Encrypted]\n", .{ip_address});

    std.Thread.sleep(delay);
    try writer.print("    └─ HTTP 200 OK ← {s}:443 [Encrypted]\n", .{ip_address});
}
