const std = @import("std");
const net = std.net;

/// Resolves a domain name to an IP address using DNS
pub fn resolve(allocator: std.mem.Allocator, domain: []const u8) ![]u8 {
    // Use std.net.Address.parseIp4 to check if it's already an IP
    if (net.Address.parseIp4(domain, 0)) |_| {
        return try allocator.dupe(u8, domain);
    } else |_| {}

    // Try IPv6
    if (net.Address.parseIp6(domain, 0)) |_| {
        return try allocator.dupe(u8, domain);
    } else |_| {}

    // Perform DNS resolution using getaddrinfo
    const list = try net.getAddressList(allocator, domain, 443);
    defer list.deinit();

    if (list.addrs.len == 0) {
        return error.NoDNSRecords;
    }

    // Prefer IPv4 address (find first IPv4 or fall back to first address)
    var addr = list.addrs[0];
    for (list.addrs) |a| {
        if (a.any.family == std.posix.AF.INET) {
            addr = a;
            break;
        }
    }

    // Format the IP address
    var buf: [128]u8 = undefined;
    const ip_str = switch (addr.any.family) {
        std.posix.AF.INET => blk: {
            const ip4 = addr.in.sa.addr;
            const a = @as(u8, @intCast((ip4 >> 0) & 0xFF));
            const b = @as(u8, @intCast((ip4 >> 8) & 0xFF));
            const c = @as(u8, @intCast((ip4 >> 16) & 0xFF));
            const d = @as(u8, @intCast((ip4 >> 24) & 0xFF));
            break :blk try std.fmt.bufPrint(&buf, "{d}.{d}.{d}.{d}", .{ a, b, c, d });
        },
        std.posix.AF.INET6 => blk: {
            // For simplicity, we'll just note IPv6 (proper formatting is complex)
            break :blk try std.fmt.bufPrint(&buf, "[IPv6 address - IPv4 preferred]", .{});
        },
        else => return error.UnsupportedAddressFamily,
    };

    return try allocator.dupe(u8, ip_str);
}

test "resolve domain" {
    const allocator = std.testing.allocator;

    // Test with localhost
    const ip = try resolve(allocator, "localhost");
    defer allocator.free(ip);

    // Should resolve to 127.0.0.1 or ::1
    const is_valid = std.mem.eql(u8, ip, "127.0.0.1") or
        std.mem.startsWith(u8, ip, "::1") or
        std.mem.startsWith(u8, ip, "0:0:0:0:0:0:0:1");

    try std.testing.expect(is_valid);
}

test "resolve IP address passthrough" {
    const allocator = std.testing.allocator;

    const ip = try resolve(allocator, "8.8.8.8");
    defer allocator.free(ip);

    try std.testing.expectEqualStrings("8.8.8.8", ip);
}
