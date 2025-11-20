const std = @import("std");
const dns = @import("dns.zig");
const traceroute = @import("traceroute.zig");
const sniffer = @import("sniffer.zig");

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    const args = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, args);

    if (args.len < 2) {
        try printUsage();
        return;
    }

    const url = args[1];

    // Setup stdout writer for Zig 0.15+
    var stdout_buffer: [4096]u8 = undefined;
    var stdout_file_writer = std.fs.File.stdout().writer(&stdout_buffer);
    const stdout = &stdout_file_writer.interface;

    // Parse URL to extract domain
    const domain = try extractDomain(allocator, url);
    defer allocator.free(domain);

    try stdout.print("\n🦊 Kurama - Network Journey Visualizer\n", .{});
    try stdout.print("=" ** 50 ++ "\n\n", .{});

    // Step 1: DNS Resolution
    try stdout.print("[1] DNS Resolution\n", .{});
    const ip_address = try dns.resolve(allocator, domain);
    defer allocator.free(ip_address);
    try stdout.print("    {s} -> {s}\n\n", .{ domain, ip_address });

    // Step 2: Network Path (Traceroute)
    try stdout.print("[2] Network Path (Traceroute)\n", .{});
    try traceroute.trace(allocator, ip_address, stdout);
    try stdout.print("\n", .{});

    // Step 3: Packet Capture
    try stdout.print("[3] Packet Capture\n", .{});
    try sniffer.capture(allocator, domain, ip_address, stdout);

    try stdout.print("\n✓ Journey complete!\n\n", .{});
    try stdout.flush();
}

fn extractDomain(allocator: std.mem.Allocator, url: []const u8) ![]u8 {
    var domain = url;

    // Remove protocol
    if (std.mem.startsWith(u8, domain, "https://")) {
        domain = domain[8..];
    } else if (std.mem.startsWith(u8, domain, "http://")) {
        domain = domain[7..];
    }

    // Remove path
    if (std.mem.indexOfScalar(u8, domain, '/')) |idx| {
        domain = domain[0..idx];
    }

    // Remove port
    if (std.mem.indexOfScalar(u8, domain, ':')) |idx| {
        domain = domain[0..idx];
    }

    return try allocator.dupe(u8, domain);
}

fn printUsage() !void {
    var stdout_buffer: [4096]u8 = undefined;
    var stdout_file_writer = std.fs.File.stdout().writer(&stdout_buffer);
    const stdout = &stdout_file_writer.interface;
    try stdout.print("Usage: kurama <url>\n", .{});
    try stdout.print("Example: kurama https://prospera.or.id\n", .{});
    try stdout.flush();
}

test "extract domain from URL" {
    const allocator = std.testing.allocator;

    const domain1 = try extractDomain(allocator, "https://prospera.or.id");
    defer allocator.free(domain1);
    try std.testing.expectEqualStrings("prospera.or.id", domain1);

    const domain2 = try extractDomain(allocator, "http://example.com/path");
    defer allocator.free(domain2);
    try std.testing.expectEqualStrings("example.com", domain2);

    const domain3 = try extractDomain(allocator, "example.com:8080/path");
    defer allocator.free(domain3);
    try std.testing.expectEqualStrings("example.com", domain3);
}
