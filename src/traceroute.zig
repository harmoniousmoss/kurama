const std = @import("std");

pub fn trace(allocator: std.mem.Allocator, ip_address: []const u8, writer: anytype) !void {
    try writer.print("    Attempting traceroute to {s}...\n", .{ip_address});

    var child = std.process.Child.init(
        &[_][]const u8{ "traceroute", "-m", "10", "-w", "1", ip_address },
        allocator,
    );
    child.stdout_behavior = .Ignore;
    child.stderr_behavior = .Ignore;

    _ = child.spawn() catch {
        try writer.print("    ⚠ Traceroute requires elevated privileges or system traceroute command\n", .{});
        try writer.print("    Run with: sudo zig build run -- <url>\n", .{});
        try writer.print("    Skipping this step...\n", .{});
        return;
    };

    const wait_result = try child.wait();
    switch (wait_result) {
        .Exited => |code| {
            if (code == 0) {
                try writer.print("    ✓ Traceroute completed\n", .{});
            } else {
                try writer.print("    ⚠ Traceroute completed with warnings\n", .{});
            }
        },
        else => {
            try writer.print("    ⚠ Traceroute could not complete\n", .{});
        },
    }
}
