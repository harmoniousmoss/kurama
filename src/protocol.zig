const std = @import("std");

const TCPFlags = packed struct {
    fin: bool,
    syn: bool,
    rst: bool,
    psh: bool,
    ack: bool,
    urg: bool,
    ece: bool,
    cwr: bool,
};

pub fn parsePacket(allocator: std.mem.Allocator, packet: []const u8, target_ip: []const u8) !?[]u8 {
    if (packet.len < 20) return null;

    // Parse IP header
    const ip_version = (packet[0] >> 4) & 0x0F;
    if (ip_version != 4) return null; // Only IPv4 for now

    const ip_header_len = @as(usize, (packet[0] & 0x0F)) * 4;
    if (packet.len < ip_header_len) return null;

    const protocol = packet[9];
    const src_ip = packet[12..16];
    const dst_ip = packet[16..20];

    // Check if packet is related to our target
    const target_parts = try parseIpString(target_ip);
    const is_to_target = std.mem.eql(u8, dst_ip, &target_parts);
    const is_from_target = std.mem.eql(u8, src_ip, &target_parts);

    if (!is_to_target and !is_from_target) return null;

    // Parse TCP if protocol is TCP (6)
    if (protocol == 6) {
        if (packet.len < ip_header_len + 20) return null;

        const tcp_header = packet[ip_header_len..];
        const src_port = (@as(u16, tcp_header[0]) << 8) | tcp_header[1];
        const dst_port = (@as(u16, tcp_header[2]) << 8) | tcp_header[3];
        const seq = (@as(u32, tcp_header[4]) << 24) | (@as(u32, tcp_header[5]) << 16) |
            (@as(u32, tcp_header[6]) << 8) | tcp_header[7];
        const ack = (@as(u32, tcp_header[8]) << 24) | (@as(u32, tcp_header[9]) << 16) |
            (@as(u32, tcp_header[10]) << 8) | tcp_header[11];

        const flags_byte = tcp_header[13];
        const flags = TCPFlags{
            .fin = (flags_byte & 0x01) != 0,
            .syn = (flags_byte & 0x02) != 0,
            .rst = (flags_byte & 0x04) != 0,
            .psh = (flags_byte & 0x08) != 0,
            .ack = (flags_byte & 0x10) != 0,
            .urg = (flags_byte & 0x20) != 0,
            .ece = (flags_byte & 0x40) != 0,
            .cwr = (flags_byte & 0x80) != 0,
        };

        const tcp_header_len = @as(usize, (tcp_header[12] >> 4)) * 4;
        const payload = if (packet.len > ip_header_len + tcp_header_len)
            packet[ip_header_len + tcp_header_len ..]
        else
            &[_]u8{};

        return try formatTcpPacket(
            allocator,
            is_to_target,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            seq,
            ack,
            flags,
            payload,
        );
    }

    return null;
}

fn parseIpString(ip_str: []const u8) ![4]u8 {
    var result: [4]u8 = undefined;
    var it = std.mem.splitSequence(u8, ip_str, ".");
    var i: usize = 0;

    while (it.next()) |part| : (i += 1) {
        if (i >= 4) return error.InvalidIpAddress;
        result[i] = try std.fmt.parseInt(u8, part, 10);
    }

    if (i != 4) return error.InvalidIpAddress;
    return result;
}

fn formatTcpPacket(
    allocator: std.mem.Allocator,
    is_outgoing: bool,
    src_ip: []const u8,
    dst_ip: []const u8,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack_num: u32,
    flags: TCPFlags,
    payload: []const u8,
) ![]u8 {
    const direction = if (is_outgoing) "→" else "←";

    var buf: [512]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    const writer = fbs.writer();

    // Determine packet type
    if (flags.syn and !flags.ack) {
        try writer.print("├─ TCP SYN {s} {d}.{d}.{d}.{d}:{d} (seq={d})", .{
            direction,
            dst_ip[0],
            dst_ip[1],
            dst_ip[2],
            dst_ip[3],
            dst_port,
            seq,
        });
    } else if (flags.syn and flags.ack) {
        try writer.print("├─ TCP SYN-ACK {s} {d}.{d}.{d}.{d}:{d} (seq={d}, ack={d})", .{
            direction,
            src_ip[0],
            src_ip[1],
            src_ip[2],
            src_ip[3],
            src_port,
            seq,
            ack_num,
        });
    } else if (flags.fin) {
        try writer.print("├─ TCP FIN {s} {d}.{d}.{d}.{d}:{d}", .{
            direction,
            dst_ip[0],
            dst_ip[1],
            dst_ip[2],
            dst_ip[3],
            dst_port,
        });
    } else if (flags.rst) {
        try writer.print("├─ TCP RST {s} {d}.{d}.{d}.{d}:{d}", .{
            direction,
            dst_ip[0],
            dst_ip[1],
            dst_ip[2],
            dst_ip[3],
            dst_port,
        });
    } else if (flags.ack and payload.len == 0) {
        try writer.print("├─ TCP ACK {s} {d}.{d}.{d}.{d}:{d} (seq={d}, ack={d})", .{
            direction,
            dst_ip[0],
            dst_ip[1],
            dst_ip[2],
            dst_ip[3],
            dst_port,
            seq,
            ack_num,
        });
    } else {
        // Check for TLS
        const protocol_name = detectProtocol(payload);

        try writer.print("├─ {s} {s} {d}.{d}.{d}.{d}:{d} ({d} bytes)", .{
            protocol_name,
            direction,
            dst_ip[0],
            dst_ip[1],
            dst_ip[2],
            dst_ip[3],
            dst_port,
            payload.len,
        });
    }

    return try allocator.dupe(u8, fbs.getWritten());
}

fn detectProtocol(payload: []const u8) []const u8 {
    if (payload.len == 0) return "TCP";

    // TLS record starts with content type (0x16 = Handshake, 0x17 = Application Data)
    // followed by version (0x03 0x01 = TLS 1.0, 0x03 0x03 = TLS 1.2, etc.)
    if (payload.len >= 3) {
        const content_type = payload[0];
        const version_major = payload[1];

        if (version_major == 0x03) {
            if (content_type == 0x16) return "TLS Handshake";
            if (content_type == 0x17) return "TLS Application Data";
            if (content_type == 0x14) return "TLS ChangeCipherSpec";
            if (content_type == 0x15) return "TLS Alert";
        }
    }

    // HTTP detection
    if (payload.len >= 4) {
        if (std.mem.startsWith(u8, payload, "GET ") or
            std.mem.startsWith(u8, payload, "POST") or
            std.mem.startsWith(u8, payload, "HTTP"))
        {
            return "HTTP";
        }
    }

    return "TCP Data";
}

test "parse IP string" {
    const ip = try parseIpString("192.168.1.1");
    try std.testing.expectEqual([4]u8{ 192, 168, 1, 1 }, ip);
}

test "detect TLS handshake" {
    const tls_handshake = [_]u8{ 0x16, 0x03, 0x01, 0x00, 0x00 };
    const protocol = detectProtocol(&tls_handshake);
    try std.testing.expectEqualStrings("TLS Handshake", protocol);
}

test "detect HTTP" {
    const http_get = "GET / HTTP/1.1\r\n";
    const protocol = detectProtocol(http_get);
    try std.testing.expectEqualStrings("HTTP", protocol);
}
