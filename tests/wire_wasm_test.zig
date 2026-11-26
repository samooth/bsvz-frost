//! Byte-for-byte acceptance tests for the P4 wire exports.
//!
//! The six requests below are the exact hex vectors from Frost Parity's
//! `contracts/wasm_exports.md` (section 7). They exercise the pure logic in
//! `src/wire_wasm.zig`; `js/run-wire.mjs` repeats them against the real WASM
//! exports, including the out-slot and `frost_out_err` mirror.

const std = @import("std");
const wire = @import("wire_wasm");

const OP2_VALID =
    "46524f535431000001002000020001006ccf78adfcf6981c8801000000000000480000002000000068000000210000009000000021000000b800000004000000c0000000c4000000ca54b18d7449377cfa680760a5770b9e64e201f7ea36b068effeca5fce2155e5026baee4bf7d4b9c4567dfff6f3c2c76df5c082e9320cd8187d6ab5965bc5a119a0000000000000002f37c34b66ced1fb51c34a90bdae006901f10625cc06c4f64663b0eae87d87b4f00000000000000746573740000000000000000000000000000000000000000000000000000000000000000000000010305e62a1d3f57a0b17ade569a3a4043e2a1fc3bd0b102614a8d8cc68e3322ad8903b634c2aed7f85b8eec22e97e5f916ab43a3518821480e15da2af7cffcb060a300000000000000000000000000000000000000000000000000000000000000003036f878da0dc19ba7da9f2d9e795e2674e62ff06c990fc4464cc1ed55a2acce46b025350e2a9e32e7b1fe0161e990623600b2d301b3307641469129cff7936c4d2ce00000000";
const OP2_TAMPERED =
    "46524f535431000001002000020001006ccf78adfcf6981c8801000000000000480000002000000068000000210000009000000021000000b800000004000000c0000000c4000000cb54b18d7449377cfa680760a5770b9e64e201f7ea36b068effeca5fce2155e5026baee4bf7d4b9c4567dfff6f3c2c76df5c082e9320cd8187d6ab5965bc5a119a0000000000000002f37c34b66ced1fb51c34a90bdae006901f10625cc06c4f64663b0eae87d87b4f00000000000000746573740000000000000000000000000000000000000000000000000000000000000000000000010305e62a1d3f57a0b17ade569a3a4043e2a1fc3bd0b102614a8d8cc68e3322ad8903b634c2aed7f85b8eec22e97e5f916ab43a3518821480e15da2af7cffcb060a300000000000000000000000000000000000000000000000000000000000000003036f878da0dc19ba7da9f2d9e795e2674e62ff06c990fc4464cc1ed55a2acce46b025350e2a9e32e7b1fe0161e990623600b2d301b3307641469129cff7936c4d2ce00000000";
const OP3_VALID =
    "46524f535431000001002000030001006ccf78adfcf6981ca000000000000000380000004400000080000000200000000200000000000000000202dd81b7019efd1d38352b8df26a47d8e6bcb4ce7db71b2f9739b01031105294e203cad1d1bc9d75de15ed0b4cb49dbde670d70988aa96d7982a25ee5484c97d3efc00000000ead985c267f8e8cd367299ac12b3801eee809709a66d7fe83e789b4a5dedb080";
const OP3_TAMPERED =
    "46524f535431000001002000030001006ccf78adfcf6981ca000000000000000380000004400000080000000200000000200000000000000000202dd81b7019efd1d38352b8df26a47d8e6bcb4ce7db71b2f9739b01031105294e203cad1d1bc9d75de15ed0b4cb49dbde670d70988aa96d7982a25ee5484c97d3efc00000000ebd985c267f8e8cd367299ac12b3801eee809709a66d7fe83e789b4a5dedb080";
const HASH_H4 =
    "46524f535431000001002000040001006ccf78adfcf6981c3800000000000000040000000000000030000000040000007465737400000000";
const HASH_H5 =
    "46524f535431000001002000040001006ccf78adfcf6981cf800000000000000050000000000000030000000c400000000000000000000000000000000000000000000000000000000000000000000010305e62a1d3f57a0b17ade569a3a4043e2a1fc3bd0b102614a8d8cc68e3322ad8903b634c2aed7f85b8eec22e97e5f916ab43a3518821480e15da2af7cffcb060a300000000000000000000000000000000000000000000000000000000000000003036f878da0dc19ba7da9f2d9e795e2674e62ff06c990fc4464cc1ed55a2acce46b025350e2a9e32e7b1fe0161e990623600b2d301b3307641469129cff7936c4d2ce00000000";

fn fromHex(comptime n: usize, comptime s: []const u8) [n]u8 {
    comptime std.debug.assert(s.len == n * 2);
    var out: [n]u8 = undefined;
    for (0..n) |i| {
        out[i] = (std.fmt.charToDigit(s[i * 2], 16) catch unreachable) * 16 +
            (std.fmt.charToDigit(s[i * 2 + 1], 16) catch unreachable);
    }
    return out;
}

/// sha256(response_bytes) hex, first 12 chars — same fingerprint as
/// `clients/cross_check.py::fp` in Frost Parity.
fn fingerprint(response: []const u8) [12]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(response);
    var digest: [32]u8 = undefined;
    h.final(&digest);
    return std.fmt.bytesToHex(digest, .lower)[0..12].*;
}

fn expectResponse(res: wire.Response, status: wire.Status, len: usize, fp: []const u8) !void {
    try std.testing.expectEqual(status, res.status);
    try std.testing.expectEqual(@as(usize, len), res.len);
    try std.testing.expectEqualSlices(u8, fp, &fingerprint(res.bytes[0..res.len]));
}

test "op2 verify_sig_share: official vector and tampered share" {
    const valid = wire.verifySigShare(&fromHex(392, OP2_VALID));
    try expectResponse(valid, .ok, 40, "5eafe095ebee");
    try std.testing.expectEqualSlices(u8, "46524f535431000001002000020101006ccf78adfcf6981c28000000000000000000000000000000", &std.fmt.bytesToHex(valid.bytes[0..40], .lower));

    const tampered = wire.verifySigShare(&fromHex(392, OP2_TAMPERED));
    try expectResponse(tampered, .verify_fail, 40, "125363a5802e");
}

test "op3 vss_verify: official DKG share and tampered share" {
    const valid = wire.vssVerify(&fromHex(160, OP3_VALID));
    try expectResponse(valid, .ok, 40, "475261a1b798");
    try std.testing.expectEqualSlices(u8, "46524f535431000001002000030101006ccf78adfcf6981c28000000000000000000000000000000", &std.fmt.bytesToHex(valid.bytes[0..40], .lower));

    const tampered = wire.vssVerify(&fromHex(160, OP3_TAMPERED));
    try expectResponse(tampered, .verify_fail, 40, "c475186306e1");
}

test "op4 hash H4 and H5 match official digests" {
    const h4 = wire.hash(&fromHex(56, HASH_H4));
    try expectResponse(h4, .ok, 64, "eee289577b7e");
    try std.testing.expectEqualSlices(u8, "ff9b5210ffbb3c07a73a7c8935be4a8c62cf015f6cf7ade6efac09a6513540fc", &std.fmt.bytesToHex(h4.bytes[32..64], .lower));

    const h5 = wire.hash(&fromHex(248, HASH_H5));
    try expectResponse(h5, .ok, 64, "c9ee6da7c08b");
    try std.testing.expectEqualSlices(u8, "fac8df6fa81b3f4d9ced4be2474894308232dc0be75dbf81f5a103579a823631", &std.fmt.bytesToHex(h5.bytes[32..64], .lower));
}

test "fail-closed: bad magic, wrong opcode and unsupported label" {
    var bad_magic = fromHex(392, OP2_VALID);
    bad_magic[0] ^= 1;
    const malformed = wire.verifySigShare(&bad_magic);
    try std.testing.expectEqual(wire.Status.malformed, malformed.status);
    try std.testing.expectEqual(@as(usize, 40), malformed.len);
    try std.testing.expectEqual(@as(u8, 2), malformed.bytes[12]); // echoes request opcode

    var wrong_op = fromHex(392, OP2_VALID);
    wrong_op[12] = 1;
    const unsupported = wire.verifySigShare(&wrong_op);
    try std.testing.expectEqual(wire.Status.unsupported_op, unsupported.status);
    try std.testing.expectEqual(@as(u8, 1), unsupported.bytes[12]); // echoes request opcode

    var bad_label = fromHex(56, HASH_H4);
    bad_label[32] = 9;
    const label = wire.hash(&bad_label);
    try std.testing.expectEqual(wire.Status.unsupported_label, label.status);
    try std.testing.expectEqual(@as(usize, 40), label.len);
    try std.testing.expectEqual(@as(u8, 4), label.bytes[12]);
}

test "fail-closed: unaligned / out-of-bounds refs and truncated requests" {
    var bad_ref = fromHex(160, OP3_VALID);
    bad_ref[32] = 57; // commits ref offset no longer 8-byte aligned
    const unaligned = wire.vssVerify(&bad_ref);
    try std.testing.expectEqual(wire.Status.malformed, unaligned.status);

    var huge_len = fromHex(392, OP2_VALID);
    huge_len[40 + 4] = 0xff; // share ref len becomes absurd
    const out_of_bounds = wire.verifySigShare(&huge_len);
    try std.testing.expectEqual(wire.Status.malformed, out_of_bounds.status);

    const h4_bytes = fromHex(56, HASH_H4);
    const truncated = wire.hash(h4_bytes[0..24]);
    try std.testing.expectEqual(wire.Status.malformed, truncated.status);
    try std.testing.expectEqual(@as(usize, 40), truncated.len);
    try std.testing.expectEqual(@as(u8, 4), truncated.bytes[12]); // echoes request opcode
}
