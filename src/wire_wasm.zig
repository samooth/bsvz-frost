//! P4 wire responses for the bsvz-frost WASM exports (opcodes 2, 3 and 4).
//!
//! Pure, allocation-free logic: `src/wasm.zig` wraps these functions and
//! copies the response into the module's shared out-slot. Keeping the logic
//! here lets the same vectors run in native Zig tests without a WASM runtime.
//!
//! Wire conventions (Frost Parity P4, frozen schema hash 0x1c98f6fcad78cf6c):
//!   - all multi-byte header/ref integers are little-endian;
//!   - scalars and identifiers are 32-byte big-endian, points 33-byte SEC1;
//!   - refs are absolute offsets, 8-byte aligned, pointed at data after the
//!     fixed request area;
//!   - responses echo the request opcode, set flags bit0 (response) and carry
//!     either a 40-byte status payload or a 64-byte hash payload.
//!
//! Validation is fail-closed and ordered exactly as in `contracts/wasm_exports.md`
//! section 6: header, opcode, refs/bounds/alignment, encodings, then crypto.
//! Every failure returns a fully encoded response, never an empty out-slot.

const std = @import("std");
const Ciphersuite = @import("ciphersuite.zig");
const field = @import("field.zig");
const group = @import("group.zig");
const Identifier = @import("identifier.zig").Identifier;
const keys = @import("keys.zig");
const round1 = @import("round1.zig");
const round2 = @import("round2.zig");

// --- Wire constants ---------------------------------------------------------

pub const WIRE_MAGIC: u64 = 0x0000_3154_534F_5246; // "FROST1\0\0" as u64 LE
pub const HEADER_LEN: usize = 32;
pub const ABI_VERSION: u16 = 1;
pub const PAYLOAD_VERSION: u16 = 1;
pub const SCHEMA_HASH: u64 = 0x1c98_f6fc_ad78_cf6c;
pub const FLAG_RESPONSE: u8 = 1;

pub const OP_VERIFY_SIG_SHARE: u8 = 2;
pub const OP_VSS_VERIFY: u8 = 3;
pub const OP_HASH: u8 = 4;

pub const STATUS_RESPONSE_LEN: usize = 40;
pub const HASH_RESPONSE_LEN: usize = 64;

/// Wire status codes: a 1:1 copy of Frost Parity's wire.Status. These are NOT
/// WasmError codes and must never be renumbered.
pub const Status = enum(u32) {
    ok = 0,
    verify_fail = 1,
    malformed = 2,
    unsupported_op = 3,
    unsupported_label = 4,
};

/// A complete wire response plus its status. `wasm.zig` writes
/// `bytes[0..len]` to the out-slot and returns `status` (also as out_err).
pub const Response = struct {
    status: Status,
    bytes: [HASH_RESPONSE_LEN]u8 = @splat(0),
    len: usize = STATUS_RESPONSE_LEN,
};

// --- Little-endian primitives ----------------------------------------------

fn getU16(buf: []const u8, off: usize) ?u16 {
    if (off > buf.len or buf.len - off < 2) return null;
    return @as(u16, buf[off]) | (@as(u16, buf[off + 1]) << 8);
}

fn getU32(buf: []const u8, off: usize) ?u32 {
    if (off > buf.len or buf.len - off < 4) return null;
    return @as(u32, buf[off]) |
        (@as(u32, buf[off + 1]) << 8) |
        (@as(u32, buf[off + 2]) << 16) |
        (@as(u32, buf[off + 3]) << 24);
}

fn getU64(buf: []const u8, off: usize) ?u64 {
    if (off > buf.len or buf.len - off < 8) return null;
    var v: u64 = 0;
    for (0..8) |i| v |= @as(u64, buf[off + i]) << @intCast(i * 8);
    return v;
}

fn putU16(buf: []u8, off: usize, v: u16) void {
    buf[off] = @truncate(v);
    buf[off + 1] = @truncate(v >> 8);
}

fn putU32(buf: []u8, off: usize, v: u32) void {
    for (0..4) |i| buf[off + i] = @truncate(v >> @intCast(i * 8));
}

fn putU64(buf: []u8, off: usize, v: u64) void {
    for (0..8) |i| buf[off + i] = @truncate(v >> @intCast(i * 8));
}

fn rawOpcode(req: []const u8) u8 {
    return if (req.len > 12) req[12] else 0;
}

// --- Header / refs ---------------------------------------------------------

const HeaderCheck = union(enum) {
    ok: void,
    err: Status,
};

/// One-pass header validation. Checks everything except the opcode first, so
/// a malformed header never gets to choose which handler runs.
fn checkHeader(req: []const u8, expected_opcode: u8) HeaderCheck {
    if (req.len < HEADER_LEN) return .{ .err = .malformed };
    const magic = getU64(req, 0) orelse return .{ .err = .malformed };
    const abi_version = getU16(req, 8) orelse return .{ .err = .malformed };
    const header_len = getU16(req, 10) orelse return .{ .err = .malformed };
    const flags = req[13];
    const payload_version = getU16(req, 14) orelse return .{ .err = .malformed };
    const schema_hash = getU64(req, 16) orelse return .{ .err = .malformed };
    const total_len = getU32(req, 24) orelse return .{ .err = .malformed };
    const crc32c = getU32(req, 28) orelse return .{ .err = .malformed };

    if (magic != WIRE_MAGIC or
        abi_version != ABI_VERSION or
        header_len != HEADER_LEN or
        payload_version != PAYLOAD_VERSION or
        schema_hash != SCHEMA_HASH or
        flags != 0 or
        crc32c != 0 or
        total_len != req.len)
    {
        return .{ .err = .malformed };
    }
    if (req[12] != expected_opcode) return .{ .err = .unsupported_op };
    return .{ .ok = {} };
}

const BytesRef = struct { off: usize, len: usize };

fn readRef(buf: []const u8, off: usize) ?BytesRef {
    const o = getU32(buf, off) orelse return null;
    const l = getU32(buf, off + 4) orelse return null;
    return .{ .off = @intCast(o), .len = @intCast(l) };
}

/// A ref must be 8-byte aligned, start after the fixed request area, and fit
/// inside the message without overflowing the offset arithmetic.
fn refInBounds(ref: BytesRef, req_len: usize, min_off: usize) bool {
    if (ref.off % 8 != 0) return false;
    if (ref.off < min_off) return false;
    if (ref.len > std.math.maxInt(usize) - ref.off) return false;
    return ref.off + ref.len <= req_len;
}

fn sliceOf(req: []const u8, ref: BytesRef) []const u8 {
    return req[ref.off .. ref.off + ref.len];
}

// --- Response builders -----------------------------------------------------

fn writeResponseHeader(out: []u8, opcode: u8, total_len: usize) void {
    @memset(out[0..HEADER_LEN], 0);
    putU64(out, 0, WIRE_MAGIC);
    putU16(out, 8, ABI_VERSION);
    putU16(out, 10, HEADER_LEN);
    out[12] = opcode;
    out[13] = FLAG_RESPONSE;
    putU16(out, 14, PAYLOAD_VERSION);
    putU64(out, 16, SCHEMA_HASH);
    putU32(out, 24, @intCast(total_len));
    // crc32c stays 0 (flags bit2 is not used in phase 1).
}

fn statusResponse(opcode: u8, status: Status) Response {
    var res = Response{ .status = status };
    writeResponseHeader(&res.bytes, opcode, STATUS_RESPONSE_LEN);
    putU32(&res.bytes, 32, @intFromEnum(status));
    putU32(&res.bytes, 36, 0); // value
    return res;
}

fn hashResponse(digest: [32]u8) Response {
    var res = Response{ .status = .ok, .len = HASH_RESPONSE_LEN };
    writeResponseHeader(&res.bytes, OP_HASH, HASH_RESPONSE_LEN);
    @memcpy(res.bytes[32..64], &digest);
    return res;
}

// --- Opcode 2: verify signature share --------------------------------------

const MAX_SIGNERS: usize = 16;
const ENCODED_COMMITMENT_LEN: usize = 98; // id(32) ‖ hiding(33) ‖ binding(33)
const MAX_CHALLENGE_MSG: usize = 4096;

const Signer = struct {
    id: Identifier,
    id_bytes: [32]u8,
    hiding: round1.NonceCommitment,
    binding: round1.NonceCommitment,
};

/// λ_i = ∏_{j≠i} x_j / (x_j − x_i) over the signing set.
fn lagrangeCoefficient(ids: []const Identifier, target: Identifier) !field.Scalar {
    if (ids.len == 0) return error.EmptyIdentifiers;
    var num = field.scalarOne();
    var den = field.scalarOne();
    var found = false;
    const xi = try field.scalarDeserialize(target.serialize());
    for (ids) |xj| {
        if (xj.eql(target)) {
            found = true;
            continue;
        }
        const xjs = try field.scalarDeserialize(xj.serialize());
        num = field.scalarMul(num, xjs);
        den = field.scalarMul(den, field.scalarSub(xjs, xi));
    }
    if (!found) return error.UnknownIdentifier;
    return field.scalarMul(num, try field.scalarInvert(den));
}

/// Reconstruct the signing package from the canonical H5 preimage and check
/// z_i·G == R_i + (c·λ_i)·Y_i for every possible signer. The wire does not
/// carry the signer id, so the supplied verifying share decides which one is
/// tested. Ported from Frost Parity `src/abi.zig::verifySigShareCore` so the
/// verdicts stay byte-for-byte identical; all failures map to `false`.
fn verifySigShareCore(
    share_arr: [32]u8,
    vshare_arr: [33]u8,
    vk_arr: [33]u8,
    msg: []const u8,
    commits: []const u8,
) bool {
    if (commits.len == 0 or commits.len % ENCODED_COMMITMENT_LEN != 0) return false;
    const n = commits.len / ENCODED_COMMITMENT_LEN;
    if (n == 0 or n > MAX_SIGNERS) return false;
    if (msg.len > MAX_CHALLENGE_MSG) return false;

    var signers: [MAX_SIGNERS]Signer = undefined;
    var ids: [MAX_SIGNERS]Identifier = undefined;
    for (0..n) |i| {
        const off = i * ENCODED_COMMITMENT_LEN;
        const id_bytes: [32]u8 = commits[off..][0..32].*;
        const hiding_bytes: [33]u8 = commits[off + 32 ..][0..33].*;
        const binding_bytes: [33]u8 = commits[off + 65 ..][0..33].*;
        const id = Identifier.deserialize(id_bytes) catch return false;
        const hiding = round1.NonceCommitment.deserialize(hiding_bytes) catch return false;
        const binding = round1.NonceCommitment.deserialize(binding_bytes) catch return false;
        signers[i] = .{ .id = id, .id_bytes = id_bytes, .hiding = hiding, .binding = binding };
        ids[i] = id;
    }

    const vk = keys.VerifyingKey.deserialize(vk_arr) catch return false;
    const vk_bytes = vk.serialize() catch return false;
    const vshare = keys.VerifyingShare.deserialize(vshare_arr) catch return false;
    const share = round2.SignatureShare.deserialize(share_arr) catch return false;

    const msg_hash = Ciphersuite.H4(msg);
    const com_hash = Ciphersuite.H5(commits);

    // ρ_i = H1(X ‖ H4(msg) ‖ H5(commits) ‖ id_i); R_i = hiding + ρ_i·binding.
    var rhos: [MAX_SIGNERS]field.Scalar = undefined;
    var r_shares: [MAX_SIGNERS]group.Element = undefined;
    var R = group.identity();
    for (0..n) |i| {
        var preimage: [129]u8 = undefined;
        @memcpy(preimage[0..33], &vk_bytes);
        @memcpy(preimage[33..65], &msg_hash);
        @memcpy(preimage[65..97], &com_hash);
        @memcpy(preimage[97..129], &signers[i].id_bytes);
        rhos[i] = Ciphersuite.H1(&preimage);
        const term = group.elementScalarMul(signers[i].binding.value(), rhos[i]);
        r_shares[i] = group.elementAdd(signers[i].hiding.value(), term);
        R = group.elementAdd(R, r_shares[i]);
    }

    // c = H2(R ‖ X ‖ msg).
    const R_bytes = group.elementSerialize(R) catch return false;
    var chal_preimage: [66 + MAX_CHALLENGE_MSG]u8 = undefined;
    @memcpy(chal_preimage[0..33], &R_bytes);
    @memcpy(chal_preimage[33..66], &vk_bytes);
    @memcpy(chal_preimage[66 .. 66 + msg.len], msg);
    const challenge = Ciphersuite.H2(chal_preimage[0 .. 66 + msg.len]);

    const lhs = group.elementScalarBaseMul(share.toScalar());
    for (0..n) |i| {
        const lambda = lagrangeCoefficient(ids[0..n], signers[i].id) catch continue;
        const scale = field.scalarMul(challenge, lambda);
        const rhs2 = group.elementScalarMul(vshare.toElement(), scale);
        const rhs = group.elementAdd(r_shares[i], rhs2);
        if (group.elementEql(lhs, rhs)) return true;
    }
    return false;
}

/// Opcode 2 request (392 B): 5 refs at @32..@72, then share(32), vshare(33),
/// vk(33), msg(4) and the 196-byte H5 preimage (2 × 98-byte commitments).
pub fn verifySigShare(req: []const u8) Response {
    const raw_op = rawOpcode(req);
    switch (checkHeader(req, OP_VERIFY_SIG_SHARE)) {
        .err => |st| return statusResponse(raw_op, st),
        .ok => {},
    }
    if (req.len < 72) return statusResponse(OP_VERIFY_SIG_SHARE, .malformed);

    const base = HEADER_LEN;
    const share_ref = readRef(req, base + 0) orelse return statusResponse(OP_VERIFY_SIG_SHARE, .malformed);
    const vshare_ref = readRef(req, base + 8) orelse return statusResponse(OP_VERIFY_SIG_SHARE, .malformed);
    const vk_ref = readRef(req, base + 16) orelse return statusResponse(OP_VERIFY_SIG_SHARE, .malformed);
    const msg_ref = readRef(req, base + 24) orelse return statusResponse(OP_VERIFY_SIG_SHARE, .malformed);
    const commits_ref = readRef(req, base + 32) orelse return statusResponse(OP_VERIFY_SIG_SHARE, .malformed);

    if (share_ref.len != 32 or vshare_ref.len != 33 or vk_ref.len != 33) {
        return statusResponse(OP_VERIFY_SIG_SHARE, .malformed);
    }
    if (commits_ref.len == 0 or commits_ref.len % ENCODED_COMMITMENT_LEN != 0 or
        commits_ref.len / ENCODED_COMMITMENT_LEN > MAX_SIGNERS)
    {
        return statusResponse(OP_VERIFY_SIG_SHARE, .malformed);
    }
    if (!refInBounds(share_ref, req.len, 72) or
        !refInBounds(vshare_ref, req.len, 72) or
        !refInBounds(vk_ref, req.len, 72) or
        !refInBounds(msg_ref, req.len, 72) or
        !refInBounds(commits_ref, req.len, 72))
    {
        return statusResponse(OP_VERIFY_SIG_SHARE, .malformed);
    }

    const share_arr: [32]u8 = sliceOf(req, share_ref)[0..32].*;
    const vshare_arr: [33]u8 = sliceOf(req, vshare_ref)[0..33].*;
    const vk_arr: [33]u8 = sliceOf(req, vk_ref)[0..33].*;
    const msg = sliceOf(req, msg_ref);
    const commits = sliceOf(req, commits_ref);

    if (!verifySigShareCore(share_arr, vshare_arr, vk_arr, msg, commits)) {
        return statusResponse(OP_VERIFY_SIG_SHARE, .verify_fail);
    }
    return statusResponse(OP_VERIFY_SIG_SHARE, .ok);
}

// --- Opcode 3: VSS share verification --------------------------------------

/// Opcode 3 request (160 B): refs for commitments and share at @32/@40,
/// id as u16 LE at @48 (+6 B pad), commitments at @56 (count u16 BE + n×33),
/// share at @128. Accepts iff g^share == evaluateVss(id, commitment).
pub fn vssVerify(req: []const u8) Response {
    const raw_op = rawOpcode(req);
    switch (checkHeader(req, OP_VSS_VERIFY)) {
        .err => |st| return statusResponse(raw_op, st),
        .ok => {},
    }
    if (req.len < 56) return statusResponse(OP_VSS_VERIFY, .malformed);

    const base = HEADER_LEN;
    const commits_ref = readRef(req, base + 0) orelse return statusResponse(OP_VSS_VERIFY, .malformed);
    const share_ref = readRef(req, base + 8) orelse return statusResponse(OP_VSS_VERIFY, .malformed);
    const id_u16 = getU16(req, base + 16) orelse return statusResponse(OP_VSS_VERIFY, .malformed);

    if (share_ref.len != 32 or commits_ref.len < 68) {
        return statusResponse(OP_VSS_VERIFY, .malformed);
    }
    if (!refInBounds(commits_ref, req.len, 56) or !refInBounds(share_ref, req.len, 56)) {
        return statusResponse(OP_VSS_VERIFY, .malformed);
    }

    const commitment_bytes = sliceOf(req, commits_ref);
    const count = std.mem.readInt(u16, commitment_bytes[0..2], .big);
    if (count == 0 or count > MAX_SIGNERS) return statusResponse(OP_VSS_VERIFY, .malformed);
    if (commitment_bytes.len != 2 + @as(usize, count) * 33) {
        return statusResponse(OP_VSS_VERIFY, .malformed);
    }

    var coeffs: [MAX_SIGNERS]keys.CoefficientCommitment = undefined;
    for (0..count) |k| {
        const off = 2 + k * 33;
        const point_bytes: [33]u8 = commitment_bytes[off..][0..33].*;
        coeffs[k] = keys.CoefficientCommitment.deserialize(point_bytes) catch
            return statusResponse(OP_VSS_VERIFY, .malformed);
    }
    const commitment = keys.VerifiableSecretSharingCommitment.init(coeffs[0..count]);

    const share_arr: [32]u8 = sliceOf(req, share_ref)[0..32].*;
    const share = keys.SigningShare.deserialize(share_arr) catch
        return statusResponse(OP_VSS_VERIFY, .malformed);
    const id = Identifier.fromU16(id_u16) catch
        return statusResponse(OP_VSS_VERIFY, .malformed);

    const lhs = group.elementScalarBaseMul(share.toScalar());
    const expected = keys.evaluateVss(id, commitment);
    if (!group.elementEql(lhs, expected)) {
        return statusResponse(OP_VSS_VERIFY, .verify_fail);
    }
    return statusResponse(OP_VSS_VERIFY, .ok);
}

// --- Opcode 4: ciphersuite hashes ------------------------------------------

/// Opcode 4 request: label at @32 (+7 B pad), data ref at @40, data at @48.
/// Labels 1..3 are hash_to_field scalars serialized big-endian; 4/5 are the
/// SHA-256 segment hashes H4/H5.
pub fn hash(req: []const u8) Response {
    const raw_op = rawOpcode(req);
    switch (checkHeader(req, OP_HASH)) {
        .err => |st| return statusResponse(raw_op, st),
        .ok => {},
    }
    if (req.len < 48) return statusResponse(OP_HASH, .malformed);

    const label = req[HEADER_LEN];
    if (label < 1 or label > 5) return statusResponse(OP_HASH, .unsupported_label);

    const data_ref = readRef(req, HEADER_LEN + 8) orelse return statusResponse(OP_HASH, .malformed);
    if (!refInBounds(data_ref, req.len, 48)) return statusResponse(OP_HASH, .malformed);
    const data = sliceOf(req, data_ref);

    const digest: [32]u8 = switch (label) {
        1 => field.scalarSerialize(Ciphersuite.H1(data)),
        2 => field.scalarSerialize(Ciphersuite.H2(data)),
        3 => field.scalarSerialize(Ciphersuite.H3(data)),
        4 => Ciphersuite.H4(data),
        5 => Ciphersuite.H5(data),
        else => unreachable, // checked above
    };
    return hashResponse(digest);
}
