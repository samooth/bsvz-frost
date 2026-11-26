// Node acceptance test for the Frost Parity P4 WASM exports (op2/op3/op4).
//
// Runs the six exact vectors from Frost Parity `contracts/wasm_exports.md`
// through the REAL wasm exports and checks status, out-slot bytes, the
// frost_out_err mirror and the sha256(response)[:12] fingerprints.
//
// Usage: node run-wire.mjs <path-to-bsvz-frost.wasm>
// Keep the vectors in sync with tests/wire_wasm_test.zig.

import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { createFrost } from './index.js';

const artifact = process.argv[process.argv.length - 1];
const frost = await createFrost({ wasmBytes: readFileSync(artifact) });
const m = frost.raw;

const VECTORS = [
  {
    name: 'op2_valido',
    export: 'frost_wire_verify_sig_share',
    req: '46524f535431000001002000020001006ccf78adfcf6981c8801000000000000480000002000000068000000210000009000000021000000b800000004000000c0000000c4000000ca54b18d7449377cfa680760a5770b9e64e201f7ea36b068effeca5fce2155e5026baee4bf7d4b9c4567dfff6f3c2c76df5c082e9320cd8187d6ab5965bc5a119a0000000000000002f37c34b66ced1fb51c34a90bdae006901f10625cc06c4f64663b0eae87d87b4f00000000000000746573740000000000000000000000000000000000000000000000000000000000000000000000010305e62a1d3f57a0b17ade569a3a4043e2a1fc3bd0b102614a8d8cc68e3322ad8903b634c2aed7f85b8eec22e97e5f916ab43a3518821480e15da2af7cffcb060a300000000000000000000000000000000000000000000000000000000000000003036f878da0dc19ba7da9f2d9e795e2674e62ff06c990fc4464cc1ed55a2acce46b025350e2a9e32e7b1fe0161e990623600b2d301b3307641469129cff7936c4d2ce00000000',
    status: 0,
    response: '46524f535431000001002000020101006ccf78adfcf6981c28000000000000000000000000000000',
    fingerprint: '5eafe095ebee',
  },
  {
    name: 'op2_manipulado',
    export: 'frost_wire_verify_sig_share',
    req: '46524f535431000001002000020001006ccf78adfcf6981c8801000000000000480000002000000068000000210000009000000021000000b800000004000000c0000000c4000000cb54b18d7449377cfa680760a5770b9e64e201f7ea36b068effeca5fce2155e5026baee4bf7d4b9c4567dfff6f3c2c76df5c082e9320cd8187d6ab5965bc5a119a0000000000000002f37c34b66ced1fb51c34a90bdae006901f10625cc06c4f64663b0eae87d87b4f00000000000000746573740000000000000000000000000000000000000000000000000000000000000000000000010305e62a1d3f57a0b17ade569a3a4043e2a1fc3bd0b102614a8d8cc68e3322ad8903b634c2aed7f85b8eec22e97e5f916ab43a3518821480e15da2af7cffcb060a300000000000000000000000000000000000000000000000000000000000000003036f878da0dc19ba7da9f2d9e795e2674e62ff06c990fc4464cc1ed55a2acce46b025350e2a9e32e7b1fe0161e990623600b2d301b3307641469129cff7936c4d2ce00000000',
    status: 1,
    response: '46524f535431000001002000020101006ccf78adfcf6981c28000000000000000100000000000000',
    fingerprint: '125363a5802e',
  },
  {
    name: 'op3_valido',
    export: 'frost_wire_vss_verify',
    req: '46524f535431000001002000030001006ccf78adfcf6981ca000000000000000380000004400000080000000200000000200000000000000000202dd81b7019efd1d38352b8df26a47d8e6bcb4ce7db71b2f9739b01031105294e203cad1d1bc9d75de15ed0b4cb49dbde670d70988aa96d7982a25ee5484c97d3efc00000000ead985c267f8e8cd367299ac12b3801eee809709a66d7fe83e789b4a5dedb080',
    status: 0,
    response: '46524f535431000001002000030101006ccf78adfcf6981c28000000000000000000000000000000',
    fingerprint: '475261a1b798',
  },
  {
    name: 'op3_manipulado',
    export: 'frost_wire_vss_verify',
    req: '46524f535431000001002000030001006ccf78adfcf6981ca000000000000000380000004400000080000000200000000200000000000000000202dd81b7019efd1d38352b8df26a47d8e6bcb4ce7db71b2f9739b01031105294e203cad1d1bc9d75de15ed0b4cb49dbde670d70988aa96d7982a25ee5484c97d3efc00000000ebd985c267f8e8cd367299ac12b3801eee809709a66d7fe83e789b4a5dedb080',
    status: 1,
    response: '46524f535431000001002000030101006ccf78adfcf6981c28000000000000000100000000000000',
    fingerprint: 'c475186306e1',
  },
  {
    name: 'hash_h4',
    export: 'frost_wire_hash',
    req: '46524f535431000001002000040001006ccf78adfcf6981c3800000000000000040000000000000030000000040000007465737400000000',
    status: 0,
    response: '46524f535431000001002000040101006ccf78adfcf6981c4000000000000000ff9b5210ffbb3c07a73a7c8935be4a8c62cf015f6cf7ade6efac09a6513540fc',
    fingerprint: 'eee289577b7e',
  },
  {
    name: 'hash_h5',
    export: 'frost_wire_hash',
    req: '46524f535431000001002000040001006ccf78adfcf6981cf800000000000000050000000000000030000000c400000000000000000000000000000000000000000000000000000000000000000000010305e62a1d3f57a0b17ade569a3a4043e2a1fc3bd0b102614a8d8cc68e3322ad8903b634c2aed7f85b8eec22e97e5f916ab43a3518821480e15da2af7cffcb060a300000000000000000000000000000000000000000000000000000000000000003036f878da0dc19ba7da9f2d9e795e2674e62ff06c990fc4464cc1ed55a2acce46b025350e2a9e32e7b1fe0161e990623600b2d301b3307641469129cff7936c4d2ce00000000',
    status: 0,
    response: '46524f535431000001002000040101006ccf78adfcf6981c4000000000000000fac8df6fa81b3f4d9ced4be2474894308232dc0be75dbf81f5a103579a823631',
    fingerprint: 'c9ee6da7c08b',
  },
];

function assert(cond, msg) {
  if (!cond) throw new Error('wire-test assertion failed: ' + msg);
}

if (frost.version() !== '0.1.0-wasm2') throw new Error('unexpected version: ' + frost.version());

for (const v of VECTORS) {
  const req = Buffer.from(v.req, 'hex');
  const ptr = frost.alloc(req.length);
  assert(ptr !== 0, v.name + ': alloc');
  frost.memView().set(req, ptr);
  const rc = m[v.export](ptr, req.length);
  const outPtr = m.frost_out_ptr();
  const outLen = m.frost_out_len();
  const outErr = m.frost_out_err();
  const response = Buffer.from(frost.memView().slice(outPtr, outPtr + outLen)).toString('hex');
  frost.free(ptr, req.length);

  assert(rc === v.status, `${v.name}: rc ${rc} != ${v.status}`);
  assert(outErr === rc, `${v.name}: out_err ${outErr} != rc ${rc}`);
  assert(outLen === v.response.length / 2, `${v.name}: out_len ${outLen}`);
  assert(response === v.response, `${v.name}: response ${response} != ${v.response}`);
  const fp = createHash('sha256').update(Buffer.from(response, 'hex')).digest('hex').slice(0, 12);
  assert(fp === v.fingerprint, `${v.name}: fingerprint ${fp} != ${v.fingerprint}`);
}

// Fail-closed checks on the real exports: bad magic and wrong opcode.
{
  const bad = Buffer.from(VECTORS[0].req, 'hex');
  bad[0] ^= 1;
  const ptr = frost.alloc(bad.length);
  frost.memView().set(bad, ptr);
  const rc = m.frost_wire_verify_sig_share(ptr, bad.length);
  assert(rc === 2 && m.frost_out_err() === 2, 'bad magic -> malformed');
  assert(m.frost_out_len() === 40, 'bad magic -> 40-byte response');
  frost.free(ptr, bad.length);
}
{
  const wrong = Buffer.from(VECTORS[2].req, 'hex');
  wrong[12] = 2;
  const ptr = frost.alloc(wrong.length);
  frost.memView().set(wrong, ptr);
  const rc = m.frost_wire_vss_verify(ptr, wrong.length);
  assert(rc === 3 && m.frost_out_err() === 3, 'wrong opcode -> unsupported_op');
  frost.free(ptr, wrong.length);
}
{
  const badLabel = Buffer.from(VECTORS[4].req, 'hex');
  badLabel[32] = 9;
  const ptr = frost.alloc(badLabel.length);
  frost.memView().set(badLabel, ptr);
  const rc = m.frost_wire_hash(ptr, badLabel.length);
  assert(rc === 4 && m.frost_out_err() === 4, 'bad label -> unsupported_label');
  assert(m.frost_out_len() === 40, 'bad label -> 40-byte response');
  frost.free(ptr, badLabel.length);
}

console.log('wire-test OK: 6 P4 vectors byte-for-byte (status, out-slot, out_err)');
