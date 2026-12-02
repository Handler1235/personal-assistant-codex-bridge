import { createHash } from 'node:crypto';

const expected = Buffer.from([66, 45, 70, 73, 88, 84, 85, 82, 69, 95, 50, 54]);
const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const received = Buffer.concat(chunks);
const priorBom = received.subarray(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf]));
const key = priorBom ? received.subarray(3) : received;
const fingerprint = (bytes) => createHash('sha256').update(bytes).digest('hex');
process.stdout.write(JSON.stringify({
  byteExact: fingerprint(key) === fingerprint(expected),
  inputEncodingPreamble: priorBom,
  argumentContainsFixture: process.argv.some((value) => value.includes(expected.toString('ascii'))),
  environmentContainsFixture: Object.values(process.env).some((value) => value.includes(expected.toString('ascii'))),
}));
received.fill(0);
for (const chunk of chunks) chunk.fill(0);
