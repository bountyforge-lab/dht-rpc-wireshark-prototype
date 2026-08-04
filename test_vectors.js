'use strict'

const assert = require('node:assert/strict')

const vectors = [
  {
    name: 'internal-find-node-request',
    hex: '030c3412cb00710749c202abababababababababababababababababababababababababababababababab',
    expected: {
      direction: 'request',
      tid: 0x1234,
      to: { host: '203.0.113.7', port: 49737 },
      internal: true,
      command: 2,
      target: 'ab'.repeat(32)
    }
  },
  {
    name: 'application-request-with-token-and-value',
    hex: '0312efbec633642c00c011111111111111111111111111111111111111111111111111111111111111112a0b626f756e7479666f726765',
    expected: {
      direction: 'request',
      tid: 0xbeef,
      to: { host: '198.51.100.44', port: 49152 },
      command: 42,
      token: '11'.repeat(32),
      value: 'bountyforge'
    }
  },
  {
    name: 'find-node-response-with-closer-nodes',
    hex: '13043412c000020ac80f02c63364011027cb007109204e',
    expected: {
      direction: 'response',
      tid: 0x1234,
      to: { host: '192.0.2.10', port: 4040 },
      closerNodes: [
        { host: '198.51.100.1', port: 10000 },
        { host: '203.0.113.9', port: 20000 }
      ]
    }
  },
  {
    name: 'error-response-with-token',
    hex: '130a0700cb007150901fcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd03',
    expected: {
      direction: 'response',
      tid: 7,
      to: { host: '203.0.113.80', port: 8080 },
      token: 'cd'.repeat(32),
      error: 3
    }
  }
]

function reader(buffer) {
  let offset = 0

  function need(length) {
    if (offset + length > buffer.length) {
      throw new RangeError(`truncated at offset ${offset}; need ${length} bytes`)
    }
  }

  function byte() {
    need(1)
    return buffer[offset++]
  }

  function uint16() {
    need(2)
    const value = buffer.readUInt16LE(offset)
    offset += 2
    return value
  }

  function uint32() {
    need(4)
    const value = buffer.readUInt32LE(offset)
    offset += 4
    return value
  }

  function uint64() {
    need(8)
    const value = buffer.readBigUInt64LE(offset)
    offset += 8
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError('integer exceeds JS safe range')
    return Number(value)
  }

  function compactUInt() {
    const prefix = byte()
    if (prefix <= 0xfc) return prefix
    if (prefix === 0xfd) return uint16()
    if (prefix === 0xfe) return uint32()
    return uint64()
  }

  function fixed(length) {
    need(length)
    const value = buffer.subarray(offset, offset + length)
    offset += length
    return value
  }

  function lengthPrefixed() {
    const length = compactUInt()
    return fixed(length)
  }

  function address() {
    const octets = [...fixed(4)]
    return { host: octets.join('.'), port: uint16() }
  }

  return { byte, uint16, compactUInt, fixed, lengthPrefixed, address, offset: () => offset }
}

function parse(buffer) {
  const r = reader(buffer)
  const header = r.byte()
  const direction = header === 0x03 ? 'request' : header === 0x13 ? 'response' : null
  if (!direction) throw new Error(`unsupported DHT-RPC header 0x${header.toString(16)}`)

  const flags = r.compactUInt()
  const result = {
    direction,
    version: header & 0x0f,
    tid: r.uint16(),
    to: r.address()
  }

  if (flags & 1) result.id = r.fixed(32).toString('hex')
  if (flags & 2) result.token = r.fixed(32).toString('hex')

  if (direction === 'request') {
    result.internal = Boolean(flags & 4)
    result.command = r.compactUInt()
    if (flags & 8) result.target = r.fixed(32).toString('hex')
    if (flags & 16) result.value = r.lengthPrefixed().toString('utf8')
  } else {
    if (flags & 4) {
      const count = r.compactUInt()
      result.closerNodes = Array.from({ length: count }, () => r.address())
    }
    if (flags & 8) result.error = r.compactUInt()
    if (flags & 16) result.value = r.lengthPrefixed().toString('utf8')
  }

  if (r.offset() !== buffer.length) {
    throw new Error(`${buffer.length - r.offset()} trailing bytes`)
  }
  return result
}

for (const vector of vectors) {
  const actual = parse(Buffer.from(vector.hex, 'hex'))
  for (const [key, value] of Object.entries(vector.expected)) {
    assert.deepEqual(actual[key], value, `${vector.name}: ${key}`)
  }
}

console.log(`ok - ${vectors.length} upstream-compatible DHT-RPC vectors`)

assert.throws(
  () => parse(Buffer.from(vectors[1].hex.slice(0, -8), 'hex')),
  /truncated/,
  'truncated value must fail closed'
)
console.log('ok - truncation is rejected')

