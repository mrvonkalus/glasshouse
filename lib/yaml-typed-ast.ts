/** A deliberately small comparison boundary for parsed YAML values. */
export type TypedNode =
  | { kind: 'null' }
  | { kind: 'boolean'; value: boolean }
  | { kind: 'integer' | 'float' | 'string'; value: string }
  | { kind: 'sequence'; items: TypedNode[] }
  | { kind: 'mapping'; entries: Array<[string, TypedNode]> }
  | { kind: 'error'; code: 'parse-error' | 'unsupported-key' | 'cycle' | 'unsafe-number' | 'unsupported-value' }

const error = (code: Extract<TypedNode, { kind: 'error' }>['code']): TypedNode => ({ kind: 'error', code })

/** Python string order and Go's UTF-8 byte order both follow Unicode scalars. */
export function compareUnicodeScalarStrings(a: string, b: string): number {
  let ai = 0
  let bi = 0
  while (ai < a.length && bi < b.length) {
    const ac = a.codePointAt(ai)!
    const bc = b.codePointAt(bi)!
    if (ac !== bc) return ac < bc ? -1 : 1
    ai += ac > 0xffff ? 2 : 1
    bi += bc > 0xffff ? 2 : 1
  }
  return ai < a.length ? 1 : bi < b.length ? -1 : 0
}

export function normalizeYamlValue(value: unknown, ancestors = new Set<object>()): TypedNode {
  if (value === null || value === undefined) return { kind: 'null' }
  if (typeof value === 'string') return { kind: 'string', value }
  if (typeof value === 'boolean') return { kind: 'boolean', value }
  if (typeof value === 'number') {
    if (Number.isNaN(value)) return { kind: 'float', value: '.nan' }
    if (value === Infinity) return { kind: 'float', value: '.inf' }
    if (value === -Infinity) return { kind: 'float', value: '-.inf' }
    if (Number.isInteger(value)) {
      return Number.isSafeInteger(value)
        ? { kind: 'integer', value: Object.is(value, -0) ? '-0' : String(value) }
        : error('unsafe-number')
    }
    return { kind: 'float', value: String(value) }
  }
  if (typeof value === 'bigint') return { kind: 'integer', value: value.toString() }
  if (typeof value !== 'object') return error('unsupported-value')
  if (ancestors.has(value)) return error('cycle')
  ancestors.add(value)
  let result: TypedNode
  if (Array.isArray(value)) {
    result = { kind: 'sequence', items: value.map((item) => normalizeYamlValue(item, ancestors)) }
  } else if (value instanceof Map) {
    if ([...value.keys()].some((key) => typeof key !== 'string')) {
      result = error('unsupported-key')
    } else {
      result = {
        kind: 'mapping',
        entries: [...value.entries()]
          .map(([key, item]) => [key as string, normalizeYamlValue(item, ancestors)] as [string, TypedNode])
          .sort(([a], [b]) => compareUnicodeScalarStrings(a, b)),
      }
    }
  } else if (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) {
    result = {
      kind: 'mapping',
      entries: Object.entries(value)
        .map(([key, item]) => [key, normalizeYamlValue(item, ancestors)] as [string, TypedNode])
        .sort(([a], [b]) => compareUnicodeScalarStrings(a, b)),
    }
  } else {
    result = error('unsupported-value')
  }
  ancestors.delete(value)
  return result
}

/** Stable across JavaScript, Python and Go JSON member ordering. */
export function typedNodeKey(node: TypedNode): string {
  switch (node.kind) {
    case 'null': return 'null'
    case 'boolean': return JSON.stringify(['boolean', node.value])
    case 'integer':
    case 'float':
    case 'string': return JSON.stringify([node.kind, node.value])
    case 'error': return JSON.stringify(['error', node.code])
    case 'sequence': return JSON.stringify(['sequence', node.items.map(typedNodeKey)])
    case 'mapping': return JSON.stringify(['mapping', node.entries.map(
      ([key, value]) => [key, typedNodeKey(value)]
    )])
  }
}

export function isTypedNode(value: unknown): value is TypedNode {
  if (!value || typeof value !== 'object') return false
  const node = value as { kind?: unknown; value?: unknown; items?: unknown; entries?: unknown; code?: unknown }
  switch (node.kind) {
    case 'null': return true
    case 'boolean': return typeof node.value === 'boolean'
    case 'integer':
    case 'float':
    case 'string': return typeof node.value === 'string'
    case 'sequence': return Array.isArray(node.items) && node.items.every(isTypedNode)
    case 'mapping': return Array.isArray(node.entries) && node.entries.every(
      (entry: unknown) => Array.isArray(entry) && entry.length === 2 &&
        typeof entry[0] === 'string' && isTypedNode(entry[1])
    )
    case 'error': return ['parse-error', 'unsupported-key', 'cycle', 'unsafe-number', 'unsupported-value'].includes(String(node.code))
    default: return false
  }
}
