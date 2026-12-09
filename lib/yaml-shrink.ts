export interface YamlReduction {
  source: string
  witness: string
  steps: number
  candidatesChecked: number
  minimalityScope: 'candidate-neighborhood'
  oneMinimal: boolean
}

/** Syntax-aware enough to remove fields, lines, wrappers and scalar noise. */
export function yamlShrinkCandidates(document: string): string[] {
  const choices = new Set<string>()
  const add = (candidate: string) => {
    if (candidate.length < document.length && candidate.trim() !== '') choices.add(candidate)
  }
  add(document.trim())
  add(document.replace(/^\uFEFF/, ''))
  add(document.replace(/\s+#.*$/gm, ''))

  const lines = document.split('\n')
  if (lines.length > 1) {
    for (let i = 0; i < lines.length; i++) {
      add(lines.filter((_, index) => index !== i).join('\n'))
    }
  }
  for (const line of lines) {
    const match = line.match(/^\s*[^:#\n]+:\s*(.+?)\s*$/)
    if (match) add(match[1])
  }
  const topLevelKeys = [...document.matchAll(/^([A-Za-z][\w-]*):/gm)].map(match => match[1])
  if (topLevelKeys.length > 0) {
    const shortNames = new Map<string, string>()
    for (const key of topLevelKeys) {
      if (!shortNames.has(key)) shortNames.set(key, String.fromCharCode(97 + shortNames.size))
    }
    add(document.replace(/^([A-Za-z][\w-]*):/gm, (_, key: string) => `${shortNames.get(key)}:`))
  }
  const anchor = document.match(/&([A-Za-z][\w-]*)/)
  if (anchor && anchor[1] !== 'x') {
    add(document.replaceAll(`&${anchor[1]}`, '&x').replaceAll(`*${anchor[1]}`, '*x'))
  }
  for (const match of document.matchAll(/\{([^{}]+)\}/g)) {
    const fields = match[1].split(',')
    if (fields.length > 1) {
      for (let i = 0; i < fields.length; i++) {
        add(document.replace(match[0], `{${fields.filter((_, index) => index !== i).join(',')}}`))
      }
    }
  }
  if (document.startsWith('[') && document.endsWith(']')) {
    const values = document.slice(1, -1).split(',')
    for (let i = 0; i < values.length; i++) {
      add(`[${values.filter((_, index) => index !== i).join(',')}]`)
      add(values[i].trim())
    }
  }
  if (document.startsWith('{') && document.endsWith('}')) {
    const fields = document.slice(1, -1).split(',')
    for (let i = 0; i < fields.length; i++) {
      add(`{${fields.filter((_, index) => index !== i).join(',')}}`)
      add(fields[i].trim())
    }
  }
  const scalar = document.trim()
  if (/^["'].*["']$/.test(scalar)) add(scalar.slice(1, -1))
  return [...choices].sort((a, b) => a.length - b.length || a.localeCompare(b))
}

/** Keep the parser equivalence partition, not a copied expected value. */
export function shrinkYamlWitness(
  source: string,
  preservesPartition: (candidates: string[]) => boolean[],
  maxSteps = 24
): YamlReduction {
  let witness = source
  let candidatesChecked = 0
  let steps = 0
  while (steps < maxSteps) {
    const candidates = yamlShrinkCandidates(witness)
    if (candidates.length === 0) break
    const survives = preservesPartition(candidates)
    if (survives.length !== candidates.length) throw new Error('Reducer predicate returned wrong count')
    candidatesChecked += candidates.length
    const winner = candidates.find((_, i) => survives[i])
    if (winner === undefined) break
    witness = winner
    steps++
  }
  const remaining = yamlShrinkCandidates(witness)
  const survives = remaining.length > 0 ? preservesPartition(remaining) : []
  if (survives.length !== remaining.length) throw new Error('Reducer predicate returned wrong count')
  candidatesChecked += remaining.length
  return {
    source, witness, steps, candidatesChecked,
    minimalityScope: 'candidate-neighborhood',
    oneMinimal: !survives.some(Boolean),
  }
}
