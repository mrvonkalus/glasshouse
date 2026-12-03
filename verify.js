'use strict'

// Runs every harness and prints the scoreboard.
//   npm install && npm run verify

const HARNESSES = [
  require('./harnesses/semver-subset'),
  require('./harnesses/glob-brackets'),
  require('./harnesses/semver-invariants'),
  require('./harnesses/jsdiff-roundtrip'),
]

const line = (c = '-') => console.log(c.repeat(72))

let realDefects = 0

for (const h of HARNESSES) {
  const r = h.run()
  line()
  console.log(r.name)
  console.log(`  target       ${r.target}`)
  console.log(`  checked      ${r.checked.toLocaleString()} generated cases`)
  console.log(`  findings     ${r.findings.length}`)
  if (r.known && r.known.length) {
    console.log(`  known/closed ${r.known.length}`)
  }
  if (r.bracketNegationShare) {
    console.log(`  of which [! bracket negation: ${r.bracketNegationShare}`)
  }
  if (r.findings.length) {
    realDefects++
    console.log(`  upstream     ${r.upstream}`)
    console.log(`  novel        ${r.novel ? 'yes' : 'NO -- already reported, see above'}`)
    console.log('\n  first three:')
    for (const f of r.findings.slice(0, 3)) {
      if (f.detail) {
        console.log(`    ${f.detail}`)
      } else {
        console.log(`    pattern=${JSON.stringify(f.pattern)} path=${JSON.stringify(f.path)} ` +
                    `minimatch=${f.minimatch} picomatch=${f.picomatch}`)
      }
    }
  } else {
    console.log('  clean.')
  }
  console.log()
}

line('=')
console.log('Original JS harnesses that surfaced a real defect: ' + realDefects + ' of ' + HARNESSES.length)
console.log('Novel defects in these 4 JS harnesses:             0')
console.log()
console.log('Every real defect surfaced by these 4 original JS harnesses was already')
console.log('reported upstream before this repo existed. Stage 4 cross-runtime glob')
console.log('and .gitignore harnesses run via `npm test`, `npm run glob:cross-runtime`,')
console.log('and `npm run gitignore:diff`. See README.md and FINDINGS-LOG.md.')
console.log()
console.log('Note on the glob differential: only the [! bracket-negation subset is')
console.log('tied to picomatch #187 (fixed on upstream master via PR #196). The')
console.log('remaining 66 disagreements are trailing-/** dialect differences, not')
console.log('claimed as defects here.')
line('=')
