import fs from 'node:fs'
import path from 'node:path'
import { buildExperimentReport } from '../lib/experiment-adapters'
import { parseExperimentReport, type ExperimentReport } from '../lib/experiment-contract'
import { renderReportMarkdown } from './report'
import { renderStandalone } from './ui/render'

type AdapterId = 'glob-middleware-drift' | 'cidr-ip-differential'
type Format = 'json' | 'markdown' | 'html'

interface CliOptions {
  adapter?: AdapterId
  reportPath?: string
  outputPath?: string
  format: Format
  seed?: number
  cases?: number
  fuzzCount?: number
  skipExternalOracles: boolean
  help: boolean
}

const HELP = `Glasshouse read-only Workbench

Usage:
  npm run workbench:report -- --adapter glob-middleware-drift [--format json|markdown|html]
  npm run workbench:report -- --adapter cidr-ip-differential [--format json|markdown|html]
  npm run workbench:report -- --report saved-report.json [--format json|markdown|html]

Options:
  --adapter ID              Run one built-in, deterministic adapter
  --report PATH             Render a saved, schema-validated ExperimentReport
  --format FORMAT           json, markdown (default), or html
  --output PATH             Write the result to a file instead of stdout
  --seed N                  Override the adapter's deterministic seed
  --cases N                 Glob generated pattern/path pairs
  --fuzz-count N            CIDR seeded fuzzer cases (curated cases remain)
  --skip-external-oracles   CIDR only: mark Python/Go oracle checks unavailable
  --help                    Show this help

The HTML output is a single offline file with inline CSS and JavaScript. Its
Guided and Advanced views read the same saved report; neither starts a run.
`

const MAX_SAVED_REPORT_BYTES = 16 * 1024 * 1024

function nonnegativeInteger(raw: string, flag: string): number {
  if (!/^(0|[1-9][0-9]*)$/.test(raw)) throw new Error(`${flag} requires a nonnegative integer`)
  const value = Number(raw)
  if (!Number.isSafeInteger(value)) throw new Error(`${flag} exceeds the safe integer range`)
  return value
}

export function parseArgs(args: string[]): CliOptions {
  const options: CliOptions = { format: 'markdown', skipExternalOracles: false, help: false }
  const seen = new Set<string>()
  for (let index = 0; index < args.length; index++) {
    const flag = args[index]
    if (flag === '--help') {
      options.help = true
      continue
    }
    if (seen.has(flag)) throw new Error(`duplicate option ${flag}`)
    seen.add(flag)
    if (flag === '--skip-external-oracles') {
      options.skipExternalOracles = true
      continue
    }
    const value = args[++index]
    if (value === undefined || value.startsWith('--')) throw new Error(`${flag} requires a value`)
    switch (flag) {
      case '--adapter':
        if (value !== 'glob-middleware-drift' && value !== 'cidr-ip-differential') {
          throw new Error(`unknown adapter ${value}`)
        }
        options.adapter = value
        break
      case '--report': options.reportPath = value; break
      case '--output': options.outputPath = value; break
      case '--format':
        if (value !== 'json' && value !== 'markdown' && value !== 'html') {
          throw new Error(`unknown format ${value}`)
        }
        options.format = value
        break
      case '--seed': options.seed = nonnegativeInteger(value, flag); break
      case '--cases': options.cases = nonnegativeInteger(value, flag); break
      case '--fuzz-count': options.fuzzCount = nonnegativeInteger(value, flag); break
      default: throw new Error(`unknown option ${flag}`)
    }
  }
  if (options.help) return options
  if (Boolean(options.adapter) === Boolean(options.reportPath)) {
    throw new Error('choose exactly one of --adapter or --report')
  }
  if (options.reportPath && (options.seed !== undefined || options.cases !== undefined ||
      options.fuzzCount !== undefined || options.skipExternalOracles)) {
    throw new Error('run options cannot be used with --report')
  }
  if (options.adapter === 'glob-middleware-drift' &&
      (options.fuzzCount !== undefined || options.skipExternalOracles)) {
    throw new Error('CIDR options cannot be used with the glob adapter')
  }
  if (options.adapter === 'cidr-ip-differential' && options.cases !== undefined) {
    throw new Error('--cases is only valid for the glob adapter')
  }
  return options
}

async function loadReport(options: CliOptions): Promise<ExperimentReport> {
  if (options.reportPath) {
    const filename = path.resolve(options.reportPath)
    if (fs.statSync(filename).size > MAX_SAVED_REPORT_BYTES) {
      throw new Error(`saved report exceeds ${MAX_SAVED_REPORT_BYTES} bytes`)
    }
    const source = fs.readFileSync(filename, 'utf8')
    return parseExperimentReport(JSON.parse(source) as unknown)
  }
  if (options.adapter === 'glob-middleware-drift') {
    return parseExperimentReport(await buildExperimentReport(options.adapter, {
      seed: options.seed,
      cases: options.cases,
    }))
  }
  if (options.adapter === 'cidr-ip-differential') {
    return parseExperimentReport(await buildExperimentReport(options.adapter, {
      seed: options.seed,
      fuzzCount: options.fuzzCount,
      skipExternalOracles: options.skipExternalOracles,
    }))
  }
  throw new Error('adapter or report is required')
}

export async function renderFromArgs(args: string[]): Promise<string> {
  const options = parseArgs(args)
  if (options.help) return HELP
  const report = await loadReport(options)
  switch (options.format) {
    case 'json': return `${JSON.stringify(report, null, 2)}\n`
    case 'markdown': return `${renderReportMarkdown(report)}\n`
    case 'html': return renderStandalone(report, renderReportMarkdown(report))
  }
}

export async function main(args = process.argv.slice(2)): Promise<void> {
  const options = parseArgs(args)
  const output = await renderFromArgs(args)
  if (options.outputPath) {
    fs.writeFileSync(path.resolve(options.outputPath), output, 'utf8')
  } else {
    process.stdout.write(output)
  }
}

if (require.main === module) {
  main().catch((error: unknown) => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`)
    process.exitCode = 1
  })
}
