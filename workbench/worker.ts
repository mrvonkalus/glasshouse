import { parseExperimentManifest } from '../lib/experiment-contract'
import { runExperiment } from '../lib/experiment-adapters'

let started = false

function send(message: unknown): Promise<void> {
  return new Promise((resolve, reject) => {
    if (!process.send || !process.connected) return reject(new Error('Worker IPC is unavailable'))
    process.send(message, error => error ? reject(error) : resolve())
  })
}

process.on('message', (input: unknown) => {
  if (started) return
  started = true
  void (async () => {
    try {
      if (typeof input !== 'object' || input === null ||
          !('type' in input) || input.type !== 'run' || !('manifest' in input)) {
        throw new Error('Worker requires one run manifest')
      }
      const manifest = parseExperimentManifest(input.manifest)
      for await (const event of runExperiment(manifest)) {
        await send({ type: 'event', event })
      }
    } catch (error) {
      try {
        await send({ type: 'worker-error', error: error instanceof Error ? error.message.slice(0, 1000) : String(error).slice(0, 1000) })
      } catch { /* Parent may have cancelled and closed IPC. */ }
      process.exitCode = 1
    } finally {
      if (process.connected) process.disconnect()
    }
  })()
})
