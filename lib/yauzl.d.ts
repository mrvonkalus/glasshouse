declare module 'yauzl' {
  import type { EventEmitter } from 'node:events'
  import type { Readable } from 'node:stream'

  export interface Options {
    autoClose?: boolean
    lazyEntries?: boolean
    decodeStrings?: boolean
    validateEntrySizes?: boolean
    strictFileNames?: boolean
  }

  export interface ReadStreamOptions {
    decodeFileData?: boolean
    decompress?: boolean | null
    decrypt?: boolean | null
    start?: number | null
    end?: number | null
  }

  export interface ExtraField {
    id: number
    data: Buffer
  }

  export class Entry {
    versionMadeBy: number
    versionNeededToExtract: number
    generalPurposeBitFlag: number
    compressionMethod: number
    lastModFileTime: number
    lastModFileDate: number
    crc32: number
    compressedSize: number
    uncompressedSize: number
    fileNameLength: number
    extraFieldLength: number
    fileCommentLength: number
    internalFileAttributes: number
    externalFileAttributes: number
    relativeOffsetOfLocalHeader: number
    fileNameRaw: Buffer
    extraFieldRaw: Buffer
    fileCommentRaw: Buffer
    extraFields: ExtraField[]
    fileName: string | Buffer
    fileComment: string | Buffer
    comment: string | Buffer
    getLastModDate(options?: { forceDosFormat?: boolean; timezone?: 'local' | 'UTC' }): Date
    canDecodeFileData(): boolean
    isEncrypted(): boolean
    isCompressed(): boolean
  }

  export class LocalFileHeader {
    fileDataStart: number
    versionNeededToExtract: number
    generalPurposeBitFlag: number
    compressionMethod: number
    lastModFileTime: number
    lastModFileDate: number
    crc32: number
    compressedSize: number
    uncompressedSize: number
    fileNameLength: number
    extraFieldLength: number
    fileName: Buffer
    extraField: Buffer
  }

  export class ZipFile extends EventEmitter {
    entryCount: number
    entriesRead: number
    comment: string | Buffer
    isOpen: boolean
    readEntry(): void
    eachEntry(): AsyncIterable<Entry>
    openReadStream(
      entry: Entry,
      options: ReadStreamOptions | ((err: Error | null, stream?: Readable) => void),
      callback?: (err: Error | null, stream?: Readable) => void
    ): void
    openReadStreamPromise(entry: Entry, options?: ReadStreamOptions): Promise<Readable>
    readLocalFileHeader(
      entry: Entry,
      options: { minimal?: boolean } | ((err: Error | null, lfh?: LocalFileHeader) => void),
      callback?: (err: Error | null, lfh?: LocalFileHeader) => void
    ): void
    readLocalFileHeaderPromise(
      entry: Entry,
      options?: { minimal?: boolean }
    ): Promise<LocalFileHeader>
    close(): void
  }

  export function fromBuffer(
    buffer: Buffer,
    options: Options | ((err: Error | null, zipfile?: ZipFile) => void),
    callback?: (err: Error | null, zipfile?: ZipFile) => void
  ): void
  export function fromBufferPromise(buffer: Buffer, options?: Options): Promise<ZipFile>
  export function open(
    path: string,
    options: Options | ((err: Error | null, zipfile?: ZipFile) => void),
    callback?: (err: Error | null, zipfile?: ZipFile) => void
  ): void
  export function openPromise(path: string, options?: Options): Promise<ZipFile>
  export function validateFileName(fileName: string): string | null
  export function getFileNameLowLevel(
    generalPurposeBitFlag: number,
    fileNameBuffer: Buffer,
    extraFields: ExtraField[],
    strictFileNames: boolean
  ): string
  export function parseExtraFields(extraFieldBuffer: Buffer): ExtraField[]
}
