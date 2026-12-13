#!/usr/bin/env node

import { createHash, createHmac } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { mkdir, open, stat, writeFile } from 'node:fs/promises'
import { basename, dirname } from 'node:path'

const EMPTY_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
const MULTIPART_THRESHOLD_BYTES = 16 * 1024 * 1024
const PART_SIZE_BYTES = 16 * 1024 * 1024
const UPLOAD_CONCURRENCY = 4
const MAX_RETRIES = 5

const PLATFORM_LATEST_NAME = {
  android: 'fengshen-latest.apk',
  ios: 'fengshen-latest.ipa',
  windows: 'fengshen-latest.exe',
  macos: 'fengshen-latest.dmg'
}

function encodeRfc3986(value) {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
  )
}

function encodeS3Key(key) {
  return key
    .replace(/^\/+/, '')
    .split('/')
    .map((segment) => encodeRfc3986(segment))
    .join('/')
}

function contentTypeFor(filename) {
  const lower = filename.toLowerCase()
  if (lower.endsWith('.apk')) return 'application/vnd.android.package-archive'
  if (lower.endsWith('.ipa')) return 'application/octet-stream'
  if (lower.endsWith('.dmg')) return 'application/x-apple-diskimage'
  if (lower.endsWith('.exe')) return 'application/vnd.microsoft.portable-executable'
  if (lower.endsWith('.json')) return 'application/json'
  return 'application/octet-stream'
}

function sha256Hex(data) {
  return createHash('sha256').update(data).digest('hex')
}

function hmac(key, data) {
  return createHmac('sha256', key).update(data).digest()
}

function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256')
    const stream = createReadStream(filePath)
    stream.on('data', (chunk) => hash.update(chunk))
    stream.on('error', reject)
    stream.on('end', () => resolve(hash.digest('hex')))
  })
}

function formatAmzDate(date) {
  const iso = date.toISOString().replace(/[:-]|\.\d{3}/g, '')
  return { amzDate: iso, dateStamp: iso.slice(0, 8) }
}

function canonicalQueryString(params) {
  return Object.entries(params)
    .map(([k, v]) => [encodeRfc3986(k), encodeRfc3986(v ?? '')])
    .sort(([aKey, aVal], [bKey, bVal]) =>
      aKey === bKey ? (aVal < bVal ? -1 : aVal > bVal ? 1 : 0) : aKey < bKey ? -1 : 1
    )
    .map(([k, v]) => `${k}=${v}`)
    .join('&')
}

function buildSignedS3Request({
  method,
  endpoint,
  bucket,
  key,
  query = {},
  headers = {},
  body = Buffer.alloc(0),
  accessKeyId,
  secretAccessKey,
  region = 'auto'
}) {
  const endpointUrl = new URL(endpoint)
  const canonicalUri = `/${encodeRfc3986(bucket)}/${encodeS3Key(key)}`
  const canonicalQuery = canonicalQueryString(query)
  const payloadHash = body.length === 0 ? EMPTY_SHA256 : sha256Hex(body)
  const { amzDate, dateStamp } = formatAmzDate(new Date())

  const normalizedHeaders = new Map()
  normalizedHeaders.set('host', endpointUrl.host)
  normalizedHeaders.set('x-amz-content-sha256', payloadHash)
  normalizedHeaders.set('x-amz-date', amzDate)
  for (const [name, value] of Object.entries(headers)) {
    if (value === undefined || value === null) continue
    normalizedHeaders.set(name.toLowerCase(), String(value).trim().replace(/\s+/g, ' '))
  }

  const sortedHeaderNames = [...normalizedHeaders.keys()].sort()
  const canonicalHeaders = sortedHeaderNames
    .map((name) => `${name}:${normalizedHeaders.get(name)}\n`)
    .join('')
  const signedHeaders = sortedHeaderNames.join(';')

  const canonicalRequest = [
    method.toUpperCase(),
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash
  ].join('\n')

  const credentialScope = `${dateStamp}/${region}/s3/aws4_request`
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest)
  ].join('\n')

  const kDate = hmac(`AWS4${secretAccessKey}`, dateStamp)
  const kRegion = hmac(kDate, region)
  const kService = hmac(kRegion, 's3')
  const kSigning = hmac(kService, 'aws4_request')
  const signature = createHmac('sha256', kSigning).update(stringToSign).digest('hex')

  const requestHeaders = Object.fromEntries(normalizedHeaders)
  requestHeaders.authorization = `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`
  delete requestHeaders.host

  const url = `${endpointUrl.origin}${canonicalUri}${canonicalQuery ? `?${canonicalQuery}` : ''}`
  return { url, headers: requestHeaders }
}

async function retry(label, fn) {
  let delayMs = 2000
  for (let attempt = 1; attempt <= MAX_RETRIES; attempt += 1) {
    try {
      return await fn()
    } catch (error) {
      if (attempt >= MAX_RETRIES) throw error
      console.error(`[r2] ${label} failed (${attempt}/${MAX_RETRIES}): ${error.message}`)
      await new Promise((resolve) => setTimeout(resolve, delayMs))
      delayMs = Math.min(delayMs * 2, 30_000)
    }
  }
}

async function s3Request(config, params) {
  const { url, headers } = buildSignedS3Request({
    ...params,
    endpoint: config.endpoint,
    bucket: config.bucket,
    accessKeyId: config.accessKeyId,
    secretAccessKey: config.secretAccessKey
  })
  const res = await fetch(url, {
    method: params.method,
    headers,
    body: params.body && params.body.length > 0 ? params.body : undefined
  })
  const text = await res.text()
  if (!res.ok) {
    throw new Error(`S3 ${params.method} ${params.key} failed (${res.status}): ${text.slice(0, 400)}`)
  }
  return { res, text }
}

async function putBuffer(config, { key, body, contentType, cacheControl, contentDisposition }) {
  await retry(`PUT ${key}`, () =>
    s3Request(config, {
      method: 'PUT',
      key,
      body,
      headers: {
        'content-type': contentType,
        'cache-control': cacheControl,
        'content-disposition': contentDisposition
      }
    })
  )
}

async function uploadFile(config, { filePath, key, contentType, cacheControl, contentDisposition }) {
  const { size } = await stat(filePath)
  if (size <= MULTIPART_THRESHOLD_BYTES) {
    const fh = await open(filePath, 'r')
    try {
      const buf = Buffer.alloc(size)
      if (size > 0) await fh.read(buf, 0, size, 0)
      await putBuffer(config, { key, body: buf, contentType, cacheControl, contentDisposition })
      return
    } finally {
      await fh.close()
    }
  }

  const init = await retry(`CreateMultipartUpload ${key}`, () =>
    s3Request(config, {
      method: 'POST',
      key,
      query: { uploads: '' },
      headers: {
        'content-type': contentType,
        'cache-control': cacheControl,
        'content-disposition': contentDisposition
      }
    })
  )
  const uploadId = /<UploadId>([^<]+)<\/UploadId>/.exec(init.text)?.[1]
  if (!uploadId) throw new Error(`Missing UploadId: ${init.text.slice(0, 300)}`)

  const totalParts = Math.ceil(size / PART_SIZE_BYTES)
  const completedParts = Array.from({ length: totalParts })
  const fh = await open(filePath, 'r')

  try {
    let nextPart = 1
    await Promise.all(
      Array.from({ length: Math.min(UPLOAD_CONCURRENCY, totalParts) }, async () => {
        while (true) {
          const partNumber = nextPart
          nextPart += 1
          if (partNumber > totalParts) break
          const offset = (partNumber - 1) * PART_SIZE_BYTES
          const length = Math.min(PART_SIZE_BYTES, size - offset)
          const chunk = Buffer.alloc(length)
          await fh.read(chunk, 0, length, offset)
          const { res } = await retry(`UploadPart ${key} #${partNumber}`, () =>
            s3Request(config, {
              method: 'PUT',
              key,
              query: { partNumber: String(partNumber), uploadId },
              body: chunk
            })
          )
          const etag = res.headers.get('etag')
          if (!etag) throw new Error(`No ETag for part ${partNumber}`)
          completedParts[partNumber - 1] = { partNumber, etag }
          console.log(`[r2] uploaded part ${partNumber}/${totalParts}`)
        }
      })
    )

    const xml = [
      '<CompleteMultipartUpload>',
      ...completedParts.map(
        ({ partNumber, etag }) => `<Part><PartNumber>${partNumber}</PartNumber><ETag>${etag}</ETag></Part>`
      ),
      '</CompleteMultipartUpload>'
    ].join('')
    await retry(`CompleteMultipartUpload ${key}`, async () => {
      const { text } = await s3Request(config, {
        method: 'POST',
        key,
        query: { uploadId },
        headers: { 'content-type': 'application/xml' },
        body: Buffer.from(xml, 'utf8')
      })
      if (text.includes('<Error>')) throw new Error(text.slice(0, 400))
    })
  } catch (error) {
    await s3Request(config, { method: 'DELETE', key, query: { uploadId } }).catch(() => {})
    throw error
  } finally {
    await fh.close()
  }
}

async function copyObject(config, { srcKey, dstKey, contentType, cacheControl, contentDisposition }) {
  const copySource = `/${encodeRfc3986(config.bucket)}/${encodeS3Key(srcKey)}`
  await retry(`CopyObject ${srcKey} -> ${dstKey}`, async () => {
    const { text } = await s3Request(config, {
      method: 'PUT',
      key: dstKey,
      headers: {
        'x-amz-copy-source': copySource,
        'x-amz-metadata-directive': 'REPLACE',
        'content-type': contentType,
        'cache-control': cacheControl,
        'content-disposition': contentDisposition
      }
    })
    if (text.includes('<Error>')) throw new Error(text.slice(0, 400))
  })
}

function parseArgs(argv) {
  const args = {}
  for (let i = 0; i < argv.length; i += 2) {
    args[argv[i].replace(/^--/, '')] = argv[i + 1]
  }
  return args
}

async function main() {
  const args = parseArgs(process.argv.slice(2))
  const filePath = args.file
  const tag = args.tag
  const platform = args.platform || 'android'
  const outBlock = args['block-file'] || ''

  const config = {
    endpoint: `https://${process.env.R2_ACCOUNT_ID.trim()}.r2.cloudflarestorage.com`,
    accessKeyId: process.env.R2_ACCESS_KEY_ID.trim(),
    secretAccessKey: process.env.R2_SECRET_ACCESS_KEY.trim(),
    bucket: process.env.R2_BUCKET.trim(),
    publicBaseUrl: process.env.R2_PUBLIC_BASE_URL.trim().replace(/\/+$/, '')
  }

  const filename = basename(filePath)
  const latestFilename = PLATFORM_LATEST_NAME[platform] || `fengshen-latest-${filename}`
  const { size } = await stat(filePath)
  const sha256 = await sha256File(filePath)
  const contentType = contentTypeFor(filename)

  const versionedKey = `releases/${tag}/${filename}`
  const latestKey = `latest/${latestFilename}`
  const manifestKey = `latest/${platform}.json`

  console.log(`[r2] uploading ${filename} (${(size / 1024 / 1024).toFixed(1)} MB) -> ${versionedKey}`)
  await uploadFile(config, {
    filePath,
    key: versionedKey,
    contentType,
    cacheControl: 'public, max-age=31536000, immutable',
    contentDisposition: `attachment; filename="${filename}"`
  })

  console.log(`[r2] updating fixed latest link -> ${latestKey}`)
  await copyObject(config, {
    srcKey: versionedKey,
    dstKey: latestKey,
    contentType,
    cacheControl: 'public, max-age=300',
    contentDisposition: `attachment; filename="${latestFilename}"`
  })

  const r2Url = `${config.publicBaseUrl}/${encodeS3Key(versionedKey)}`
  const latestUrl = `${config.publicBaseUrl}/${encodeS3Key(latestKey)}`

  const manifest = {
    app: 'fengshen-mobile',
    platform,
    tag,
    filename,
    latestFilename,
    url: r2Url,
    latestUrl,
    size,
    sha256,
    publishedAt: new Date().toISOString()
  }
  await putBuffer(config, {
    key: manifestKey,
    body: Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`, 'utf8'),
    contentType: 'application/json',
    cacheControl: 'public, max-age=60'
  })

  const block = [
    '<!-- r2-mirror-start -->',
    '### 高速下载（Cloudflare R2）',
    `- **本版本直链**：[${filename}](${r2Url})`,
    `- **最新固定链接（永远指向最新版）**：[${latestFilename}](${latestUrl})`,
    `- **SHA256**：\`${sha256}\``,
    '<!-- r2-mirror-end -->'
  ].join('\n')

  if (outBlock) {
    await mkdir(dirname(outBlock), { recursive: true })
    await writeFile(outBlock, `${block}\n`, 'utf8')
  }
  console.log(`[r2] done: ${r2Url}`)
}

main().catch((err) => {
  console.error(err.stack || err.message)
  process.exitCode = 1
})
