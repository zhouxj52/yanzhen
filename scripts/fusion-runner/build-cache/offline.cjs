// Only loaded by the isolated Node build. Never enabled in application or test processes.
'use strict'
const { readFileSync } = require('node:fs')
const { join } = require('node:path')
const { createHash } = require('node:crypto')
const { ClientRequestInterceptor } = require('@mswjs/interceptors/ClientRequest')
const manifest = JSON.parse(readFileSync(join(__dirname, 'manifest.json'), 'utf8'))
const cache = new Map(manifest.map(row => [row.url, row]))
const interceptor = new ClientRequestInterceptor()
interceptor.on('request', ({ request, controller }) => {
  const url = new URL(request.url)
  if (request.method !== 'GET' || url.protocol !== 'https:' ||
      !['fonts.googleapis.com', 'fonts.gstatic.com'].includes(url.host) ||
      url.username || url.password || url.hash || url.port ||
      request.headers.has('range') || request.headers.has('authorization') ||
      request.headers.has('cookie')) return
  const row = cache.get(url.href)
  if (!row || !/^[0-9a-f]{64}$/.test(row.sha256)) return
  const data = readFileSync(join(__dirname, row.sha256))
  if (data.length !== row.bytes ||
      createHash('sha256').update(data).digest('hex') !== row.sha256) {
    throw new Error('Build dependency cache verification failed')
  }
  controller.respondWith(new Response(data, {
    status: 200,
    headers: { 'content-type': row.media, 'content-length': String(data.length) }
  }))
})
interceptor.apply()
