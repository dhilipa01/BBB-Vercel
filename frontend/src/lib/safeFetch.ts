// Server-side fetch of a URL a visitor typed (the link preview). Public http(s) only: no credentials, default ports, no IP literals,
// every DNS answer public, and every redirect hop checked again (redirect: 'manual'). Throws when blocked; callers fall back.
// ponytail: resolve-then-fetch leaves a DNS-rebinding window; pin the resolved address with an undici dispatcher if that ever matters.
import { lookup } from 'node:dns/promises'
import { isPrivateIp } from './pdf/covers'

export const MAX_HOPS = 3

const resolveAll = async (host: string) => (await lookup(host, { all: true })).map((r) => r.address)

/** Hostname rules that need no DNS. `new URL` has already turned 0x7f.1 and 2130706433 into 127.0.0.1, so the dotted-digits test catches them. */
export function isPublicHttpUrl(u: URL): boolean {
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return false
  if (u.username || u.password || u.port) return false
  const h = u.hostname.toLowerCase()
  if (!h || h.endsWith('.') || h.includes(':') || /^[\d.]+$/.test(h)) return false
  return h !== 'localhost' && !h.endsWith('.localhost') && !h.endsWith('.local') && !h.endsWith('.internal')
}

export interface SafeFetchOpts { headers?: Record<string, string>; timeoutMs?: number; resolve?: (host: string) => Promise<string[]>; fetchImpl?: typeof fetch }

export async function safeFetch(url: string, opts: SafeFetchOpts = {}): Promise<Response> {
  const f = opts.fetchImpl ?? fetch
  const resolve = opts.resolve ?? resolveAll
  const signal = AbortSignal.timeout(opts.timeoutMs ?? 4500)
  let cur = url
  for (let hop = 0; hop <= MAX_HOPS; hop++) {
    const u = new URL(cur)
    if (!isPublicHttpUrl(u)) throw new Error('blocked url')
    const addrs = await resolve(u.hostname)
    if (!addrs.length || addrs.some(isPrivateIp)) throw new Error('blocked address')
    const r = await f(u.toString(), { headers: opts.headers, redirect: 'manual', signal })
    if (r.status < 300 || r.status >= 400) return r
    const loc = r.headers.get('location')
    if (!loc) throw new Error('redirect without location')
    cur = new URL(loc, u).toString()
  }
  throw new Error('too many redirects')
}
