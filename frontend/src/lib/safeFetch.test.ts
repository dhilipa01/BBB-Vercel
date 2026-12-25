import { describe, expect, it } from 'vitest'
import { isPublicHttpUrl, safeFetch } from './safeFetch'

const pub = async () => ['93.184.216.34']
const redirect = (to: string) => new Response(null, { status: 302, headers: { location: to } })

describe('isPublicHttpUrl', () => {
  it.each([
    'http://127.0.0.1/', 'http://0x7f.1/', 'http://2130706433/', 'http://[::1]/', 'http://[::ffff:127.0.0.1]/',
    'http://user:pw@example.com/', 'http://example.com:8080/', 'http://localhost/', 'http://svc.internal/', 'http://printer.local/', 'ftp://example.com/', 'file:///etc/passwd',
  ])('rejects %s', (u) => expect(isPublicHttpUrl(new URL(u))).toBe(false))
  it('accepts a plain public https url', () => expect(isPublicHttpUrl(new URL('https://example.com/a?b=1'))).toBe(true))
})

describe('safeFetch', () => {
  it('returns the response of a public host', async () => {
    const r = await safeFetch('https://example.com/', { resolve: pub, fetchImpl: async () => new Response('ok') })
    expect(await r.text()).toBe('ok')
  })
  it('refuses a name that resolves to a private address', async () => {
    await expect(safeFetch('https://evil.example/', { resolve: async () => ['10.0.0.5'], fetchImpl: async () => new Response('x') })).rejects.toThrow('blocked address')
  })
  it('refuses when any one answer is private', async () => {
    await expect(safeFetch('https://evil.example/', { resolve: async () => ['93.184.216.34', '169.254.169.254'], fetchImpl: async () => new Response('x') })).rejects.toThrow('blocked address')
  })
  it('refuses a redirect to the metadata address', async () => {
    let calls = 0
    const fetchImpl = async () => { calls++; return redirect('http://169.254.169.254/latest/meta-data/') }
    await expect(safeFetch('https://example.com/', { resolve: pub, fetchImpl })).rejects.toThrow('blocked url')
    expect(calls).toBe(1) // the second hop was never requested
  })
  it('refuses a redirect to a name that resolves privately', async () => {
    const resolve = async (h: string) => (h === 'example.com' ? ['93.184.216.34'] : ['192.168.1.1'])
    await expect(safeFetch('https://example.com/', { resolve, fetchImpl: async () => redirect('https://intranet.example/') })).rejects.toThrow('blocked address')
  })
  it('follows a public redirect', async () => {
    let n = 0
    const fetchImpl = async () => (n++ === 0 ? redirect('https://example.org/next') : new Response('end'))
    expect(await (await safeFetch('https://example.com/', { resolve: pub, fetchImpl })).text()).toBe('end')
  })
  it('stops after too many redirects', async () => {
    let n = 0
    await expect(safeFetch('https://example.com/', { resolve: pub, fetchImpl: async () => redirect(`https://example.com/${++n}`) })).rejects.toThrow('too many redirects')
  })
})
