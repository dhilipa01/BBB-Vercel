import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { setPasswordAdmin } from './supabaseAuth'

const URL_ = 'https://proj.example.test'
const KEY = 'service-key-for-test'
const saved = { url: process.env.NEXT_PUBLIC_SUPABASE_URL, key: process.env.SUPABASE_SERVICE_ROLE_KEY }

function restoreEnv(name: 'NEXT_PUBLIC_SUPABASE_URL' | 'SUPABASE_SERVICE_ROLE_KEY', v: string | undefined) {
  if (v === undefined) delete process.env[name]
  else process.env[name] = v
}

beforeEach(() => {
  process.env.NEXT_PUBLIC_SUPABASE_URL = URL_
  process.env.SUPABASE_SERVICE_ROLE_KEY = KEY
})

afterEach(() => {
  vi.unstubAllGlobals()
  restoreEnv('NEXT_PUBLIC_SUPABASE_URL', saved.url)
  restoreEnv('SUPABASE_SERVICE_ROLE_KEY', saved.key)
})

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status })

describe('setPasswordAdmin', () => {
  it('sends the Admin API PUT with the service key and the password body', async () => {
    const f = vi.fn().mockResolvedValue(json(200, {}))
    vi.stubGlobal('fetch', f)
    const r = await setPasswordAdmin('user/1 x', 'new-pass-123')
    expect(r).toEqual({ ok: true })
    const [url, init] = f.mock.calls[0]
    expect(url).toBe(`${URL_}/auth/v1/admin/users/${encodeURIComponent('user/1 x')}`)
    expect(init.method).toBe('PUT')
    expect(init.headers.apikey).toBe(KEY)
    expect(init.headers.Authorization).toBe(`Bearer ${KEY}`)
    expect(JSON.parse(init.body)).toEqual({ password: 'new-pass-123' })
  })

  it('passes a 422 policy message through verbatim', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(json(422, { msg: 'Password is too weak.' })))
    expect(await setPasswordAdmin('u', 'x')).toEqual({ ok: false, message: 'Password is too weak.' })
  })

  it('hides upstream text on a 500', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(json(500, { msg: 'internal db detail' })))
    const r = await setPasswordAdmin('u', 'x')
    expect(r.ok).toBe(false)
    if (!r.ok) {
      expect(r.message).toMatch(/^Could not set the new password/)
      expect(r.message).not.toContain('internal db detail')
    }
  })

  it('reports an unreachable service on a network error', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('boom')))
    const r = await setPasswordAdmin('u', 'x')
    expect(r.ok).toBe(false)
    if (!r.ok) expect(r.message).toMatch(/not reachable/)
  })

  it('reports unavailable when there is no service key', async () => {
    delete process.env.SUPABASE_SERVICE_ROLE_KEY
    const f = vi.fn()
    vi.stubGlobal('fetch', f)
    const r = await setPasswordAdmin('u', 'x')
    expect(r.ok).toBe(false)
    if (!r.ok) expect(r.message).toMatch(/not available/)
    expect(f).not.toHaveBeenCalled()
  })
})
