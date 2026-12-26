import { createHash } from 'node:crypto'
import type { Q } from '../sessionDb'

// Throttling for the reset flow. Approach (OWASP Authentication Cheat Sheet, lockout section; NIST SP 800-63B-4 section 3.2.2):
//  - failure counters belong to the ACCOUNT (email) and to the method, not only to an address, and only FAILED attempts count;
//    a request that was already refused, or that succeeded, adds nothing, so a stranger cannot burn the owner's allowance by hammering;
//  - one address that keeps failing locks itself out first (per email + address limits are small);
//  - the all-addresses ceiling per email and method is NIST's 100 consecutive failures, and a success clears the method's counters;
//  - the phrase (132 bits) and the code (50 bits) are not guessable at these rates: the limits protect the service, not the secret.
// ponytail: fixed windows, so a burst can reach twice a limit at a window edge; use a sliding window if that ever matters.
export const LIMITS = { ipPerHour: 15, emailPer15Min: 5, emailPerDay: 10, emailCapPerDay: 100 }

export type Method = 'phrase' | 'code'

export const emailKey = (email: string) => createHash('sha256').update(email.trim().toLowerCase()).digest('hex').slice(0, 16)
export const ipKey = (ip: string) => createHash('sha256').update(ip).digest('hex').slice(0, 12)

/** Count one hit; false once the bucket is over its limit. Used for the per-address bucket, where every request counts. */
export async function hit(db: Q, bucket: string, window: number, limit: number): Promise<boolean> {
  const [r] = await db<{ ok: boolean }[]>`select hit_rate_limit(${bucket}, ${window}, ${limit}) as ok`
  return r ? r.ok : true
}

/** Hits so far in the current window, without adding one. Same window arithmetic as hit_rate_limit(). */
async function peek(db: Q, bucket: string, window: number): Promise<number> {
  const [r] = await db<{ n: number }[]>`
    select coalesce(max(hits), 0)::int as n from rate_limits
    where bucket = ${bucket} and window_start = to_timestamp(floor(extract(epoch from now()) / ${window}::int) * ${window}::int)`
  return r?.n ?? 0
}

const b15 = (eh: string, m: Method, ih: string) => `rf15:${eh}:${m}:${ih}`
const bDay = (eh: string, m: Method, ih: string) => `rfd:${eh}:${m}:${ih}`
const bCap = (eh: string, m: Method) => `rfc:${eh}:${m}`

/** Has this email, from this address, already failed too often with this method? Reads only: a refused request adds nothing. */
export async function failuresExceeded(db: Q, eh: string, ih: string, m: Method): Promise<boolean> {
  return (
    (await peek(db, b15(eh, m, ih), 900)) >= LIMITS.emailPer15Min ||
    (await peek(db, bDay(eh, m, ih), 86400)) >= LIMITS.emailPerDay ||
    (await peek(db, bCap(eh, m), 86400)) >= LIMITS.emailCapPerDay
  )
}

/** One wrong guess. */
export async function recordFailure(db: Q, eh: string, ih: string, m: Method): Promise<void> {
  await hit(db, b15(eh, m, ih), 900, LIMITS.emailPer15Min)
  await hit(db, bDay(eh, m, ih), 86400, LIMITS.emailPerDay)
  await hit(db, bCap(eh, m), 86400, LIMITS.emailCapPerDay)
}

/** A success, or an admin handing out a fresh code, wipes this email's failure counters for the method (NIST: disregard earlier failures). */
export async function clearFailures(db: Q, eh: string, m: Method): Promise<void> {
  await db`delete from rate_limits where bucket like ${'rf%:' + eh + ':' + m + '%'}`
}
