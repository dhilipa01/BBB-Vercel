import { adminGet } from '@/lib/admin/route'
import { suggestMembers } from '@/lib/goodreads'

export const dynamic = 'force-dynamic'

// Admin only: the list includes hidden members.
export const GET = adminGet((req) => suggestMembers(req.nextUrl.searchParams.get('q'), req.nextUrl.searchParams.get('book_id')))
