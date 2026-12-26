import { adminApi } from '../../adminApi'

export interface CommentItem {
  id: number
  body: string
  created_at: string
  author: { id: number | null; name: string }
  via_agent: boolean
  can_delete: boolean
}
export interface Thread extends CommentItem {
  /** The path inside the app, without the app's own prefix. */
  page: string
  selector: string
  element: string
  off_x: number | null
  off_y: number | null
  preview: { slug: string; branch: string } | null
  commit: string | null
  resolved_at: string | null
  resolved_by: string | null
  replies: CommentItem[]
}
export interface CommentList { open: number; threads: Thread[] }
export interface NewComment { body: string; page: string; selector: string; element: string; off_x: number | null; off_y: number | null }

const base = (slug: string) => `/api/apps/${encodeURIComponent(slug)}/comments`
export const commentsApi = {
  list: (slug: string) => adminApi.get<CommentList>(base(slug)),
  add: (slug: string, c: NewComment) => adminApi.post<{ thread: Thread }>(base(slug), c),
  reply: (slug: string, id: number, body: string) => adminApi.post<{ thread: Thread }>(`${base(slug)}/${id}/replies`, { body }),
  resolve: (slug: string, id: number, resolved: boolean) => adminApi.patch<{ thread: Thread }>(`${base(slug)}/${id}`, { resolved }),
  remove: (slug: string, id: number) => adminApi.del(`${base(slug)}/${id}`),
}
