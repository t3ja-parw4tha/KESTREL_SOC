import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Briefcase, Plus, Download } from 'lucide-react'
import { get, post, patch } from '@/api/client'
import { toast } from 'sonner'
import { cn } from '@/utils/cn'
import { useAuth } from '@/security/AuthContext'

interface CaseItem {
  id: string
  title: string
  description: string | null
  owner: string
  severity: string
  status: string
  sla_due_at: string | null
  sla_breached: boolean
  linked_alert_ids: string[]
  linked_incident_ids: string[]
  closure_reason: string | null
}

interface CaseNote {
  id: string
  author: string
  body: string
  created_at: string | null
}

export function Cases() {
  const { user } = useAuth()
  const qc = useQueryClient()
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [title, setTitle] = useState('')
  const [owner, setOwner] = useState(user?.username || 'demo-analyst')
  const [note, setNote] = useState('')
  const canWrite = user?.role !== 'viewer'

  const { data, isLoading } = useQuery({
    queryKey: ['cases'],
    queryFn: () => get<{ items: CaseItem[]; total: number }>('/cases'),
  })

  const { data: notes = [] } = useQuery({
    queryKey: ['case-notes', selectedId],
    queryFn: () => get<CaseNote[]>(`/cases/${selectedId}/notes`),
    enabled: !!selectedId,
  })

  const createMut = useMutation({
    mutationFn: () => post<CaseItem>('/cases', { title: title.trim(), owner: owner.trim(), severity: 'high' }),
    onSuccess: (created) => {
      setTitle('')
      setSelectedId(created.id)
      void qc.invalidateQueries({ queryKey: ['cases'] })
      toast.success('Case created')
    },
    onError: () => toast.error('Failed to create case'),
  })

  const noteMut = useMutation({
    mutationFn: () => post<CaseNote>(`/cases/${selectedId}/notes`, { body: note.trim() }),
    onSuccess: () => {
      setNote('')
      void qc.invalidateQueries({ queryKey: ['case-notes', selectedId] })
      toast.success('Note added')
    },
    onError: () => toast.error('Failed to add note'),
  })

  const statusMut = useMutation({
    mutationFn: (status: string) =>
      patch<CaseItem>(`/cases/${selectedId}`, {
        status,
        closure_reason: status === 'resolved' || status === 'closed' ? 'mitigated' : undefined,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['cases'] })
      toast.success('Case updated')
    },
    onError: () => toast.error('Failed to update case'),
  })

  const exportCase = async (format: 'json' | 'markdown') => {
    if (!selectedId) return
    const token = sessionStorage.getItem('kestrel_token')
    const res = await fetch(`/api/v1/cases/${selectedId}/export?format=${format}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (!res.ok) {
      toast.error('Export failed')
      return
    }
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `case-${selectedId}.${format === 'json' ? 'json' : 'md'}`
    a.click()
    URL.revokeObjectURL(url)
  }

  const items = data?.items ?? []
  const selected = items.find((c) => c.id === selectedId) ?? null

  return (
    <div className="space-y-6 animate-fade-in">
      <div>
        <h1 className="text-2xl font-bold tracking-tight flex items-center gap-2">
          <Briefcase className="w-6 h-6 text-blue-400" /> Investigation Cases
        </h1>
        <p className="text-sm text-muted-foreground mt-1">
          Track case ownership, SLA, analyst notes, and export a case report.
        </p>
      </div>

      {canWrite && (
        <div className="glass-card rounded-xl border border-border/50 p-4 flex flex-wrap gap-2">
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="New case title"
            className="flex-1 min-w-[200px] px-3 py-2 rounded-lg border border-border bg-background text-sm"
          />
          <input
            value={owner}
            onChange={(e) => setOwner(e.target.value)}
            placeholder="Owner"
            className="w-40 px-3 py-2 rounded-lg border border-border bg-background text-sm"
          />
          <button
            type="button"
            disabled={!title.trim() || createMut.isPending}
            onClick={() => createMut.mutate()}
            className="inline-flex items-center gap-1 px-3 py-2 rounded-lg gradient-primary text-white text-sm disabled:opacity-40"
          >
            <Plus className="w-4 h-4" /> Create Case
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="space-y-2">
          {isLoading && <p className="text-sm text-muted-foreground">Loading cases…</p>}
          {!isLoading && items.length === 0 && (
            <p className="text-sm text-muted-foreground">No cases yet. Create one or promote an incident.</p>
          )}
          {items.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setSelectedId(item.id)}
              className={cn(
                'w-full text-left glass-card rounded-xl border p-4',
                selectedId === item.id ? 'border-blue-500/40' : 'border-border/50',
              )}
            >
              <div className="flex items-center justify-between gap-2">
                <p className="text-sm font-semibold truncate">{item.title}</p>
                <span className="text-[10px] uppercase text-muted-foreground">{item.status}</span>
              </div>
              <p className="text-xs text-muted-foreground mt-1">
                {item.owner} · {item.severity}
                {item.sla_breached ? ' · SLA breached' : ''}
              </p>
            </button>
          ))}
        </div>

        <div className="glass-card rounded-xl border border-border/50 p-4 space-y-3">
          {!selected ? (
            <p className="text-sm text-muted-foreground">Select a case to add notes or export a report.</p>
          ) : (
            <>
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h2 className="text-base font-semibold">{selected.title}</h2>
                  <p className="text-xs text-muted-foreground">{selected.description || 'No description'}</p>
                </div>
                <div className="flex gap-1">
                  <button type="button" onClick={() => void exportCase('markdown')} className="p-2 rounded-lg border border-border text-muted-foreground hover:text-foreground" title="Export Markdown">
                    <Download className="w-4 h-4" />
                  </button>
                  <button type="button" onClick={() => void exportCase('json')} className="px-2 py-1 rounded-lg border border-border text-[10px] text-muted-foreground hover:text-foreground">
                    JSON
                  </button>
                </div>
              </div>
              {canWrite && (
                <div className="flex flex-wrap gap-2">
                  {['open', 'in_progress', 'resolved', 'closed'].map((status) => (
                    <button
                      key={status}
                      type="button"
                      onClick={() => statusMut.mutate(status)}
                      className="px-2 py-1 rounded border border-border text-[10px] uppercase text-muted-foreground hover:text-foreground"
                    >
                      {status.replace('_', ' ')}
                    </button>
                  ))}
                </div>
              )}
              <div className="space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Analyst notes</h3>
                {notes.length === 0 && <p className="text-xs text-muted-foreground">No notes yet.</p>}
                {notes.map((n) => (
                  <div key={n.id} className="rounded-lg border border-border/40 bg-muted/20 p-2">
                    <p className="text-[10px] text-muted-foreground">{n.author} · {n.created_at}</p>
                    <p className="text-xs text-foreground mt-1">{n.body}</p>
                  </div>
                ))}
                {canWrite && (
                  <div className="flex gap-2">
                    <input
                      value={note}
                      onChange={(e) => setNote(e.target.value)}
                      placeholder="Add an analyst note"
                      className="flex-1 px-3 py-2 rounded-lg border border-border bg-background text-sm"
                    />
                    <button
                      type="button"
                      disabled={!note.trim() || noteMut.isPending}
                      onClick={() => noteMut.mutate()}
                      className="px-3 py-2 rounded-lg border border-blue-500/30 text-blue-300 text-xs disabled:opacity-40"
                    >
                      Add
                    </button>
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  )
}
