import { useState } from 'react'
import { Link, useParams } from 'react-router'
import { useApi, useAsync } from '@/api/hooks'
import type { AnalysisChanges, AnalysisDetail, Decoration, FuzzyDuplication, FuzzyLocation, MeasureSet, Severity } from '@/api/types'
import { AppShell } from '@/components/shell/AppShell'
import { CodeViewer } from '@/components/sonda/CodeViewer'
import { Button, Segmented } from '@/components/sonda/controls'
import { Drawer } from '@/components/sonda/Drawer'
import { GateConditions, GateSource } from '@/components/sonda/gate'
import { Card, MetricGrid, Mono } from '@/components/sonda/layout'
import { GateStatus, SeverityGlyph } from '@/components/sonda/status'
import { branchLabel, formatDebt, formatNumber } from '@/lib/format'
import { CATEGORY_LABEL, SEVERITY, SEVERITY_ORDER, coverageColor, languageLabel } from '@/lib/visual'
import { issuesUrl } from '@/lib/issues'
import { projectUrl } from '@/lib/links'

export function AnalysisPage() {
  const api = useApi()
  const { id = '' } = useParams()
  const detail = useAsync(() => api.analysis(Number(id)), [api, id])
  const project = detail.state === 'ready' ? detail.data.project : null
  return (
    <AppShell
      crumbs={[
        { label: 'Analyses', to: '/analyses' },
        ...(project ? [{ label: project, to: `/projects/${encodeURIComponent(project)}` }] : []),
        { label: detail.state === 'ready' ? detail.data.sha.slice(0, 9) : `#${id}`, to: `/analyses/${id}` },
      ]}
    >
      {detail.state === 'loading' && <div aria-busy="true" className="sd-placeholder h-[600px] rounded-xl bg-panel-2 edge" />}
      {detail.state === 'error' && (
        <div role="alert" className="flex flex-col items-start gap-2 rounded-xl bg-panel-2 px-5 py-8 edge">
          <span className="font-semibold">Could not load analysis #{id}</span>
          <span className="text-[13px] text-fg-muted">{detail.error.message}</span>
          <Link to="/analyses" className="text-[13px]">
            All analyses →
          </Link>
        </div>
      )}
      {detail.state === 'ready' && <Analysis a={detail.data} />}
    </AppShell>
  )
}

/** "2 critical · 5 major". */
function severitySummary(c: AnalysisChanges): string {
  return SEVERITY_ORDER.filter((s) => c.bySeverity[s])
    .slice(0, 2)
    .map((s) => `${c.bySeverity[s]} ${SEVERITY[s].label.toLowerCase()}`)
    .join(' · ')
}

function Analysis({ a }: Readonly<{ a: AnalysisDetail }>) {
  // A pull request's analyses are listed on the project page, not among its branches.
  const projectLink = a.pullRequest ? `/projects/${encodeURIComponent(a.project)}#pull-requests` : projectUrl(a.project, a.branch, a.mainBranch)
  const tiles = summaryTiles(a, projectLink)
  return (
    <>
      <AnalysisHeader a={a} projectLink={projectLink} />

      <MetricGrid label="Summary" minCell={170}>
        {tiles.map((t) => (
          <div key={t.label} className="flex flex-col gap-1 bg-panel-2 px-4 py-3">
            <span className="text-[12.5px] text-fg-muted">{t.label}</span>
            <span className="font-mono text-[22px] leading-tight" style={{ color: t.color }}>
              <TileValue value={t.value} href={t.href} color={t.color} />
            </span>
            <span className="text-xs text-fg-faint">{t.sub}</span>
          </div>
        ))}
      </MetricGrid>

      <div className="grid grid-cols-1 gap-5 min-[1000px]:grid-cols-[minmax(320px,1fr)_minmax(0,1.4fr)]">
        <Card
          id="result"
          title={<GateStatus state={a.gate.state} className="text-base" />}
          subtitle={`${a.gate.conditions.filter((c) => c.status === 'error').length} of ${a.gate.conditions.length} conditions failing`}
          aside={<GateSource serverGate={a.gate.serverGate} />}
        >
          <GateConditions conditions={a.gate.conditions} />
        </Card>
        <Measures a={a} />
      </div>

      <FuzzyDuplications a={a} />

      {a.warnings.length > 0 && <Warnings warnings={a.warnings} />}

      <ChangeList
        id="introduced"
        title={a.baseline ? 'Baseline issues' : 'Introduced'}
        subtitle={a.baseline ? 'Everything the first analysis of this branch found' : 'First seen in this analysis'}
        changes={a.introduced}
        a={a}
        empty="No new issues."
      />
      {!a.baseline && <ChangeList id="fixed" title="Resolved" subtitle="No longer found by this analysis" changes={a.fixed} a={a} empty="Nothing was resolved." />}
    </>
  )
}

type Tile = { label: string; value: string; sub: string; color?: string; href?: string }

/** The summary's tiles: what was analyzed, what changed, and how complete it is. */
function summaryTiles(a: AnalysisDetail, projectLink: string): Tile[] {
  const skipped = a.warnings.filter((w) => w.includes(': skipped')).length
  return [
    { label: 'Files analyzed', value: formatNumber(a.files), sub: skipped ? `${skipped} skipped` : a.languages.map((l) => languageLabel(l.id)).join(', ') },
    a.baseline
      ? { label: 'Baseline', value: formatNumber(a.introduced.total), sub: 'issues found by the first analysis', href: '#introduced' }
      : {
          label: 'New issues',
          value: a.introduced.total ? `+${formatNumber(a.introduced.total)}` : '0',
          sub: severitySummary(a.introduced) || 'since the previous analysis',
          color: a.introduced.total ? 'var(--sd-crit)' : undefined,
          href: '#introduced',
        },
    { label: 'Resolved', value: formatNumber(a.fixed.total), sub: 'since the previous analysis', color: a.fixed.total ? 'var(--sd-ok)' : undefined, href: '#fixed' },
    { label: 'Components', value: formatNumber(a.components), sub: 'top-level directories', href: projectLink },
    {
      label: 'Warnings',
      value: formatNumber(a.warnings.length),
      sub: a.warnings.length ? 'results may be partial' : 'complete results',
      color: a.warnings.length ? 'var(--sd-warn)' : undefined,
      href: a.warnings.length ? '#warnings' : undefined,
    },
  ]
}

/** The commit, where it's from, and its neighbors on the branch. */
function AnalysisHeader({ a, projectLink }: Readonly<{ a: AnalysisDetail; projectLink: string }>) {
  const at = new Date(a.analyzedAt)
  return (
    <div className="flex flex-col gap-2">
      <span className="micro-label">Analysis · {a.project}</span>
      <h1 className="m-0 font-mono text-[26px] leading-[1.15] font-semibold tracking-[-0.02em]">{a.sha.slice(0, 12)}</h1>
      {a.message && <p className="m-0 text-[15px] text-fg">{a.message}</p>}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[13.5px] text-fg-muted">
        <Link to={projectLink} className="font-mono text-[12.5px]">
          {a.pullRequest ? `pull request ${branchLabel(a)}` : a.branch}
        </Link>
        <time dateTime={a.analyzedAt}>
          {at.toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' })} UTC
        </time>
        <span>sonda {a.toolVersion}</span>
        {a.duration && <span>scanned in {a.duration}</span>}
        <span>uploaded by {a.uploadedBy}</span>
        {a.newCodeReference && <span>new code since {a.newCodeReference}</span>}
        {a.decoration && <DecorationState d={a.decoration} />}
        <span className="ml-auto flex gap-3 text-[13px]">
          {a.previous ? <Link to={`/analyses/${a.previous.id}`}>← {a.previous.sha.slice(0, 7)}</Link> : <span className="text-fg-faint">first on {branchLabel(a)}</span>}
          {a.next ? <Link to={`/analyses/${a.next.id}`}>{a.next.sha.slice(0, 7)} →</Link> : <span className="text-fg-faint">latest</span>}
        </span>
      </div>
    </div>
  )
}

function Warnings({ warnings }: Readonly<{ warnings: string[] }>) {
  return (
    <Card id="warnings" title="Warnings" subtitle="What the analysis couldn't fully cover; these files' results are missing or partial">
      <ul className="m-0 flex list-none flex-col p-0">
        {warnings.map((w) => {
          const [file, ...rest] = w.split(': ')
          return (
            <li key={w} className="flex flex-col gap-0.5 border-t border-line py-2 first:border-t-0">
              <Mono className="text-[12px] text-fg">{file}</Mono>
              <span className="text-[13px] text-warn">{rest.join(': ') || w}</span>
            </li>
          )
        })}
      </ul>
    </Card>
  )
}

function Measures({ a }: Readonly<{ a: AnalysisDetail }>) {
  const [scope, setScope] = useState<'overall' | 'newCode'>('overall')
  const m: MeasureSet = a.measures[scope]
  const count = (v: number | null) => (v == null ? '—' : formatNumber(v))
  const pct = (v: number | null) => (v == null ? '—' : `${v.toFixed(1)}%`)
  const tiles: { label: string; value: string; color?: string; sub?: string }[] = [
    { label: 'Bugs', value: count(m.bugs) },
    { label: 'Vulnerabilities', value: count(m.vulnerabilities) },
    { label: 'Code smells', value: count(m.codeSmells) },
    { label: 'Coverage', value: pct(m.coverage), color: m.coverage == null ? undefined : coverageColor(m.coverage) },
    { label: 'Duplication', value: pct(m.duplication) },
    { label: 'Debt', value: m.debtMinutes == null ? '—' : formatDebt(m.debtMinutes) },
  ]
  // Only scans that enabled fuzzy detection have these; old/disabled scans
  // show no tile rather than a fake zero or "no data".
  if (m.fuzzyDuplication != null || m.fuzzyDuplicatedLines != null) {
    tiles.push({
      label: 'Fuzzy duplication',
      value: pct(m.fuzzyDuplication),
      sub: m.fuzzyDuplicatedLines == null ? 'advisory' : `${formatNumber(m.fuzzyDuplicatedLines)} lines`,
    })
  }
  return (
    <Card
      id="measures"
      title="Measures"
      subtitle={scope === 'newCode' ? `${formatNumber(m.lines ?? 0)} new lines` : `${formatNumber(m.lines ?? 0)} lines of code`}
      aside={
        <Segmented
          label="Measures"
          value={scope}
          onChange={setScope}
          options={[
            { value: 'overall', label: 'Overall' },
            { value: 'newCode', label: 'New code' },
          ]}
        />
      }
    >
      <MetricGrid label="Measures" minCell={180}>
        {tiles.map((t) => (
          <div key={t.label} className="flex flex-col gap-1 bg-panel-2 px-4 py-3">
            <span className="text-[12.5px] text-fg-muted">{t.label}</span>
            <span className="font-mono text-[20px] leading-tight" style={{ color: t.color }}>
              {t.value}
            </span>
            {t.sub && <span className="text-xs text-fg-faint">{t.sub}</span>}
          </div>
        ))}
      </MetricGrid>
    </Card>
  )
}

type FuzzyGroup = { original: FuzzyLocation; copies: FuzzyDuplication[] }

/** First groups/copies shown before the "Show all" controls; 10k entries must not render at once. */
const FUZZY_SHOW_LIMIT = 50

/** Copies sharing the exact same original span, in first-occurrence order. */
function groupFuzzyDuplications(entries: FuzzyDuplication[]): FuzzyGroup[] {
  const groups: FuzzyGroup[] = []
  const byOriginal = new Map<string, FuzzyGroup>()
  for (const entry of entries) {
    const key = JSON.stringify([entry.original.path, entry.original.startLine, entry.original.endLine])
    let group = byOriginal.get(key)
    if (!group) {
      group = { original: entry.original, copies: [] }
      byOriginal.set(key, group)
      groups.push(group)
    }
    group.copies.push(entry)
  }
  return groups
}

/** "1 copy", or "N copies", with one clear score or a differing-similarity label. */
function fuzzyGroupSummary(copies: FuzzyDuplication[]): string {
  const count = copies.length === 1 ? '1 copy' : `${copies.length} copies`
  const scores = new Set(copies.map((c) => c.similarityBps))
  return scores.size === 1 ? `${count} · ${copies[0].similarityPercent.toFixed(1)}% similar` : `${count} · differing similarity`
}

/** Advisory fuzzy near-duplicate warnings (ADR-0042, ADR-0043), kept apart from exact duplication. */
function FuzzyDuplications({ a }: Readonly<{ a: AnalysisDetail }>) {
  const [open, setOpen] = useState<FuzzyDuplication | null>(null)
  const [showAll, setShowAll] = useState(false)
  const entries = a.fuzzyDuplications ?? []
  if (entries.length === 0) return null
  const groups = groupFuzzyDuplications(entries)
  const visibleGroups = showAll ? groups : groups.slice(0, FUZZY_SHOW_LIMIT)
  return (
    <>
      <Card
        id="fuzzy-duplications"
        padded={false}
        title={
          <span className="flex items-baseline gap-2">
            Fuzzy near-duplicates <Mono className="text-[12px] font-normal text-fg-faint">{formatNumber(entries.length)}</Mono>
          </span>
        }
        subtitle="Read-only advisory warnings, separate from exact duplication; they only affect the gate when a fuzzy duplication condition is configured"
      >
        <p className="m-0 px-5 pb-3 text-xs text-fg-muted">
          Similarity is computed on normalized tokens: 100% means identical after the configured normalization (for example, identifiers or literals
          replaced), not necessarily byte-for-byte identical.
        </p>
        <ul className="m-0 list-none p-0">
          {visibleGroups.map((g) => (
            <FuzzyGroupItem
              key={JSON.stringify([g.original.path, g.original.startLine, g.original.endLine])}
              group={g}
              onOpen={setOpen}
            />
          ))}
        </ul>
        {groups.length > FUZZY_SHOW_LIMIT && (
          <div className="border-t border-line px-5 py-3">
            <Button onClick={() => setShowAll((value) => !value)}>
              {showAll ? 'Show fewer' : `Show all ${groups.length} groups`}
            </Button>
          </div>
        )}
      </Card>
      {open && <FuzzyCodeDrawer analysisId={a.id} entry={open} onClose={() => setOpen(null)} />}
    </>
  )
}

function FuzzyGroupItem({
  group,
  onOpen,
}: Readonly<{ group: FuzzyGroup; onOpen: (entry: FuzzyDuplication) => void }>) {
  const [showAllCopies, setShowAllCopies] = useState(false)
  const copies = showAllCopies ? group.copies : group.copies.slice(0, FUZZY_SHOW_LIMIT)
  return (
    <li className="flex flex-col gap-2 border-t border-line px-5 py-3 text-[13px]">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <FuzzyLocationLine kind="Original" loc={group.original} />
        <span className="text-xs text-fg-muted">{fuzzyGroupSummary(group.copies)}</span>
      </div>
      <ul className="m-0 flex list-none flex-col gap-2 border-l border-line pl-3">
        {copies.map((d, i) => (
          <li
            key={`${d.copy.path}:${d.copy.startLine}:${d.copy.endLine}:${i}`}
            className="grid grid-cols-1 items-start gap-2 min-[900px]:grid-cols-[minmax(0,1fr)_auto]"
          >
            <div className="flex min-w-0 flex-col gap-1">
              <span className="text-[12.5px] font-semibold text-warn">{d.similarityPercent.toFixed(1)}% similar · advisory</span>
              <FuzzyLocationLine kind="Copy" loc={d.copy} />
            </div>
            <Button onClick={() => onOpen(d)}>Show code</Button>
          </li>
        ))}
      </ul>
      {group.copies.length > FUZZY_SHOW_LIMIT && (
        <div>
          <Button onClick={() => setShowAllCopies((value) => !value)}>
            {showAllCopies ? 'Show fewer' : `Show all ${group.copies.length} copies`}
          </Button>
        </div>
      )}
    </li>
  )
}

function FuzzyLocationLine({ kind, loc }: Readonly<{ kind: string; loc: FuzzyLocation }>) {
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <span className="micro-label">{kind}</span>
      <span className="flex flex-wrap items-baseline gap-x-1.5 font-mono text-[11.5px]">
        <span className="break-all text-fg select-all">{loc.path}</span>
        <span className="text-fg-muted select-all">
          lines {loc.startLine}–{loc.endLine}
        </span>
      </span>
    </div>
  )
}

/** Both sides of one fuzzy warning, fetched lazily when its drawer opens. */
function FuzzyCodeDrawer({
  analysisId,
  entry,
  onClose,
}: Readonly<{ analysisId: number; entry: FuzzyDuplication; onClose: () => void }>) {
  return (
    <Drawer
      eyebrow="Show code"
      title="Fuzzy near-duplicate"
      subtitle={`${entry.similarityPercent.toFixed(1)}% similar · advisory warning`}
      width={1180}
      onClose={onClose}
    >
      <div className="grid grid-cols-1 gap-3 min-[1000px]:grid-cols-2">
        <FuzzySourcePanel analysisId={analysisId} kind="Original" location={entry.original} />
        <FuzzySourcePanel analysisId={analysisId} kind="Copy" location={entry.copy} />
      </div>
    </Drawer>
  )
}

function FuzzySourcePanel({
  analysisId,
  kind,
  location,
}: Readonly<{ analysisId: number; kind: string; location: FuzzyLocation }>) {
  const api = useApi()
  const source = useAsync(
    () => api.analysisSource(analysisId, { path: location.path, start: location.startLine, end: location.endLine }),
    [api, analysisId, location.path, location.startLine, location.endLine],
  )
  const unavailable = (source.state === 'error' && /^not found$/i.test(source.error.message)) || (source.state === 'ready' && source.data.lines.length === 0)
  return (
    <section aria-label={`${kind} source`} className="flex min-w-0 flex-col overflow-hidden rounded-lg bg-canvas edge">
      <header className="flex flex-col gap-0.5 border-b border-line bg-panel-2 px-3 py-2">
        <span className="micro-label">{kind}</span>
        <span className="font-mono text-[11.5px] break-all select-all">{location.path}</span>
        <span className="font-mono text-[11px] text-fg-faint">
          lines {location.startLine}–{location.endLine}
          {source.state === 'ready' && ` · ${languageLabel(source.data.language)}`}
        </span>
      </header>
      {source.state === 'loading' && (
        <>
          <div aria-busy="true" className="sd-placeholder m-3 h-32 rounded-md bg-panel-2" />
          <span className="sr-only">Loading {kind.toLowerCase()} source…</span>
        </>
      )}
      {unavailable && <p className="m-0 px-3 py-4 text-[13px] text-fg-faint">Source unavailable for this file in this analysis.</p>}
      {source.state === 'error' && !unavailable && (
        <div role="alert" className="flex flex-col items-start gap-2 px-3 py-4 text-[13px]">
          <span>
            Could not load {kind.toLowerCase()} source: {source.error.message}
          </span>
          <Button onClick={source.retry}>Retry</Button>
        </div>
      )}
      {source.state === 'ready' && source.data.lines.length > 0 && (
        <>
          {source.data.truncated && <p className="m-0 border-b border-line px-3 py-1.5 text-xs text-warn">Only the first part of this range is shown.</p>}
          <CodeViewer
            label={`${kind} source code`}
            lines={source.data.lines}
            highlighted={source.data.lines.map((l) => l.number)}
            tone="warn"
          />
        </>
      )}
    </section>
  )
}

function ChangeList({
  id,
  title,
  subtitle,
  changes,
  a,
  empty,
}: Readonly<{
  id: string
  title: string
  subtitle: string
  changes: AnalysisChanges
  a: AnalysisDetail
  empty: string
}>) {
  const fileIssues = (path: string) =>
    issuesUrl(a.project, { branch: a.branch, file: path })
  return (
    <Card
      id={id}
      padded={false}
      title={
        <span className="flex items-baseline gap-2">
          {title} <Mono className="text-[12px] font-normal text-fg-faint">{formatNumber(changes.total)}</Mono>
        </span>
      }
      subtitle={changes.total > changes.items.length ? `${subtitle} · the ${changes.items.length} most severe shown` : subtitle}
    >
      {changes.items.length === 0 ? (
        <p className="m-0 px-5 pb-4 text-[13px] text-fg-faint">{empty}</p>
      ) : (
        <ul className="m-0 list-none p-0">
          {changes.items.map((i) => (
            <li key={i.id} className="grid grid-cols-[16px_minmax(0,1fr)_auto] items-baseline gap-3 border-t border-line px-5 py-2.5 text-[13.5px]">
              <SeverityGlyph severity={i.severity as Severity} />
              <span className="flex min-w-0 flex-col gap-0.5">
                <span>{i.message}</span>
                <span className="text-xs text-fg-faint">
                  <Link to={fileIssues(i.path)} className="font-mono text-[11.5px]">
                    {i.path}:{i.line}
                  </Link>{' '}
                  · {CATEGORY_LABEL[i.category]} ·{' '}
                  <Link to={`/rules#${encodeURIComponent(i.rule)}`} className="font-mono text-[11px] text-fg-faint">
                    {i.rule}
                  </Link>
                </span>
              </span>
              <span className="text-xs" style={{ color: SEVERITY[i.severity].color }}>
                {SEVERITY[i.severity].label}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  )
}

const DECORATION_TONE: Record<Decoration['state'], string> = {
  posted: 'text-ok',
  pending: 'text-fg-muted',
  superseded: 'text-fg-muted',
  failed: 'text-warn',
  not_posted: 'text-warn',
}

const DECORATION: Record<Decoration['state'], string> = {
  posted: 'posted on GitHub',
  pending: 'waiting to post on GitHub',
  failed: 'not posted on GitHub: gave up retrying',
  not_posted: 'not posted on GitHub',
  superseded: 'not posted on GitHub: a newer analysis was',
}

/** A summary tile's value, linking to its section on this page or to another page. */
function TileValue({ value, href, color }: Readonly<{ value: string; href?: string; color?: string }>) {
  if (!href) return value
  const style = { color: color ?? 'var(--sd-text)' }
  if (href.startsWith('#')) {
    return (
      <a href={href} style={style}>
        {value}
      </a>
    )
  }
  return (
    <Link to={href} style={style}>
      {value}
    </Link>
  )
}

/** Whether the pull request's decoration reached GitHub, and if not, why (ADR-0021). */
function DecorationState({ d }: Readonly<{ d: Decoration }>) {
  return (
    <span className={DECORATION_TONE[d.state]} title={d.lastError ?? undefined}>
      {DECORATION[d.state]}
      {d.state === 'pending' && d.attempts > 0 && ` (attempt ${d.attempts})`}
      {d.lastError && d.state !== 'posted' && d.state !== 'superseded' && `: ${d.lastError}`}
    </span>
  )
}
