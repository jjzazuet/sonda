import type { CodeLine, Severity } from '@/api/types'
import { ROLE_COLOR, SEVERITY } from '@/lib/visual'

/** A neutral or advisory highlight tone, without pretending to be a Severity. */
export type CodeTone = 'neutral' | 'warn'

/**
 * Source excerpt with line numbers. Highlighted lines are tinted with the
 * severity color (or a general neutral/warn tone) and an inset bar; the
 * annotation card sits under `noteLine`.
 */
export function CodeViewer({
  lines,
  highlighted,
  severity,
  tone = 'warn',
  noteLine,
  note,
  label = 'Source code',
}: Readonly<{
  lines: CodeLine[]
  highlighted: number[]
  /** Existing issue callers pass a severity; general viewers use `tone`. */
  severity?: Severity
  tone?: CodeTone
  noteLine?: number
  note?: string
  label?: string
}>) {
  const color = severity ? SEVERITY[severity].color : tone === 'warn' ? 'var(--sd-warn)' : 'var(--sd-muted)'
  const glyph = severity ? SEVERITY[severity].glyph : tone === 'warn' ? '◆' : '•'
  return (
    <section aria-label={label} className="overflow-auto bg-canvas py-2 font-mono text-[11.5px] leading-[1.85]">
      {/* At least the viewport width and as wide as the longest line, so row
          highlights cover the whole scrollable width. */}
      <div className="w-max min-w-full">
        {lines.map((line) => {
          const hot = highlighted.includes(line.number)
          return (
            <div key={line.number} className="flex flex-col">
              <div
                className="flex"
                data-highlighted={hot || undefined}
                style={{
                  background: hot ? `color-mix(in oklch, ${color} 11%, transparent)` : 'transparent',
                  boxShadow: `inset 3px 0 0 ${hot ? color : 'transparent'}`,
                }}
              >
                <span className="w-[66px] flex-none pr-3.5 text-right select-none" style={{ color: hot ? color : 'var(--sd-faint)' }}>
                  {line.number}
                </span>
                <span className="pr-5 whitespace-pre">
                  <Tokens tokens={line.tokens} />
                </span>
              </div>
              {noteLine !== undefined && note !== undefined && line.number === noteLine && (
                <div className="mx-5 mt-1.5 mb-2 ml-[66px] flex max-w-[720px] gap-2.5 rounded-lg bg-panel-2 px-3 py-2.5 font-sans text-[13px] leading-[1.45] whitespace-normal edge-strong">
                  <span aria-hidden="true" className="pt-[3px] text-[10px]" style={{ color }}>
                    {glyph}
                  </span>
                  <span>{note}</span>
                </div>
              )}
            </div>
          )
        })}
      </div>
    </section>
  )
}

/** A line's highlighted tokens; each is keyed by where it starts in the line. */
export function Tokens({ tokens }: Readonly<{ tokens: CodeLine['tokens'] }>) {
  let at = 0
  return tokens.map((t) => {
    const start = at
    at += t.text.length
    return (
      <span key={start} style={{ color: ROLE_COLOR[t.role] }}>
        {t.text}
      </span>
    )
  })
}
