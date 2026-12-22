import type { SourceRange } from '../types'

const LANGUAGE_BY_EXTENSION: Record<string, string> = {
  js: 'javascript',
  jsx: 'javascript',
  mjs: 'javascript',
  ts: 'typescript',
  tsx: 'tsx',
  py: 'python',
  java: 'java',
  c: 'c',
  h: 'c',
  cpp: 'cpp',
  cs: 'csharp',
  go: 'go',
  rs: 'rust',
  php: 'php',
  rb: 'ruby',
}

/**
 * Synthetic highlighted lines for any requested range: the mock has no
 * stored source, so it generates plainly marked placeholder lines rather
 * than pretending to be production code.
 */
export function sourceRange(range: { path: string; start: number; end: number }): SourceRange {
  const last = Math.min(range.end, range.start + 499)
  const lines =
    last >= range.start
      ? Array.from({ length: last - range.start + 1 }, (_, i) => {
          const number = range.start + i
          return {
            number,
            tokens: [{ text: `// synthetic source line ${number}`, role: 'comment' as const }],
          }
        })
      : []
  const extension = range.path.includes('.') ? (range.path.split('.').pop() ?? '').toLowerCase() : ''
  return {
    path: range.path,
    language: LANGUAGE_BY_EXTENSION[extension] ?? 'text',
    startLine: range.start,
    endLine: lines.length ? last : range.start,
    lines,
    truncated: last < range.end,
  }
}
