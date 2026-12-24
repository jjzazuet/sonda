import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiProvider } from '@/api/ApiProvider'
import { createMockApi, MOCK_MANIFEST_STATE, MOCK_PASSWORD } from '@/api/mock'
import type { FuzzyDuplication, SondaApi, SourceRange } from '@/api/types'
import { AppRoutes } from '@/App'
import { SessionGate } from '@/components/shell/SessionGate'
import { PipMeter } from '@/components/sonda/meters'
import { GateStatus } from '@/components/sonda/status'

function withFuzzyEntries(entries: FuzzyDuplication[], base: SondaApi = createMockApi(0)): SondaApi {
  const analysis = base.analysis
  return {
    ...base,
    analysis: async (id) => {
      const detail = await analysis(id)
      return { ...detail, fuzzyDuplications: entries }
    },
  }
}

function renderAt(path: string, api: SondaApi = createMockApi(0)) {
  return render(
    <ApiProvider api={api}>
      <MemoryRouter initialEntries={[path]}>
        <SessionGate>
          <AppRoutes />
        </SessionGate>
      </MemoryRouter>
    </ApiProvider>,
  )
}

describe('primitives', () => {
  it('pip meters fill up to the level and say so', () => {
    const { container } = render(<PipMeter level={3} label="Security" />)
    expect(screen.getByRole('img', { name: 'Security: level 3 of 5' })).toBeInTheDocument()
    expect(container.querySelectorAll('[data-filled="true"]')).toHaveLength(3)
  })

  it('gate status is a word, not only a color', () => {
    render(<GateStatus state="failed" />)
    expect(screen.getByText('Blocking')).toBeInTheDocument()
  })
})

describe('Issues', () => {
  it('applies drill-down links and explains them', async () => {
    renderAt('/issues?cat=vulnerability')
    expect(await screen.findByText(/Showing vulnerabilities — from the metric you clicked/)).toBeInTheDocument()
    const list = screen.getByRole('list', { name: 'Issues' })
    const rows = within(list).getAllByRole('listitem')
    expect(rows.length).toBeGreaterThan(0)
    for (const row of rows) expect(row).toHaveTextContent('Vulnerability')
  })

  it('filters by language, counting each one', async () => {
    const user = userEvent.setup()
    renderAt('/issues')
    const filters = await screen.findByRole('complementary', { name: 'Filters' })
    const languages = within(filters).getByRole('group', { name: 'Language' })
    const rust = within(languages).getByRole('checkbox', { name: /Rust/ })
    expect(rust.closest('label')).toHaveTextContent('Rust2')
    await user.click(rust)
    await waitFor(() => expect(within(screen.getByRole('list', { name: 'Issues' })).getAllByRole('listitem')).toHaveLength(2))
    for (const row of within(screen.getByRole('list', { name: 'Issues' })).getAllByRole('listitem')) expect(row).toHaveTextContent('.rs')
  })

  it('filters by rule, by name, the rules with most issues first', async () => {
    const user = userEvent.setup()
    renderAt('/issues')
    const filters = await screen.findByRole('complementary', { name: 'Filters' })
    const rules = within(filters).getByRole('group', { name: 'Rule' })
    // A project can have issues from hundreds of rules: the first few, then all.
    expect(within(rules).getAllByRole('checkbox')).toHaveLength(8)
    await user.click(within(rules).getByRole('button', { name: 'Show all 11' }))
    expect(within(rules).getAllByRole('checkbox')).toHaveLength(11)
    const unchecked = within(rules).getByRole('checkbox', { name: /Error returned by json.Encoder.Encode is ignored/ })
    expect(unchecked.closest('label')).toHaveAttribute('title', 'go/unchecked-error')
    await user.click(unchecked)
    await waitFor(() => expect(within(screen.getByRole('list', { name: 'Issues' })).getAllByRole('listitem')).toHaveLength(1))
    await user.click(within(rules).getByRole('button', { name: 'Show fewer' }))
    // A selected rule stays listed.
    expect(within(rules).getByRole('checkbox', { name: /Error returned by/ })).toBeChecked()
  })

  it('copies an issue, or the list, as a prompt for an AI assistant', async () => {
    const user = userEvent.setup()
    renderAt('/issues')
    const detail = await screen.findByRole('article', { name: 'Issue detail' })
    await user.click(await within(detail).findByRole('button', { name: 'Copy as prompt' }))
    expect(await screen.findByText(/Copied a prompt for 1 issue: paste it into your AI assistant/)).toBeInTheDocument()
    const one = await navigator.clipboard.readText()
    expect(one).toMatch(/^# Fix 1 sonda issue in /)
    expect(one).toContain('## The rules')

    await user.click(within(screen.getByRole('region', { name: 'Issue list' })).getByRole('button', { name: 'Copy as prompt' }))
    const all = await navigator.clipboard.readText()
    expect(all).toMatch(/^# Fix \d+ sonda issues in /)
    expect(all).not.toBe(one)
  })

  it("offers the prompt to copy by hand when the browser won't copy it (plain HTTP)", async () => {
    const user = userEvent.setup()
    Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true })
    document.execCommand = () => false
    renderAt('/issues')
    const detail = await screen.findByRole('article', { name: 'Issue detail' })
    await user.click(await within(detail).findByRole('button', { name: 'Copy as prompt' }))
    const dialog = await screen.findByRole('dialog', { name: 'Copy the prompt' })
    const text = within(dialog).getByRole('textbox', { name: 'Prompt' }) as HTMLTextAreaElement
    expect(text.value).toMatch(/^# Fix 1 sonda issue in /)
    expect(text).toHaveFocus()
    await user.click(within(dialog).getByRole('button', { name: 'Done' }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    // Escape closes it too.
    await user.click(within(detail).getByRole('button', { name: 'Copy as prompt' }))
    await screen.findByRole('dialog', { name: 'Copy the prompt' })
    await user.keyboard('{Escape}')
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('changes status with an undo, through the API, and records it', async () => {
    const user = userEvent.setup()
    renderAt('/issues')
    const detail = await screen.findByRole('article', { name: 'Issue detail' })
    await within(detail).findByRole('button', { name: 'Accept risk' })
    expect(within(detail).getByText('No triage changes yet.')).toBeInTheDocument()
    const row = within(screen.getByRole('list', { name: 'Issues' })).getAllByRole('listitem')[0]
    const before = within(row).getByText(/^(Open|Confirmed)$/).textContent ?? ''
    // Accepting asks why first (ADR-0014).
    await user.click(within(detail).getByRole('button', { name: 'Accept risk' }))
    const accept = within(detail).getByRole('button', { name: 'Accept' })
    expect(accept).toBeDisabled()
    await user.type(within(detail).getByLabelText(/Why is this risk acceptable\?/), 'Behind the VPN only.')
    await user.click(accept)
    expect(await screen.findByRole('status')).toHaveTextContent('Marked accepted')
    await waitFor(() => expect(within(row).getByText('Accepted')).toBeInTheDocument())
    expect(await within(detail).findByText(/→ accepted/)).toBeInTheDocument()
    expect(within(detail).getAllByText('“Behind the VPN only.”').length).toBeGreaterThan(0)
    expect(within(detail).queryByLabelText(/Why is this risk acceptable\?/)).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Undo' }))
    await waitFor(() => expect(within(row).getByText(before)).toBeInTheDocument())
  })

  it('marks a false positive with a reason, and can cancel', async () => {
    const user = userEvent.setup()
    renderAt('/issues')
    const detail = await screen.findByRole('article', { name: 'Issue detail' })
    await user.click(await within(detail).findByRole('button', { name: 'False positive' }))
    await user.click(within(detail).getByRole('button', { name: 'Cancel' }))
    expect(within(detail).queryByRole('button', { name: 'Mark false positive' })).not.toBeInTheDocument()
    await user.click(within(detail).getByRole('button', { name: 'False positive' }))
    await user.type(within(detail).getByLabelText(/Why is this not a real problem\?/), 'The input is a constant.')
    await user.click(within(detail).getByRole('button', { name: 'Mark false positive' }))
    expect(await screen.findByRole('status')).toHaveTextContent('Marked false positive')
    expect(await within(detail).findByText('False positive: “The input is a constant.”')).toBeInTheDocument()
    expect(within(detail).getByRole('button', { name: 'Reopen' })).toBeInTheDocument()
    // The report is the user's to post: a link to the form, with the rule.
    const report = within(detail).getByRole('link', { name: 'Report it to Sonda' })
    const url = new URL(report.getAttribute('href') ?? '')
    expect(url.searchParams.get('template')).toBe('false-positive.yml')
    expect(url.searchParams.get('rule')).toMatch(/^[a-z]+\//)
    expect(report).toHaveAttribute('target', '_blank')
  })

  it('shows the whole path of an issue, not only its file name', async () => {
    renderAt('/issues?project=billing-service&branch=main&sev=blocker&issue=6')
    const detail = await screen.findByRole('article', { name: 'Issue detail' })
    expect(await within(detail).findByLabelText('Location')).toHaveTextContent(/^src\/main\/java\/com\/acme\/billing\/config\/StripeConfig\.java:\d+/)
  })

  it('shows a taint finding\'s path, step by step with its code', async () => {
    renderAt('/issues?project=payments-platform&branch=main&sev=critical&issue=1')
    const detail = await screen.findByRole('article', { name: 'Issue detail' })
    const path = await within(detail).findByRole('list', { name: 'Path' })
    const steps = within(path).getAllByRole('listitem')
    expect(steps).toHaveLength(3)
    expect(steps[0]).toHaveTextContent('request parameter customerID')
    // A step in another file names it.
    expect(steps[0]).toHaveTextContent('handler.go:86')
    expect(within(steps[0]).getByTitle('services/checkout-api/internal/orders/handler.go')).toBeInTheDocument()
    expect(steps[1]).toHaveTextContent(/line \d+/)
    expect(within(steps[0]).getByText('customerID', { selector: 'code' })).toBeInTheDocument()
    expect(steps[1]).toHaveTextContent(`query := "SELECT id, total_cents, status FROM orders`)
    expect(steps[2]).toHaveTextContent('passed to QueryContext')
  })

  it('shows no path for an issue without one', async () => {
    renderAt('/issues?project=billing-service&branch=main&sev=blocker&issue=6')
    const detail = await screen.findByRole('article', { name: 'Issue detail' })
    await within(detail).findByLabelText('Location')
    expect(within(detail).queryByRole('list', { name: 'Path' })).toBeNull()
  })

  it('offers no "assign to me" without a name', async () => {
    const api = createMockApi(0)
    const shell = api.shell
    renderAt('/issues', { ...api, shell: async () => ({ ...(await shell()), me: null }) })
    const detail = await screen.findByRole('article', { name: 'Issue detail' })
    expect(await within(detail).findByRole('button', { name: /sign in with a name/ })).toBeDisabled()
  })

})

describe('Issues: moving through the list', () => {
  it('moves the selection with j and k', async () => {
    const user = userEvent.setup()
    renderAt('/issues')
    const list = await screen.findByRole('list', { name: 'Issues' })
    // The selected row's button is the one marked current.
    const current = () => within(list).getAllByRole('listitem').findIndex((row) => within(row).getByRole('button').getAttribute('aria-current') === 'true')
    expect(current()).toBe(0)
    await user.keyboard('j')
    expect(current()).toBe(1)
    await user.keyboard('k')
    expect(current()).toBe(0)
  })

  it('fits the list to the window, so its pager stays in view', async () => {
    // jsdom lays nothing out: the panel starts at the top, nothing below it.
    const height = window.innerHeight
    try {
      for (const [inner, expected] of [
        [900, '900px'],
        [300, '420px'],
      ] as const) {
        window.innerHeight = inner
        const { unmount } = renderAt('/issues')
        const panel = (await screen.findByRole('region', { name: 'Issue list' })).parentElement
        // A fixed height, not a minimum: the list, the filters and the detail
        // scroll inside it, and the pager under the list stays on screen.
        await waitFor(() => expect(panel?.style.height).toBe(expected))
        // Serialized as browsers do (jsdom 31 and later): the 0 gets its unit.
        expect(panel?.style.gridTemplateRows).toBe('minmax(0px, 1fr)')
        unmount()
      }
    } finally {
      window.innerHeight = height
    }
  })

  it('grows the list with a taller window, not leaving the new space under it', async () => {
    // A page laid out as the browser does: the panel at 200px, and the frame
    // around it stretched to the window's bottom, 10px short, with 32px of
    // padding under the panel. A taller window stretches the frame.
    const height = window.innerHeight
    const rect = Element.prototype.getBoundingClientRect
    const scrollHeight = Object.getOwnPropertyDescriptor(Element.prototype, 'scrollHeight')
    const box = (top: number, bottom: number) => ({ top, bottom, left: 0, right: 0, width: 0, height: bottom - top, x: 0, y: top, toJSON: () => ({}) })
    let panel: HTMLElement | null = null
    Element.prototype.getBoundingClientRect = function (this: Element) {
      if (this === panel) return box(200, 200 + (Number.parseFloat(panel.style.height) || 0))
      if (this === panel?.parentElement) return box(0, window.innerHeight - 10)
      return rect.call(this)
    }
    Object.defineProperty(Element.prototype, 'scrollHeight', { configurable: true, get: () => window.innerHeight })
    try {
      window.innerHeight = 700
      renderAt('/issues')
      panel = (await screen.findByRole('region', { name: 'Issue list' })).parentElement
      panel!.parentElement!.style.paddingBottom = '32px'
      window.dispatchEvent(new Event('resize'))
      await waitFor(() => expect(panel?.style.height).toBe('458px'))
      window.innerHeight = 900
      window.dispatchEvent(new Event('resize'))
      await waitFor(() => expect(panel?.style.height).toBe('658px'))
    } finally {
      window.innerHeight = height
      Element.prototype.getBoundingClientRect = rect
      if (scrollHeight) Object.defineProperty(Element.prototype, 'scrollHeight', scrollHeight)
    }
  })

  it('shows one pane at a time on a phone: the list, then the issue', async () => {
    const user = userEvent.setup()
    // A phone: no min-width query matches.
    const wide = window.matchMedia
    window.matchMedia = ((query: string) => ({ ...wide(query), matches: false })) as typeof window.matchMedia
    try {
      renderAt('/issues')
      const list = await screen.findByRole('region', { name: 'Issue list' })
      expect(screen.queryByRole('article', { name: 'Issue detail' })).not.toBeInTheDocument()
      await user.click(within(within(list).getAllByRole('listitem')[1]).getByRole('button'))
      const detail = await screen.findByRole('article', { name: 'Issue detail' })
      expect(screen.queryByRole('region', { name: 'Issue list' })).not.toBeInTheDocument()
      await user.click(await within(detail).findByRole('button', { name: '← All issues' }))
      expect(await screen.findByRole('region', { name: 'Issue list' })).toBeInTheDocument()
      expect(screen.queryByRole('article', { name: 'Issue detail' })).not.toBeInTheDocument()
    } finally {
      window.matchMedia = wide
    }
  })

  it('links each issue to its rule', async () => {
    renderAt('/issues')
    const detail = await screen.findByRole('article', { name: 'Issue detail' })
    // The detail loads after the list.
    const links = await within(detail).findAllByRole('link')
    const ruleLink = links.find((a) => a.getAttribute('href')?.startsWith('/rules#'))
    expect(ruleLink).toBeDefined()
  })
})

describe('Rules', () => {
  it('searches by id and tag, with an explicit empty state', async () => {
    const user = userEvent.setup()
    renderAt('/rules')
    const search = await screen.findByRole('textbox', { name: 'Search rules' })
    await user.type(search, 'cwe-89')
    expect(within(screen.getByRole('listbox', { name: 'Rules' })).getAllByRole('option')).toHaveLength(1)
    await user.clear(search)
    await user.type(search, 'no-such-rule')
    expect(screen.getByText('No rules match “no-such-rule”')).toBeInTheDocument()
  })

  it('is read-only and shows how to configure a rule in sonda.toml', async () => {
    renderAt('/rules#py/broad-except')
    await screen.findByRole('heading', { level: 2, name: /bare or broad except/ })
    expect(screen.queryByRole('switch')).not.toBeInTheDocument()
    expect(screen.getByText(/disabled = \["py\/broad-except"\]/)).toBeInTheDocument()
  })

  it('shows how to turn on a rule that is off by default', async () => {
    renderAt('/rules#rust/undocumented-unsafe')
    const detail = await screen.findByRole('article')
    expect(within(detail).getByText('Off by default')).toBeInTheDocument()
    expect(within(detail).getByText(/enabled = \["rust\/undocumented-unsafe"\]/)).toBeInTheDocument()
  })

  it('shows the CWE and OWASP standards a rule relates to', async () => {
    renderAt('/rules#go/sql-string-concat')
    const detail = await screen.findByRole('article')
    expect(within(detail).getByRole('link', { name: 'CWE-89' })).toHaveAttribute('href', 'https://cwe.mitre.org/data/definitions/89.html')
    expect(detail).toHaveTextContent('OWASP A05:2025 Injection')
    expect(detail).toHaveTextContent('A03:2021 Injection')
  })

  it('selects the rule named in the URL hash', async () => {
    renderAt('/rules#py/broad-except')
    const detail = await screen.findByRole('heading', { level: 2, name: /bare or broad except/ })
    expect(detail).toBeInTheDocument()
  })
})

describe('Projects', () => {
  it('lists projects, filters them by gate, language and name, and keeps the filters in the URL', async () => {
    const user = userEvent.setup()
    renderAt('/projects')
    const table = await screen.findByRole('table')
    const names = () => within(table).getAllByRole('row').slice(1).map((r) => within(r).getAllByRole('link')[0].textContent)
    // Lowest score first.
    expect(names()[0]).toBe('billing-service')
    expect(names()).toHaveLength(8)
    await user.click(screen.getByRole('button', { name: /^Blocking/ }))
    expect(names()).toEqual(['billing-service', 'ml-feature-store', 'payments-platform', 'mobile-bff'])
    await user.click(screen.getByRole('button', { name: 'Java' }))
    expect(names()).toEqual(['billing-service'])
    await user.type(screen.getByRole('textbox', { name: 'Search projects' }), 'zzz')
    expect(await screen.findByText('No projects match these filters')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(within(await screen.findByRole('table')).getAllByRole('row')).toHaveLength(9)
  })

  it('opens a project with its gate, measures, history and components', async () => {
    const user = userEvent.setup()
    renderAt('/projects')
    await user.click(await screen.findByRole('link', { name: 'payments-platform' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'payments-platform' })).toBeInTheDocument()
    expect(screen.getByText(/2 of 4 conditions failing/)).toBeInTheDocument()
    expect(screen.getAllByRole('img', { name: 'Failing' })).toHaveLength(2)
    expect(screen.getByRole('heading', { name: 'History' })).toBeInTheDocument()
    expect(screen.getByText('services/')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'New code' }))
    // The main branch: new code since its current version's first analysis (ADR-0011).
    expect(screen.getByText(/new lines since .* \(version 2\.4\.0\)/)).toBeInTheDocument()
    expect(screen.getByText(/Issues first seen after analysis/)).toBeInTheDocument()
    // Its coverage is per file, so the server computed it; duplication is the scan's.
    expect(screen.getByText('on changed lines')).toBeInTheDocument()
    expect(screen.getByText('in lines the scan changed')).toBeInTheDocument()
  })

  it('lets an admin start the main branch’s new code at a later analysis', async () => {
    const user = userEvent.setup()
    renderAt('/projects/billing-service')
    await screen.findByRole('heading', { level: 1, name: 'billing-service' })
    await user.click(screen.getByRole('button', { name: 'New code' }))
    const start = await screen.findByRole('combobox', { name: 'Start new code at' })
    const options = within(start).getAllByRole('option')
    await user.selectOptions(start, options[0])
    // The project reloads in place: New code stays open, with the new start.
    await user.click(screen.getByRole('button', { name: 'Start new code here' }))
    expect(await screen.findByText(/\(set by an admin\)/)).toBeInTheDocument()
    await user.click(await screen.findByRole('button', { name: 'Back to the default start' }))
    expect(await screen.findByText(/\(the first analysis\)/)).toBeInTheDocument()
  })

  it('says why conditions are left out of the gate', async () => {
    const api = createMockApi(0)
    const real = api.project
    const project: SondaApi['project'] = async (key, branch) => {
      const p = await real(key, branch)
      const conditions = [
        ...p.gate.conditions.map((c) => (c.metric === 'new_coverage' ? { ...c, status: 'ignored' as const, reason: 'fewer than 20 new lines' } : { ...c, status: 'ok' as const })),
        { label: 'New severe vulnerable dependencies > 0', metric: 'new_severe_vulnerable_dependencies', actual: null, status: 'ignored' as const, reason: 'no advisory data' },
      ]
      return { ...p, gate: { ...p.gate, state: 'passed', conditions } }
    }
    renderAt('/projects/payments-platform', { ...api, project })
    expect(await screen.findByText('0 of 5 conditions failing · 2 ignored')).toBeInTheDocument()
    expect(screen.getAllByRole('img', { name: 'Ignored' })).toHaveLength(2)
    expect(screen.getByText('· ignored: fewer than 20 new lines')).toBeInTheDocument()
    expect(screen.getByText('· ignored: no advisory data')).toBeInTheDocument()
  })

  it('says why a condition has no data', async () => {
    const api = createMockApi(0)
    const real = api.project
    const project: SondaApi['project'] = async (key, branch) => {
      const p = await real(key, branch)
      const conditions = p.gate.conditions.map((c) =>
        c.metric === 'new_coverage'
          ? { ...c, actual: null, status: 'no_data' as const, reason: "the coverage report doesn't include the new lines" }
          : { ...c, status: 'ok' as const },
      )
      return { ...p, gate: { ...p.gate, state: 'partial', conditions } }
    }
    renderAt('/projects/payments-platform', { ...api, project })
    expect(await screen.findByText("· the coverage report doesn't include the new lines")).toBeInTheDocument()
    expect(screen.getByRole('img', { name: 'No data' })).toBeInTheDocument()
  })

  it('switches branches through the URL and explains unknown ones', async () => {
    const user = userEvent.setup()
    renderAt('/projects/payments-platform')
    await user.selectOptions(await screen.findByRole('combobox'), 'release/2.4')
    expect(await screen.findByText(/0 of 4 conditions failing/)).toBeInTheDocument()
    renderAt('/projects/payments-platform?branch=gone')
    expect(await screen.findByText(/analyzed branches: main, release\/2.4/)).toBeInTheDocument()
  })

  it("sends an old link for one project to that project's Issues tab", async () => {
    renderAt('/issues?project=billing-service')
    expect(await screen.findByText(/billing-service on its main branch/)).toBeInTheDocument()
    expect(within(screen.getByRole('navigation', { name: 'Project' })).getByRole('link', { name: 'Issues' })).toHaveAttribute('aria-current', 'page')
    // billing-service has two of the mock's issues; the accepted one is filtered out by default.
    const rows = within(screen.getByRole('list', { name: 'Issues' })).getAllByRole('listitem')
    expect(rows).toHaveLength(1)
    expect(rows[0]).toHaveTextContent('StripeConfig.java')
  })

  it("opens a measure's issues on the project's tab, and stays in the project", async () => {
    const user = userEvent.setup()
    renderAt('/projects/payments-platform')
    const [measures] = await screen.findAllByRole('region', { name: 'Measures' })
    await user.click(within(within(measures).getByText('Bugs').parentElement!).getByRole('link'))
    expect(await screen.findByText(/payments-platform on main/)).toBeInTheDocument()
    const rows = within(screen.getByRole('list', { name: 'Issues' })).getAllByRole('listitem')
    const bugs = (await createMockApi(0).issues({ project: 'payments-platform', branch: 'main', severity: [], category: ['bug'], status: ['open', 'confirmed'], component: [], language: [], rule: [], file: '', isNew: false, offset: 0, limit: 50 })).total
    expect(rows).toHaveLength(Math.min(bugs, 50))
    expect(screen.getByRole('checkbox', { name: /Bug/ })).toBeChecked()
    // Clearing the drill-down keeps to the project.
    await user.click(screen.getByRole('button', { name: 'Clear' }))
    expect(await screen.findByText(/payments-platform on main/)).toBeInTheDocument()
    expect(screen.getByRole('checkbox', { name: /Bug/ })).not.toBeChecked()
  })

  it("lists projects on the all-projects Issues page, each opening its tab", async () => {
    renderAt('/issues')
    expect(await screen.findByText(/all projects, each on its main branch/)).toBeInTheDocument()
    const projects = screen.getByRole('navigation', { name: 'Projects' })
    expect(within(projects).getByRole('link', { name: /billing-service/ })).toHaveAttribute('href', '/projects/billing-service/issues')
    expect(screen.queryByRole('navigation', { name: 'Project' })).not.toBeInTheDocument()
  })
})

describe('Dependencies', () => {
  it('summarizes a project\'s dependencies and lists them with filters and changes', async () => {
    renderAt('/projects/payments-platform')
    const card = await screen.findByRole('region', { name: 'Dependencies' })
    expect(card).toHaveTextContent('17 packages')
    expect(card).toHaveTextContent('6 direct')
    expect(within(card).getByRole('link', { name: '2 with known vulnerabilities' })).toHaveAttribute('href', '/projects/payments-platform/dependencies')
    expect(within(card).getByRole('link', { name: 'All 17 →' })).toHaveAttribute('href', '/projects/payments-platform/dependencies')

    const user = userEvent.setup()
    renderAt('/projects/payments-platform/dependencies')
    const packages = await screen.findByRole('region', { name: 'Packages' })
    const rows = () => within(packages).getAllByRole('row').slice(1)
    expect(rows()).toHaveLength(17)
    await user.type(within(packages).getByRole('searchbox', { name: 'Search packages' }), 'lodash')
    expect(rows()).toHaveLength(1)
    expect(rows()[0]).toHaveTextContent('pkg:npm/lodash@4.17.20')
    expect(rows()[0]).toHaveTextContent('package-lock.json, web/package-lock.json')
    await user.clear(within(packages).getByRole('searchbox', { name: 'Search packages' }))
    await user.click(within(packages).getByRole('button', { name: 'PyPI' }))
    expect(rows()).toHaveLength(3)
    await user.click(within(packages).getByRole('button', { name: 'All' }))
    await user.click(within(packages).getByRole('button', { name: 'Direct only' }))
    expect(rows()).toHaveLength(6)
    expect(screen.getByRole('region', { name: 'Changed' })).toHaveTextContent('updated express 4.18.2 → 4.19.2')
    expect(screen.getByRole('region', { name: 'Licenses' })).toHaveTextContent('not recorded')

    // Known vulnerabilities, from imported advisories.
    expect(screen.getByRole('region', { name: 'Dependency counts' })).toHaveTextContent('Vulnerable2')
    const vulns = screen.getByRole('region', { name: 'Vulnerabilities' })
    const items = within(vulns).getAllByRole('listitem')
    expect(items[0]).toHaveTextContent('Command Injection in lodash')
    expect(items[0]).toHaveTextContent('fixed in 4.17.21')
    expect(within(items[0]).getByRole('link', { name: 'GHSA-35jh-r3h4-6jhm' })).toHaveAttribute('href', 'https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm')
    expect(items[1]).toHaveTextContent('requests 2.31.0')
    await user.click(within(packages).getByRole('button', { name: 'Direct only' }))
    await user.click(within(packages).getByRole('button', { name: 'Vulnerable only' }))
    expect(rows()).toHaveLength(2)

    // Accepting needs a reason; it then stops counting, and can be reopened.
    const finding = within(vulns).getByRole('listitem', { name: 'GHSA-35jh-r3h4-6jhm in lodash 4.17.20' })
    await user.click(within(finding).getByRole('button', { name: 'Accept…' }))
    const accept = within(finding).getByRole('button', { name: 'Accept' })
    expect(accept).toBeDisabled()
    await user.type(within(finding).getByRole('textbox'), 'Only used by the build, never on user input.')
    await user.click(accept)
    expect(await within(finding).findByText(/Accepted by mara/)).toHaveTextContent('“Only used by the build, never on user input.”')
    expect(screen.getByRole('region', { name: 'Dependency counts' })).toHaveTextContent('Vulnerable1')
    await user.click(within(finding).getByRole('button', { name: 'Reopen' }))
    await waitFor(() => expect(screen.getByRole('region', { name: 'Dependency counts' })).toHaveTextContent('Vulnerable2'))
  })

  it('says so when an analysis recorded none', async () => {
    renderAt('/projects/payments-platform?branch=release%2F2.4')
    const card = await screen.findByRole('region', { name: 'Dependencies' })
    expect(card).toHaveTextContent('None recorded in this analysis')
    expect(within(card).queryByRole('link')).not.toBeInTheDocument()
  })
})

describe('Coverage', () => {
  it('opens from the project, then walks directories down to a file’s uncovered lines', async () => {
    const user = userEvent.setup()
    renderAt('/projects/payments-platform')
    await user.click(await screen.findByRole('link', { name: /%$/ }))
    expect(await screen.findByRole('heading', { level: 1, name: 'Coverage' })).toBeInTheDocument()
    // The root: directories add up their files, the biggest gaps first.
    const rows = () => within(screen.getByRole('table')).getAllByRole('row').slice(1)
    expect(rows().map((r) => within(r).getByRole('link').textContent)).toEqual(['src/', 'scripts/'])
    expect(within(rows()[0]).getByText('1 without data')).toBeInTheDocument()

    await user.click(screen.getByRole('link', { name: 'src/' }))
    expect(await screen.findByRole('navigation', { name: 'Directory' })).toHaveTextContent('All files/src')
    await user.click(screen.getByRole('button', { name: 'Name' }))
    expect(rows().map((r) => within(r).getByRole('link').textContent)).toEqual(['api/', 'billing/', 'generated/', 'util/', 'index.ts'])
    await user.click(screen.getByRole('link', { name: 'billing/' }))
    await user.click(await screen.findByRole('link', { name: 'refunds.ts' }))

    // Every coverable line of refunds.ts is uncovered: one block to step to.
    expect(await screen.findByRole('heading', { level: 1, name: 'refunds.ts' })).toBeInTheDocument()
    expect(screen.getByText(/0\.0% · 0 of 21 lines covered/)).toBeInTheDocument()
    expect(screen.getByText('1 uncovered block')).toBeInTheDocument()
    const source = screen.getByRole('region', { name: 'Source code with coverage' })
    expect(source.querySelectorAll('[data-coverage="uncovered"]')).toHaveLength(21)
    expect(source.querySelectorAll('[data-coverage="covered"]')).toHaveLength(0)
  })

  it('searches files across directories and keeps only those with gaps', async () => {
    const user = userEvent.setup()
    renderAt('/projects/payments-platform/coverage')
    await user.type(await screen.findByRole('searchbox', { name: 'Search files' }), 'auth')
    const names = () => within(screen.getByRole('table')).getAllByRole('link').map((l) => l.textContent)
    expect(names()).toEqual(['src/api/auth/session.ts', 'src/api/auth/tokens.ts'])
    await user.clear(screen.getByRole('searchbox', { name: 'Search files' }))
    await user.click(screen.getByRole('button', { name: 'With uncovered lines' }))
    await user.click(screen.getByRole('link', { name: 'src/' }))
    expect(await screen.findByRole('link', { name: 'index.ts' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'generated/' })).not.toBeInTheDocument()
  })

  it('shows branches and functions, in totals, per file and on the lines that miss them', async () => {
    const user = userEvent.setup()
    renderAt('/projects/payments-platform/coverage?dir=src/billing')
    expect(await screen.findByText('Branch coverage')).toBeInTheDocument()
    expect(screen.getByText('Function coverage')).toBeInTheDocument()
    const invoice = within(screen.getByRole('table')).getByRole('link', { name: 'invoice.ts' }).closest('tr')!
    // 7 of 16 branches taken, 3 of 4 functions called.
    expect(invoice).toHaveTextContent('43.8% 7/16')
    expect(invoice).toHaveTextContent('75.0% 3/4')

    await user.click(within(invoice).getByRole('link', { name: 'invoice.ts' }))
    expect(await screen.findByText(/7 of 16 branches taken · 3 of 4 functions called/)).toBeInTheDocument()
    expect(screen.getByText('1 uncovered block · 3 lines with untaken branches')).toBeInTheDocument()
    const source = screen.getByRole('region', { name: 'Source code with coverage' })
    // Lines that ran with a branch left over, and branches on lines never run.
    expect(source.querySelectorAll('[data-branches="1/2"]')).toHaveLength(3)
    expect(source.querySelectorAll('[data-branches="0/2"]')).toHaveLength(3)
    expect(source.querySelector('[data-uncalled="step4"]')).toHaveTextContent('ƒ step4 never called')
  })

  it('explains how to get coverage when the analysis has none', async () => {
    renderAt('/projects/docs-site/coverage')
    expect(await screen.findByText('No coverage per file in this analysis')).toBeInTheDocument()
  })
})

describe('Analyses', () => {
  it('shows each analysis’s commit message and scan duration', async () => {
    const user = userEvent.setup()
    renderAt('/analyses')
    expect((await screen.findAllByText('Fix refunds rounding for partial captures')).length).toBeGreaterThan(0)
    await user.click(screen.getAllByRole('link', { name: 'payments-platform' })[0])
    expect(await screen.findByRole('heading', { level: 1, name: '9f3c2a1e7b04' })).toBeInTheDocument()
    expect(screen.getByText('Fix refunds rounding for partial captures')).toBeInTheDocument()
    expect(screen.getByText('scanned in 1m 0s')).toBeInTheDocument()
    expect(screen.getByText('uploaded by mara (token ci-payments-platform)')).toBeInTheDocument()
  })

  it('keeps the list, busy and dimmed, while a filter loads, instead of flashing a placeholder', async () => {
    const user = userEvent.setup()
    renderAt('/analyses', createMockApi(50))
    const list = await screen.findByRole('list', { name: 'Analyses' }, { timeout: 3000 })
    expect(within(list).getAllByRole('listitem')).toHaveLength(16)
    await user.click(screen.getByRole('button', { name: 'Blocking' }))
    // The old results stay on screen, marked busy, until the new ones arrive.
    const kept = screen.getByRole('list', { name: 'Analyses' })
    expect(within(kept).getAllByRole('listitem')).toHaveLength(16)
    const wrapper = kept.closest('[aria-busy]')
    expect(wrapper).toHaveAttribute('aria-busy', 'true')
    expect(wrapper).toHaveClass('sd-refreshing')
    await waitFor(() => expect(within(screen.getByRole('list', { name: 'Analyses' })).getAllByRole('listitem')).toHaveLength(4))
    expect(screen.getByRole('list', { name: 'Analyses' }).closest('[aria-busy="true"]')).toBeNull()
    expect(document.querySelector('.sd-refreshing')).toBeNull()
  })

  it('marks loading placeholders to appear only after a moment', async () => {
    renderAt('/analyses', createMockApi(50))
    const placeholder = await screen.findByText((_, el) => el?.classList.contains('sd-placeholder') ?? false, {}, { timeout: 3000 })
    expect(placeholder).toHaveAttribute('aria-busy', 'true')
    await screen.findByRole('list', { name: 'Analyses' }, { timeout: 3000 })
    expect(document.querySelector('.sd-placeholder')).toBeNull()
  })

  it('lists analyses newest first, filters by gate and project, and pages', async () => {
    const user = userEvent.setup()
    renderAt('/analyses')
    const list = await screen.findByRole('list', { name: 'Analyses' })
    expect(within(list).getAllByRole('listitem')).toHaveLength(16)
    expect(screen.getByText('16 analyses · newest first · every branch')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Blocking' }))
    const failed = within(await screen.findByRole('list', { name: 'Analyses' })).getAllByRole('listitem')
    expect(failed).toHaveLength(4)
    for (const row of failed) expect(row).toHaveTextContent('Gate failed: New vulnerabilities > 0 (+1)')
    await user.selectOptions(screen.getByRole('combobox'), 'billing-service')
    expect(within(await screen.findByRole('list', { name: 'Analyses' })).getAllByRole('listitem')).toHaveLength(1)
    expect(screen.getByRole('button', { name: 'Next' })).toBeDisabled()
  })

  it('shows an analysis: result, what changed, warnings, and its neighbors', async () => {
    const user = userEvent.setup()
    renderAt('/analyses')
    await user.click(within(await screen.findByRole('list', { name: 'Analyses' })).getAllByRole('link', { name: 'payments-platform' })[0])
    expect(await screen.findByText('Analysis · payments-platform')).toBeInTheDocument()
    expect(screen.getByText(/2 of 4 conditions failing/)).toBeInTheDocument()
    expect(screen.getByText('+14')).toBeInTheDocument()
    expect(screen.getByText('2 critical · 5 major')).toBeInTheDocument()
    const introduced = screen.getByRole('region', { name: /Introduced/ })
    expect(within(introduced).getByText('Remove this use of eval().')).toBeInTheDocument()
    expect(within(introduced).getByRole('link', { name: 'js/no-eval' })).toHaveAttribute('href', '/rules#js%2Fno-eval')
    expect(within(introduced).getByRole('link', { name: 'services/checkout-api/handlers.js:88' })).toHaveAttribute(
      'href',
      '/projects/payments-platform/issues?branch=main&file=services%2Fcheckout-api%2Fhandlers.js',
    )
    expect(screen.getByRole('region', { name: 'Warnings' })).toHaveTextContent('skipped, looks minified')
    await user.click(screen.getByRole('link', { name: /^← / }))
    expect(await screen.findByText(/0 of 4 conditions failing/)).toBeInTheDocument()
  })

  it('shows pull requests apart from branches, on the project and its analyses', async () => {
    const user = userEvent.setup()
    renderAt('/projects/billing-service')
    const prs = await screen.findByRole('list', { name: 'Pull requests' })
    expect(within(prs).getAllByRole('listitem')).toHaveLength(1)
    expect(prs).toHaveTextContent('#42fix/refund-rounding → main0 new issues')
    // Not a branch: the branch selector doesn't offer it.
    expect(within(screen.getByRole('combobox')).queryByRole('option', { name: /pr:42/ })).not.toBeInTheDocument()
    await user.click(within(prs).getByRole('link', { name: '#42' }))
    const back = await screen.findByRole('link', { name: 'pull request #42 fix/refund-rounding → main' })
    expect(back).toHaveAttribute('href', '/projects/billing-service#pull-requests')
    expect(screen.getByText('posted on GitHub')).toBeInTheDocument()

    const { unmount } = renderAt('/analyses')
    const list = await screen.findAllByRole('list', { name: 'Analyses' })
    expect(within(list[0]).getByText(/#42 fix\/refund-rounding → main ·/)).toBeInTheDocument()
    unmount()
    // A project without pull requests has no such section.
    renderAt('/projects/payments-platform')
    await screen.findByRole('region', { name: 'History' })
    expect(screen.queryByRole('region', { name: 'Pull requests' })).not.toBeInTheDocument()
  })

  it('links each summary tile to the section it counts', async () => {
    const user = userEvent.setup()
    renderAt('/analyses')
    await user.click(within(await screen.findByRole('list', { name: 'Analyses' })).getAllByRole('link', { name: 'payments-platform' })[0])
    const summary = await screen.findByRole('region', { name: 'Summary' })
    const anchors = within(summary)
      .getAllByRole('link')
      .map((l) => l.getAttribute('href'))
      .filter((h): h is string => !!h?.startsWith('#'))
    expect(anchors).toEqual(expect.arrayContaining(['#introduced', '#fixed', '#warnings']))
    for (const href of anchors) expect(document.getElementById(href.slice(1)), href).not.toBeNull()
  })

  it('is a tab of the project, with only its analyses and no project filter', async () => {
    const user = userEvent.setup()
    renderAt('/projects/billing-service')
    const nav = await screen.findByRole('navigation', { name: 'Project' })
    // Settings is a tab, not a button beside the title.
    expect(screen.getAllByRole('link', { name: 'Settings' })).toHaveLength(1)
    await user.click(within(nav).getByRole('link', { name: 'Analyses' }))
    const list = await screen.findByRole('list', { name: 'Analyses' })
    expect(within(list).getAllByRole('listitem')).toHaveLength(2)
    expect(within(list).queryByRole('link', { name: 'billing-service' })).not.toBeInTheDocument()
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Blocking' })).toBeInTheDocument()
  })

  it('sends a link filtered to one project to that project’s tab', async () => {
    renderAt('/analyses?project=billing-service&gate=passed')
    expect(await screen.findByRole('navigation', { name: 'Project' })).toBeInTheDocument()
    expect(within(await screen.findByRole('list', { name: 'Analyses' })).getAllByRole('listitem')).toHaveLength(1)
  })

  it('is reached from the Overview and from a project', async () => {
    const user = userEvent.setup()
    renderAt('/projects/payments-platform')
    await user.click(await screen.findByRole('link', { name: '9f3c2a1e7' }))
    expect(await screen.findByText('Analysis · payments-platform')).toBeInTheDocument()
  })
})

describe('Fuzzy near-duplicates', () => {
  it('shows advisory locations, similarity and a measure tile only when present', async () => {
    const user = userEvent.setup()
    const { unmount } = renderAt('/analyses/913')
    const card = await screen.findByRole('region', { name: /Fuzzy near-duplicates/ })
    expect(within(card).getByRole('heading', { level: 2 })).toHaveTextContent(/Fuzzy near-duplicates\s*3/)
    expect(card).toHaveTextContent('88.9% similar · advisory')
    expect(card).toHaveTextContent('92.5% similar · advisory')
    expect(card).toHaveTextContent('80.0% similar · advisory')
    expect(card).toHaveTextContent(/separate from exact duplication.*fuzzy duplication condition/)
    expect(card).toHaveTextContent(/normalized tokens.*100%.*configured normalization.*not necessarily byte-for-byte identical/)
    // Copies with the same original span are grouped, original once; the
    // single-copy group says "1 copy" and a differing group doesn't imply one score.
    expect(within(card).getAllByText('Original')).toHaveLength(2)
    expect(within(card).getAllByText('Copy')).toHaveLength(3)
    expect(within(card).getByText('2 copies · differing similarity')).toBeInTheDocument()
    expect(within(card).getByText('1 copy · 80.0% similar')).toBeInTheDocument()
    expect(within(card).getAllByText('src/main/java/com/acme/billing/InvoiceCalculator.java')).toHaveLength(1)
    expect(within(card).getByText('src/main/java/com/acme/billing/InvoiceCalculator.java')).toHaveClass('select-all')
    expect(within(card).getByText('lines 42–58')).toBeInTheDocument()
    expect(within(card).getByText('src/main/java/com/acme/billing/InvoiceBuilder.java')).toBeInTheDocument()
    expect(within(card).getByText('lines 77–93')).toBeInTheDocument()
    expect(within(card).getByText('src/main/java/com/acme/billing/InvoiceValidator.java')).toBeInTheDocument()
    expect(within(card).getByText('lines 11–25')).toBeInTheDocument()
    expect(within(card).getByText('src/main/java/com/acme/billing/TaxRules.java')).toBeInTheDocument()
    expect(within(card).getByText('lines 12–24')).toBeInTheDocument()
    expect(within(card).getByText('src/main/java/com/acme/billing/LedgerTaxRules.java')).toBeInTheDocument()
    expect(within(card).getByText('lines 30–42')).toBeInTheDocument()
    expect(within(card).getByText('88.9% similar · advisory')).toBeInTheDocument()
    expect(within(card).getByText('92.5% similar · advisory')).toBeInTheDocument()
    expect(within(card).getByText('80.0% similar · advisory')).toBeInTheDocument()
    const showButtons = within(card).getAllByRole('button', { name: 'Show code' })
    expect(showButtons).toHaveLength(3)
    // Report first-occurrence order groups the later InvoiceValidator entry
    // beside InvoiceBuilder, before the TaxRules group.
    expect(showButtons[0].closest('li')).toHaveTextContent('InvoiceBuilder.java')
    expect(showButtons[1].closest('li')).toHaveTextContent('InvoiceValidator.java')
    expect(showButtons[2].closest('li')).toHaveTextContent('LedgerTaxRules.java')

    const [measures] = screen.getAllByRole('region', { name: 'Measures' })
    const fuzzyTile = within(measures).getByText('Fuzzy duplication').parentElement!
    expect(fuzzyTile).toHaveTextContent('2.3%')
    expect(fuzzyTile).toHaveTextContent('96 lines')
    await user.click(within(measures).getByRole('button', { name: 'New code' }))
    expect(within(measures).getByText('Fuzzy duplication').parentElement!).toHaveTextContent('1.4%')
    expect(within(measures).getByText('Fuzzy duplication').parentElement!).toHaveTextContent('12 lines')
    unmount()

    // An old/disabled scan has no fuzzy card and no fake fuzzy tile.
    renderAt('/analyses/911')
    expect(await screen.findByText('Analysis · payments-platform')).toBeInTheDocument()
    expect(screen.queryByRole('region', { name: /Fuzzy near-duplicates/ })).not.toBeInTheDocument()
    const [oldMeasures] = screen.getAllByRole('region', { name: 'Measures' })
    expect(within(oldMeasures).queryByText('Fuzzy duplication')).not.toBeInTheDocument()
  })

  it('shows the first 50 groups and first 50 copies in a group until expanded', async () => {
    const user = userEvent.setup()
    const entry = (originalPath: string, copyPath: string): FuzzyDuplication => ({
      level: 'warning',
      original: { path: originalPath, startLine: 1, endLine: 10 },
      copy: { path: copyPath, startLine: 1, endLine: 10 },
      similarityBps: 9000,
      similarityPercent: 90,
    })
    const giantGroup = Array.from({ length: 60 }, (_, i) => entry('src/Giant.java', `src/GiantCopy${i}.java`))
    const otherGroups = Array.from({ length: 59 }, (_, i) => entry(`src/Original${i}.java`, `src/OtherCopy${i}.java`))
    renderAt('/analyses/913', withFuzzyEntries([...giantGroup, ...otherGroups]))
    const card = await screen.findByRole('region', { name: /Fuzzy near-duplicates/ })
    // Headers keep the true totals, not the visible slice.
    expect(within(card).getByRole('heading', { level: 2 })).toHaveTextContent(/Fuzzy near-duplicates\s*119/)
    expect(within(card).getByText('60 copies · 90.0% similar')).toBeInTheDocument()
    // 50 groups (the giant group plus 49 single-copy groups), with the giant group capped at 50 copies.
    expect(within(card).getAllByText('Original')).toHaveLength(50)
    expect(within(card).getAllByRole('button', { name: 'Show code' })).toHaveLength(50 + 49)
    expect(within(card).queryByText('src/Original58.java')).not.toBeInTheDocument()

    await user.click(within(card).getByRole('button', { name: 'Show all 60 copies' }))
    expect(within(card).getAllByRole('button', { name: 'Show code' })).toHaveLength(60 + 49)
    await user.click(within(card).getAllByRole('button', { name: 'Show fewer' })[0])
    expect(within(card).getAllByRole('button', { name: 'Show code' })).toHaveLength(50 + 49)

    await user.click(within(card).getByRole('button', { name: 'Show all 60 groups' }))
    expect(within(card).getAllByText('Original')).toHaveLength(60)
    expect(within(card).getByText('src/Original58.java')).toBeInTheDocument()
    // The giant group stays capped while its own control is collapsed.
    expect(within(card).getAllByRole('button', { name: 'Show code' })).toHaveLength(50 + 59)
    await user.click(within(card).getByRole('button', { name: 'Show fewer' }))
    expect(within(card).getAllByText('Original')).toHaveLength(50)
  })

  it('opens a drawer with both sides’ highlighted source and closes it', async () => {
    const user = userEvent.setup()
    renderAt('/analyses/913')
    const card = await screen.findByRole('region', { name: /Fuzzy near-duplicates/ })
    await user.click(within(card).getAllByRole('button', { name: 'Show code' })[0])
    const dialog = await screen.findByRole('dialog', { name: 'Fuzzy near-duplicate' })
    const original = within(dialog).getByRole('region', { name: 'Original source' })
    const copy = within(dialog).getByRole('region', { name: 'Copy source' })
    expect(original).toHaveTextContent('src/main/java/com/acme/billing/InvoiceCalculator.java')
    expect(original).toHaveTextContent('lines 42–58')
    expect(copy).toHaveTextContent('src/main/java/com/acme/billing/InvoiceBuilder.java')
    expect(copy).toHaveTextContent('lines 77–93')
    const originalCode = await within(original).findByRole('region', { name: 'Original source code' })
    const copyCode = await within(copy).findByRole('region', { name: 'Copy source code' })
    expect(original).toHaveTextContent('Java')
    expect(copy).toHaveTextContent('Java')
    expect(originalCode).toHaveTextContent('// synthetic source line 42')
    expect(copyCode).toHaveTextContent('// synthetic source line 77')
    // The whole displayed spans are highlighted, without faking a severity.
    // Rows live in a scroll-width wrapper so highlights cover the full pane
    // when scrolled horizontally.
    expect(originalCode.firstElementChild).toHaveClass('w-max', 'min-w-full')
    expect(originalCode.firstElementChild?.querySelectorAll('[data-highlighted]')).toHaveLength(17)
    expect(copyCode.querySelectorAll('[data-highlighted]')).toHaveLength(17)
    await user.click(within(dialog).getByRole('button', { name: 'Close' }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('opens Show code for a second copy in a group and for a single-copy group', async () => {
    const user = userEvent.setup()
    renderAt('/analyses/913')
    const card = await screen.findByRole('region', { name: /Fuzzy near-duplicates/ })
    await user.click(within(card).getAllByRole('button', { name: 'Show code' })[1])
    let dialog = await screen.findByRole('dialog', { name: 'Fuzzy near-duplicate' })
    let original = within(dialog).getByRole('region', { name: 'Original source' })
    let copy = within(dialog).getByRole('region', { name: 'Copy source' })
    expect(original).toHaveTextContent('InvoiceCalculator.java')
    expect(original).toHaveTextContent('lines 42–58')
    expect(copy).toHaveTextContent('InvoiceValidator.java')
    expect(copy).toHaveTextContent('lines 11–25')
    await user.click(within(dialog).getByRole('button', { name: 'Close' }))

    await user.click(within(card).getAllByRole('button', { name: 'Show code' })[2])
    dialog = await screen.findByRole('dialog', { name: 'Fuzzy near-duplicate' })
    original = within(dialog).getByRole('region', { name: 'Original source' })
    copy = within(dialog).getByRole('region', { name: 'Copy source' })
    expect(original).toHaveTextContent('TaxRules.java')
    expect(original).toHaveTextContent('lines 12–24')
    expect(copy).toHaveTextContent('LedgerTaxRules.java')
    expect(copy).toHaveTextContent('lines 30–42')
    await user.click(within(dialog).getByRole('button', { name: 'Close' }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('shows loading, retry after an error, and source-unavailable states', async () => {
    const user = userEvent.setup()
    const api = createMockApi(0)
    const real = api.analysisSource
    let calls = 0
    let rejectFirst: (error: Error) => void = () => {}
    const first = new Promise<SourceRange>((_, reject) => {
      rejectFirst = reject
    })
    const analysisSource: SondaApi['analysisSource'] = async (id, range) => {
      if (range.path.endsWith('InvoiceCalculator.java')) {
        if (calls++ === 0) return first
        return real(id, range)
      }
      throw new Error('not found')
    }
    renderAt('/analyses/913', { ...api, analysisSource })
    const card = await screen.findByRole('region', { name: /Fuzzy near-duplicates/ })
    await user.click(within(card).getAllByRole('button', { name: 'Show code' })[0])
    const dialog = await screen.findByRole('dialog', { name: 'Fuzzy near-duplicate' })
    const original = within(dialog).getByRole('region', { name: 'Original source' })
    const copy = within(dialog).getByRole('region', { name: 'Copy source' })
    expect(within(original).getByText('Loading original source…')).toBeInTheDocument()
    expect(await within(copy).findByText(/Source unavailable/)).toBeInTheDocument()

    rejectFirst(new Error('network down'))
    expect(await within(original).findByRole('alert')).toHaveTextContent('network down')
    await user.click(within(original).getByRole('button', { name: 'Retry' }))
    expect(await within(original).findByRole('region', { name: 'Original source code' })).toHaveTextContent('// synthetic source line 42')
  })

  it('shows the project measure tile with fromScan new-code wording, only when present', async () => {
    const user = userEvent.setup()
    const { unmount } = renderAt('/projects/billing-service')
    const [measures] = await screen.findAllByRole('region', { name: 'Measures' })
    const fuzzyTile = within(measures).getByText('Fuzzy duplication').parentElement!
    expect(fuzzyTile).toHaveTextContent('2.3%')
    expect(fuzzyTile).toHaveTextContent('96 fuzzy lines')
    await user.click(within(measures).getByRole('button', { name: 'New code' }))
    expect(within(measures).getByText('Fuzzy duplication').parentElement!).toHaveTextContent('1.4%')
    expect(within(measures).getByText('Fuzzy duplication').parentElement!).toHaveTextContent('fuzzy near-duplicates in lines the scan changed')
    unmount()

    renderAt('/projects/payments-platform')
    await screen.findByRole('heading', { level: 1, name: 'payments-platform' })
    const [other] = screen.getAllByRole('region', { name: 'Measures' })
    expect(within(other).queryByText('Fuzzy duplication')).not.toBeInTheDocument()
  })
})

describe('Components', () => {
  it('lists components across projects, filtered by project, owner and search', async () => {
    const user = userEvent.setup()
    renderAt('/components')
    const table = await screen.findByRole('table')
    expect(within(table).getAllByRole('row').length).toBeGreaterThan(20)
    await user.selectOptions(screen.getByRole('combobox', { name: 'Owner' }), '@checkout')
    const rows = within(screen.getByRole('table')).getAllByRole('row').slice(1)
    for (const row of rows) expect(row).toHaveTextContent('@checkout')
    await user.selectOptions(screen.getByRole('combobox', { name: 'Project' }), 'billing-service')
    expect(within(screen.getByRole('table')).getAllByRole('row').slice(1)).toHaveLength(1)
    await user.type(screen.getByRole('textbox', { name: 'Search components' }), 'nothing-here')
    expect(await screen.findByText('No components match these filters')).toBeInTheDocument()
  })

  it('opens a component from its project, with issues, trend, owners and files', async () => {
    const user = userEvent.setup()
    renderAt('/projects/payments-platform')
    await user.click(await screen.findByRole('link', { name: 'services/' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'services/' })).toBeInTheDocument()
    expect(screen.getByText('Component · payments-platform')).toBeInTheDocument()
    expect(screen.getByRole('navigation', { name: 'payments-platform components' })).toHaveTextContent('packages/')
    expect(screen.getByRole('heading', { name: 'Open issues · 8 weeks' })).toBeInTheDocument()
    expect(screen.getByRole('region', { name: 'Owners' })).toHaveTextContent('@checkout')
    const files = screen.getByRole('region', { name: 'Files' })
    expect(within(files).getAllByRole('link')[0]).toHaveAttribute('href', '/projects/payments-platform/issues?branch=main&file=services%2Finternal%2Fhandlers.go')
    await user.click(within(files).getByRole('button', { name: 'Path' }))
    expect(within(files).getAllByRole('link')[0]).toHaveTextContent('config.go')
    await user.click(screen.getByRole('link', { name: /packages\// }))
    expect(await screen.findByRole('heading', { level: 1, name: 'packages/' })).toBeInTheDocument()
  })
})

describe('Security', () => {
  it('shows open vulnerabilities, what to fix first, risk and where they concentrate', async () => {
    renderAt('/security')
    expect(await screen.findByText(/23 open vulnerabilities in 6 projects/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Triage vulnerabilities' })).toHaveAttribute('href', '/issues?cat=vulnerability')
    const focus = screen.getByRole('region', { name: 'Fix these first' })
    const items = within(focus).getAllByRole('listitem')
    expect(items[0]).toHaveTextContent('Blocker')
    expect(items[items.length - 1]).toHaveTextContent('Major')
    expect(within(focus).getByRole('link', { name: 'js/no-eval' })).toHaveAttribute('href', '/rules#js%2Fno-eval')
    expect(screen.getByRole('region', { name: /Risk · 12 weeks/ })).toHaveTextContent('−')
    expect(screen.getByRole('region', { name: 'High-risk components' })).toHaveTextContent('billing-service/src/')
    expect(screen.getByRole('region', { name: 'Remediation' })).toHaveTextContent('4.2 days')
    const deps = screen.getByRole('region', { name: 'Vulnerable dependencies' })
    expect(deps).toHaveTextContent('2 vulnerable packages in 2 projects')
    expect(within(deps).getByRole('link', { name: 'payments-platform' })).toHaveAttribute('href', '/projects/payments-platform/dependencies')
    expect(deps).toHaveTextContent('fixed in 4.17.21')
    expect(within(focus).getAllByRole('link', { name: 'CWE-798' })[0]).toHaveAttribute('href', 'https://cwe.mitre.org/data/definitions/798.html')
    // The 2025 edition by default, 2021 a click away.
    const owasp = screen.getByRole('region', { name: 'OWASP Top 10' })
    let categories = within(within(owasp).getByRole('list', { name: 'OWASP Top 10 2025 categories' })).getAllByRole('listitem')
    expect(categories).toHaveLength(10)
    expect(categories[4]).toHaveTextContent('A05Injection3')
    expect(categories[6]).toHaveTextContent('A07Authentication Failures11')
    expect(within(categories[6]).getByRole('link', { name: 'js/hardcoded-password' })).toHaveAttribute('href', '/rules#js%2Fhardcoded-password')
    expect(owasp).toHaveTextContent('1 open vulnerability has no category in the 2025 edition')
    await userEvent.setup().click(within(owasp).getByRole('button', { name: '2021' }))
    categories = within(within(owasp).getByRole('list', { name: 'OWASP Top 10 2021 categories' })).getAllByRole('listitem')
    expect(categories[2]).toHaveTextContent('A03Injection3')
  })

  it('reviews vulnerabilities in place, most severe first', async () => {
    const user = userEvent.setup()
    renderAt('/security')
    const review = await screen.findByRole('region', { name: 'To review' })
    const list = await within(review).findByRole('list', { name: 'Vulnerabilities to review' })
    let rows = within(list).getAllByRole('listitem')
    // Open ones only; the confirmed one is already reviewed.
    expect(rows).toHaveLength(4)
    expect(rows[0]).toHaveTextContent('Blocker')
    expect(rows[0]).toHaveTextContent('java/hardcoded-secret')
    expect(review).toHaveTextContent('Reviewed 20%')
    expect(review).toHaveTextContent('4 open · 1 confirmed · 0 accepted · 0 false positive')

    await user.click(within(rows[0]).getByRole('button', { name: 'False positive' }))
    await user.type(within(rows[0]).getByLabelText(/Why is this not a real problem\?/), 'A test key, revoked.')
    await user.click(within(rows[0]).getByRole('button', { name: 'Mark false positive' }))
    expect(await screen.findByRole('status')).toHaveTextContent('Marked false positive')
    await waitFor(() => expect(within(review).getAllByRole('listitem')).toHaveLength(3))
    expect(review).toHaveTextContent('Reviewed 40%')

    const filter = within(review).getByRole('group', { name: 'Review status' })
    await user.click(within(filter).getByRole('button', { name: 'False positive' }))
    // Wait for the reloaded list itself: while it loads, the old rows or none show.
    await waitFor(() => expect(within(review).getAllByRole('listitem')).toHaveLength(1))
    rows = within(review).getAllByRole('listitem')
    expect(rows[0]).toHaveTextContent('“A test key, revoked.”')
    await user.click(within(rows[0]).getByRole('button', { name: 'Reopen' }))
    // No rows also while it reloads, so wait for the empty answer.
    expect(await within(review).findByText('Nothing matches.')).toBeInTheDocument()
    expect(within(review).queryAllByRole('listitem')).toHaveLength(0)

    await user.click(within(filter).getByRole('button', { name: 'To review' }))
    await user.selectOptions(within(review).getByRole('combobox', { name: 'Severity' }), 'blocker')
    await waitFor(() => expect(within(review).getAllByRole('listitem')).toHaveLength(1))
  })
})

describe('Quality gates', () => {
  it('shows each gate with its conditions, projects and evaluations, read-only', async () => {
    const user = userEvent.setup()
    renderAt('/gates')
    const list = await screen.findByRole('list', { name: 'Gates' })
    const [first, second] = within(list).getAllByRole('button')
    expect(first).toHaveTextContent('Default')
    expect(first).toHaveTextContent('sonda default')
    expect(screen.getByRole('region', { name: 'Default' })).toHaveTextContent('Coverage on new code < 80%')
    expect(screen.getByRole('region', { name: 'Configure' })).toHaveTextContent('metric = "new_coverage"')
    await user.click(second)
    expect(screen.getByRole('region', { name: 'Custom gate 1' })).toHaveTextContent('Coverage < 70%')
    expect(screen.getByRole('region', { name: 'Assigned to' })).toHaveTextContent('payments-platform')
    const evaluations = screen.getByRole('list', { name: 'Evaluations, newest first' })
    expect(within(evaluations).getAllByRole('link')).toHaveLength(40)
    expect(screen.getByText('New vulnerabilities > 0', { selector: 'span' })).toBeInTheDocument()
  })

  it('offers fuzzy metrics in gate conditions and labels them with percent', async () => {
    const user = userEvent.setup()
    renderAt('/gates', createMockApi(0))
    await user.click(await screen.findByRole('button', { name: 'New gate' }))
    const editor = screen.getByRole('dialog', { name: 'New gate' })
    await user.selectOptions(within(editor).getByRole('combobox', { name: 'Start from' }), '')
    await user.type(within(editor).getByRole('textbox', { name: 'Gate name' }), 'Fuzzy gate')
    const metric = within(editor).getByRole('combobox', { name: 'Metric 1' })
    expect(within(metric).getByRole('option', { name: 'Fuzzy duplicated lines' })).toBeInTheDocument()
    expect(within(metric).getByRole('option', { name: 'Fuzzy duplication' })).toBeInTheDocument()
    expect(within(metric).getByRole('option', { name: 'Fuzzy duplicated lines on new code' })).toBeInTheDocument()
    expect(within(metric).getByRole('option', { name: 'Fuzzy duplication on new code' })).toBeInTheDocument()
    await user.selectOptions(metric, 'new_fuzzy_duplicated_lines_density')
    await user.clear(within(editor).getByRole('spinbutton', { name: 'Threshold 1' }))
    await user.type(within(editor).getByRole('spinbutton', { name: 'Threshold 1' }), '5')
    expect(within(editor).getByText('%')).toBeInTheDocument()
    await user.click(within(editor).getByRole('button', { name: 'Create' }))
    const card = await screen.findByRole('region', { name: 'Fuzzy gate' })
    expect(card).toHaveTextContent('Fuzzy duplication on new code > 5%')
  })

  it('lets admins create a server gate, choose it for a project, edit it, and refuses deleting it while used', async () => {
    const user = userEvent.setup()
    const api = createMockApi(0)
    renderAt('/gates', api)
    await user.click(await screen.findByRole('button', { name: 'New gate' }))
    const editor = screen.getByRole('dialog', { name: 'New gate' })
    // It starts from the selected gate's conditions.
    expect(within(within(editor).getByRole('list', { name: 'Conditions' })).getAllByRole('listitem')).toHaveLength(4)
    await user.selectOptions(within(editor).getByRole('combobox', { name: 'Start from' }), '')
    await user.type(within(editor).getByRole('textbox', { name: 'Gate name' }), 'Strict')
    await user.selectOptions(within(editor).getByRole('combobox', { name: 'Metric 1' }), 'coverage')
    await user.selectOptions(within(editor).getByRole('combobox', { name: 'Operator 1' }), 'lt')
    await user.clear(within(editor).getByRole('spinbutton', { name: 'Threshold 1' }))
    await user.type(within(editor).getByRole('spinbutton', { name: 'Threshold 1' }), '90')
    await user.click(within(editor).getByRole('button', { name: 'Create' }))
    const strict = await screen.findByRole('region', { name: 'Strict' })
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(strict).toHaveTextContent('On the server · changed by mara')
    expect(strict).toHaveTextContent('Coverage < 90%')
    expect(screen.getByRole('region', { name: 'Assigned to' })).toHaveTextContent('No project uses it yet')

    // A project chooses it in its settings; its page says which gate judged it.
    const { unmount } = renderAt('/projects/payments-platform/settings', api)
    const section = await screen.findByRole('region', { name: 'Quality gate' })
    await waitFor(() => expect(within(section).getAllByRole('option')).toHaveLength(2))
    await user.selectOptions(within(section).getByRole('combobox', { name: 'Quality gate' }), 'Strict · 1 condition')
    await user.click(within(section).getByRole('button', { name: 'Use this gate' }))
    await waitFor(() => expect(screen.getByRole('list', { name: 'Setting changes' })).toHaveTextContent('Quality gate sonda.toml’s → Strict'))
    unmount()
    const project = await api.project('payments-platform')
    expect(project.gate.serverGate).toEqual({ id: 1, name: 'Strict' })
    const list = await api.gates()
    expect(list.gates.find((g) => g.name === 'Strict')?.projects.map((p) => p.project)).toEqual(['payments-platform'])
    expect(list.gates.find((g) => g.name === 'Custom gate 1')?.projects.map((p) => p.project)).toEqual(['billing-service'])

    // In use, it can't be deleted; it can be edited.
    await expect(api.deleteQualityGate(1)).rejects.toThrow('projects use this gate: payments-platform')
    await expect(api.createQualityGate('Strict', [{ metric: 'new_bugs', op: 'gt', threshold: 0 }])).rejects.toThrow('already exists')
    expect(await api.updateQualityGate(1, 'Stricter', [{ metric: 'coverage', op: 'lt', threshold: 95 }])).toEqual({ id: 1, name: 'Stricter', projects: ['payments-platform'] })
  })

  it('shows server gates read-only to members', async () => {
    const api = createMockApi(0)
    await api.createQualityGate('Strict', [{ metric: 'new_bugs', op: 'gt', threshold: 0 }])
    const shell = api.shell
    renderAt('/gates#server-1', { ...api, shell: async () => ({ ...(await shell()), isAdmin: false }) })
    const strict = await screen.findByRole('region', { name: 'Strict' })
    expect(within(strict).queryByRole('button')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'New gate' })).not.toBeInTheDocument()
  })

  it('says so for an unknown address', async () => {
    renderAt('/nowhere')
    expect(await screen.findByRole('heading', { name: 'Page not found' })).toBeInTheDocument()
  })
})

describe('Tokens', () => {
  it('generates a token in a drawer, shows its secret once, and revokes it', async () => {
    const user = userEvent.setup()
    renderAt('/account')
    const card = await screen.findByRole('region', { name: 'Tokens' })
    await user.click(within(card).getByRole('button', { name: 'Generate token' }))
    const drawer = await screen.findByRole('dialog', { name: 'Generate a token' })
    // Project analysis is the default type, with 30 days preselected.
    expect(within(drawer).getByRole('combobox', { name: 'Expires in' })).toHaveValue('30')
    await user.type(within(drawer).getByRole('textbox', { name: 'Name' }), 'ci-billing')
    await user.type(within(drawer).getByRole('textbox', { name: 'Project key' }), 'billing-service')
    await user.click(within(drawer).getByRole('button', { name: 'Generate' }))
    const shown = await screen.findByRole('dialog', { name: 'Copy “ci-billing”' })
    expect(shown).toHaveTextContent('It won’t be shown again.')
    expect(within(shown).getByRole('status', { name: 'New token' })).toHaveTextContent(/^sonda_p_[a-z2-7]{52}$/)
    const row = await within(card).findByRole('row', { name: 'Token ci-billing' })
    expect(row).toHaveTextContent('Project analysis')
    expect(row).toHaveTextContent('billing-service')
    // The list never shows the secret, only its first characters.
    expect(row.textContent).not.toMatch(/sonda_p_[a-z2-7]{52}/)
    await user.click(within(shown).getByRole('button', { name: 'Done' }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    await user.click(within(row).getByRole('button', { name: 'Revoke' }))
    await waitFor(() => expect(within(card).getByRole('row', { name: 'Token ci-billing' })).toHaveTextContent('Revoked'))
  })

  it('asks for a project only for project analysis tokens', async () => {
    const user = userEvent.setup()
    renderAt('/account')
    const card = await screen.findByRole('region', { name: 'Tokens' })
    await user.click(within(card).getByRole('button', { name: 'Generate token' }))
    const drawer = await screen.findByRole('dialog', { name: 'Generate a token' })
    await user.selectOptions(within(drawer).getByRole('combobox', { name: /Type/ }), 'user')
    expect(within(drawer).queryByRole('textbox', { name: 'Project key' })).not.toBeInTheDocument()
    expect(within(drawer).getByText(/Acts as you/)).toBeInTheDocument()
    await user.selectOptions(within(drawer).getByRole('combobox', { name: 'Expires in' }), 'none')
    await user.type(within(drawer).getByRole('textbox', { name: 'Name' }), 'scripts-forever')
    await user.click(within(drawer).getByRole('button', { name: 'Generate' }))
    expect(await within(card).findByRole('row', { name: 'Token scripts-forever' })).toHaveTextContent('No expiry')
  })

  it('lets admins see and revoke everyone’s tokens', async () => {
    const user = userEvent.setup()
    renderAt('/admin/tokens')
    expect(await screen.findByRole('heading', { level: 1, name: 'Tokens' })).toBeInTheDocument()
    const row = await screen.findByRole('row', { name: 'Token ci-payments' })
    expect(row).toHaveTextContent('mara')
    expect(screen.getByRole('row', { name: 'Token old-script' })).toHaveTextContent('Expired')
    await user.click(within(row).getByRole('button', { name: 'Revoke' }))
    await waitFor(() => expect(screen.getByRole('row', { name: 'Token ci-payments' })).toHaveTextContent('Revoked'))
  })

  it('lets admins generate a token for another user, such as a CI service user', async () => {
    const user = userEvent.setup()
    renderAt('/admin/tokens')
    const open = async () => {
      await user.click(await screen.findByRole('button', { name: 'Generate token' }))
      const drawer = await screen.findByRole('dialog', { name: 'Generate a token' })
      await user.type(within(drawer).getByLabelText('Name'), 'ci-shop')
      await user.type(within(drawer).getByLabelText('Project key'), 'shop')
      return drawer
    }
    let drawer = await open()
    // Whose it is must be chosen.
    expect(within(drawer).getByRole('button', { name: 'Generate' })).toBeDisabled()
    await user.selectOptions(within(drawer).getByLabelText('Owner'), 'dev')
    await user.click(within(drawer).getByRole('button', { name: 'Generate' }))
    const shown = await screen.findByRole('dialog', { name: 'Copy “ci-shop”' })
    expect(shown).toHaveTextContent('For dev. It won’t be shown again.')
    const row = await screen.findByRole('row', { name: 'Token ci-shop' })
    expect(row).toHaveTextContent('dev')
    expect(row).toHaveTextContent('generated by mara')
    await user.click(within(shown).getByRole('button', { name: 'Done' }))
    // The same name again for the same owner is refused, in the drawer.
    drawer = await open()
    await user.selectOptions(within(drawer).getByLabelText('Owner'), 'dev')
    await user.click(within(drawer).getByRole('button', { name: 'Generate' }))
    expect(await within(drawer).findByRole('alert')).toHaveTextContent('dev already has a token with this name')
  })
})

describe('Signing in', () => {
  it('requires a username and password when the server requires them to read', async () => {
    const user = userEvent.setup()
    renderAt('/rules', createMockApi(0, { signedIn: false, readsRequireAuth: true }))
    expect(await screen.findByRole('heading', { name: 'Sign in to sonda' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Continue read-only' })).not.toBeInTheDocument()
    await user.type(screen.getByLabelText('Username'), 'dev')
    await user.type(screen.getByLabelText('Password'), 'wrong password')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid username or password')
    await user.clear(screen.getByLabelText('Password'))
    await user.type(screen.getByLabelText('Password'), MOCK_PASSWORD)
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'Rules' })).toBeInTheDocument()
    // A member sees no administration.
    expect(screen.queryByRole('link', { name: /Administration/ })).not.toBeInTheDocument()
    expect(screen.getByRole('link', { name: /Dev Patel/ })).toHaveAttribute('href', '/account')
  })

  it('lets a viewer continue read-only where reads are open, and sign out', async () => {
    const user = userEvent.setup()
    renderAt('/rules', createMockApi(0, { signedIn: false, readsRequireAuth: false }))
    await user.click(await screen.findByRole('button', { name: 'Continue read-only' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'Rules' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Sign out' })).not.toBeInTheDocument()
  })

  it('signs out back to the sign-in page', async () => {
    const user = userEvent.setup()
    renderAt('/rules')
    await user.click(await screen.findByRole('button', { name: 'Sign out' }))
    expect(await screen.findByRole('heading', { name: 'Sign in to sonda' })).toBeInTheDocument()
  })
})

describe('Users', () => {
  it('lets an admin add users in a drawer and refuses to remove the last admin', async () => {
    const user = userEvent.setup()
    renderAt('/admin')
    expect(await screen.findByRole('cell', { name: /Dev Patel/ })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Add user' }))
    const drawer = screen.getByRole('dialog', { name: 'Add a user' })
    await user.type(within(drawer).getByLabelText('Username'), 'bob')
    await user.type(within(drawer).getByLabelText('Display name'), 'Bob Builder')
    // A typed password stays hidden.
    expect(within(drawer).getByLabelText('Initial password')).toHaveAttribute('type', 'password')
    await user.type(within(drawer).getByLabelText('Initial password'), 'a long enough one')
    await user.click(within(drawer).getByRole('button', { name: 'Add user' }))
    expect(await screen.findByRole('status')).toHaveTextContent('Created bob')
    // Its password was typed here, so there's nothing to show again.
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(await screen.findByRole('cell', { name: /Bob Builder/ })).toBeInTheDocument()
    // Mara is the only admin: demoting her is refused, and says why.
    await user.selectOptions(screen.getByLabelText('Role of mara'), 'member')
    expect(await screen.findByRole('alert')).toHaveTextContent('last active admin')
  })

  it('adds a service user without a password, to own CI tokens', async () => {
    const user = userEvent.setup()
    renderAt('/admin')
    await screen.findByRole('cell', { name: /Dev Patel/ })
    await user.click(screen.getByRole('button', { name: 'Add user' }))
    const drawer = screen.getByRole('dialog', { name: 'Add a user' })
    await user.type(within(drawer).getByLabelText('Username'), 'ci')
    await user.type(within(drawer).getByLabelText('Display name'), 'CI pipelines')
    await user.click(within(drawer).getByRole('checkbox', { name: /Service user/ }))
    expect(within(drawer).queryByLabelText('Initial password')).not.toBeInTheDocument()
    expect(within(drawer).getByLabelText('Role')).toBeDisabled()
    await user.click(within(drawer).getByRole('button', { name: 'Add user' }))
    const status = await screen.findByRole('status')
    expect(status).toHaveTextContent('Created ci, a service user. Generate its CI tokens under Tokens.')
    const row = (await screen.findByRole('cell', { name: /CI pipelines/ })).closest('tr')!
    expect(row).toHaveTextContent('Service user · can’t sign in')
    expect(within(row).getByRole('button', { name: 'Set password' })).toBeInTheDocument()
    // Admins have to be able to sign in.
    expect(within(row).getByRole('option', { name: 'Admin' })).toBeDisabled()
    // The notice leads to the Tokens tab, where it can own a token.
    await user.click(within(status).getByRole('link', { name: 'Tokens' }))
    await user.click(await screen.findByRole('button', { name: 'Generate token' }))
    const tokens = await screen.findByRole('dialog', { name: 'Generate a token' })
    await waitFor(() => expect(within(within(tokens).getByLabelText('Owner')).getByRole('option', { name: 'ci' })).toBeInTheDocument())
  })

  it('generates an initial password, and shows it once more after adding the user', async () => {
    const user = userEvent.setup()
    const api = createMockApi(0)
    const created = vi.spyOn(api, 'createUser')
    renderAt('/admin', api)
    await user.click(await screen.findByRole('button', { name: 'Add user' }))
    const drawer = screen.getByRole('dialog', { name: 'Add a user' })
    await user.type(within(drawer).getByLabelText('Username'), 'bob')
    await user.type(within(drawer).getByLabelText('Display name'), 'Bob Builder')
    const field = within(drawer).getByLabelText('Initial password')
    expect(within(drawer).getByRole('button', { name: 'Add user' })).toBeDisabled()
    await user.click(within(drawer).getByRole('button', { name: 'Generate' }))
    // Shown, so it can be copied, and long enough.
    expect(field).toHaveAttribute('type', 'text')
    const password = (field as HTMLInputElement).value
    expect(password).toMatch(/^[A-HJ-NP-Za-km-z2-9]{5}(-[A-HJ-NP-Za-km-z2-9]{5}){3}$/)
    // Generating again replaces it.
    await user.click(within(drawer).getByRole('button', { name: 'Generate' }))
    expect((field as HTMLInputElement).value).not.toBe(password)
    const final = (field as HTMLInputElement).value
    await user.click(within(drawer).getByRole('button', { name: 'Add user' }))
    expect(created).toHaveBeenCalledWith({ username: 'bob', displayName: 'Bob Builder', role: 'member', password: final })
    const added = await screen.findByRole('dialog', { name: 'Added bob' })
    expect(within(added).getByRole('status', { name: 'Password for bob' })).toHaveTextContent(final)
    expect(screen.getByText(/^Created bob\./)).toBeInTheDocument()
    await user.click(within(added).getByRole('button', { name: 'Done' }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(await screen.findByRole('cell', { name: /Bob Builder/ })).toBeInTheDocument()
  })

  it('hides a generated password again once it is edited by hand', async () => {
    const user = userEvent.setup()
    renderAt('/admin')
    await user.click(await screen.findByRole('button', { name: 'Add user' }))
    const drawer = screen.getByRole('dialog', { name: 'Add a user' })
    await user.click(within(drawer).getByRole('button', { name: 'Generate' }))
    const field = within(drawer).getByLabelText('Initial password')
    expect(field).toHaveAttribute('type', 'text')
    await user.type(field, 'x')
    expect(field).toHaveAttribute('type', 'password')
  })

  it('splits administration into tabs, each its own address', async () => {
    const user = userEvent.setup()
    renderAt('/admin')
    const tabs = await screen.findByRole('navigation', { name: 'Administration' })
    expect(within(tabs).getAllByRole('link').map((l) => [l.textContent, l.getAttribute('href')])).toEqual([
      ['Users', '/admin'],
      ['Tokens', '/admin/tokens'],
      ['GitHub', '/admin/github'],
      ['Deleted projects', '/admin/deleted-projects'],
    ])
    expect(within(tabs).getByRole('link', { name: 'Users' })).toHaveAttribute('aria-current', 'page')
    expect(screen.getByRole('heading', { level: 1, name: 'Users' })).toBeInTheDocument()
    await user.click(within(tabs).getByRole('link', { name: 'GitHub' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'GitHub' })).toBeInTheDocument()
    expect(within(screen.getByRole('navigation', { name: 'Administration' })).getByRole('link', { name: 'GitHub' })).toHaveAttribute('aria-current', 'page')
    expect(screen.queryByRole('table', { name: 'Users' })).not.toBeInTheDocument()
  })

  it('sends the old section links to their tabs', async () => {
    renderAt('/admin#github')
    expect(await screen.findByRole('heading', { level: 1, name: 'GitHub' })).toBeInTheDocument()
    expect(await screen.findByRole('region', { name: 'GitHub App' })).toBeInTheDocument()
  })

  it('keeps administration from members', async () => {
    const user = userEvent.setup()
    renderAt('/admin', createMockApi(0, { signedIn: false, readsRequireAuth: true }))
    await user.type(await screen.findByLabelText('Username'), 'dev')
    await user.type(screen.getByLabelText('Password'), MOCK_PASSWORD)
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByText('Admins only.')).toBeInTheDocument()
    expect(screen.queryByRole('navigation', { name: 'Administration' })).not.toBeInTheDocument()
  })

  it('changes your own password', async () => {
    const user = userEvent.setup()
    renderAt('/account')
    await user.type(await screen.findByLabelText('Current password'), MOCK_PASSWORD)
    await user.type(screen.getByLabelText('New password'), 'an even better one')
    await user.type(screen.getByLabelText('Repeat the new password'), 'an even better one')
    await user.click(screen.getByRole('button', { name: 'Change password' }))
    expect(await screen.findByRole('status')).toHaveTextContent('Password changed')
  })
})

describe('Overview', () => {
  it('shows what a server knows, and only that', async () => {
    const user = userEvent.setup()
    const api = createMockApi(0)
    const real = api.overview!
    // What sonda-server returns: no teams, no coverage, no commit messages,
    // and no drill-down data yet.
    const overview: SondaApi['overview'] = async (scope, range) => {
      const o = await real(scope, range)
      return {
        ...o,
        teams: false,
        summary: { ...o.summary, components: null },
        health: { ...o.health, delta: null, dimensions: o.health.dimensions.map((d) => (d.label === 'Coverage' ? { ...d, level: null, score: null } : d)) },
        projects: o.projects.map((p) => ({ ...p, coverage: null, components: undefined })),
        recent: o.recent.map((r) => ({ ...r, message: null, duration: null })),
      }
    }
    renderAt('/', { ...api, overview, drill: undefined })
    const metrics = await screen.findByRole('region', { name: 'Key metrics' })
    expect(screen.queryByRole('button', { name: 'My team' })).not.toBeInTheDocument()
    expect(screen.queryByText(/components ·/)).not.toBeInTheDocument()
    const coverage = screen.getAllByRole('button').find((b) => b.textContent?.startsWith('Coverage'))
    expect(coverage).toHaveTextContent('No data')
    // No comparison is shown, so no "vs 90 days ago" either.
    expect(screen.queryByText(/days ago$/)).not.toBeInTheDocument()
    // Without drill-down data, a metric opens the issues it is about.
    await user.click(within(metrics).getByRole('button', { name: /^Vulnerabilities/ }))
    // The banner exists only once the Issues page has loaded (not its skeleton).
    expect(await screen.findByRole('status')).toHaveTextContent('Showing vulnerabilities')
  })

  it('drills into a metric, then into the issues of one file', async () => {
    const user = userEvent.setup()
    const api = createMockApi(0)
    const real = api.drill!
    // As sonda-server answers: no owners recorded.
    const drill: SondaApi['drill'] = async (metric, scope) => {
      const d = await real(metric, scope)
      return { ...d, items: d.items.map((i) => ({ ...i, owner: null })) }
    }
    renderAt('/', { ...api, drill })
    const metrics = await screen.findByRole('region', { name: 'Key metrics' })
    await user.click(within(metrics).getByRole('button', { name: /^Vulnerabilities/ }))
    const dialog = await screen.findByRole('dialog')
    const first = await within(dialog).findByRole('button', { expanded: true })
    expect(first).not.toHaveTextContent('·')
    await user.click(within(dialog).getAllByRole('button', { name: /repo\.go/ })[0])
    expect(await screen.findByRole('status')).toHaveTextContent('repo.go')
  })

  it('drills into coverage, then into a project’s report or a file’s lines', async () => {
    const user = userEvent.setup()
    renderAt('/')
    const metrics = await screen.findByRole('region', { name: 'Key metrics' })
    await user.click(within(metrics).getByRole('button', { name: /^Coverage/ }))
    const dialog = await screen.findByRole('dialog')
    // The lowest covered project's report.
    await user.click(await within(dialog).findByRole('button', { name: 'Open ml-feature-store’s coverage report →' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'Coverage' })).toBeInTheDocument()
    expect(screen.getByText(/^ml-feature-store · main/)).toBeInTheDocument()
  })

  it('opens a file’s coverage from the coverage drill-down', async () => {
    const user = userEvent.setup()
    renderAt('/')
    const metrics = await screen.findByRole('region', { name: 'Key metrics' })
    await user.click(within(metrics).getByRole('button', { name: /^Coverage/ }))
    const dialog = await screen.findByRole('dialog')
    await user.click(await within(dialog).findByRole('button', { name: /backfill\.py/ }))
    expect(await screen.findByRole('heading', { level: 1, name: 'backfill.py' })).toBeInTheDocument()
    expect(screen.getByText('feature_store/ingest/backfill.py')).toBeInTheDocument()
  })

  it('opens a new issue from Where to focus, not every critical issue', async () => {
    const user = userEvent.setup()
    renderAt('/')
    await user.click(await screen.findByRole('button', { name: /Live Stripe secret committed to billing-service/ }))
    // The Issues page, filtered to that file's blockers, with the issue open.
    expect(await screen.findByText(/Showing on main · blocker · src\/main\/java\/com\/acme\/billing\/config\/StripeConfig\.java/)).toBeInTheDocument()
    expect(within(screen.getByRole('navigation', { name: 'Project' })).getByRole('link', { name: 'Issues' })).toHaveAttribute('aria-current', 'page')
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    const list = await screen.findByRole('list', { name: 'Issues' })
    expect(within(list).getAllByRole('listitem')).toHaveLength(1)
    expect(within(within(list).getByRole('listitem')).getByRole('button', { current: true })).toHaveTextContent('Live Stripe secret key hard-coded')
  })

  it('says so honestly when the server has no overview yet', async () => {
    const api = createMockApi(0)
    renderAt('/', { ...api, overview: undefined, drill: undefined })
    expect(await screen.findByText('Trends, ratings and the quality-gate history come next.')).toBeInTheDocument()
    expect(screen.queryByRole('region', { name: 'Key metrics' })).not.toBeInTheDocument()
  })

  it('colors each metric by how its value stands, not by its trend', async () => {
    renderAt('/')
    const metrics = await screen.findByRole('region', { name: 'Key metrics' })
    const tone = (label: string) => within(metrics).getByRole('button', { name: new RegExp(`^${label} `) }).dataset.tone
    // 47 blocker or critical issues, 72.4% coverage, 3.1% duplication.
    expect([tone(String.raw`Blocker \+ critical`), tone('Coverage'), tone('Duplication')]).toEqual(['crit', 'warn', 'warn'])
  })

  it('opens the drill-down drawer from a metric and closes it with Escape', async () => {
    const user = userEvent.setup()
    renderAt('/')
    const metrics = await screen.findByRole('region', { name: 'Key metrics' })
    await user.click(within(metrics).getByRole('button', { name: /^Vulnerabilities 23/ }))
    const dialog = await screen.findByRole('dialog')
    expect(await within(dialog).findByRole('heading', { name: '23 open vulnerabilities' })).toBeInTheDocument()
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
  })

  it('reloads for the selected scope', async () => {
    const user = userEvent.setup()
    renderAt('/')
    await screen.findByRole('region', { name: 'Key metrics' })
    await user.click(screen.getByRole('button', { name: 'My team' }))
    const metrics = await screen.findByRole('region', { name: 'Key metrics' })
    expect(within(metrics).getByRole('button', { name: /^Gate pass rate 67%/ })).toBeInTheDocument()
  })

  it('expands monorepos into components', async () => {
    const user = userEvent.setup()
    renderAt('/')
    const table = await screen.findByRole('table')
    expect(within(table).getByText('services/checkout-api')).toBeInTheDocument()
    await user.click(within(table).getByText('payments-platform'))
    expect(within(table).queryByText('services/checkout-api')).not.toBeInTheDocument()
  })
})

describe('Rule settings', () => {
  it('shows a project\u2019s rules, only for its languages, with their state there', async () => {
    const user = userEvent.setup()
    renderAt('/projects/payments-platform')
    // The project page's Rules section, after Dependencies.
    const section = await screen.findByRole('region', { name: 'Rules' })
    expect(await within(section).findByText(/off \(/)).toHaveTextContent('1 off (1 in sonda.toml)')
    expect(section).toHaveTextContent('profile sonda way (the default)')
    await user.click(within(section).getByRole('link', { name: 'All 10 →' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'Rules' })).toBeInTheDocument()
    // Go, Rust, TypeScript and Python: not the two Java rules.
    const list = screen.getByRole('listbox', { name: 'Rules' })
    expect(within(list).getAllByRole('option')).toHaveLength(10)
    expect(within(list).queryByRole('option', { name: /hard-coded/i })).not.toBeInTheDocument()
    expect(screen.getByText(/rules for/)).toHaveTextContent('profile sonda way (the default)')
    const unchecked = within(list).getByRole('option', { name: /Returned errors should be checked/ })
    expect(unchecked).toHaveTextContent('off(sonda.toml)')
    await user.click(unchecked)
    const here = screen.getByRole('region', { name: 'In this project' })
    expect(here).toHaveTextContent("Off · The repository's sonda.toml")
    // Filter by state.
    await user.click(screen.getByRole('button', { name: 'Off' }))
    expect(within(list).getAllByRole('option')).toHaveLength(1)
    await user.click(screen.getByRole('button', { name: 'Off' }))
    // The repository's own settings, and when they changed.
    const toml = screen.getByRole('region', { name: "The repository's sonda.toml" })
    expect(toml).toHaveTextContent('1 disabled, 1 enabled, 1 severity changed')
    expect(within(toml).getByRole('list', { name: 'Changes in sonda.toml' })).toHaveTextContent('go/unchecked-errorturned off')
    // Where its rules don't report, and when that changed.
    expect(toml).toHaveTextContent('1 ignore by path')
    const ignored = within(toml).getByRole('list', { name: 'Ignored by path' })
    expect(ignored).toHaveTextContent('py/broad-exceptnot reported indb/legacy/**, **/*_generated.py')
    expect(toml).toHaveTextContent(/set aside, not counted as fixed/)
    expect(within(toml).getByRole('list', { name: 'Changes in sonda.toml' })).toHaveTextContent('py/broad-exceptignored in some paths')
  })

  it('lets admins disable and enable a rule for one project', async () => {
    const user = userEvent.setup()
    renderAt('/projects/payments-platform/rules#go%2Fsql-string-concat')
    const here = await screen.findByRole('region', { name: 'In this project' })
    expect(here).toHaveTextContent('On · Default')
    await user.type(within(here).getByLabelText('Why, for go/sql-string-concat'), 'Covered by our ORM.')
    await user.click(within(here).getByRole('button', { name: 'Disable rule' }))
    await waitFor(() => expect(screen.getByRole('region', { name: 'In this project' })).toHaveTextContent('Off · This project, over its profile'))
    expect(screen.getByRole('region', { name: 'In this project' })).toHaveTextContent('by mara')
    expect(screen.getByRole('region', { name: 'In this project' })).toHaveTextContent('“Covered by our ORM.”')
    expect(screen.getByText(/left out while it's off/)).toHaveTextContent('1 left out')
    await user.click(screen.getByRole('button', { name: 'Follow the profile' }))
    await waitFor(() => expect(screen.getByRole('region', { name: 'In this project' })).toHaveTextContent('On · Default'))
    // The profile it uses.
    await user.selectOptions(screen.getByLabelText('Rule profile'), 'sonda way')
    await waitFor(() => expect(screen.getByText(/rules for/)).toHaveTextContent(/profile sonda way$/))
  })

  it('says when the repository\u2019s settings are unknown, and is read-only for members', async () => {
    const api = createMockApi(0)
    const shell = api.shell
    renderAt('/projects/billing-service/rules', { ...api, shell: async () => ({ ...(await shell()), isAdmin: false }) })
    const toml = await screen.findByRole('region', { name: "The repository's sonda.toml" })
    expect(toml).toHaveTextContent('Unknown: the latest analysis came from an older sonda')
    const here = screen.getByRole('region', { name: 'In this project' })
    expect(within(here).queryByRole('button')).not.toBeInTheDocument()
    expect(screen.queryByLabelText('Rule profile')).not.toBeInTheDocument()
  })

  it('lets admins turn a rule off in the default profile, and shows where it\u2019s off', async () => {
    const user = userEvent.setup()
    renderAt('/rules#go%2Fsql-string-concat')
    const where = await screen.findByRole('region', { name: "Where it's off" })
    expect(where).toHaveTextContent('On in every project.')
    await user.type(within(where).getByLabelText("Why it's off"), 'Too noisy for us.')
    await user.click(within(where).getByRole('button', { name: 'Turn off in the default profile' }))
    await waitFor(() => expect(screen.getByRole('region', { name: "Where it's off" })).toHaveTextContent('Off in the default profile'))
    const after = screen.getByRole('region', { name: "Where it's off" })
    expect(after).toHaveTextContent('by mara')
    expect(after).toHaveTextContent('“Too noisy for us.”')
    expect(after).toHaveTextContent('In profiles: Server settings (off)')
    expect(screen.getByRole('option', { name: /SQL queries should not be built/ })).toHaveTextContent('off in the default profile')
    // A sonda.toml turns this one off in a project.
    await user.click(screen.getByRole('option', { name: /Returned errors should be checked/ }))
    expect(await screen.findByRole('region', { name: "Where it's off" })).toHaveTextContent('Off in 1 project: 1 by their sonda.toml, 0 on the server.')
  })

  it('shows in how many projects a sonda.toml leaves a rule out of some paths', async () => {
    renderAt('/rules#py%2Fbroad-except')
    const where = await screen.findByRole('region', { name: "Where it's off" })
    expect(where).toHaveTextContent('Not reported in some paths in 1 project, by their sonda.toml. It still runs there.')
    await userEvent.setup().click(screen.getByRole('option', { name: /Returned errors should be checked/ }))
    expect(await screen.findByRole('region', { name: "Where it's off" })).not.toHaveTextContent('Not reported in some paths')
  })
})

describe('Project settings', () => {
  it('lets admins name a project and choose its main branch, from its page', async () => {
    const user = userEvent.setup()
    const api = createMockApi(0)
    renderAt('/projects/payments-platform', api)
    await user.click(await screen.findByRole('link', { name: 'Settings' }))
    const general = await screen.findByRole('region', { name: 'General' })
    expect(screen.getByRole('region', { name: 'Changes' })).toHaveTextContent('No changes yet.')

    const name = within(general).getByRole('textbox', { name: 'Display name' })
    expect(within(general).getByRole('button', { name: 'Save name' })).toBeDisabled()
    await user.type(name, '  Payments platform ')
    await user.click(within(general).getByRole('button', { name: 'Save name' }))
    await waitFor(() => expect(screen.getByRole('list', { name: 'Setting changes' })).toHaveTextContent('Named “Payments platform”by mara'))

    // Choosing another branch says what changes before it's saved.
    await user.selectOptions(within(general).getByRole('combobox', { name: 'Main branch' }), 'release/2.4')
    expect(within(general).getByRole('status')).toHaveTextContent('Every screen counts release/2.4 instead of main at once')
    await user.click(within(general).getByRole('button', { name: 'Make it the main branch' }))
    await waitFor(() => expect(within(screen.getByRole('list', { name: 'Setting changes' })).getAllByRole('listitem')[0]).toHaveTextContent('Main branch main → release/2.4'))
    expect(within(general).queryByRole('status')).not.toBeInTheDocument()

    // The project's page and the list show the name, with the key under it.
    await user.click(screen.getByRole('link', { name: 'Payments platform' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'Payments platform' })).toBeInTheDocument()
    expect(screen.getByRole('combobox')).toHaveValue('release/2.4')
    const list = await api.projects()
    expect(list.projects.find((p) => p.key === 'payments-platform')).toMatchObject({ name: 'Payments platform', mainBranch: 'release/2.4' })
  })

  it('lets admins delete a project by typing its key, then allow the key again', async () => {
    const user = userEvent.setup()
    const api = createMockApi(0)
    renderAt('/projects/mobile-bff/settings', api)
    const danger = await screen.findByRole('region', { name: 'Danger zone' })
    expect(danger).toHaveTextContent('its 15 analyses on 2 branches')
    const confirm = within(danger).getByRole('textbox', { name: "Type the project's key to confirm" })
    const button = within(danger).getByRole('button', { name: 'Delete this project' })
    await user.type(confirm, 'mobile')
    expect(button).toBeDisabled()
    await user.type(confirm, '-bff')
    await user.click(button)

    // Gone from the projects, and its key refused.
    expect(await screen.findByRole('heading', { level: 1, name: 'Projects' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'mobile-bff' })).not.toBeInTheDocument()
    await expect(api.project('mobile-bff')).rejects.toThrow('not found')
    await expect(api.createToken({ name: 'ci', type: 'project_analysis', project: 'mobile-bff', expiresInDays: 30 })).rejects.toThrow('"mobile-bff" was deleted by mara')

    await user.click(within(screen.getByRole('complementary', { name: 'Primary' })).getByRole('link', { name: /Administration/ }))
    await user.click(within(await screen.findByRole('navigation', { name: 'Administration' })).getByRole('link', { name: 'Deleted projects' }))
    const list = await screen.findByRole('list', { name: 'Deleted projects' })
    expect(list).toHaveTextContent('mobile-bff15 analyses · deleted by mara')
    expect(list).toHaveTextContent('Uploads refused')
    await user.click(within(list).getByRole('button', { name: 'Allow the key again' }))
    await waitFor(() => expect(screen.getByRole('list', { name: 'Deleted projects' })).toHaveTextContent('allowed again by mara'))
    expect(within(screen.getByRole('list', { name: 'Deleted projects' })).queryByRole('button')).not.toBeInTheDocument()
  })

  it('links a project to its GitHub repository', async () => {
    const user = userEvent.setup()
    renderAt('/projects/payments-platform/settings')
    const github = await screen.findByRole('region', { name: 'GitHub' })
    expect(within(github).queryByRole('status')).not.toBeInTheDocument()
    await user.type(within(github).getByRole('textbox', { name: 'GitHub repository' }), 'acme')
    await user.click(within(github).getByRole('button', { name: 'Save repository' }))
    expect(await within(github).findByRole('alert')).toHaveTextContent('"acme" is not a GitHub repository: use owner/name')
    await user.type(within(github).getByRole('textbox', { name: 'GitHub repository' }), '/payments')
    await user.click(within(github).getByRole('button', { name: 'Save repository' }))
    await waitFor(() => expect(screen.getByRole('list', { name: 'Setting changes' })).toHaveTextContent('GitHub repository none → acme/payments'))
  })

  it('is read-only for members', async () => {
    const api = createMockApi(0)
    const shell = api.shell
    renderAt('/projects/payments-platform/settings', { ...api, shell: async () => ({ ...(await shell()), isAdmin: false }) })
    const general = await screen.findByRole('region', { name: 'General' })
    expect(screen.queryByRole('region', { name: 'Danger zone' })).not.toBeInTheDocument()
    expect(within(general).queryByRole('textbox')).not.toBeInTheDocument()
    expect(within(general).queryByRole('button')).not.toBeInTheDocument()
    expect(general).toHaveTextContent('None: screens show the key.')
    expect(screen.getByRole('heading', { level: 1, name: 'Settings' }).parentElement).toHaveTextContent('only admins can change these')
  })
})

describe('Quality profiles', () => {
  it('lets admins create a profile, set its rules, copy, rename, make it the default and delete it', async () => {
    const user = userEvent.setup()
    renderAt('/quality-profiles')
    const list = await screen.findByRole('list', { name: 'Profiles' })
    expect(within(list).getByRole('button', { name: /sonda way/ })).toHaveTextContent('sonda waydefaultbuilt in')
    // The built-in profile is the catalog's defaults: nothing to change.
    const profile = screen.getByRole('region', { name: 'sonda way' })
    expect(within(profile).queryByRole('button', { name: 'Rename' })).not.toBeInTheDocument()
    expect(within(profile).queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Turn off' })).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'New profile' }))
    let drawer = screen.getByRole('dialog', { name: 'New profile' })
    await user.type(within(drawer).getByLabelText('Name'), 'Strict')
    await user.click(within(drawer).getByRole('button', { name: 'Create' }))
    expect(await screen.findByRole('region', { name: 'Strict' })).toHaveTextContent('0 rules set')
    await user.click(screen.getByRole('option', { name: /SQL queries should not be built/ }))
    const here = screen.getByRole('region', { name: 'In this profile' })
    expect(here).toHaveTextContent('Not set: on, as the catalog has it.')
    await user.selectOptions(within(here).getByLabelText('Severity for go/sql-string-concat'), 'blocker')
    await user.type(within(here).getByLabelText('Why, for go/sql-string-concat in this profile'), 'We use an ORM.')
    await user.click(within(here).getByRole('button', { name: 'Turn off' }))
    await waitFor(() => expect(screen.getByRole('region', { name: 'In this profile' })).toHaveTextContent('Off · severity blocker · by mara'))
    expect(screen.getByRole('region', { name: 'In this profile' })).toHaveTextContent('“We use an ORM.”')
    expect(screen.getByRole('option', { name: /SQL queries should not be built/ })).toHaveTextContent('off in this profile, blocker')
    await user.click(screen.getByRole('button', { name: 'Set' }))
    expect(within(screen.getByRole('listbox', { name: 'Rules' })).getAllByRole('option')).toHaveLength(1)

    // A copy starts with the same settings.
    await user.click(screen.getByRole('button', { name: 'New profile' }))
    drawer = screen.getByRole('dialog', { name: 'New profile' })
    await user.type(within(drawer).getByLabelText('Name'), 'Strict copy')
    await user.selectOptions(within(drawer).getByLabelText('Starting from'), 'A copy of Strict')
    await user.click(within(drawer).getByRole('button', { name: 'Create' }))
    expect(await screen.findByRole('region', { name: 'Strict copy' })).toHaveTextContent('1 rule set')

    // Rename it, make it the default, then delete it once it isn't.
    const copy = screen.getByRole('region', { name: 'Strict copy' })
    await user.clear(within(copy).getByLabelText('Profile name'))
    await user.type(within(copy).getByLabelText('Profile name'), 'Lenient')
    await user.click(within(copy).getByRole('button', { name: 'Rename' }))
    const lenient = await screen.findByRole('region', { name: 'Lenient' })
    await user.click(within(lenient).getByRole('button', { name: 'Make it the default' }))
    await waitFor(() => expect(within(screen.getByRole('list', { name: 'Profiles' })).getByRole('button', { name: /Lenient/ })).toHaveTextContent('default'))
    expect(within(screen.getByRole('region', { name: 'Lenient' })).queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument()
    await user.click(within(screen.getByRole('list', { name: 'Profiles' })).getByRole('button', { name: /sonda way/ }))
    await user.click(within(await screen.findByRole('region', { name: 'sonda way' })).getByRole('button', { name: 'Make it the default' }))
    await user.click(within(screen.getByRole('list', { name: 'Profiles' })).getByRole('button', { name: /Lenient/ }))
    await user.click(within(await screen.findByRole('region', { name: 'Lenient' })).getByRole('button', { name: 'Delete' }))
    await waitFor(() => expect(within(screen.getByRole('list', { name: 'Profiles' })).queryByRole('button', { name: /Lenient/ })).not.toBeInTheDocument())
  })

  it('is read-only for members', async () => {
    const api = createMockApi(0)
    const shell = api.shell
    renderAt('/quality-profiles', { ...api, shell: async () => ({ ...(await shell()), isAdmin: false }) })
    await screen.findByRole('region', { name: 'sonda way' })
    expect(screen.queryByRole('button', { name: 'New profile' })).not.toBeInTheDocument()
    expect(screen.getByRole('region', { name: 'In this profile' })).toHaveTextContent('Not set')
    expect(screen.queryByRole('button', { name: 'Turn on' })).not.toBeInTheDocument()
  })
})

describe('Shell', () => {
  it('marks the current page, and every screen in the navigation exists', async () => {
    const user = userEvent.setup()
    renderAt('/rules')
    const nav = await screen.findByRole('complementary', { name: 'Primary' })
    expect(within(nav).getByRole('link', { name: /Rules/ })).toHaveAttribute('aria-current', 'page')
    await user.click(within(nav).getByRole('link', { name: /Quality gates/ }))
    expect(await screen.findByRole('heading', { level: 1, name: 'Quality gates' })).toBeInTheDocument()
    // Each screen mounts its own shell, so find the navigation again.
    const after = screen.getByRole('complementary', { name: 'Primary' })
    expect(within(after).getByRole('link', { name: /Quality gates/ })).toHaveAttribute('aria-current', 'page')
    expect(screen.queryByText('Page not found')).not.toBeInTheDocument()
  })

  it('opens the navigation as a menu on narrow screens, and closes it', async () => {
    const user = userEvent.setup()
    renderAt('/rules')
    const open = await screen.findByRole('button', { name: 'Open menu' })
    expect(open).toHaveAttribute('aria-expanded', 'false')
    await user.click(open)
    expect(open).toHaveAttribute('aria-expanded', 'true')
    await user.keyboard('{Escape}')
    expect(open).toHaveAttribute('aria-expanded', 'false')
    await user.click(open)
    await user.click(screen.getByRole('button', { name: 'Close menu' }))
    expect(open).toHaveAttribute('aria-expanded', 'false')
    // Following a link closes it too, even to the page already shown.
    await user.click(open)
    const nav = screen.getByRole('complementary', { name: 'Primary' })
    await user.click(within(nav).getByRole('link', { name: /Rules/ }))
    expect(open).toHaveAttribute('aria-expanded', 'false')
  })

  it("shows the server's version beside the wordmark", async () => {
    renderAt('/rules')
    const nav = await screen.findByRole('complementary', { name: 'Primary' })
    expect(await within(nav).findByTitle('Server version')).toHaveTextContent('0.1.0')
  })

  it('keeps the organization and version between pages, instead of flashing placeholders', async () => {
    const user = userEvent.setup()
    const base = createMockApi(0)
    let calls = 0
    // Only the first page's shell arrives: the next page shows what it had.
    const api: SondaApi = { ...base, shell: () => (++calls === 1 ? base.shell() : new Promise(() => {})) }
    renderAt('/rules', api)
    let nav = await screen.findByRole('complementary', { name: 'Primary' })
    expect(await within(nav).findByTitle('Server version')).toHaveTextContent('0.1.0')
    await user.click(within(nav).getByRole('link', { name: /Issues/ }))
    const trail = await screen.findByRole('navigation', { name: 'Breadcrumb' })
    await within(trail).findByText('Issues')
    expect(trail).toHaveTextContent('acme-corp')
    nav = screen.getByRole('complementary', { name: 'Primary' })
    expect(within(nav).getByTitle('Server version')).toHaveTextContent('0.1.0')
    expect(nav).toHaveTextContent('self-hosted')
    // It still asked for a fresh one.
    expect(calls).toBeGreaterThan(1)
  })

  it('toggles and remembers the theme', async () => {
    const user = userEvent.setup()
    renderAt('/rules')
    await user.click(await screen.findByRole('button', { name: 'Switch to light theme' }))
    expect(document.documentElement.dataset.theme).toBe('light')
    expect(localStorage.getItem('sonda-theme')).toBe('light')
  })

  describe('a newer release', () => {
    beforeEach(() => localStorage.removeItem('sonda-dismissed-release'))

    it('says nothing while the server knows of none', async () => {
      renderAt('/rules')
      await screen.findByTitle('Server version')
      expect(screen.queryByText(/is out/)).not.toBeInTheDocument()
    })

    it('links to its notes and the upgrade steps', async () => {
      renderAt('/rules', createMockApi(0, { latestVersion: '0.2.0' }))
      const notice = await screen.findByRole('status')
      expect(notice).toHaveTextContent('sonda 0.2.0 is out. This server runs 0.1.0.')
      expect(within(notice).getByRole('link', { name: "What's new" })).toHaveAttribute('href', 'https://github.com/lvaoliveira/sonda/releases/tag/v0.2.0')
      expect(within(notice).getByRole('link', { name: 'How to upgrade' })).toHaveAttribute('href', expect.stringContaining('docs/server.md#upgrading'))
    })

    it('stays dismissed until a later release', async () => {
      const user = userEvent.setup()
      const first = renderAt('/rules', createMockApi(0, { latestVersion: '0.2.0' }))
      await user.click(await screen.findByRole('button', { name: 'Dismiss the notice about sonda 0.2.0' }))
      expect(screen.queryByText(/is out/)).not.toBeInTheDocument()
      first.unmount()

      const again = renderAt('/rules', createMockApi(0, { latestVersion: '0.2.0' }))
      await screen.findByTitle('Server version')
      expect(screen.queryByText(/is out/)).not.toBeInTheDocument()
      again.unmount()

      renderAt('/rules', createMockApi(0, { latestVersion: '0.3.0' }))
      expect(await screen.findByRole('status')).toHaveTextContent('sonda 0.3.0 is out.')
    })
  })
})

describe('GitHub App', () => {
  const card = async () => screen.findByRole('region', { name: 'GitHub App' })

  it("posts the App's manifest to GitHub's own page, from Administration", async () => {
    const user = userEvent.setup()
    const submit = vi.spyOn(HTMLFormElement.prototype, 'submit').mockImplementation(() => {})
    renderAt('/admin/github', createMockApi(0, { githubApp: false }))
    const github = await card()
    await user.click(await within(github).findByRole('button', { name: 'An organization' }))
    await user.type(within(github).getByRole('textbox', { name: 'Organization' }), 'acme')
    const name = within(github).getByRole('textbox', { name: 'App name' })
    await user.clear(name)
    await user.type(name, 'sonda-n100')
    await user.click(within(github).getByRole('button', { name: 'Create GitHub App' }))
    await waitFor(() => expect(submit).toHaveBeenCalledTimes(1))
    const form = submit.mock.contexts[0] as HTMLFormElement
    expect(form.method).toBe('post')
    expect(form.action).toBe(`https://github.com/organizations/acme/settings/apps/new?state=${MOCK_MANIFEST_STATE}`)
    expect(JSON.parse((form.elements.namedItem('manifest') as HTMLInputElement).value)).toMatchObject({ name: 'sonda-n100' })
    submit.mockRestore()
  })

  it('connects the App GitHub sends back, then offers to install it', async () => {
    const api = createMockApi(0, { githubApp: false })
    await api.githubAppManifest(null, 'sonda-n100')
    renderAt(`/admin/github/created?code=good&state=${MOCK_MANIFEST_STATE}`, api)
    const connected = await screen.findByRole('region', { name: 'Connected' })
    expect(within(connected).getByRole('link', { name: /Install it on repositories/ })).toHaveAttribute('href', 'https://github.com/apps/sonda-acme/installations/new')
    expect((await api.githubApp()).source).toBe('stored')
  })

  it("refuses a state it didn't start, and says to start again", async () => {
    renderAt('/admin/github/created?code=good&state=forged', createMockApi(0, { githubApp: false }))
    expect(await screen.findByRole('alert')).toHaveTextContent(/wasn't started here by you/)
    expect(screen.getByRole('link', { name: 'Start again from Administration' })).toHaveAttribute('href', '/admin/github')
  })

  it("shows where it's installed, without offering to install it again", async () => {
    renderAt('/admin/github')
    const installed = await within(await card()).findByRole('list', { name: 'Installed on' })
    expect(installed).toHaveTextContent('acme')
    expect(installed).toHaveTextContent('shop, billing')
    expect(within(installed).getByRole('link', { name: 'Change repositories' })).toHaveAttribute('href', 'https://github.com/organizations/acme/settings/installations/1')
    expect(screen.queryByRole('link', { name: /Install it on repositories/ })).not.toBeInTheDocument()
  })

  it('offers to install a new App, installed nowhere yet', async () => {
    const api = createMockApi(0, { githubApp: false })
    await api.githubAppManifest(null, 'sonda-n100')
    await api.createGithubApp('good', MOCK_MANIFEST_STATE)
    renderAt('/admin/github', api)
    const fresh = await card()
    expect(await within(fresh).findByText(/isn't installed on any repository yet/)).toBeInTheDocument()
    expect(within(fresh).getByRole('link', { name: /Install it on repositories/ })).toHaveAttribute('href', 'https://github.com/apps/sonda-acme/installations/new')
  })

  it('disconnects a stored App after confirming', async () => {
    const user = userEvent.setup()
    renderAt('/admin/github')
    const github = await card()
    expect(await within(github).findByText('sonda-acme')).toBeInTheDocument()
    await user.click(within(github).getByRole('button', { name: 'Disconnect…' }))
    await user.click(within(github).getByRole('button', { name: 'Disconnect' }))
    expect(await within(github).findByRole('button', { name: 'Create GitHub App' })).toBeInTheDocument()
  })
})

/** The mock with no projects analyzed yet, as on a new server. */
function emptyApi(admin = true): SondaApi {
  const api = createMockApi(0)
  const { overview, shell } = api
  return {
    ...api,
    overview: async (scope, range) => {
      const data = await overview!(scope, range)
      return { ...data, summary: { ...data.summary, projects: 0 } }
    },
    shell: async () => ({ ...(await shell()), isAdmin: admin }),
  }
}

describe('Connecting a repository', () => {
  it('creates the project, its token and the workflow from the empty Overview', async () => {
    const user = userEvent.setup()
    renderAt('/', emptyApi())
    await screen.findByText('No soundings yet')
    await user.click(await screen.findByRole('link', { name: 'Connect a repository' }))
    const repository = await screen.findByRole('textbox', { name: 'GitHub repository URL' })
    await user.type(repository, 'https://github.com/acme')
    expect(screen.getByText("Paste the repository's GitHub URL, such as https://github.com/acme/shop.")).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Connect' })).toBeDisabled()
    await user.type(repository, '/shop')
    expect(screen.getByRole('textbox', { name: 'Project key' })).toHaveValue('shop')
    await user.click(screen.getByRole('button', { name: 'Connect' }))

    // One step at a time: the secret first, so the workflow's first run has it.
    expect(await screen.findByLabelText('Secret')).toHaveTextContent(/^sonda_p_/)
    expect(screen.getByLabelText('Name')).toHaveTextContent('SONDA_TOKEN')
    expect(screen.getByRole('link', { name: 'Open the secrets page on GitHub' })).toHaveAttribute('href', 'https://github.com/acme/shop/settings/secrets/actions/new')
    expect(screen.getByRole('region', { name: '3. Add the workflow' })).toHaveTextContent('After step 2')
    expect(screen.queryByRole('link', { name: /Create .* on GitHub/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Done' })).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: "I've added the secret" }))
    expect(screen.queryByLabelText('Secret')).not.toBeInTheDocument()
    expect(screen.getByRole('region', { name: '1. Add the upload token as a repository secret' })).toHaveTextContent('Done')
    expect(screen.getByLabelText('Command')).toHaveTextContent('scripts/install-cli.sh')
    await user.click(screen.getByRole('button', { name: "It's installed" }))
    const create = screen.getByRole('link', { name: 'Create .github/workflows/sonda.yml on GitHub' })
    const workflow = new URL(create.getAttribute('href')!).searchParams.get('value')!
    expect(workflow).toContain('--project shop')
    expect(workflow).toContain('--server http://localhost')
    // A done step shows again, its token included.
    await user.click(within(screen.getByRole('region', { name: '1. Add the upload token as a repository secret' })).getByRole('button', { name: 'Show again' }))
    expect(screen.getByLabelText('Secret')).toHaveTextContent(/^sonda_p_/)
    await user.click(screen.getByRole('button', { name: "I've added the secret" }))
    await user.click(screen.getByRole('button', { name: "It's installed" }))

    // Done waits for the workflow's first analysis.
    await user.click(screen.getByRole('button', { name: 'Done' }))
    expect(await screen.findByRole('region', { name: '4. Waiting for the first analysis' })).toHaveTextContent('Checking every 5 seconds')

    // It waits for its first analysis, with its steps again for admins.
    await user.click(within(screen.getByRole('complementary', { name: 'Primary' })).getByRole('link', { name: /Projects/ }))
    const waiting = await screen.findByRole('region', { name: 'Waiting for a first analysis' })
    expect(waiting).toHaveTextContent('shopacme/shop')
    await user.click(within(waiting).getByRole('link', { name: 'Show the steps again' }))
    expect(await screen.findByRole('textbox', { name: 'GitHub repository URL' })).toHaveValue('https://github.com/acme/shop')
    expect(screen.getByRole('textbox', { name: 'Project key' })).toBeDisabled()
  })

  it("refuses a server GitHub's runners can't reach, and a key that exists", async () => {
    const user = userEvent.setup()
    renderAt('/connect', emptyApi())
    await user.type(await screen.findByRole('textbox', { name: 'GitHub repository URL' }), 'https://github.com/acme/payments-platform')
    await user.click(screen.getByRole('button', { name: 'GitHub-hosted' }))
    const server = screen.getByRole('textbox', { name: 'Server address the runner uploads to' })
    await user.type(server, 'http://localhost:9000')
    expect(screen.getByText(/GitHub's runners can't reach this machine/)).toBeInTheDocument()
    await user.clear(server)
    await user.type(server, 'https://sonda.example.com')
    await user.click(screen.getByRole('button', { name: 'Connect' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('project "payments-platform" already exists')
  })

  it("confirms it's connected when the first analysis arrives", async () => {
    const user = userEvent.setup()
    const api = emptyApi()
    const { analyses } = api
    // The workflow's first run: a pull request's analysis of the new project.
    renderAt('/connect', {
      ...api,
      analyses: async (q) => {
        if (q.project !== 'shop') return analyses(q)
        const row = (await analyses({ offset: 0, limit: 1 })).items[0]
        return { total: 1, offset: 0, limit: 1, items: [{ ...row, id: 4242, project: 'shop', branch: 'pr:7', pullRequest: { number: 7, base: 'main', head: 'add-sonda' } }] }
      },
    })
    await user.type(await screen.findByRole('textbox', { name: 'GitHub repository URL' }), 'https://github.com/acme/shop')
    await user.click(screen.getByRole('button', { name: 'Connect' }))
    await user.click(await screen.findByRole('button', { name: "I've added the secret" }))
    await user.click(screen.getByRole('button', { name: "It's installed" }))
    await user.click(screen.getByRole('button', { name: 'Done' }))
    const connected = await screen.findByRole('region', { name: 'Connected' })
    expect(connected).toHaveTextContent('The first analysis arrived, from #7 add-sonda → main')
    expect(within(connected).getByRole('link', { name: 'View the analysis' })).toHaveAttribute('href', '/analyses/4242')
  })

  it('is for admins only', async () => {
    renderAt('/connect', emptyApi(false))
    expect(await screen.findByText('Ask an admin to connect a repository.')).toBeInTheDocument()
  })
})
