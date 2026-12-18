// Svelte action for tables that turn into stacked cards on phones: copies
// each column header into data-label on its cells, so CSS can show
// "Label   value" rows. Re-runs when rows are added or replaced.
export function labels(table: HTMLTableElement) {
  const run = () => {
    const heads = Array.from(table.querySelectorAll('thead th'), th => th.textContent?.trim() ?? '')
    for (const tr of table.querySelectorAll('tbody tr')) {
      let i = 0
      for (const td of Array.from(tr.children) as HTMLTableCellElement[]) {
        const h = td.colSpan > 1 ? '' : heads[i]
        if (h) td.setAttribute('data-label', h)
        else td.removeAttribute('data-label')
        i += td.colSpan || 1
      }
    }
  }
  run()
  const mo = new MutationObserver(run)
  mo.observe(table, { childList: true, subtree: true, characterData: true })
  return { destroy: () => mo.disconnect() }
}
