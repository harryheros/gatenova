<script lang="ts">
  // Two independent silhouettes keep the mark readable at navigation sizes.
  let { name, size = 21 }: { name: string; size?: number } = $props()
  const marks: Record<string, [string, string]> = {
    dashboard: [
      'M4 3h7v10H3V4Q3 3 4 3Z M14 11h7v9q0 1-1 1h-6z',
      'M14 3h6q1 0 1 1v4h-7zM3 16h8v5H4q-1 0-1-1z'
    ],
    interfaces: [
      'M6 4h12a3 3 0 0 1 3 3v10a3 3 0 0 1-3 3H6a3 3 0 0 1-3-3V7a3 3 0 0 1 3-3Z',
      'M7 8v5h3v3h4v-3h3V8ZM10 8v2m4-2v2'
    ],
    firewall: [
      'M12 2.5C9 4.4 6 5 4 5.5v6C4 16 7.6 19.4 12 21.5c4.4-2.1 8-5.5 8-10v-6C18 5 15 4.4 12 2.5Z',
      'M8.5 11.9l2.4 2.5 4.9-5.1'
    ],
    services: [
      'M3 12l9 4.6 9-4.6M3 16.6l9 4.6 9-4.6',
      'M3 7.4 12 3l9 4.4-9 4.5Z'
    ],
    key: [
      'M6 10V8a6 6 0 0 1 12 0v2M7 10h10q3 0 3 3v5q0 3-3 3H7q-3 0-3-3v-5q0-3 3-3Z',
      'M12 14a1 1 0 1 0 .01 0M12 16v1.5'
    ],
    routing: [
      'M5 16V8a3 3 0 0 1 3-3h9m-3-3 3 3-3 3',
      'M19 8v8a3 3 0 0 1-3 3H7m3-3-3 3 3 3'
    ],
    status: [
      'M4 8V6a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v2M4 16v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2',
      'M2.5 12h5l2.2-4.5 4 9 2.5-4.5h5.3'
    ],
    diagnostics: [
      'M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0Zm-2 5.5 5 5',
      'M7 12v-2m3.5 2V7m3.5 5V9'
    ],
    system: [
      'M8 5h8q3 0 3 3v8q0 3-3 3H8q-3 0-3-3V8q0-3 3-3ZM9 3v2m6-2v2M9 19v2m6-2v2M3 9h2m-2 6h2m14-6h2m-2 6h2',
      'M10 9h4q1 0 1 1v4q0 1-1 1h-4q-1 0-1-1v-4q0-1 1-1Z'
    ],
    lan: [
      'M12 9v4M5 16v-2q0-1 1-1h12q1 0 1 1v2M3 16h5v5H3zM16 16h5v5h-5z',
      'M10 3h4q1 0 1 1v4q0 1-1 1h-4q-1 0-1-1V4q0-1 1-1Z'
    ],
    gauge: [
      'M4 18a9.5 9.5 0 1 1 16 0ZM6 13h1m1-4 1 1m3-4v1m5 6h1',
      'M13 13l4-5M13.5 14.5a1.5 1.5 0 1 1-3 0 1.5 1.5 0 1 1 3 0Z'
    ],
    clock: [
      'M4 8a9 9 0 1 1-.5 7M3 4v5h5',
      'M12 7.5V12l3.5 2'
    ],
    devices: [
      'M11 16H5q-2 0-2-2V6q0-2 2-2h11q2 0 2 2v1M8 16v4m-3 0h6',
      'M15 10h5q1 0 1 1v9q0 1-1 1h-5q-1 0-1-1v-9q0-1 1-1Zm2 8h1'
    ],
    dns: [
      'M6 3.5h12q3 0 3 3v1q0 3-3 3H6q-3 0-3-3v-1q0-3 3-3ZM6 13.5h12q3 0 3 3v1q0 3-3 3H6q-3 0-3-3v-1q0-3 3-3Z',
      'M7.2 7h.01M12 7h4.6M7.2 17h.01M12 17h4.6'
    ],
    // Drawn at an odd size, its middle lines fall on whole pixels.
    globe: [
      'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z',
      'M3 12h18M12 3v18M12 3a4.8 9 0 0 1 0 18a4.8 9 0 0 1 0-18ZM4.75 6.8Q12 9.8 19.25 6.8M4.75 17.2Q12 14.2 19.25 17.2'
    ],
    ipv6: [
      'M10.5 3.2q1.5-.8 3 0l5.2 3q1.5.9 1.5 2.6v6.4q0 1.7-1.5 2.6l-5.2 3q-1.5.8-3 0l-5.2-3q-1.5-.9-1.5-2.6V8.8q0-1.7 1.5-2.6Z',
      'M13.6 7.6C11 8.4 9.5 10.6 9.5 13.6M12 16.1a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z'
    ],
    update: [
      'M20.4 11.2A8.5 8.5 0 0 0 5.6 6.4M3.6 12.8a8.5 8.5 0 0 0 14.8 4.8',
      'M5 2.8v4h4M19 21.2v-4h-4'
    ]
  }
  const mark = $derived(marks[name] ?? marks.dashboard)
</script>

<svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
  stroke-width={name === 'globe' ? 1.6 : 1.75} stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
  <path d={mark[0]} fill="currentColor" fill-opacity={['services','routing','status','clock','lan','update'].includes(name) ? 0 : .12}/>
  <path d={mark[1]} class="detail" stroke-width={name === 'globe' ? 1.15 : 2} fill="currentColor" fill-opacity={['dashboard','services','lan','devices','system'].includes(name) ? .38 : 0}/>
</svg>

<style>
  svg { display:block; flex:none }
  .detail { color:var(--icon-detail,var(--cyan-text)) }
  @media (forced-colors:active) { .detail {color:inherit} }
</style>
