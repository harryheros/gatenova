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
    ],
    // Kinds of device, network roles and modes.
    phone: [
      'M8.5 2.5h7a2 2 0 0 1 2 2v15a2 2 0 0 1-2 2h-7a2 2 0 0 1-2-2v-15a2 2 0 0 1 2-2Z',
      'M10.8 18.2h2.4'
    ],
    laptop: [
      'M6.2 5h11.6a1.2 1.2 0 0 1 1.2 1.2V15H5V6.2A1.2 1.2 0 0 1 6.2 5Z',
      'M2.8 18.6h18.4'
    ],
    desktop: [
      'M5 3.8h14a2 2 0 0 1 2 2v8.4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5.8a2 2 0 0 1 2-2Z',
      'M9 20.4h6M12 16.2v4.2'
    ],
    tv: [
      'M4.8 5h14.4a1.8 1.8 0 0 1 1.8 1.8v8.4a1.8 1.8 0 0 1-1.8 1.8H4.8A1.8 1.8 0 0 1 3 15.2V6.8A1.8 1.8 0 0 1 4.8 5Z',
      'M8.5 21l1.3-4M15.5 21l-1.3-4'
    ],
    gamepad: [
      'M7.6 7.4h8.8a4.6 4.6 0 0 1 4.6 4.6v2a3.6 3.6 0 0 1-6.4 2.2l-.9-1.1h-3.4l-.9 1.1A3.6 3.6 0 0 1 3 14v-2a4.6 4.6 0 0 1 4.6-4.6Z',
      'M7.6 10.4v3.2M6 12h3.2M15.6 11h.01M17.6 13h.01'
    ],
    printer: [
      'M5 9h14a2 2 0 0 1 2 2v6H3v-6a2 2 0 0 1 2-2Z',
      'M7 9V3.5h10V9M7 14h10v6.5H7Z'
    ],
    camera: [
      'M4.2 7.8h3l1.6-2.4h6.4l1.6 2.4h3a1.2 1.2 0 0 1 1.2 1.2v9a1.2 1.2 0 0 1-1.2 1.2H4.2A1.2 1.2 0 0 1 3 18V9a1.2 1.2 0 0 1 1.2-1.2Z',
      'M12 16.6a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z'
    ],
    speaker: [
      'M8 2.5h8a2 2 0 0 1 2 2v15a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2v-15a2 2 0 0 1 2-2Z',
      'M12 17.6a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM12 6.6h.01'
    ],
    server: [
      'M5 3.5h14A1.5 1.5 0 0 1 20.5 5v4a1.5 1.5 0 0 1-1.5 1.5H5A1.5 1.5 0 0 1 3.5 9V5A1.5 1.5 0 0 1 5 3.5ZM5 13.5h14a1.5 1.5 0 0 1 1.5 1.5v4a1.5 1.5 0 0 1-1.5 1.5H5A1.5 1.5 0 0 1 3.5 19v-4A1.5 1.5 0 0 1 5 13.5Z',
      'M7.5 7h.01M7.5 17h.01M11 7h5.5M11 17h5.5'
    ],
    chip: [
      'M8 6.5h8A1.5 1.5 0 0 1 17.5 8v8a1.5 1.5 0 0 1-1.5 1.5H8A1.5 1.5 0 0 1 6.5 16V8A1.5 1.5 0 0 1 8 6.5Z',
      'M10 3v3.5M14 3v3.5M10 17.5V21M14 17.5V21M3 10h3.5M3 14h3.5M17.5 10H21M17.5 14H21'
    ],
    user: [
      'M12 12.4a4.2 4.2 0 1 0 0-8.4 4.2 4.2 0 0 0 0 8.4Z',
      'M4.6 20.5a7.4 7.4 0 0 1 14.8 0'
    ],
    home: [
      'M4 10.4 12 3.8l8 6.6V19a1.5 1.5 0 0 1-1.5 1.5h-13A1.5 1.5 0 0 1 4 19Z',
      'M10 20.5v-5h4v5'
    ],
    tag: [
      'M4.5 3.5H12l8.5 8.5-8.5 8.5L3.5 12V4.5a1 1 0 0 1 1-1Z',
      'M8.5 9.6a1.6 1.6 0 1 0 0-3.2 1.6 1.6 0 0 0 0 3.2Z'
    ],
    failover: [
      'M7.5 20V4M3.5 8l4-4 4 4',
      'M16.5 4v16M12.5 16l4 4 4-4'
    ],
    blocked: [
      'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z',
      'M5.8 5.8l12.4 12.4'
    ],
    custom: [
      'M3.5 7h4.3M12.2 7h8.3M3.5 17h10.3M18.2 17h2.3',
      'M10 9.2a2.2 2.2 0 1 0 0-4.4 2.2 2.2 0 0 0 0 4.4ZM16 19.2a2.2 2.2 0 1 0 0-4.4 2.2 2.2 0 0 0 0 4.4Z'
    ]
  }
  const mark = $derived(marks[name] ?? marks.dashboard)
</script>

<svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
  stroke-width={name === 'globe' ? 1.6 : 1.75} stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
  <path d={mark[0]} fill="currentColor" fill-opacity={['services','routing','status','clock','lan','update','failover','custom'].includes(name) ? 0 : .12}/>
  <path d={mark[1]} class="detail" stroke-width={name === 'globe' ? 1.15 : 2} fill="currentColor" fill-opacity={['dashboard','services','lan','devices','system'].includes(name) ? .38 : 0}/>
</svg>

<style>
  svg { display:block; flex:none }
  .detail { color:var(--icon-detail,var(--cyan-text)) }
  @media (forced-colors:active) { .detail {color:inherit} }
</style>
