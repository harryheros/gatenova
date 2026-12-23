<script lang="ts">
  import SectionIcon from './SectionIcon.svelte'
  import Logo from './Logo.svelte'
  // The phone's one-line map: the lines, GateNova and the devices behind it.
  let { live, links, devices, name, open }: {
    live: boolean; links: number; devices: number; name: string; open: () => void
  } = $props()
</script>

<div class="pulse" class:live>
  <div class="sky"><div class="horizon"></div></div>
  {#each ['in', 'out'] as side}
    <svg class={side} aria-hidden="true">
      <line x2="100%" y1="50%" y2="50%" />
      {#if live}<line class="signal" x2="100%" y1="50%" y2="50%" />{/if}
    </svg>
  {/each}
  <a href="#/routing/gateways"><span class="port"><SectionIcon name="globe" size={25}/></span>{links} {links === 1 ? 'link' : 'links'} up</a>
  <button aria-expanded="false" onclick={open} aria-label="{name}: show the full map">
    <span class="hub"><Logo size={40}/></span>
    <strong>{name}</strong>
  </button>
  <a href="#/status/devices"><span class="port"><SectionIcon name="devices" size={21}/></span>{devices} online</a>
</div>

<style>
  /* Only the horizon, wider than the card, is cut to it: the logo's glow
     reaches above the picture, and cut off there it ended in a faint line. */
  .sky {position:absolute;inset:0;z-index:-2;overflow:hidden}
  .pulse {position:relative;isolation:isolate;display:grid;grid-template-columns:1fr 1.25fr 1fr;
    --port:15.385%; /* the middle of the outer columns: 0.5 / 3.25 */
    /* Down to the card's edge, over its 4px of padding: the glow is cut off
       at the bottom, and any gap below it shows as a dark bar. */
    margin-bottom:-4px;padding-bottom:13px;--beam:var(--dim);background:radial-gradient(ellipse at 50% 115%,var(--accent-soft),transparent 70%)}
  .live {--beam:var(--cyan-text)}
  .horizon {position:absolute;width:130%;height:134px;left:-15%;top:72px;border-radius:50%;
    border-top:1px solid var(--beam);opacity:.5;box-shadow:0 -4px 22px -6px var(--beam);background:linear-gradient(var(--accent-soft),transparent);
    /* Fades at both sides instead of ending at the picture's edge. */
    mask-image:linear-gradient(90deg,transparent 11.5%,#000 26%,#000 74%,transparent 88.5%)}
  /* From the edge of a port to 12px before the logo's circle (39px and 62px
     across), whatever the width. */
  .in,.out {position:absolute;z-index:-1;top:0;height:90px;width:calc(50% - var(--port) - 19px - 31px - 12px);
    overflow:visible;stroke:var(--beam);stroke-width:1.2}
  .in {left:calc(var(--port) + 19px)}
  .out {right:calc(var(--port) + 19px)}
  .signal {stroke-dasharray:4 20;stroke-width:2.5;stroke-linecap:round;filter:drop-shadow(0 0 4px var(--beam))}
  /* On its side a phone has long lines: half as many lights. Two steps of the
     short pattern or one of this make up the distance they travel. */
  @media(min-width:600px) {.signal {stroke-dasharray:6 42}}
  a,button {display:grid;justify-items:center;grid-template-rows:90px auto;align-items:center;min-width:0;
    font:600 12px/1.35 var(--font);background:none;border:0;padding:0;color:var(--text);cursor:pointer}
  strong {max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:13px}
  /* A round mark looks smaller than a square one of its size, so the globe
     is drawn larger. */
  .port,.hub {display:grid;place-items:center;border-radius:50%;background:var(--card);border:1px solid var(--beam);
    width:39px;height:39px;color:var(--beam);box-shadow:inset 0 1px 1px #ffffff55,0 0 16px var(--accent-soft)}
  .hub {width:62px;height:62px;position:relative;background:radial-gradient(ellipse at 50% 0,var(--accent-soft),transparent 80%),var(--card)}
  .live .hub::before,.live .hub::after {content:'';position:absolute;inset:-4px;border-radius:50%;border:1px solid var(--beam);opacity:.45}
  :global([data-theme="dark"]) .live {--beam:#5ae8ff}
  :global([data-theme="dark"]) .hub {background:radial-gradient(ellipse at 36% 0,#4a8ec8,#103865 44%,#091b3a 80%);box-shadow:inset 0 1px #d6f6ffb3,inset 0 -1px #4fa8d699,0 0 22px #16c8ff4d}
  @media(prefers-reduced-motion:no-preference) {
    .live .hub::before,.live .hub::after {animation:ripple 3.6s ease-out infinite}
    .live .hub::after {animation-delay:-1.8s}
    .signal {animation:travel 1.8s linear infinite}
  }
  /* The rings fade out before they reach the top of the card's picture. */
  @keyframes ripple {0%{transform:scale(.95);opacity:.85}85%,100%{transform:scale(1.25);opacity:0}}
  @keyframes travel {to{stroke-dashoffset:-48}}
</style>
