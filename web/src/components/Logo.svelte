<script lang="ts">
  let { size = 30 }: { size?: number } = $props()
</script>

<!-- One drawing for every size: the logo's few broad ribbons stay legible
     down to 16 px. Blue on light backgrounds; the silver one on dark, where
     the blue's deep tones would sink into the background. -->
<img class="logo light" src="/logo-64.png" srcset="/logo-64.png 64w, /logo-128.png 128w" sizes="{size}px"
  width={size} height={size} alt="GateNova" draggable="false" />
<img class="logo dark" src="/logo-dark-64.png" srcset="/logo-dark-64.png 64w, /logo-dark-128.png 128w" sizes="{size}px"
  width={size} height={size} alt="GateNova" draggable="false" />

<style>
  .logo { display: block; flex: none; user-select: none; }
  .dark { display: none; }
  :global(:root[data-theme='dark']) .light { display: none; }
  :global(:root[data-theme='dark']) .dark { display: block; }
  @media (prefers-color-scheme: dark) {
    :global(:root:not([data-theme])) .light { display: none; }
    :global(:root:not([data-theme])) .dark { display: block; }
  }
</style>
