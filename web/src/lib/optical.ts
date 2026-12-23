// The light of the dark glass theme. CSS draws these gradients too, but it
// rounds each one to 8 bits on its own, and over a whole screen of dark blue
// the steps show as rings. So the page's background is drawn once by the GPU
// and the healthy banner's fill once by the CPU, at full precision, one canvas
// pixel per screen pixel, with noise added before the rounding. Both are drawn
// when their size or the theme changes and never in between: nothing here
// runs while the page is at rest. Without a GPU, on a screen over 16 million
// pixels, or for people who ask for less transparency or more contrast, the
// CSS gradients (refinement.css) stay.
import { NOISE, NOISE_SIZE } from './noise'

const root = document.documentElement
const MAX_PIXELS = 16e6

/* ---- The background ---- */

const VERTEX = 'attribute vec2 xy;void main(){gl_Position=vec4(xy,0.,1.);}'
const FRAGMENT = `precision highp float;
uniform vec2 res; uniform sampler2D noise; uniform float dpr, side;
const float W = .05;
// max(x, 0) with its corner rounded over +-w: a list of stops whose bends
// cannot be seen.
float soft(float x, float w) {
  float u = clamp(x / w, -1., 1.), u2 = u * u;
  float y = w * (.9375 * (u2 * .5 - u2 * u2 / 6. + u2 * u2 * u2 / 30.) + .5 * u + .15625);
  return x >= w ? x : x <= -w ? 0. : y;
}
// How much of a glow centred on o is left at uv: 1 there, then the values v at
// the distances t.
float glow(vec2 uv, vec2 o, vec4 t, vec4 v) {
  vec2 r = 1.41421356 * max(o, 1. - o);
  float d = length((uv - o) / r);
  float s0 = (v.x - 1.) / t.x, s1 = (v.y - v.x) / (t.y - t.x), s2 = (v.z - v.y) / (t.z - t.y), s3 = (v.w - v.z) / (t.w - t.z);
  return clamp(1. + s0 * (2. * soft(d, W) - d) + (s1 - s0) * soft(d - t.x, W) + (s2 - s1) * soft(d - t.y, W) + (s3 - s2) * soft(d - t.z, W) - s3 * soft(d - t.w, W), 0., 1.);
}
// A premultiplied colour ramp: v0 at 0, v1 at t1, clear from t2 on.
vec4 ramp(float d, float t1, float t2, vec4 v0, vec4 v1, float w) {
  vec4 s0 = (v1 - v0) / t1, s1 = -v1 / (t2 - t1);
  return max(v0 + s0 * (2. * soft(d, w) - d) + (s1 - s0) * soft(d - t1, w) - s1 * soft(d - t2, w), 0.);
}
float tri(float n) { n = n * 2. - 1.; return sign(n) * (1. - sqrt(1. - abs(n))); }
float grain(vec2 off) { return tri((texture2D(noise, (gl_FragCoord.xy + off) / 64.).r * 255. + .5) / 256.); }
void main() {
  vec2 v = vec2(gl_FragCoord.x, res.y - gl_FragCoord.y) / res;
  vec4 t = vec4(.22, .40, .46, .50), k = vec4(136., 38., 6., 0.) / 255.;
  vec3 a = mix(vec3(9., 29., 64.), vec3(17., 93., 152.), glow(v, vec2(.5, 1.1), vec4(.26, .46, .53, .56), vec4(132., 38., 6., 0.) / 255.));
  a = mix(a, vec3(63., 67., 138.), glow(v, vec2(.90, .38), t, k));
  a = mix(a, vec3(4., 101., 134.), glow(v, vec2(.09, .2), t, k));
  // The side menu: its fill, top glow and bottom glow over the background.
  vec2 p = vec2(gl_FragCoord.x, res.y - gl_FragCoord.y) / dpr;
  if (p.x < side) {
    float H = res.y / dpr;
    vec2 dir = vec2(.08715574, .99619470);
    float tt = clamp(dot(p - vec2(side, H) * .5, dir) / (side * dir.x + H * dir.y) + .5, 0., 1.);
    a = mix(a, mix(vec3(14., 40., 82.), vec3(9., 29., 64.), tt), 245. / 255.);
    if (p.y < 204.) {
      vec4 c = ramp(length((p - vec2(.15 * side, 91.8)) / vec2(.94 * side, 106.08)), .485, .97, vec4(0., 207., 255., 1.) * (32. / 255.), vec4(0., 207., 255., 1.) * (16. / 255.), .1);
      a = a * (1. - c.a) + c.rgb;
    }
    float bw = side + 100., top = H - 150.;
    if (p.y >= top) {
      vec4 c = .42 * ramp(length((p - vec2(-60. + .35 * bw, top + 239.2)) / (1.41421356 * vec2(.65 * bw, 239.2))), .42, .72, vec4(34., 211., 238., 1.) * (51. / 255.), vec4(14., 165., 233., 1.) * (31. / 255.), .1);
      a = a * (1. - c.a) + c.rgb;
    }
  }
  a = floor(a + .5 + vec3(grain(vec2(0.)), grain(vec2(23., 37.)), grain(vec2(45., 11.))));
  gl_FragColor = vec4(clamp(a, 0., 255.) / 255., 1.);
}`

const sky = document.createElement('canvas')
let gl: WebGLRenderingContext | null = null
let program: WebGLProgram | null = null
let lost = false
/** The side menu the background was last drawn for: it comes with signing in and goes with signing out. */
let drawnMenu: Element | null = null

function build() {
  gl = sky.getContext('webgl', { alpha: false, antialias: false, depth: false, stencil: false })
  if (!gl || !gl.getShaderPrecisionFormat(gl.FRAGMENT_SHADER, gl.HIGH_FLOAT)?.precision) throw new Error('no WebGL')
  const p = gl.createProgram()
  for (const [type, src] of [[gl.VERTEX_SHADER, VERTEX], [gl.FRAGMENT_SHADER, FRAGMENT]] as const) {
    const sh = gl.createShader(type)!
    gl.shaderSource(sh, src)
    gl.compileShader(sh)
    if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(sh) ?? 'shader')
    gl.attachShader(p, sh)
    gl.deleteShader(sh)
  }
  gl.linkProgram(p)
  if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw new Error('link')
  gl.useProgram(p)
  gl.disable(gl.DITHER)
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer())
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW)
  const xy = gl.getAttribLocation(p, 'xy')
  gl.enableVertexAttribArray(xy)
  gl.vertexAttribPointer(xy, 2, gl.FLOAT, false, 0, 0)
  gl.bindTexture(gl.TEXTURE_2D, gl.createTexture())
  gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1)
  gl.texImage2D(gl.TEXTURE_2D, 0, gl.LUMINANCE, NOISE_SIZE, NOISE_SIZE, 0, gl.LUMINANCE, gl.UNSIGNED_BYTE, NOISE)
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST)
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST)
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.REPEAT)
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.REPEAT)
  gl.uniform1i(gl.getUniformLocation(p, 'noise'), 0)
  program = p
}

/** The width of the fixed side menu; 0 where there is none (signed out, top menu) or it slides over the page (narrow windows). */
function menuWidth(): number {
  if (!drawnMenu || !matchMedia('(min-width: 1001px)').matches || root.dataset.layout === 'top') return 0
  const r = drawnMenu.getBoundingClientRect()
  return r.left === 0 && r.width > 0 && r.height >= innerHeight - 1 ? r.width : 0
}

function drawSky() {
  if (lost) throw new Error('context lost')
  if (!program) build()
  const g = gl!, p = program!, dpr = devicePixelRatio || 1
  const w = Math.round(innerWidth * dpr), h = Math.round(innerHeight * dpr)
  if (w * h > MAX_PIXELS || Math.max(w, h) > g.getParameter(g.MAX_RENDERBUFFER_SIZE)) throw new Error('screen too large')
  if (sky.width !== w || sky.height !== h) { sky.width = w; sky.height = h }
  const side = menuWidth()
  g.viewport(0, 0, w, h)
  g.uniform2f(g.getUniformLocation(p, 'res'), w, h)
  g.uniform1f(g.getUniformLocation(p, 'dpr'), h / innerHeight)
  g.uniform1f(g.getUniformLocation(p, 'side'), side)
  g.drawArrays(g.TRIANGLES, 0, 3)
  if (g.isContextLost() || g.getError()) throw new Error('draw')
  root.toggleAttribute('data-sidepaint', side > 0)
}

/* ---- The "Network is healthy" banner ---- */

type Stop = [at: number, rgba: [number, number, number, number]]

function soft(x: number, w: number) {
  if (x >= w) return x
  if (x <= -w) return 0
  const u = x / w, u2 = u * u
  return w * (.9375 * (u2 * .5 - u2 * u2 / 6 + u2 * u2 * u2 / 30) + .5 * u + .15625)
}

const STEPS = 4096, FROM = -.5, TO = 1.5
/** A list of stops as a table over -0.5..1.5, premultiplied, its corners rounded over +-w and its end colours held. */
function table(stops: Stop[], w: number): Float32Array {
  const knots = stops.map(([t, [r, g, b, a]]) => ({ t, c: [r * a, g * a, b * a, a] }))
  let prev = [0, 0, 0, 0]
  const bends = knots.map(({ t, c }, i) => {
    const next = knots[i + 1]
    const slope = next ? c.map((v, k) => (next.c[k] - v) / (next.t - t)) : [0, 0, 0, 0]
    const bend = { t, d: slope.map((v, k) => v - prev[k]) }
    prev = slope
    return bend
  })
  const out = new Float32Array(STEPS * 4)
  for (let i = 0; i < STEPS; i++) {
    const t = FROM + (TO - FROM) * i / (STEPS - 1)
    for (let k = 0; k < 4; k++) {
      let v = knots[0].c[k]
      for (const b of bends) v += b.d[k] * soft(t - b.t, w)
      out[i * 4 + k] = Math.max(0, v)
    }
  }
  return out
}

/** A CSS linear-gradient's position as a*x + b*y + c, over a box of w by h. */
function axis(w: number, h: number, deg: number) {
  const r = deg * Math.PI / 180, dx = Math.sin(r), dy = -Math.cos(r), len = Math.abs(w * dx) + Math.abs(h * dy)
  return { a: dx / len, b: dy / len, c: .5 - (w / 2 * dx + h / 2 * dy) / len }
}

/** Distance from a rounded rectangle's edge, negative inside. */
function edgeDistance(x: number, y: number, x0: number, y0: number, x1: number, y1: number, radius: number) {
  const qx = Math.abs(x - (x0 + x1) / 2) - ((x1 - x0) / 2 - radius), qy = Math.abs(y - (y0 + y1) / 2) - ((y1 - y0) / 2 - radius)
  return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - radius
}

// Noise as a triangular offset of up to one 8-bit step, by noise value.
const offset = Float64Array.from({ length: 256 }, (_, v) => {
  const n = (v + .5) / 128 - 1
  return Math.sign(n) * (1 - Math.sqrt(1 - Math.abs(n)))
})
let tables: { edge: Float32Array; pane: Float32Array; green: Float32Array } | null = null
/** The night blue laid under the glass, so the lit edge shining through leaves the words readable (refinement.css has the same). */
const INK = .45

/**
 * The healthy banner's fill for a canvas of W by H pixels shown at cw by ch:
 * the lit edge, night blue and glass over it, the green glow, a line
 * of light inside the edge and the rim, combined first and rounded once.
 */
export function bannerPixels(W: number, H: number, cw: number, ch: number, radius: number, ink = INK): Uint8ClampedArray<ArrayBuffer> {
  tables ??= {
    edge: table([[0, [110, 231, 183, .6]], [.4, [125, 180, 255, .2]], [1, [125, 180, 255, 41 / 255]]], .06),
    pane: table([[0, [84, 148, 201, 52 / 255]], [.54, [10, 37, 78, 173 / 255]], [1, [22, 36, 77, 168 / 255]]], .14),
    green: table([[0, [16, 185, 129, 77 / 255]], [.38, [16, 185, 129, 15 / 255]], [.6, [16, 185, 129, 0]]], .06),
  }
  const { edge, pane, green } = tables
  const out = new Uint8ClampedArray(W * H * 4), dpr = W / cw
  const pw = cw - 2, ph = ch - 2
  const ea = axis(cw, ch, 78), pa = axis(pw, ph, 125), ga = axis(pw, ph, 99)
  const scale = (STEPS - 1) / (TO - FROM), cover = (d: number) => Math.max(0, Math.min(1, .5 - d * dpr))
  const at = (t: number) => (Math.min(TO, Math.max(FROM, t)) - FROM) * scale
  const c = [0, 0, 0, 0]
  for (let j = 0; j < H; j++) {
    const y = (j + .5) / dpr, middle = y > 4 && y < ch - 4
    // Where this row's noise starts, for alpha, red, green and blue.
    const nA = (j + 29 & 63) * 64, nR = (j & 63) * 64, nG = (j + 37 & 63) * 64, nB = (j + 11 & 63) * 64
    for (let i = 0; i < W; i++) {
      const x = (i + .5) / dpr
      // Corners and edges only: inside, the glass covers all and the highlight nothing.
      let inner = 1, lit = 0
      if (!middle || x < radius + 3 || x > cw - radius - 3) {
        inner = cover(edgeDistance(x, y, 1, 1, cw - 1, ch - 1, radius - 1))
        lit = 60 / 255 * inner * (1 - cover(edgeDistance(x, y, 2, 2, cw - 2, ch - 2, radius - 2)))
      }
      const ef = at(ea.a * x + ea.b * y + ea.c), eq = Math.min(STEPS - 2, ef | 0), er = ef - eq
      const pf = at(pa.a * (x - 1) + pa.b * (y - 1) + pa.c), pq = Math.min(STEPS - 2, pf | 0), pr = pf - pq
      const gf = at(ga.a * (x - 1) + ga.b * (y - 1) + ga.c), gq = Math.min(STEPS - 2, gf | 0), gr = gf - gq
      const paneA = (pane[pq * 4 + 3] + (pane[pq * 4 + 7] - pane[pq * 4 + 3]) * pr) * inner
      const greenA = green[gq * 4 + 3] + (green[gq * 4 + 7] - green[gq * 4 + 3]) * gr
      const inkA = ink * inner, rim = 66 / 255 * (1 - inner)
      for (let k = 0; k < 4; k++) {
        let v = edge[eq * 4 + k] + (edge[eq * 4 + 4 + k] - edge[eq * 4 + k]) * er
        v = (k === 0 ? 6 : k === 1 ? 22 : k === 2 ? 50 : 1) * inkA + v * (1 - inkA)
        v = (pane[pq * 4 + k] + (pane[pq * 4 + 4 + k] - pane[pq * 4 + k]) * pr) * inner + v * (1 - paneA)
        v = green[gq * 4 + k] + (green[gq * 4 + 4 + k] - green[gq * 4 + k]) * gr + v * (1 - greenA)
        v = (k === 3 ? 1 : 255) * lit + v * (1 - lit)
        c[k] = (k === 0 ? 187 : k === 1 ? 222 : k === 2 ? 255 : 1) * rim + v * (1 - rim)
      }
      const o = (i + j * W) * 4
      const A = Math.max(0, Math.min(255, Math.round(c[3] * 255 + offset[NOISE[nA + (i + 53 & 63)]])))
      if (!A) continue
      out[o + 3] = A
      const back = 255 / A // the canvas holds colours without their alpha
      out[o] = Math.round(Math.max(0, Math.min(A, Math.round(c[0] + offset[NOISE[nR + (i & 63)]]))) * back)
      out[o + 1] = Math.round(Math.max(0, Math.min(A, Math.round(c[1] + offset[NOISE[nG + (i + 23 & 63)]]))) * back)
      out[o + 2] = Math.round(Math.max(0, Math.min(A, Math.round(c[2] + offset[NOISE[nB + (i + 45 & 63)]]))) * back)
    }
  }
  return out
}

let banner: HTMLCanvasElement | null = null
let bannerSize: ResizeObserver | null = null
let painted = '', wanted = ''
let settle = 0

function dropBanner() {
  clearTimeout(settle)
  bannerSize?.disconnect()
  banner?.remove()
  banner = null
  painted = wanted = ''
  root.removeAttribute('data-heropaint')
}

function paintBanner() {
  if (!banner) return
  const dpr = devicePixelRatio || 1, cw = banner.clientWidth, ch = banner.clientHeight
  const W = Math.round(cw * dpr), H = Math.round(ch * dpr)
  if (!W || !H || W * H > MAX_PIXELS / 4) return
  const g = banner.getContext('2d')
  if (!g) return
  banner.width = W
  banner.height = H
  g.putImageData(new ImageData(bannerPixels(W, H, cw, ch, parseFloat(getComputedStyle(banner).borderTopLeftRadius) || 0), W, H), 0, 0)
  painted = wanted
  root.setAttribute('data-heropaint', '')
}

/** Keep the painted fill on the healthy banner while there is one; while its size is changing, the CSS gradient shows. */
function syncBanner() {
  const hero = root.hasAttribute('data-smooth') ? document.querySelector('main .hero-banner:not(.warn):not(.bad)') : null
  if (banner && banner.parentNode !== hero) dropBanner()
  if (!hero) return
  if (!banner) {
    banner = document.createElement('canvas')
    banner.className = 'gn-glowpaint'
    banner.setAttribute('aria-hidden', 'true')
    hero.prepend(banner)
    bannerSize = new ResizeObserver(scheduleBanner)
    bannerSize.observe(hero)
  }
  const size = `${banner.clientWidth}x${banner.clientHeight}@${devicePixelRatio}`
  if (size === wanted) return
  wanted = size
  root.removeAttribute('data-heropaint')
  clearTimeout(settle)
  settle = window.setTimeout(paintBanner, painted ? 140 : 0)
}

/* ---- When to draw ---- */

let bannerFrame = 0
function scheduleBanner() {
  bannerFrame ||= requestAnimationFrame(() => { bannerFrame = 0; syncBanner() })
}

const plain = ['(prefers-reduced-transparency: reduce)', '(forced-colors: active)', '(prefers-contrast: more)'].map(q => matchMedia(q))
const wantsLight = () => root.dataset.theme === 'dark' && root.dataset.glass === 'on' && !plain.some(q => q.matches)
function update() {
  drawnMenu = document.querySelector('aside')
  const on = wantsLight()
  let drawn = on
  if (on) try { drawSky() } catch { drawn = false }
  root.toggleAttribute('data-smooth', on)
  root.toggleAttribute('data-labgl', drawn)
  if (!drawn) root.removeAttribute('data-sidepaint')
  scheduleBanner()
}
let frame = 0
function schedule() {
  frame ||= requestAnimationFrame(() => { frame = 0; update() })
}

function watchPixelRatio() {
  matchMedia(`(resolution: ${devicePixelRatio}dppx)`).addEventListener('change', () => { watchPixelRatio(); schedule() }, { once: true })
}

export function initOptical() {
  sky.id = 'lightcanvas'
  sky.setAttribute('aria-hidden', 'true')
  document.body.prepend(sky)
  sky.addEventListener('webglcontextlost', e => { e.preventDefault(); lost = true; program = null; schedule() })
  sky.addEventListener('webglcontextrestored', () => { lost = false; schedule() })
  new MutationObserver(() => {
    if (document.querySelector('aside') !== drawnMenu) schedule()
    scheduleBanner()
  }).observe(document.getElementById('app')!, { childList: true, subtree: true, attributes: true, attributeFilter: ['class'] })
  new MutationObserver(schedule).observe(root, { attributes: true, attributeFilter: ['data-theme', 'data-glass', 'data-layout'] })
  for (const q of plain) q.addEventListener('change', schedule)
  addEventListener('resize', schedule)
  watchPixelRatio()
  root.toggleAttribute('data-smooth', wantsLight()) // the CSS gradients, from the first frame
  schedule()
}
