// A page that refreshes itself often meets one lost request: a phone waking up,
// a cable moved, GateNova applying a change. Ask once more before saying that
// something is unavailable. A real answer, an error included, is final.
export async function patient<T>(ask: () => Promise<T>, wait = 800): Promise<T> {
  try {
    return await ask()
  } catch (e) {
    if ((e as { status?: number }).status !== 0) throw e
    await new Promise(r => setTimeout(r, wait))
    return ask()
  }
}
