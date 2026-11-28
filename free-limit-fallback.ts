import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import { Plugin } from "@opencode/plugin"

/**
 * Automatic model fallback for free OpenCode models.
 *
 * When a free model runs out of its daily quota, the session is switched to a
 * paid model from another provider and the failed request is retried, so the
 * conversation continues in the same session, with the same history.
 *
 * The next day (after the free quota resets) the first new prompt in that
 * session switches it back to the free model, so a long-running session does
 * not stay on the paid model forever.
 *
 * Routes are configured in free-limit-fallback.routes.json next to this file.
 * The JSON file is optional: when it is absent, the defaults below are used.
 * When it is present, it fully replaces the defaults.
 */

type Target = { providerID: string; id: string; variant?: string }

type FallbackRecord = {
  /** Model that hit the limit and should be restored. */
  from: Target
  /** Model the session was switched to. */
  to: Target
  /** When the fallback happened (epoch ms). */
  at: number
  /** When the last switch-back was attempted (epoch ms). */
  triedAt?: number
  /** Switch-back attempts since the last day change. */
  tries?: number
}

type State = { version: 1; fallbacks: Record<string, FallbackRecord> }

// No built-in provider is assumed. The setup wizard writes the routes file;
// when the file is absent the plugin does nothing, so a fresh install never
// sends a session to a provider the user has not configured.
const DEFAULT_ROUTES: Record<string, Target> = {}

const LIMIT_RE =
  /(rate.?limit|quota|too many requests|usage limit|limit (reached|exceeded)|exhaust|insufficient[_ ]?(quota|credit|balance|funds)|429)/i
const CONTEXT_RE = /(context (length|window)|context.*(exceed|overflow)|maximum context|prompt is too long|too many tokens)/i
const SECRET_RE = /\b(sk-[A-Za-z0-9_-]{8,}|Bearer\s+[A-Za-z0-9._~+/-]{8,})\b/gi
const MAX_LOG_LINE = 1000

/** Same-day retry delays for switch-back, in minutes. Index = attempts made. */
const RETRY_MINUTES = [60, 180, 480]
const RETRY_MAX_MS = 30 * 24 * 60 * 60 * 1000
const DAY_MS = 24 * 60 * 60 * 1000

const stateDir = process.env.XDG_STATE_HOME || join(homedir(), ".local", "state")
const logPath = join(stateDir, "opencode", "free-limit-fallback.log")
const statePath = join(stateDir, "opencode", "free-limit-fallback.state.json")

function log(line: string) {
  try {
    // Provider errors are untrusted text: strip line breaks so they cannot
    // forge extra log records, and redact common token shapes.
    const safe = line.replace(/[\r\n\t]+/g, " ").replace(SECRET_RE, "[redacted]").slice(0, MAX_LOG_LINE)
    mkdirSync(join(stateDir, "opencode"), { recursive: true })
    appendFileSync(logPath, `${new Date().toISOString()} ${safe}\n`)
  } catch {
    // logging must never break the session
  }
}

function parseTarget(value: unknown): Target | undefined {
  if (typeof value === "string") {
    const slash = value.indexOf("/")
    if (slash <= 0 || slash === value.length - 1) return undefined
    return { providerID: value.slice(0, slash), id: value.slice(slash + 1) }
  }
  const target = value as Partial<Target> | null
  if (target && typeof target.providerID === "string" && typeof target.id === "string") {
    const parsed: Target = { providerID: target.providerID, id: target.id }
    if (typeof target.variant === "string" && target.variant !== "" && target.variant !== "default") {
      parsed.variant = target.variant
    }
    return parsed
  }
  return undefined
}

function targetId(target: Target): string {
  return `${target.providerID}/${target.id}${target.variant ? `#${target.variant}` : ""}`
}

function loadRoutes(): Record<string, Target> {
  try {
    const file = new URL("./free-limit-fallback.routes.json", import.meta.url)
    if (!existsSync(file)) return { ...DEFAULT_ROUTES }
    const parsed = JSON.parse(readFileSync(file, "utf8")) as { routes?: Record<string, unknown> }
    // When the file exists it fully replaces the defaults, so a route that is
    // not listed there never switches the session to someone else's provider.
    const routes: Record<string, Target> = {}
    for (const [key, value] of Object.entries(parsed.routes ?? {})) {
      const target = parseTarget(value)
      if (target) routes[key] = target
      else log(`routes file: ignoring invalid target for ${key}`)
    }
    return routes
  } catch (err) {
    log(`routes file ignored, using defaults: ${String(err)}`)
    return { ...DEFAULT_ROUTES }
  }
}

function switchBackEnabled(): boolean {
  try {
    const file = new URL("./free-limit-fallback.routes.json", import.meta.url)
    if (!existsSync(file)) return true
    const parsed = JSON.parse(readFileSync(file, "utf8")) as { switchBack?: unknown }
    return parsed.switchBack !== false
  } catch {
    return true
  }
}

function readState(): State {
  const empty: State = { version: 1, fallbacks: {} }
  try {
    if (!existsSync(statePath)) return empty
    const parsed = JSON.parse(readFileSync(statePath, "utf8")) as Partial<State>
    const raw = parsed.fallbacks
    if (!raw || typeof raw !== "object") return empty
    const cutoff = Date.now() - RETRY_MAX_MS
    const fallbacks: Record<string, FallbackRecord> = {}
    for (const [sessionID, value] of Object.entries(raw)) {
      if (!sessionID.startsWith("ses_")) continue
      const record = value as Partial<FallbackRecord> | null
      if (!record || typeof record.at !== "number" || record.at < cutoff) continue
      const from = parseTarget(record.from)
      const to = parseTarget(record.to)
      if (!from || !to) continue
      fallbacks[sessionID] = {
        from,
        to,
        at: record.at,
        triedAt: typeof record.triedAt === "number" ? record.triedAt : undefined,
        tries: typeof record.tries === "number" && record.tries >= 0 ? record.tries : undefined,
      }
    }
    return { version: 1, fallbacks }
  } catch (err) {
    log(`state file ignored: ${String(err)}`)
    return empty
  }
}

function writeState(state: State) {
  try {
    mkdirSync(join(stateDir, "opencode"), { recursive: true })
    const tmp = `${statePath}.tmp`
    writeFileSync(tmp, `${JSON.stringify(state, null, 2)}\n`, "utf8")
    renameSync(tmp, statePath)
  } catch (err) {
    log(`FAIL state write: ${String(err)}`)
  }
}

function sameLocalDay(a: number, b: number): boolean {
  const left = new Date(a)
  const right = new Date(b)
  return (
    left.getFullYear() === right.getFullYear() &&
    left.getMonth() === right.getMonth() &&
    left.getDate() === right.getDate()
  )
}

/**
 * A switch-back is due when the fallback happened on an earlier local day
 * (the free quota resets at local midnight), or when a same-day retry is
 * scheduled because the previous attempt still hit the free limit.
 */
function switchBackDue(record: FallbackRecord, now: number): boolean {
  const last = record.triedAt ?? record.at
  if (!sameLocalDay(last, now)) return true
  const index = Math.min(record.tries ?? 0, RETRY_MINUTES.length - 1)
  return now - last >= RETRY_MINUTES[index] * 60_000
}

function isLimit(error: { type?: string; message?: string; status?: number }): boolean {
  if (error.status === 429 || error.status === 402) return true
  const text = `${error.type ?? ""} ${error.message ?? ""}`
  if (CONTEXT_RE.test(text)) return false
  return LIMIT_RE.test(text)
}

function recordFallback(sessionID: string, from: Target, to: Target, now: number) {
  const state = readState()
  const previous = state.fallbacks[sessionID]
  const sameSource =
    previous &&
    previous.from.providerID === from.providerID &&
    previous.from.id === from.id &&
    previous.from.variant === from.variant
  state.fallbacks[sessionID] = {
    from,
    to,
    at: now,
    // Keep the switch-back backoff only while bouncing on the same source.
    triedAt: sameSource ? previous.triedAt : undefined,
    tries: sameSource ? previous.tries : undefined,
  }
  writeState(state)
}

export default Plugin.define({
  id: "free-limit-fallback",
  async setup(ctx) {
    // One fallback attempt per session and source model per minute.
    const attempted = new Map<string, number>()
    const switchBack = switchBackEnabled()

    await ctx.session.hook("retry", async (event) => {
      const from = `${event.model.providerID}/${event.model.id}`
      const target = loadRoutes()[from]
      if (!target) return
      if (!isLimit(event.error)) return

      const guard = `${event.sessionID}|${from}`
      const last = attempted.get(guard)
      if (last !== undefined && Date.now() - last < 60_000) return

      // Only fall back when the session itself runs on the failing model. This
      // keeps a failing auxiliary request (for example title generation, which
      // may use its own model) from moving the whole session to another model.
      try {
        const session = (await ctx.session.get({ sessionID: event.sessionID })) as {
          model?: { providerID?: string; id?: string }
        }
        const current = session.model
        if (current && (current.providerID !== event.model.providerID || current.id !== event.model.id)) {
          log(`skip session=${event.sessionID} reason=session-model ${current.providerID}/${current.id} != ${from}`)
          return
        }
      } catch (err) {
        log(`warn session=${event.sessionID} session.get failed: ${String(err)}`)
      }

      attempted.set(guard, Date.now())

      // Keep the reasoning variant when the target model supports it.
      let model: Target = { ...target }
      const variant = event.model.variant
      if (variant && variant !== "default") {
        try {
          const models = await ctx.model.list()
          const found = models.find((entry) => entry.providerID === target.providerID && entry.id === target.id)
          if (found?.variants?.some((item) => item.id === variant)) model = { ...target, variant }
        } catch {
          // variant lookup is best effort
        }
      }

      try {
        await ctx.session.switchModel({ sessionID: event.sessionID, model })
      } catch (err) {
        log(`FAIL session=${event.sessionID} ${from} -> ${target.providerID}/${target.id} switch error: ${String(err)}`)
        return
      }

      const source = parseTarget({ ...event.model, variant: event.model.variant }) ?? {
        providerID: event.model.providerID,
        id: event.model.id,
      }
      recordFallback(event.sessionID, source, model, Date.now())

      const to = targetId(model)
      log(
        `switch session=${event.sessionID} ${from} -> ${to} attempt=${event.attempt} ` +
          `status=${event.error.status ?? "-"} type=${event.error.type} message=${event.error.message.slice(0, 300)}`,
      )

      event.decision = { retry: true, delay: 250 }
    })

    if (switchBack) {
      // The prompt hook runs after the user prompt is admitted but before the
      // model for that request is resolved, so switching here affects the very
      // next request while keeping the session, its history and its agent.
      const promptHook = async (event: { sessionID: string }) => {
        const now = Date.now()
        const state = readState()
        const record = state.fallbacks[event.sessionID]
        if (!record) return
        if (!switchBackDue(record, now)) return

        let current: Target | undefined
        try {
          const session = (await ctx.session.get({ sessionID: event.sessionID })) as { model?: Target }
          current = session.model
        } catch (err) {
          log(`warn session=${event.sessionID} switch-back session.get failed: ${String(err)}`)
          return
        }

        // The user already picked another model: forget the old fallback.
        if (!current || current.providerID !== record.to.providerID || current.id !== record.to.id) {
          delete state.fallbacks[event.sessionID]
          writeState(state)
          log(`switch-back-skip session=${event.sessionID} reason=session-model ${current ? targetId(current) : "-"}`)
          return
        }

        try {
          const models = await ctx.model.list()
          const available = models.some(
            (entry) => entry.providerID === record.from.providerID && entry.id === record.from.id,
          )
          if (!available) {
            delete state.fallbacks[event.sessionID]
            writeState(state)
            log(`switch-back-skip session=${event.sessionID} reason=model-unavailable ${targetId(record.from)}`)
            return
          }
        } catch {
          // availability check is best effort; switchModel below is authoritative
        }

        // Count the attempt before switching: if the free limit is still active
        // the retry hook puts the session back on the paid model and the next
        // attempt is delayed instead of repeating on every prompt.
        const newDay = !sameLocalDay(record.at, now)
        state.fallbacks[event.sessionID] = {
          ...record,
          triedAt: now,
          tries: (newDay ? 0 : record.tries ?? 0) + 1,
        }
        writeState(state)

        try {
          await ctx.session.switchModel({ sessionID: event.sessionID, model: record.from })
        } catch (err) {
          log(`FAIL switch-back session=${event.sessionID} -> ${targetId(record.from)}: ${String(err)}`)
          return
        }

        log(
          `switch-back session=${event.sessionID} ${targetId(record.to)} -> ${targetId(record.from)} ` +
            `fallback-at=${new Date(record.at).toISOString()} attempt=${state.fallbacks[event.sessionID].tries}`,
        )
      }

      try {
        await ctx.session.hook("prompt", promptHook)
      } catch (err) {
        // Older 2.x builds may not expose the prompt hook; fallback keeps working.
        log(`switch-back disabled: prompt hook unavailable: ${String(err)}`)
      }
    }

    log(`plugin loaded for ${ctx.location.directory}`)
  },
})
