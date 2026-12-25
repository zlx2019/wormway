import { getToken, setToken } from "@/lib/auth"

/** Where the dynamic settings come from. */
export type ConfigSource = "db" | "file"

/** Who saved a version. */
export type ChangeSource = "api" | "ui" | "cli" | "file"

/** A problem with one setting. */
export interface Issue {
  path: string
  message: string
}

/** Answer of `GET /api/v1/status`. */
export interface Status {
  version: string
  instance: string
  uptime_seconds: number
  config: { source: ConfigSource; version: number | null }
  snapshot: number
  listeners: { name: string; protocol: string; addresses: string[] }[]
}

/** Dynamic settings, shown as they are. */
export type DynamicConfig = Record<string, unknown>

/** Answer of `GET /api/v1/config`. */
export interface ConfigInEffect {
  source: ConfigSource
  version: number | null
  config: DynamicConfig
}

/** A saved version without its settings. */
export interface SavedVersion {
  id: number
  created_at: string
  source: ChangeSource
  comment: string
}

/** A saved version with its settings. */
export interface VersionDetail extends SavedVersion {
  config: DynamicConfig
}

/** Outcome of a change. */
export interface ChangeResult {
  version: number | null
  changed: boolean
}

/** A JSON value. */
export type Json = string | number | boolean | null | Json[] | JsonObject

/** A JSON object. */
export interface JsonObject {
  [key: string]: Json
}

/** The tables of the dynamic settings that the API changes one entity at a time. */
export type Table =
  | "listeners"
  | "routes"
  | "upstreams"
  | "certificates"
  | "consumers"
  | "jwt"
  | "rules"
  | "outbounds"
  | "tunnels"

/** A value with its entity tag, which a change sends back to guard against overwriting. */
export interface Tagged<T> {
  value: T
  etag: string | null
}

/** Answer of `POST /api/v1/consumers/{name}/api-keys`: the key, shown this once. */
export interface NewApiKey extends ChangeResult {
  key: string
  hash: string
}

/** The requests of one period: durations in seconds, null without requests. */
export interface Period {
  requests: number
  errors: number
  p50: number | null
  p99: number | null
}

/** The requests of the last full seconds, one entry per second, the oldest first. */
export interface Series {
  /** Name of the route or the upstream; absent for all requests. */
  name?: string
  requests: number[]
  errors: number[]
  p50: (number | null)[]
  p99: (number | null)[]
  /** All the seconds together. */
  summary: Period
}

/** Answer of `GET /api/v1/stats`. */
export interface Stats {
  /** When the last of the seconds ended. */
  until: string
  all: Series
  routes: Series[]
  upstreams: Series[]
}

/** How a target of an upstream is doing. */
export interface TargetHealth {
  address: string
  host: string | null
  weight: number
  backup: boolean
  state: "healthy" | "unhealthy" | "ejected"
  since: string | null
  until: string | null
  reason: string | null
}

/** Answer of `GET /api/v1/status/upstreams`. */
export interface UpstreamsHealth {
  upstreams: {
    name: string
    health_check: "http" | "tcp" | null
    passive: boolean
    targets: TargetHealth[]
  }[]
}

/** How a member of a group of outbounds is doing. */
export interface MemberHealth {
  name: string
  state: "up" | "down" | "unknown"
  /** How long an answer took the last time, in seconds; null unless it is up. */
  latency: number | null
  /** When somebody has looked last; null when nobody has. */
  checked: string | null
  reason: string | null
  /** Whether everything goes through this one. */
  picked: boolean
}

/** A group of outbounds and how its members are doing. */
export interface GroupHealth {
  name: string
  members: MemberHealth[]
}

/** The connection that carries a tunnel, and what goes through it. */
export interface TunnelLink {
  /** The address of the other end. */
  address: string
  over: "quic" | "tls" | "websocket"
  /** How long it takes to get there and back, in seconds; null if nobody knows. */
  latency: number | null
  /** The connections, and the ways for datagrams. */
  streams: number
  /** The bytes that have come from the other end, and those that have gone there. */
  received: number
  sent: number
}

/** A machine that has signed in for an outbound. */
export interface Machine extends TunnelLink {
  id: string
  /** Its name; null if it has not told that. */
  host: string | null
  version: string
  /** Where it lets this one get to. */
  allow: string[]
  /** Whether it passes datagrams on. */
  udp: boolean
  since: string
  /** One that is silent gets nothing new until it answers, and one that is leaving neither. */
  state: "up" | "silent" | "leaving"
}

/** A tunnel that this machine makes. */
export interface TunnelStatus {
  name: string
  state: "up" | "down" | "starting"
  since: string | null
  reason: string | null
  /** Null unless it is up. */
  link: TunnelLink | null
}

/** Answer of `GET /api/v1/status/tunnels`: tunnels at both ends. */
export interface TunnelsStatus {
  /** The outbounds that machines sign in for. */
  outbounds: { name: string; machines: Machine[] }[]
  tunnels: TunnelStatus[]
}

/** Answer of `GET /api/v1/outbounds/{name}/links`: what machines sign in for an outbound with. The
 * links hold its password. */
export interface MachineLinks {
  /** The host that leads to the listeners without a public address; null if nobody knows any. */
  host: string | null
  /** One for each way into a listener for tunnels. */
  links: { listener: string; name: string; url: string }[]
}

/** A certificate of the configuration, the one presented and how ACME is doing with it. */
export interface CertificateStatus {
  name: string
  source: "files" | "acme"
  current: {
    names: string[]
    issuer: string
    not_before: string
    not_after: string
  } | null
  acme: {
    renew_at: string | null
    retry_at: string | null
    ordering: boolean
    failures: number
    last_error: string | null
  } | null
}

/** Whether a consumer may come in, and what it uses. */
export interface ConsumerStatus {
  name: string
  state: "active" | "turned_off" | "expired" | "used_up"
  /** Its open connections. */
  connections: number
  /** The bytes both ways in the period of its quota, or in the month without one. */
  used: number
  /** The most bytes in the period; null without a quota. */
  quota: number | null
  /** When the period started and when the next one does; null for a quota that does not come
   * back. */
  since: string | null
  until: string | null
}

/** A QR code as a drawing: how many units it is wide and high, border included, and its dark parts
 * as the path of an SVG image. */
export interface Code {
  size: number
  path: string
}

/** Answer of `GET /api/v1/consumers/{name}/links`: what the apps of a consumer need. The addresses
 * are as secret as its password. */
export interface ConsumerLinks {
  /** The host that leads to the listeners without a public address; null if nobody knows any. */
  host: string | null
  /** Where the apps fetch everything, for each route with a subscription. */
  subscriptions: { route: string; url: string; code: Code | null }[]
  /** The links to the listeners that the consumer may use. */
  links: {
    listener: string
    protocol: string
    name: string
    url: string
    code: Code | null
  }[]
}

/** What usage is added up by. */
export type UsageGroup = "hour" | "day" | "month" | "consumer" | "listener"

/** Which usage or connections are meant: all of them where a name is missing. */
export interface Whose {
  /** A consumer, or clients that nobody knows if it is empty. */
  consumer?: string
  listener?: string
}

/** Usage added up: of a time, a consumer or a listener, as the request asked for. */
export interface UsageSum {
  time?: string
  /** Null for clients that nobody knows. */
  consumer?: string | null
  listener?: string
  /** The bytes from the clients, and those to them. */
  upload: number
  download: number
  /** The connections, or the requests over HTTP. */
  connections: number
}

/** A connection that is open, or what a client exchanges with one destination over UDP. */
export interface OpenConnection {
  id: number
  since: string
  listener: string
  protocol: string
  transport: "tcp" | "udp"
  client: string
  consumer: string | null
  /** Where the client wants to go, if it has said so. */
  destination: string | null
  /** What decided where it goes, and where that is: on proxies the first two, on the gateway the
   * others. */
  rule: string | null
  outbound: string | null
  route: string | null
  upstream: string | null
  target: string | null
  upload: number
  download: number
}

/** Answer of `GET /api/v1/connections`. */
export interface OpenConnections {
  /** How many there are, those included that the answer leaves out. */
  total: number
  /** The latest of them, the latest one first. */
  connections: OpenConnection[]
}

/** The most connections that a page shows. */
export const MOST_CONNECTIONS = 500

/** Number of versions loaded at a time. */
export const PAGE_SIZE = 20

/** An error answered by the Admin API. */
export class ApiError extends Error {
  /** HTTP status. */
  readonly status: number
  /** Machine-readable code, such as `invalid_config`. */
  readonly code: string
  /** Problems with single settings. */
  readonly details: Issue[]

  /** Creates the error from the parts of the answer. */
  constructor(status: number, code: string, message: string, details: Issue[]) {
    super(message)
    this.name = "ApiError"
    this.status = status
    this.code = code
    this.details = details
  }
}

/** JSON shape of an error answer. */
interface ErrorBody {
  error?: { code?: string; message?: string; details?: Issue[] }
}

/**
 * Calls the Admin API with `token`, the stored one by default, and returns the JSON answer.
 * When the stored token is refused it is removed, which leads back to the sign-in page.
 */
async function request<T>(
  path: string,
  init: RequestInit = {},
  token = getToken()
): Promise<T> {
  return (await send<T>(path, init, token)).value
}

/** Calls the Admin API like `request`, and returns the answer with its entity tag. */
function tagged<T>(path: string, init: RequestInit = {}): Promise<Tagged<T>> {
  return send<T>(path, init, getToken())
}

/** Headers of a change that guards against overwriting: the entity must still have `etag`, or
 * must not exist yet without one. */
function conditions(etag: string | null): Record<string, string> {
  return etag === null ? { "If-None-Match": "*" } : { "If-Match": etag }
}

/** Returns `parameters` as a query, without those that are not there. */
function query(parameters: object): string {
  const there = Object.entries(parameters).filter(
    ([, value]) => value !== undefined
  )
  return there.length === 0
    ? ""
    : `?${new URLSearchParams(there.map(([name, value]) => [name, String(value)]))}`
}

/** Options of a request with `value` as its JSON body. */
function json(method: string, value: Json, headers = {}): RequestInit {
  return {
    method,
    headers: { ...headers, "Content-Type": "application/json" },
    body: JSON.stringify(value),
  }
}

/** Sends a request to the Admin API and reads the JSON answer and its entity tag. */
async function send<T>(
  path: string,
  init: RequestInit,
  token: string | null
): Promise<Tagged<T>> {
  const headers = new Headers(init.headers)
  // Versions saved from here are marked as changes made in the dashboard.
  headers.set("Wormway-Client", "ui")
  if (token !== null) {
    headers.set("Authorization", `Bearer ${token}`)
  }
  const response = await fetch(`/api/v1${path}`, { ...init, headers })
  const body: unknown = await response.json().catch(() => null)
  if (!response.ok) {
    if (response.status === 401 && token !== null && token === getToken()) {
      setToken(null)
    }
    const error = (body as ErrorBody | null)?.error
    throw new ApiError(
      response.status,
      error?.code ?? "http_error",
      error?.message ?? response.statusText,
      error?.details ?? []
    )
  }
  return { value: body as T, etag: response.headers.get("ETag") }
}

/** The endpoints of the Admin API the dashboard uses. */
export const api = {
  /** Status of Wormway; with `token`, checks that token instead of the stored one. */
  status: (token?: string) => request<Status>("/status", {}, token),

  /** The dynamic settings in effect. */
  config: () => request<ConfigInEffect>("/config"),

  /** A page of saved versions, newest first, older than `before` if given. */
  versions: (before?: number) => {
    const older = before === undefined ? "" : `&before=${before}`
    return request<{ versions: SavedVersion[] }>(
      `/config/versions?limit=${PAGE_SIZE}${older}`
    )
  },

  /** One saved version with its settings. */
  version: (id: number) => request<VersionDetail>(`/config/versions/${id}`),

  /** Rolls back to version `id`, unless the version in effect is no longer `current`. */
  rollback: (id: number, current: number | null) =>
    request<ChangeResult>(`/config/versions/${id}/rollback`, {
      method: "POST",
      headers: current === null ? {} : { "If-Match": `"${current}"` },
    }),

  /** Every entity of `table`, by name. */
  entities: async (table: Table) => {
    const body = await request<Record<string, Record<string, JsonObject>>>(
      `/${table}`
    )
    return body[table] ?? {}
  },

  /** Entity `name` of `table`, with its entity tag. */
  entity: (table: Table, name: string) =>
    tagged<JsonObject>(`/${table}/${name}`),

  /** Saves entity `name` of `table`: replaces it if it still has `etag`, or creates it
   * without one if it does not exist. Answers with the entity tag it has now. */
  saveEntity: (
    table: Table,
    name: string,
    value: JsonObject,
    etag: string | null
  ) =>
    tagged<ChangeResult>(
      `/${table}/${name}`,
      json("PUT", value, conditions(etag))
    ),

  /** Removes entity `name` of `table`, if it still has `etag`. */
  deleteEntity: (table: Table, name: string, etag: string | null) =>
    request<ChangeResult>(`/${table}/${name}`, {
      method: "DELETE",
      headers: etag === null ? {} : { "If-Match": etag },
    }),

  /** Sets the password of consumer `name`, if it still has `etag`. */
  setPassword: (name: string, password: string, etag: string) =>
    tagged<ChangeResult>(
      `/consumers/${name}/password`,
      json("PUT", { password }, { "If-Match": etag })
    ),

  /** The requests of the last minute, by second. */
  stats: () => request<Stats>("/stats"),

  /** The upstreams in effect and the health of their targets. */
  health: () => request<UpstreamsHealth>("/status/upstreams"),

  /** The groups of outbounds in effect and how their members are doing. */
  groups: () => request<{ groups: GroupHealth[] }>("/status/outbounds"),

  /** Looks at every member of the group `name`, and returns what has come of it. */
  checkGroup: (name: string) =>
    request<GroupHealth>(`/outbounds/${name}/check`, { method: "POST" }),

  /** The machines that have signed in, and the tunnels that this one makes. */
  tunnels: () => request<TunnelsStatus>("/status/tunnels"),

  /** What machines sign in for the outbound `name` with, with `host` for the listeners whose settings
   * do not tell where machines reach them. */
  machineLinks: (name: string, host?: string) =>
    request<MachineLinks>(`/outbounds/${name}/links${query({ host })}`),

  /** The certificates of the configuration in effect and how they are doing. */
  certificates: () =>
    request<{ certificates: CertificateStatus[] }>("/status/certificates"),

  /** Orders certificate `name` again through ACME, now. */
  renew: (name: string) =>
    request<{ requested: boolean }>(`/certificates/${name}/renew`, {
      method: "POST",
    }),

  /** Whether each consumer may come in, and what it uses. */
  consumers: () =>
    request<{ consumers: ConsumerStatus[] }>("/status/consumers"),

  /** Has what consumer `name` has used no longer count towards its quota. */
  resetQuota: (name: string) =>
    request<null>(`/consumers/${name}/reset-quota`, { method: "POST" }),

  /** What the apps of consumer `name` need, with `host` for the listeners whose settings do not tell
   * where clients reach them. */
  links: (name: string, host?: string) =>
    request<ConsumerLinks>(`/consumers/${name}/links${query({ host })}`),

  /** What was used since `since`, added up by `group`. Days and months start as many seconds
   * before those in UTC as `offset` says. */
  usage: async (
    since: Date,
    group: UsageGroup,
    whose: Whose,
    offset: number
  ) => {
    const parameters = { since: since.toISOString(), group, offset, ...whose }
    const body = await request<{ usage: UsageSum[] }>(
      `/usage${query(parameters)}`
    )
    return body.usage
  },

  /** The connections that are open. */
  connections: (whose: Whose) =>
    request<OpenConnections>(
      `/connections${query({ limit: MOST_CONNECTIONS, ...whose })}`
    ),

  /** Ends connection `id`. */
  closeConnection: (id: number) =>
    request<null>(`/connections/${id}`, { method: "DELETE" }),

  /** Ends every connection that is meant. */
  closeConnections: (whose: Whose) =>
    request<{ closed: number }>(`/connections${query(whose)}`, {
      method: "DELETE",
    }),

  /** Makes a new API key for consumer `name`, if it still has `etag`. */
  addApiKey: (name: string, etag: string) =>
    tagged<NewApiKey>(`/consumers/${name}/api-keys`, {
      method: "POST",
      headers: { "If-Match": etag },
    }),
}
