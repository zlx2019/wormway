import {
  keepPreviousData,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query"

import {
  api,
  type OpenConnection,
  type OpenConnections,
  type UsageSum,
  type Whose,
} from "@/lib/api"

/** How often the status is refreshed while a page shows it, in milliseconds. */
const STATUS_INTERVAL = 5000
/** How often the traffic is refreshed: it moves by the second. */
const STATS_INTERVAL = 2000
/** How often the open connections are looked at: their rates move with the traffic. */
const CONNECTIONS_INTERVAL = 2000
/** How often usage is added up again: it grows by the minute. */
const USAGE_INTERVAL = 60000
/** How often the certificates are looked at again: they change slowly. */
const CERTIFICATES_INTERVAL = 10000

/** Status of Wormway, shared by the pages and refreshed while shown. */
export function useStatus() {
  return useQuery({
    queryKey: ["status"],
    queryFn: () => api.status(),
    refetchInterval: STATUS_INTERVAL,
  })
}

/** The traffic of the last minute, refreshed while shown. */
export function useStats() {
  return useQuery({
    queryKey: ["stats"],
    queryFn: api.stats,
    refetchInterval: STATS_INTERVAL,
  })
}

/** The health of the targets of the upstreams, refreshed while shown. */
export function useHealth() {
  return useQuery({
    queryKey: ["health"],
    queryFn: api.health,
    refetchInterval: STATUS_INTERVAL,
  })
}

/** The groups of outbounds and how their members are doing, refreshed while shown. */
export function useGroups() {
  return useQuery({
    queryKey: ["groups"],
    queryFn: api.groups,
    refetchInterval: STATUS_INTERVAL,
  })
}

/** The certificates and how they are doing, refreshed while shown. */
export function useCertificates() {
  return useQuery({
    queryKey: ["certificates"],
    queryFn: api.certificates,
    refetchInterval: CERTIFICATES_INTERVAL,
  })
}

/** What each consumer uses, refreshed while shown. */
export function useConsumers() {
  return useQuery({
    queryKey: ["consumers"],
    queryFn: api.consumers,
    refetchInterval: STATUS_INTERVAL,
  })
}

/** The machines that have signed in for outbounds and the tunnels that this one makes, refreshed
 * while shown. */
export function useTunnels() {
  return useQuery({
    queryKey: ["tunnels"],
    queryFn: api.tunnels,
    refetchInterval: STATUS_INTERVAL,
  })
}

/** Loads links with `load`, which takes the host for the listeners whose settings do not tell where
 * others reach them. Without `host`, and if nothing else tells, it is the one of this page. */
async function loadLinks<T extends { host: string | null }>(
  load: (host?: string) => Promise<T>,
  host: string | undefined
): Promise<T> {
  const links = await load(host)
  return links.host === null ? load(window.location.hostname) : links
}

/** What the apps of consumer `name` need, with `host` as `loadLinks` takes it. */
export function useLinks(name: string, host: string | undefined) {
  return useQuery({
    queryKey: ["links", name, host],
    queryFn: () => loadLinks((host) => api.links(name, host), host),
    placeholderData: keepPreviousData,
  })
}

/** What machines sign in for outbound `name` with, with `host` as `loadLinks` takes it. */
export function useMachineLinks(name: string, host: string | undefined) {
  return useQuery({
    queryKey: ["machine-links", name, host],
    queryFn: () => loadLinks((host) => api.machineLinks(name, host), host),
    placeholderData: keepPreviousData,
  })
}

/** The times that usage is shown for, with what one bar of the chart stands for and how many there
 * are. */
export const RANGES = {
  day: { group: "hour", bars: 24 },
  week: { group: "day", bars: 7 },
  month: { group: "day", bars: 30 },
  year: { group: "month", bars: 12 },
} as const

/** One of the times that usage is shown for. */
export type Range = keyof typeof RANGES

/** Milliseconds of an hour. */
const HOUR = 3_600_000

/** Returns when each bar of `range` starts, the last of which is the one with `now`. Days and
 * months are those of this browser. */
function startsOf(range: Range, now: Date): Date[] {
  const { group, bars } = RANGES[range]
  const [year, month, day] = [now.getFullYear(), now.getMonth(), now.getDate()]
  const start = {
    hour: (back: number) =>
      new Date((Math.floor(now.getTime() / HOUR) - back) * HOUR),
    day: (back: number) => new Date(year, month, day - back),
    month: (back: number) => new Date(year, month - back, 1),
  }[group]
  return Array.from({ length: bars }, (_, index) => start(bars - 1 - index))
}

/** The usage of a time, by bar, by consumer and by listener. */
export interface UsageReport {
  /** When each bar starts. */
  starts: Date[]
  /** The bytes from the clients and those to them, by bar. */
  upload: number[]
  download: number[]
  /** Those who used the most first. */
  consumers: UsageSum[]
  listeners: UsageSum[]
}

/** Loads the usage of `range`. */
async function loadUsage(range: Range, whose: Whose): Promise<UsageReport> {
  const now = new Date()
  const starts = startsOf(range, now)
  const offset = -now.getTimezoneOffset() * 60
  const [times, consumers, listeners] = await Promise.all(
    ([RANGES[range].group, "consumer", "listener"] as const).map((group) =>
      api.usage(starts[0], group, whose, offset)
    )
  )
  const report = {
    starts,
    upload: starts.map(() => 0),
    download: starts.map(() => 0),
  }
  for (const sum of times) {
    // The bar that starts closest: with another offset in summer than in winter, days of the
    // other half of the year start an hour off.
    const at = Date.parse(sum.time ?? "")
    const distances = starts.map((start) => Math.abs(start.getTime() - at))
    const bar = distances.indexOf(Math.min(...distances))
    report.upload[bar] += sum.upload
    report.download[bar] += sum.download
  }
  const most = (one: UsageSum, other: UsageSum) =>
    other.upload + other.download - (one.upload + one.download)
  return {
    ...report,
    consumers: consumers.sort(most),
    listeners: listeners.sort(most),
  }
}

/** The usage of `range`, of `whose`, refreshed while shown. */
export function useUsage(range: Range, whose: Whose) {
  return useQuery({
    queryKey: ["usage", range, whose],
    queryFn: () => loadUsage(range, whose),
    refetchInterval: USAGE_INTERVAL,
  })
}

/** An open connection with how fast it is now. */
export interface MovingConnection extends OpenConnection {
  /** The bytes per second each way since the last look; null at the first. */
  uploadRate: number | null
  downloadRate: number | null
}

/** The open connections as they were at some time. */
interface Look {
  /** When that was, in milliseconds. */
  at: number
  total: number
  connections: MovingConnection[]
}

/** Returns what was `found` just now, with the rates since the look `before`. */
function withRates(found: OpenConnections, before: Look | undefined): Look {
  const at = Date.now()
  const known = new Map(before?.connections.map((one) => [one.id, one]) ?? [])
  const seconds = before === undefined ? 0 : (at - before.at) / 1000
  return {
    at,
    total: found.total,
    connections: found.connections.map((connection) => {
      const last = known.get(connection.id)
      const rate = (way: "upload" | "download") =>
        last === undefined || seconds <= 0
          ? null
          : (connection[way] - last[way]) / seconds
      return {
        ...connection,
        uploadRate: rate("upload"),
        downloadRate: rate("download"),
      }
    }),
  }
}

/** The open connections of `whose` with their rates, refreshed while shown. */
export function useConnections(whose: Whose) {
  const queryClient = useQueryClient()
  const queryKey = ["connections", whose]
  return useQuery({
    queryKey,
    queryFn: async () => {
      const before = queryClient.getQueryData<Look>(queryKey)
      return withRates(await api.connections(whose), before)
    },
    refetchInterval: CONNECTIONS_INTERVAL,
  })
}
