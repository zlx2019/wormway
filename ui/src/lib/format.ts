import type { TFunction } from "i18next"

/** Formats an uptime in seconds with its two largest units, such as "2d 3h". */
export function formatUptime(seconds: number, t: TFunction): string {
  const parts = [
    ["uptime.days", Math.floor(seconds / 86400)],
    ["uptime.hours", Math.floor(seconds / 3600) % 24],
    ["uptime.minutes", Math.floor(seconds / 60) % 60],
    ["uptime.seconds", seconds % 60],
  ] as const
  const first = parts.findIndex(([, count]) => count > 0)
  // Under a second shows "0s"; otherwise a zero second unit is left out: "1h", not "1h 0m".
  const shown =
    first === -1
      ? parts.slice(3)
      : parts.slice(first, first + 2).filter(([, count]) => count > 0)
  return shown.map(([key, count]) => t(key, { count })).join(" ")
}

/** Formats an RFC 3339 timestamp as local date and time in `language`. */
export function formatTime(timestamp: string, language: string): string {
  return new Date(timestamp).toLocaleString(
    language === "zh" ? "zh-CN" : "en",
    { dateStyle: "medium", timeStyle: "medium" }
  )
}

/** Formats a count, with one decimal at most, in `language`. */
export function formatCount(value: number, language: string): string {
  return value.toLocaleString(language === "zh" ? "zh-CN" : "en", {
    maximumFractionDigits: 1,
  })
}

/** The units of bytes, each 1024 times the one before. */
const BYTES = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]

/** Formats a number of bytes with up to three digits, such as "1.23 GiB" or "5 MiB". */
export function formatBytes(bytes: number): string {
  let [value, unit] = [bytes, 0]
  // What would be rounded up to 1000 and more takes the next unit already.
  while (value >= 999.5 && unit < BYTES.length - 1) {
    value /= 1024
    unit += 1
  }
  const digits = unit === 0 || value >= 99.95 ? 0 : value >= 9.995 ? 1 : 2
  return `${Number(value.toFixed(digits))} ${BYTES[unit]}`
}

/** Returns the smallest number of bytes at or above `bytes` that is a round one in its unit, KiB at
 * least, so that half of it is one that can be written as well: 1, 2, 5, 10, 20 and so on up to
 * 500. */
export function roundUpBytes(bytes: number): number {
  const steps = [1, 2, 5, 10, 20, 50, 100, 200, 500]
  for (let unit = 1024; ; unit *= 1024) {
    const round = steps.find((step) => step * unit >= bytes)
    if (round !== undefined) {
      return round * unit
    }
  }
}

/** Formats a duration in seconds: milliseconds below a second, seconds from there. */
export function formatSeconds(seconds: number): string {
  if (seconds >= 1) {
    return `${seconds.toFixed(2)} s`
  }
  const millis = seconds * 1000
  return `${millis < 10 ? millis.toFixed(1).replace(/\.0$/, "") : Math.round(millis)} ms`
}

/** Formats a share from 0 to 1 as a percentage. */
export function formatShare(share: number): string {
  return `${(share * 100).toFixed(share > 0 && share < 0.1 ? 1 : 0)}%`
}

/** Whole days from now until `timestamp`, an RFC 3339 time; negative once it is past. */
export function daysUntil(timestamp: string): number {
  return Math.floor((Date.parse(timestamp) - Date.now()) / 86_400_000)
}
