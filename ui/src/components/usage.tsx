import { useMutation, useQueryClient } from "@tanstack/react-query"
import { RotateCcwIcon } from "lucide-react"
import { useTranslation } from "react-i18next"
import { Link } from "react-router"

import { BarChart, Meter, State } from "@/components/charts"
import { ErrorAlert } from "@/components/error-alert"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { api, type ConsumerStatus } from "@/lib/api"
import {
  formatBytes,
  formatCount,
  formatShare,
  formatTime,
  roundUpBytes,
} from "@/lib/format"
import {
  RANGES,
  type Range,
  type UsageReport,
  useConsumers,
  useUsage,
} from "@/lib/queries"

/** How many bars there are between two that have a time below them, at least. */
const BARS_PER_TICK = { day: 4, week: 1, month: 5, year: 1 }

/** What went through in each part of `range`, as bars. */
export function UsageChart({
  range,
  usage,
}: {
  range: Range
  usage: UsageReport
}) {
  const { t, i18n } = useTranslation()
  const locale = i18n.language === "zh" ? "zh-CN" : "en"
  const { group } = RANGES[range]
  const short = {
    hour: { hour: "2-digit", minute: "2-digit", hour12: false },
    day: { month: "numeric", day: "numeric" },
    month: { month: "short" },
  } as const
  const long = {
    hour: { ...short.hour, month: "short", day: "numeric" },
    day: { weekday: "short", month: "short", day: "numeric" },
    month: { year: "numeric", month: "long" },
  } as const
  const bars = usage.starts.map((start, index) => {
    // Counted from the end, so that the bar of now has one.
    const back = usage.starts.length - 1 - index
    return {
      name: start.toLocaleString(locale, long[group]),
      tick:
        back % BARS_PER_TICK[range] === 0
          ? start.toLocaleString(locale, short[group])
          : undefined,
    }
  })
  return (
    <BarChart
      label={t("usage.chart")}
      bars={bars}
      parts={[
        {
          label: t("usage.download"),
          values: usage.download,
          color: "chart-1",
        },
        { label: t("usage.upload"), values: usage.upload, color: "chart-2" },
      ]}
      roundTop={roundUpBytes}
      format={formatBytes}
    />
  )
}

/** Whether a consumer may come in, in a word with its icon. */
export function ConsumerState({ consumer }: { consumer: ConsumerStatus }) {
  const { t } = useTranslation()
  const levels = {
    active: "good",
    turned_off: "warning",
    expired: "serious",
    used_up: "critical",
  } as const
  return (
    <State level={levels[consumer.state]}>{t(`usage.${consumer.state}`)}</State>
  )
}

/** What a consumer has used in the period of its quota, of how much, or in the month. */
export function QuotaUse({ consumer }: { consumer: ConsumerStatus }) {
  const { t } = useTranslation()
  if (consumer.quota === null) {
    return <span>{formatBytes(consumer.used)}</span>
  }
  const most = formatBytes(consumer.quota)
  return (
    <div className="flex min-w-32 flex-col gap-1">
      <span className="tabular-nums">
        {t("usage.of", { used: formatBytes(consumer.used), most })}
      </span>
      <Meter
        label={t("usage.quota")}
        value={consumer.used}
        most={consumer.quota}
      />
    </div>
  )
}

/** What consumer `name` uses: its quota, its connections and the traffic of the last 30 days.
 * Nothing while it is not in effect. */
export function ConsumerUsage({ name }: { name: string }) {
  const { t, i18n } = useTranslation()
  const queryClient = useQueryClient()
  const consumers = useConsumers()
  const usage = useUsage("month", { consumer: name })
  const reset = useMutation({
    mutationFn: () => api.resetQuota(name),
    onSettled: () =>
      void queryClient.invalidateQueries({ queryKey: ["consumers"] }),
  })
  const consumer = consumers.data?.consumers.find((one) => one.name === name)
  if (consumer === undefined) {
    return null
  }
  const { quota, used, since, until, connections } = consumer
  return (
    <Card className="mb-6">
      <CardHeader>
        <CardTitle>{t("usage.title")}</CardTitle>
        <CardDescription>{t("usage.lastMonth")}</CardDescription>
        {quota !== null && (
          <CardAction>
            <Button
              variant="outline"
              size="sm"
              disabled={reset.isPending}
              onClick={() => reset.mutate()}
            >
              <RotateCcwIcon />
              {t("usage.reset")}
            </Button>
          </CardAction>
        )}
      </CardHeader>
      <CardContent className="flex flex-col gap-6">
        {reset.isError && <ErrorAlert error={reset.error} />}
        <div className="grid gap-6 sm:grid-cols-3">
          <Fact label={t("consumers.state")}>
            <ConsumerState consumer={consumer} />
          </Fact>
          <Fact
            label={
              quota === null
                ? t("usage.thisMonth")
                : t("usage.quotaUsed", {
                    share: formatShare(quota === 0 ? 1 : used / quota),
                  })
            }
          >
            <QuotaUse consumer={consumer} />
            {quota !== null && (
              <span className="text-muted-foreground text-xs">
                {since !== null && until !== null
                  ? t("usage.period", {
                      since: formatTime(since, i18n.language),
                      until: formatTime(until, i18n.language),
                    })
                  : t("usage.noPeriod")}
              </span>
            )}
          </Fact>
          <Fact label={t("usage.open")}>
            <Link
              to={`/connections?consumer=${name}`}
              className="w-fit hover:underline"
            >
              {formatCount(connections, i18n.language)}
            </Link>
          </Fact>
        </div>
        {usage.isPending && <Skeleton className="h-40" />}
        {usage.isError && <ErrorAlert error={usage.error} />}
        {usage.isSuccess && <UsageChart range="month" usage={usage.data} />}
      </CardContent>
    </Card>
  )
}

/** Something about a consumer, under its name. */
function Fact({
  label,
  children,
}: {
  label: string
  children: React.ReactNode
}) {
  return (
    <div className="flex flex-col gap-1">
      <span className="text-muted-foreground text-xs">{label}</span>
      {children}
    </div>
  )
}
