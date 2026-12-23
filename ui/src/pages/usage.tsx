import { useTranslation } from "react-i18next"
import { useSearchParams } from "react-router"

import { ErrorAlert } from "@/components/error-alert"
import { PageHeader } from "@/components/page-header"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { UsageChart } from "@/components/usage"
import { useWhose, WhoseSelect } from "@/components/whose"
import type { UsageSum } from "@/lib/api"
import { formatBytes, formatCount } from "@/lib/format"
import { RANGES, type Range, type UsageReport, useUsage } from "@/lib/queries"

/** What went through the listeners: over time, by consumer and by listener. */
export function UsagePage() {
  const { t } = useTranslation()
  const [params, setParams] = useSearchParams()
  const [whose] = useWhose()
  const asked = params.get("range") ?? ""
  const range = asked in RANGES ? (asked as Range) : "day"
  const usage = useUsage(range, whose)
  return (
    <>
      <PageHeader title={t("usage.title")} description={t("usage.about")} />
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <Tabs
          value={range}
          onValueChange={(next: string) =>
            setParams(
              (current) => {
                current.set("range", next)
                return current
              },
              { replace: true }
            )
          }
        >
          <TabsList>
            {(Object.keys(RANGES) as Range[]).map((one) => (
              <TabsTrigger key={one} value={one} className="px-3">
                {t(`usage.${one}`)}
              </TabsTrigger>
            ))}
          </TabsList>
        </Tabs>
        <WhoseSelect />
      </div>
      {usage.isPending && <Skeleton className="h-64" />}
      {usage.isError && <ErrorAlert error={usage.error} />}
      {usage.isSuccess && <Report range={range} usage={usage.data} />}
    </>
  )
}

/** The usage of `range`: the sums, the chart, and the tables by what is not chosen already. */
function Report({ range, usage }: { range: Range; usage: UsageReport }) {
  const { t, i18n } = useTranslation()
  const [whose] = useWhose()
  const sum = (part: "upload" | "download" | "connections") =>
    usage.listeners.reduce((sum, one) => sum + one[part], 0)
  const figures = [
    { label: t("usage.download"), value: formatBytes(sum("download")) },
    { label: t("usage.upload"), value: formatBytes(sum("upload")) },
    {
      label: t("usage.connections"),
      value: formatCount(sum("connections"), i18n.language),
    },
  ]
  return (
    <>
      <div className="mb-6 grid gap-4 sm:grid-cols-3">
        {figures.map(({ label, value }) => (
          <Card key={label} size="sm">
            <CardHeader>
              <CardDescription>{label}</CardDescription>
              <CardTitle className="text-lg">{value}</CardTitle>
            </CardHeader>
          </Card>
        ))}
      </div>
      <Card className="mb-6">
        <CardHeader>
          <CardTitle>{t("usage.chart")}</CardTitle>
        </CardHeader>
        <CardContent>
          <UsageChart range={range} usage={usage} />
        </CardContent>
      </Card>
      {whose.consumer === undefined && (
        <Sums part="consumer" sums={usage.consumers} />
      )}
      {whose.listener === undefined && (
        <Sums part="listener" sums={usage.listeners} />
      )}
    </>
  )
}

/** The usage of each consumer or listener. Choosing one shows it alone. */
function Sums({
  part,
  sums,
}: {
  part: "consumer" | "listener"
  sums: UsageSum[]
}) {
  const { t, i18n } = useTranslation()
  const [, choose] = useWhose()
  return (
    <Card className="mb-6">
      <CardHeader>
        <CardTitle>
          {t(part === "consumer" ? "usage.byConsumer" : "usage.byListener")}
        </CardTitle>
      </CardHeader>
      <CardContent>
        {sums.length === 0 ? (
          <p className="text-muted-foreground">{t("usage.none")}</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("overview.name")}</TableHead>
                <TableHead className="text-right">
                  {t("usage.download")}
                </TableHead>
                <TableHead className="text-right">
                  {t("usage.upload")}
                </TableHead>
                <TableHead className="text-right">{t("charts.sum")}</TableHead>
                <TableHead className="text-right">
                  {t("usage.connections")}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {sums.map((one) => {
                const name = one[part] ?? ""
                return (
                  <TableRow key={name}>
                    <TableCell className="font-medium">
                      <button
                        type="button"
                        className="hover:underline"
                        onClick={() => choose(part, name)}
                      >
                        {name === "" ? t("whose.nobody") : name}
                      </button>
                    </TableCell>
                    {[
                      formatBytes(one.download),
                      formatBytes(one.upload),
                      formatBytes(one.download + one.upload),
                      formatCount(one.connections, i18n.language),
                    ].map((value, index) => (
                      <TableCell
                        // biome-ignore lint/suspicious/noArrayIndexKey: the columns never move
                        key={index}
                        className="text-right tabular-nums"
                      >
                        {value}
                      </TableCell>
                    ))}
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  )
}
