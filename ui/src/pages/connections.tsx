import { useMutation, useQueryClient } from "@tanstack/react-query"
import { XIcon } from "lucide-react"
import { useState } from "react"
import { useTranslation } from "react-i18next"
import { Link } from "react-router"

import { ErrorAlert } from "@/components/error-alert"
import { PageHeader } from "@/components/page-header"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { useWhose, WhoseSelect } from "@/components/whose"
import { api, MOST_CONNECTIONS } from "@/lib/api"
import { formatBytes, formatTime, formatUptime } from "@/lib/format"
import { type MovingConnection, useConnections } from "@/lib/queries"

/** The connections that are open, those that proxies and the listeners without HTTP pass on, with
 * a way to end them. */
export function ConnectionsPage() {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const [whose] = useWhose()
  const [text, setText] = useState("")
  const [closing, setClosing] = useState(false)
  const found = useConnections(whose)
  // One change at a time, so that one error shows at a time.
  const close = useMutation({
    mutationFn: (id: number | "all") =>
      id === "all" ? api.closeConnections(whose) : api.closeConnection(id),
    onSettled: () =>
      void queryClient.invalidateQueries({ queryKey: ["connections"] }),
  })
  const total = found.data?.total ?? 0
  const shown = found.data?.connections.filter((one) => holds(one, text)) ?? []
  return (
    <>
      <PageHeader
        title={t("connections.title")}
        description={t("connections.about")}
      />
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <WhoseSelect />
        <Input
          type="search"
          className="h-7 w-56"
          aria-label={t("connections.search")}
          placeholder={t("connections.search")}
          value={text}
          onChange={(event) => setText(event.target.value)}
        />
        <Button
          variant="outline"
          size="sm"
          className="ml-auto"
          disabled={total === 0 || close.isPending}
          onClick={() => setClosing(true)}
        >
          <XIcon />
          {t("connections.closeAll")}
        </Button>
      </div>
      {close.isError && <ErrorAlert error={close.error} />}
      {found.isPending && <Skeleton className="h-64" />}
      {found.isError && <ErrorAlert error={found.error} />}
      {found.isSuccess && (
        <Card>
          <CardContent className="flex flex-col gap-4">
            <p className="text-muted-foreground">
              {total > MOST_CONNECTIONS
                ? t("connections.latest", { total, count: MOST_CONNECTIONS })
                : t("connections.total", { total })}
            </p>
            {shown.length > 0 && (
              <Connections
                connections={shown}
                now={found.data.at}
                onClose={(id) => close.mutate(id)}
              />
            )}
          </CardContent>
        </Card>
      )}
      <AlertDialog open={closing} onOpenChange={setClosing}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("connections.closeTitle", { total })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("connections.closeText")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("entity.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                setClosing(false)
                close.mutate("all")
              }}
            >
              {t("connections.closeAll")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}

/** Whether `text` is in something that the row of `connection` shows. */
function holds(connection: MovingConnection, text: string): boolean {
  const { client, destination, target, consumer } = connection
  const words = [client, destination, target, consumer]
  return words.some((word) => word?.includes(text.trim().toLowerCase()))
}

/** The `connections` as they were at `now`, in milliseconds. */
function Connections({
  connections,
  now,
  onClose,
}: {
  connections: MovingConnection[]
  now: number
  onClose: (id: number) => void
}) {
  const { t, i18n } = useTranslation()
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>{t("connections.client")}</TableHead>
          <TableHead>{t("connections.destination")}</TableHead>
          <TableHead>{t("connections.way")}</TableHead>
          <TableHead className="text-right">{t("usage.download")}</TableHead>
          <TableHead className="text-right">{t("usage.upload")}</TableHead>
          <TableHead className="text-right">{t("connections.age")}</TableHead>
          <TableHead />
        </TableRow>
      </TableHeader>
      <TableBody>
        {connections.map((one) => {
          const age = Math.floor((now - Date.parse(one.since)) / 1000)
          return (
            <TableRow key={one.id}>
              <TableCell>
                <Two
                  first={one.consumer ?? one.client}
                  second={one.consumer === null ? "" : one.client}
                />
              </TableCell>
              <TableCell>
                <Two
                  first={one.destination ?? one.target ?? "—"}
                  second={
                    one.destination === one.target || one.destination === null
                      ? ""
                      : (one.target ?? "")
                  }
                />
              </TableCell>
              <TableCell>
                <Way connection={one} />
              </TableCell>
              <Moved bytes={one.download} rate={one.downloadRate} />
              <Moved bytes={one.upload} rate={one.uploadRate} />
              <TableCell
                className="text-right tabular-nums"
                title={formatTime(one.since, i18n.language)}
              >
                {formatUptime(Math.max(0, age), t)}
              </TableCell>
              <TableCell className="text-right">
                <Button
                  variant="ghost"
                  size="icon-sm"
                  aria-label={t("connections.close")}
                  title={t("connections.close")}
                  onClick={() => onClose(one.id)}
                >
                  <XIcon />
                </Button>
              </TableCell>
            </TableRow>
          )
        })}
      </TableBody>
    </Table>
  )
}

/** Two lines, the second of which matters less. */
function Two({ first, second }: { first: string; second: string }) {
  return (
    <div className="flex max-w-64 flex-col">
      <span className="truncate" title={first}>
        {first}
      </span>
      <span className="truncate text-muted-foreground text-xs" title={second}>
        {second}
      </span>
    </div>
  )
}

/** The listener that a connection came in on, and what it goes through. */
function Way({ connection }: { connection: MovingConnection }) {
  const { listener, protocol, transport, rule, outbound, route, upstream } =
    connection
  const udp = transport === "udp" && protocol !== "UDP"
  const [decision, end] =
    outbound === null
      ? [`/routes/${route}`, `/upstreams/${upstream}`]
      : [rule === null ? null : `/rules/${rule}`, `/outbounds/${outbound}`]
  // The outbounds that everybody has are not in the configuration.
  const builtIn = outbound === "direct"
  return (
    <div className="flex flex-col">
      <span>
        <Link to={`/listeners/${listener}`} className="hover:underline">
          {listener}
        </Link>{" "}
        <span className="text-muted-foreground text-xs">
          {udp ? `${protocol} UDP` : protocol}
        </span>
      </span>
      <span className="text-muted-foreground text-xs">
        {decision !== null && (
          <Link to={decision} className="hover:underline">
            {rule ?? route}
          </Link>
        )}{" "}
        →{" "}
        {builtIn ? (
          outbound
        ) : (
          <Link to={end} className="hover:underline">
            {outbound ?? upstream}
          </Link>
        )}
      </span>
    </div>
  )
}

/** How much went one way, and how fast it goes now. */
function Moved({ bytes, rate }: { bytes: number; rate: number | null }) {
  return (
    <TableCell className="text-right tabular-nums">
      <div className="flex flex-col">
        <span>{formatBytes(bytes)}</span>
        <span className="text-muted-foreground text-xs">
          {rate === null || rate < 1 ? " " : `${formatBytes(rate)}/s`}
        </span>
      </div>
    </TableCell>
  )
}
