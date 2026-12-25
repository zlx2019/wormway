import { type ReactNode, useId, useState } from "react"
import { useTranslation } from "react-i18next"
import { Link } from "react-router"

import { State } from "@/components/charts"
import { NEW, type Told, useReadOnly } from "@/components/entity"
import { ErrorAlert } from "@/components/error-alert"
import { HostField, Row } from "@/components/links"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import {
  ApiError,
  type JsonObject,
  type Machine,
  type TunnelLink,
  type TunnelStatus,
  type TunnelsStatus,
} from "@/lib/api"
import { formatBytes, formatSeconds, formatTime } from "@/lib/format"
import { useMachineLinks, useTunnels } from "@/lib/queries"
import { agentCommand } from "@/lib/tunnel"

/** What people call the ways that tunnels go. */
const CARRIAGES = { quic: "QUIC", tls: "TLS", websocket: "WebSocket" }

/** Returns what `link` goes over, and how long it takes to the other end and back. */
export function describeLink({ over, latency }: TunnelLink): string {
  const time = latency === null ? "" : ` · ${formatSeconds(latency)}`
  return `${CARRIAGES[over]}${time}`
}

/** Whether a machine that has signed in is still there, with when it came on hover. */
export function MachineState({
  machine,
  children,
}: {
  machine: Machine
  children?: ReactNode
}) {
  const { t, i18n } = useTranslation()
  const levels = { up: "good", silent: "critical", leaving: "warning" } as const
  const time = formatTime(machine.since, i18n.language)
  return (
    <State level={levels[machine.state]} title={t("tunnels.since", { time })}>
      {children}
      {t(`tunnels.${machine.state}`)}
    </State>
  )
}

/** Whether a tunnel that this machine makes is up, and why it is not. */
export function TunnelState({ tunnel }: { tunnel: TunnelStatus }) {
  const { t, i18n } = useTranslation()
  const levels = { up: "good", down: "critical", starting: "warning" } as const
  const title =
    tunnel.since === null
      ? undefined
      : t("tunnels.since", { time: formatTime(tunnel.since, i18n.language) })
  return (
    <div className="flex max-w-72 flex-col whitespace-normal">
      <State level={levels[tunnel.state]} title={title}>
        {t(`tunnels.${tunnel.state}`)}
      </State>
      {tunnel.reason !== null && (
        <span className="text-muted-foreground text-xs">{tunnel.reason}</span>
      )}
    </div>
  )
}

/** The destinations `allow`, one below the other. */
export function Destinations({ allow }: { allow: string[] }) {
  return (
    <ul className="max-h-40 overflow-y-auto font-mono text-xs">
      {allow.map((destination) => (
        <li key={destination}>{destination}</li>
      ))}
    </ul>
  )
}

/** The machines that have signed in for `outbounds`, each in a row, with the outbound if they are
 * `named`. */
export function Machines({
  outbounds,
  named = false,
}: {
  outbounds: TunnelsStatus["outbounds"]
  named?: boolean
}) {
  const { t } = useTranslation()
  /** The first cell of a row that is about outbound `name`. */
  const outbound = (name: string) =>
    named && (
      <TableCell className="font-medium">
        <Link to={`/outbounds/${name}`} className="hover:underline">
          {name}
        </Link>
      </TableCell>
    )
  return (
    <Table>
      <TableHeader>
        <TableRow>
          {named && <TableHead>{t("tunnels.outbound")}</TableHead>}
          <TableHead>{t("tunnels.machine")}</TableHead>
          <TableHead>{t("tunnels.state")}</TableHead>
          <TableHead>{t("tunnels.connection")}</TableHead>
          <TableHead>{t("tunnels.allow")}</TableHead>
          <TableHead className="text-right">{t("tunnels.open")}</TableHead>
          <TableHead className="text-right">{t("tunnels.received")}</TableHead>
          <TableHead className="text-right">{t("tunnels.sent")}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {outbounds.map(({ name, machines }) =>
          machines.length === 0 ? (
            <TableRow key={name}>
              {outbound(name)}
              <TableCell colSpan={7}>
                <State level="warning">{t("tunnels.nobody")}</State>
              </TableCell>
            </TableRow>
          ) : (
            machines.map((machine) => (
              <TableRow key={`${name} ${machine.id}`}>
                {outbound(name)}
                <TableCell title={machine.id}>
                  <div className="flex flex-col">
                    <span>{machine.host ?? machine.id.slice(0, 8)}</span>
                    <span className="text-muted-foreground text-xs">
                      Wormway {machine.version}
                    </span>
                  </div>
                </TableCell>
                <TableCell>
                  <MachineState machine={machine} />
                </TableCell>
                <TableCell>
                  <div className="flex flex-col">
                    <span>{describeLink(machine)}</span>
                    <span className="text-muted-foreground text-xs">
                      {machine.address}
                    </span>
                  </div>
                </TableCell>
                <TableCell>
                  <Destinations allow={machine.allow} />
                  {!machine.udp && (
                    <span className="text-muted-foreground text-xs">
                      {t("tunnels.noDatagrams")}
                    </span>
                  )}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {machine.streams}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {formatBytes(machine.received)}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {formatBytes(machine.sent)}
                </TableCell>
              </TableRow>
            ))
          )
        )}
      </TableBody>
    </Table>
  )
}

/** Says that machines have nowhere to connect to, with a way to change that. */
export function NoListener() {
  const { t } = useTranslation()
  const readOnly = useReadOnly()
  const fresh = { protocol: "tunnel", listen: ["0.0.0.0:7443"] }
  return (
    <p className="text-muted-foreground text-sm">
      {t("tunnels.noListener")}{" "}
      {!readOnly && (
        <Link
          to={`/listeners/${NEW}`}
          state={{ fresh } satisfies Told}
          className="underline"
        >
          {t("listeners.new")}
        </Link>
      )}
    </p>
  )
}

/** The machines that have signed in for outbound `name` and how to connect more of them, if it is
 * for machines. */
export function OutboundMachines({
  name,
  entity,
}: {
  name: string
  entity: JsonObject
}) {
  return entity.protocol === "tunnel" ? <MachinesCard name={name} /> : null
}

/** What `OutboundMachines` shows of an outbound that is for machines. */
function MachinesCard({ name }: { name: string }) {
  const { t } = useTranslation()
  const report = useTunnels()
  const outbounds =
    report.data?.outbounds.filter((outbound) => outbound.name === name) ?? []
  const isDeserted = outbounds.every(({ machines }) => machines.length === 0)
  return (
    <Card className="mb-6">
      <CardHeader>
        <CardTitle>{t("tunnels.machines")}</CardTitle>
        <CardDescription>{t("tunnels.connectHint")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-6">
        {report.isError && <ErrorAlert error={report.error} />}
        {report.isSuccess &&
          (isDeserted ? (
            <State level="warning">{t("tunnels.nobody")}</State>
          ) : (
            <Machines outbounds={outbounds} />
          ))}
        <Connect name={name} />
      </CardContent>
    </Card>
  )
}

/** How a machine signs in for outbound `name`: with a command, or with a link in a dashboard of its
 * own. */
function Connect({ name }: { name: string }) {
  const { t } = useTranslation()
  const id = useId()
  const [host, setHost] = useState<string>()
  const [allow, setAllow] = useState("")
  const [way, setWay] = useState("")
  const found = useMachineLinks(name, host)
  if (found.isPending) {
    return <Skeleton className="h-40" />
  }
  const invalid = found.error instanceof ApiError && found.error.status === 400
  if (found.isError && !invalid) {
    return <ErrorAlert error={found.error} />
  }
  const links = found.data?.links ?? []
  const link = links.find((one) => one.name === way) ?? links.at(0)
  return (
    <section className="flex flex-col gap-4">
      <h3 className="font-medium text-sm">{t("tunnels.connect")}</h3>
      {(link !== undefined || invalid) && (
        <HostField
          key={found.data?.host}
          host={found.data?.host ?? host ?? ""}
          invalid={invalid}
          onChange={setHost}
        />
      )}
      {links.length > 1 && (
        <Field className="max-w-md">
          <FieldLabel htmlFor={`${id}-way`}>{t("tunnels.way")}</FieldLabel>
          <NativeSelect
            id={`${id}-way`}
            value={link?.name}
            onChange={(event) => setWay(event.target.value)}
          >
            {links.map(({ name }) => (
              <NativeSelectOption key={name} value={name}>
                {name}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </Field>
      )}
      {link !== undefined && (
        <>
          <Field className="max-w-md">
            <FieldLabel htmlFor={`${id}-allow`}>
              {t("tunnels.allow")}
            </FieldLabel>
            <Input
              id={`${id}-allow`}
              value={allow}
              className="font-mono"
              placeholder="192.168.1.10:5000 nas.lan:80,443"
              onChange={(event) => setAllow(event.target.value)}
            />
            <FieldDescription>{t("tunnels.wantedHint")}</FieldDescription>
          </Field>
          {allow.trim() !== "" && (
            <Row
              title={t("tunnels.command")}
              detail={t("tunnels.commandHint")}
              text={agentCommand(link.url, allow)}
            />
          )}
          <Row
            title={t("tunnels.link")}
            detail={t("tunnels.linkHint")}
            text={link.url}
          />
        </>
      )}
      {link === undefined && !invalid && <NoListener />}
    </section>
  )
}
