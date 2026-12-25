import { PlusIcon } from "lucide-react"
import { useState } from "react"
import { useTranslation } from "react-i18next"
import { Link } from "react-router"

import {
  EntityList,
  type Kind,
  NEW,
  type Told,
  useEntities,
  useReadOnly,
} from "@/components/entity"
import { ErrorAlert } from "@/components/error-alert"
import { randomPassword } from "@/components/password"
import {
  Destinations,
  describeLink,
  Machines,
  NoListener,
  TunnelState,
} from "@/components/tunnels"
import { buttonVariants } from "@/components/ui/button"
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { TunnelForm } from "@/forms/tunnel"
import { formatBytes } from "@/lib/format"
import { useTunnels } from "@/lib/queries"

/** The tunnels that this machine makes, edited with their form. */
export const tunnels: Kind = {
  table: "tunnels",
  path: "/tunnels",
  Form: TunnelForm,
  fresh: { allow: [] },
}

/** Tunnels at both ends: the machines that have signed in here, and those that this machine makes to
 * somewhere else. */
export function TunnelsPage() {
  const { t } = useTranslation()
  const report = useTunnels()
  const states = new Map(
    report.data?.tunnels.map((tunnel) => [tunnel.name, tunnel]) ?? []
  )
  return (
    <>
      <MachinesCard />
      <EntityList
        table="tunnels"
        path="/tunnels"
        title={t("tunnels.own")}
        description={t("tunnels.description")}
        columns={[
          {
            title: t("tunnels.address"),
            render: (tunnel) => (
              <div className="flex flex-col">
                <span>{String(tunnel.address)}</span>
                <span className="text-muted-foreground text-xs">
                  {t("tunnels.as", { name: tunnel.name })}
                </span>
              </div>
            ),
          },
          {
            title: t("tunnels.state"),
            render: (_, name) => {
              const state = states.get(name)
              return state ? <TunnelState tunnel={state} /> : "—"
            },
          },
          {
            title: t("tunnels.connection"),
            render: (_, name) => {
              const link = states.get(name)?.link
              return link ? describeLink(link) : "—"
            },
          },
          {
            title: t("tunnels.allow"),
            render: ({ allow }) => (
              <Destinations
                allow={Array.isArray(allow) ? allow.map(String) : []}
              />
            ),
          },
          {
            title: t("tunnels.traffic"),
            render: (_, name) => {
              const link = states.get(name)?.link
              return link ? formatBytes(link.received + link.sent) : "—"
            },
          },
        ]}
      />
    </>
  )
}

/** The machines that have signed in, by outbound, and what there has to be before they can. */
function MachinesCard() {
  const { t } = useTranslation()
  const readOnly = useReadOnly()
  const report = useTunnels()
  const listeners = Object.values(useEntities("listeners"))
  const isOpen = listeners.some((listener) => listener.protocol === "tunnel")
  const outbounds = report.data?.outbounds ?? []
  return (
    <Card className="mb-6">
      <CardHeader>
        <CardTitle className="text-lg">{t("tunnels.machines")}</CardTitle>
        <CardDescription>{t("tunnels.machinesHint")}</CardDescription>
        {!readOnly && (
          <CardAction>
            <NewOutbound />
          </CardAction>
        )}
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {report.isPending && <Skeleton className="h-24" />}
        {report.isError && <ErrorAlert error={report.error} />}
        {report.isSuccess && outbounds.length === 0 && (
          <p className="text-muted-foreground">{t("tunnels.noOutbounds")}</p>
        )}
        {outbounds.length > 0 && (
          <Machines outbounds={outbounds} named={true} />
        )}
        {outbounds.length > 0 && listeners.length > 0 && !isOpen && (
          <NoListener />
        )}
      </CardContent>
    </Card>
  )
}

/** Leads to the page of a new outbound for machines, which starts with a password. */
function NewOutbound() {
  const { t } = useTranslation()
  const [password] = useState(randomPassword)
  const fresh = { protocol: "tunnel", password }
  return (
    <Link
      to={`/outbounds/${NEW}`}
      state={{ fresh } satisfies Told}
      className={buttonVariants({ variant: "outline", size: "sm" })}
    >
      <PlusIcon />
      {t("tunnels.newOutbound")}
    </Link>
  )
}
