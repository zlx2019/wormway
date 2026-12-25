import { useMutation, useQueryClient } from "@tanstack/react-query"
import type { TFunction } from "i18next"
import { RefreshCwIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import { State } from "@/components/charts"
import { EntityList, type Kind, useWaysTo } from "@/components/entity"
import {
  AcmeProgress,
  CertificateExpiry,
  MemberState,
  TargetState,
} from "@/components/states"
import { MachineState, OutboundMachines } from "@/components/tunnels"
import { Button } from "@/components/ui/button"
import { CertificateForm } from "@/forms/certificate"
import { JwtForm } from "@/forms/jwt"
import { ListenerForm } from "@/forms/listener"
import { OutboundForm } from "@/forms/outbound"
import { RouteForm } from "@/forms/route"
import { RuleForm } from "@/forms/rule"
import { UpstreamForm } from "@/forms/upstream"
import {
  api,
  type GroupHealth,
  type Json,
  type JsonObject,
  type Machine,
} from "@/lib/api"
import { getIn, isObject } from "@/lib/draft"
import {
  useCertificates,
  useGroups,
  useHealth,
  useTunnels,
} from "@/lib/queries"

/** The routes, edited with their form. */
export const routes: Kind = {
  table: "routes",
  path: "/routes",
  Form: RouteForm,
  fresh: {},
}

/** The upstreams, edited with their form. */
export const upstreams: Kind = {
  table: "upstreams",
  path: "/upstreams",
  Form: UpstreamForm,
  fresh: { targets: [] },
}

/** The listeners, edited with their form. */
export const listeners: Kind = {
  table: "listeners",
  path: "/listeners",
  Form: ListenerForm,
  fresh: { listen: [], protocol: "http" },
}

/** The certificates, edited with their form. */
export const certificates: Kind = {
  table: "certificates",
  path: "/certificates",
  Form: CertificateForm,
  fresh: {},
}

/** The settings that check JWTs, edited with their form. */
export const jwt: Kind = {
  table: "jwt",
  path: "/jwt",
  Form: JwtForm,
  fresh: { algorithm: "HS256", secret: { env: "JWT_SECRET" } },
}

/** The rules of the proxies, edited with their form. */
export const rules: Kind = {
  table: "rules",
  path: "/rules",
  Form: RuleForm,
  fresh: { outbound: "block" },
}

/** The ways out for connections, edited with their form. */
export const outbounds: Kind = {
  table: "outbounds",
  path: "/outbounds",
  Form: OutboundForm,
  About: OutboundMachines,
  fresh: { protocol: "socks5", address: "" },
}

/** Shows a list setting as its items separated by commas; a dash when it is empty. */
export function items(value: Json | undefined): string {
  if (Array.isArray(value) && value.length > 0) {
    return value.map((item) => (isObject(item) ? "…" : String(item))).join(", ")
  }
  return "—"
}

/** Shows conditions on a path or a domain: as they are, `= a` for exact ones, and `~ re` for
 * regular expressions; a dash without any. */
function patterns(conditions: Json | undefined): string {
  if (!Array.isArray(conditions) || conditions.length === 0) {
    return "—"
  }
  return conditions
    .map((pattern) => {
      if (!isObject(pattern)) {
        return String(pattern)
      }
      return "exact" in pattern
        ? `= ${String(pattern.exact)}`
        : `~ ${String(pattern.regex)}`
    })
    .join(", ")
}

/** Shows what `route` does: the upstream it passes requests to, or several with their weights,
 * where it redirects them, the status it answers with, the directory of its files, that it hands
 * out subscriptions, or the proxy that it leads to. */
function action(route: JsonObject, t: TFunction): string {
  if (isObject(route.redirect)) {
    return `${t("routes.redirect")} ${String(route.redirect.to)}`
  }
  if (isObject(route.respond)) {
    return `${t("routes.respond")} ${String(route.respond.status)}`
  }
  if (isObject(route.files)) {
    return `${t("routes.files")} ${String(route.files.root)}`
  }
  if (isObject(route.subscription)) {
    return t("routes.subscription")
  }
  if (typeof route.proxy === "string") {
    return `WebSocket → ${route.proxy}`
  }
  if (Array.isArray(route.split)) {
    const parts = route.split.filter(isObject)
    const shares = parts.map((part) => `${part.upstream} ${part.weight}`)
    return `→ ${shares.join(", ")}`
  }
  return typeof route.upstream === "string" ? `→ ${route.upstream}` : "—"
}

/** Shows the ways in which `route` takes credentials. */
function auth(route: JsonObject, t: TFunction): string {
  if (!isObject(route.auth)) {
    return "—"
  }
  const ways = [
    route.auth.basic === true && "Basic",
    route.auth.api_key !== undefined &&
      route.auth.api_key !== false &&
      t("routes.apiKey"),
    typeof route.auth.jwt === "string" && `JWT ${route.auth.jwt}`,
  ]
  return ways.filter(Boolean).join(", ")
}

/** The routes and what each one does. */
export function RoutesPage() {
  const { t } = useTranslation()
  return (
    <EntityList
      table="routes"
      path="/routes"
      title={t("routes.title")}
      description={t("routes.description")}
      columns={[
        {
          title: t("routes.hosts"),
          render: (route) => items(getIn(route, "match.hosts")),
        },
        {
          title: t("routes.paths"),
          render: (route) => patterns(getIn(route, "match.paths")),
        },
        { title: t("routes.action"), render: (route) => action(route, t) },
        { title: t("routes.auth"), render: (route) => auth(route, t) },
      ]}
    />
  )
}

/** Shows the targets of `upstream` as written, for upstreams without a health report yet. */
function written(upstream: JsonObject): string {
  return Array.isArray(upstream.targets)
    ? upstream.targets
        .map((target) =>
          isObject(target) ? String(target.address) : String(target)
        )
        .join(", ")
    : "—"
}

/** The upstreams and their targets, with the health of each. */
export function UpstreamsPage() {
  const { t } = useTranslation()
  const health = useHealth()
  const reports = new Map(
    health.data?.upstreams.map((upstream) => [upstream.name, upstream]) ?? []
  )
  return (
    <EntityList
      table="upstreams"
      path="/upstreams"
      title={t("upstreams.title")}
      description={t("upstreams.description")}
      columns={[
        {
          title: t("upstreams.targets"),
          render: (upstream, name) => {
            const report = reports.get(name)
            if (report === undefined) {
              return written(upstream)
            }
            return (
              <div className="flex flex-col gap-1">
                {report.targets.map((target) => (
                  <TargetState key={target.address} target={target} />
                ))}
              </div>
            )
          },
        },
        {
          title: t("upstreams.balance"),
          render: (upstream) =>
            typeof upstream.balance === "string"
              ? upstream.balance
              : "round_robin",
        },
        {
          title: t("upstreams.checks"),
          render: (_, name) => {
            const report = reports.get(name)
            const checks = [
              report?.health_check?.toUpperCase(),
              report?.passive && t("upstreams.passive"),
            ]
            return checks.filter(Boolean).join(" · ") || "—"
          },
        },
      ]}
    />
  )
}

/** The rules of the proxies, and where each one sends what it is for. */
export function RulesPage() {
  const { t } = useTranslation()
  return (
    <EntityList
      table="rules"
      path="/rules"
      title={t("rules.title")}
      description={t("rules.description")}
      columns={[
        {
          title: t("rules.priority"),
          render: (rule) => String(rule.priority ?? 0),
        },
        {
          title: t("rules.domains"),
          render: (rule) => patterns(getIn(rule, "match.domains")),
        },
        {
          title: t("rules.ips"),
          render: (rule) => items(getIn(rule, "match.ips")),
        },
        {
          title: t("rules.ports"),
          render: (rule) => items(getIn(rule, "match.ports")),
        },
        {
          title: t("rules.client"),
          render: (rule) => {
            const client = ["listeners", "consumers", "client_ips"]
              .map((name) => items(getIn(rule, `match.${name}`)))
              .filter((names) => names !== "—")
            return client.join(" · ") || "—"
          },
        },
        {
          title: t("rules.outbound"),
          render: (rule) => `→ ${String(rule.outbound)}`,
        },
      ]}
    />
  )
}

/** The ways out for connections, and where each one leads. */
export function OutboundsPage() {
  const { t } = useTranslation()
  const groups = new Map(
    useGroups().data?.groups.map((group) => [group.name, group]) ?? []
  )
  const crews = new Map(
    useTunnels().data?.outbounds.map((one) => [one.name, one.machines]) ?? []
  )
  return (
    <EntityList
      table="outbounds"
      path="/outbounds"
      title={t("outbounds.title")}
      description={t("outbounds.description")}
      columns={[
        {
          title: t("outbounds.protocol"),
          render: (outbound) => {
            const layers = [
              String(outbound.protocol),
              isObject(outbound.websocket) && "WebSocket",
              isObject(outbound.tls) && "TLS",
            ]
            return layers.filter(Boolean).join(" · ")
          },
        },
        {
          title: t("outbounds.leadsTo"),
          render: (outbound, name) => {
            if (outbound.protocol === "tunnel") {
              return <Crew machines={crews.get(name) ?? []} />
            }
            if (!isObject(outbound.group)) {
              return String(outbound.address ?? "—")
            }
            const group = groups.get(name)
            return group === undefined ? (
              items(outbound.group.members)
            ) : (
              <Members group={group} />
            )
          },
        },
        {
          title: t("outbounds.bind"),
          render: (outbound) => items(outbound.bind),
        },
      ]}
    />
  )
}

/** The `machines` that have signed in for an outbound, and whether they are still there. */
function Crew({ machines }: { machines: Machine[] }) {
  const { t } = useTranslation()
  if (machines.length === 0) {
    return <State level="warning">{t("tunnels.nobody")}</State>
  }
  return (
    <div className="flex max-h-60 flex-col gap-1 overflow-y-auto">
      {machines.map((machine) => (
        <MachineState key={machine.id} machine={machine}>
          <span className="font-mono text-xs">
            {machine.host ?? machine.address}
          </span>
        </MachineState>
      ))}
    </div>
  )
}

/** The members of `group` and how they are doing, with a button that has them looked at now. */
function Members({ group }: { group: GroupHealth }) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const check = useMutation({
    mutationFn: () => api.checkGroup(group.name),
    onSettled: () =>
      void queryClient.invalidateQueries({ queryKey: ["groups"] }),
  })
  return (
    <div className="flex flex-col items-start gap-1">
      <div className="flex max-h-60 flex-col gap-1 overflow-y-auto">
        {group.members.map((member) => (
          <MemberState key={member.name} member={member} />
        ))}
      </div>
      <Button
        variant="outline"
        size="xs"
        disabled={check.isPending}
        onClick={() => check.mutate()}
      >
        <RefreshCwIcon />
        {t("groups.check")}
      </Button>
      {check.isError && (
        <span className="text-destructive text-xs">{check.error.message}</span>
      )}
    </div>
  )
}

/** The listeners and the ways to them: their addresses, and the routes that name them. */
export function ListenersPage() {
  const { t } = useTranslation()
  const waysTo = useWaysTo()
  return (
    <EntityList
      table="listeners"
      path="/listeners"
      title={t("listeners.title")}
      description={t("listeners.description")}
      columns={[
        {
          title: t("listeners.listen"),
          render: ({ listen }, name) =>
            waysTo(name, Array.isArray(listen) ? listen.map(String) : []),
        },
        {
          title: t("listeners.protocol"),
          render: (listener) => String(listener.protocol),
        },
        {
          title: t("listeners.certificates"),
          render: (listener) => items(getIn(listener, "tls.certificates")),
        },
      ]}
    />
  )
}

/** The certificates, where they come from, when they expire and how ACME is doing with
 * them. */
export function CertificatesPage() {
  const { t } = useTranslation()
  const report = useCertificates()
  const statuses = new Map(
    report.data?.certificates.map((status) => [status.name, status]) ?? []
  )
  return (
    <EntityList
      table="certificates"
      path="/certificates"
      title={t("certificates.title")}
      description={t("certificates.description")}
      columns={[
        {
          title: t("certificates.source"),
          render: (certificate) =>
            isObject(certificate.acme) ? "ACME" : t("certificates.files"),
        },
        {
          title: t("certificates.covers"),
          render: (certificate, name) => {
            const presented = statuses.get(name)?.current
            if (presented) {
              return items(presented.names)
            }
            return isObject(certificate.acme)
              ? items(certificate.acme.domains)
              : typeof certificate.cert === "string"
                ? certificate.cert
                : "—"
          },
        },
        {
          title: t("certificates.expires"),
          render: (_, name) => {
            const status = statuses.get(name)
            return status ? <CertificateExpiry certificate={status} /> : "—"
          },
        },
        {
          title: "ACME",
          render: (certificate, name) => {
            const status = statuses.get(name)
            if (!isObject(certificate.acme) || status === undefined) {
              return "—"
            }
            return (
              <div className="flex flex-col items-start gap-1">
                <AcmeProgress certificate={status} />
                <RenewButton name={name} />
              </div>
            )
          },
        },
      ]}
    />
  )
}

/** Orders certificate `name` again through ACME, now. */
function RenewButton({ name }: { name: string }) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const renew = useMutation({
    mutationFn: () => api.renew(name),
    onSettled: () =>
      void queryClient.invalidateQueries({ queryKey: ["certificates"] }),
  })
  if (renew.isSuccess) {
    return (
      <span className="text-muted-foreground text-xs">
        {t("certificates.requested")}
      </span>
    )
  }
  return (
    <>
      <Button
        variant="outline"
        size="xs"
        disabled={renew.isPending}
        onClick={() => renew.mutate()}
      >
        <RefreshCwIcon />
        {t("certificates.renew")}
      </Button>
      {renew.isError && (
        <span className="text-destructive text-xs">{renew.error.message}</span>
      )}
    </>
  )
}
