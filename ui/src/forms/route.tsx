import { PlusIcon, Trash2Icon } from "lucide-react"
import { useEffect, useId, useState } from "react"
import { useTranslation } from "react-i18next"

import {
  AccessSettings,
  Choice,
  ErrorPagesSetting,
  Group,
  LinesSetting,
  NamesSetting,
  NumberSetting,
  PairsSetting,
  RowsSetting,
  Section,
  SelectSetting,
  SwitchSetting,
  TextSetting,
  useDraft,
  useSetting,
} from "@/components/draft"
import { useEntities, useNames } from "@/components/entity"
import { randomText } from "@/components/password"
import { Button } from "@/components/ui/button"
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Switch } from "@/components/ui/switch"
import { isProxy, takesWebSocket } from "@/forms/listener"
import { KeySetting } from "@/forms/upstream"
import type { Json, JsonObject } from "@/lib/api"
import { getIn, isObject, setIn, without } from "@/lib/draft"

/** The protocols of the listeners that the route names. Other than on "http", there are no
 * requests to go by or to change: whole connections are passed on, or flows of datagrams. */
function useProtocols(): Set<Json> {
  const { draft } = useDraft()
  const listeners = useEntities("listeners")
  const chosen = Array.isArray(draft.listeners) ? draft.listeners : []
  const protocols = chosen.map((name) => listeners[String(name)]?.protocol)
  return new Set(protocols.filter((protocol) => protocol !== undefined))
}

/** The form of a route, with the settings that fit its listeners. The time limits of requests
 * are in its JSON. */
export function RouteForm() {
  const { t } = useTranslation()
  const listeners = useEntities("listeners")
  // The clients of proxies name their destinations themselves: there is nothing to route.
  const names = Object.keys(listeners).filter(
    (name) => !isProxy(listeners[name]?.protocol)
  )
  const protocols = useProtocols()
  const passesOn = [...protocols].some((protocol) => protocol !== "http")
  return (
    <FieldGroup>
      <NamesSetting
        path="listeners"
        label={t("routes.listeners")}
        hint={t("routes.listenersHint")}
        names={names.sort()}
      />
      <NumberSetting
        path="priority"
        label={t("routes.priority")}
        hint={t("routes.priorityHint")}
        placeholder="0"
      />
      {passesOn ? (
        <ConnectionSettings datagrams={protocols.has("udp")} />
      ) : (
        <RequestSettings />
      )}
      <SwitchSetting
        path="access_log"
        label={t("routes.accessLog")}
        fallback={true}
      />
    </FieldGroup>
  )
}

/** The settings of a route that passes connections on, or flows of `datagrams`. */
function ConnectionSettings({ datagrams }: { datagrams: boolean }) {
  const { t } = useTranslation()
  return (
    <>
      <Group title={t("routes.match")} hint={t("routes.connectionMatchHint")}>
        <LinesSetting
          path="match.hosts"
          label={t("routes.hosts")}
          hint={t("routes.sniHint")}
          placeholder={"example.com\n*.example.com"}
        />
        <LinesSetting
          path="match.client_ips"
          label={t("routes.clientIps")}
          hint={t("routes.clientIpsHint")}
          placeholder="10.0.0.0/8"
        />
      </Group>
      <ActionSetting passesOn={true} />
      <SelectSetting
        path="proxy_protocol"
        label={t("routes.proxyProtocol")}
        hint={t("routes.proxyProtocolHint")}
        options={[
          { value: "v1", label: t("routes.proxyV1") },
          { value: "v2", label: t("routes.proxyV2") },
        ]}
        fallback={t("routes.proxyNone")}
      />
      <TextSetting
        path="timeouts.idle"
        label={t("routes.idle")}
        hint={t("routes.idleHint")}
        placeholder={datagrams ? "2m" : "10m"}
      />
      {datagrams && (
        <NumberSetting
          path="responses"
          label={t("routes.responses")}
          hint={t("routes.responsesHint")}
        />
      )}
      <AccessSettings hint={t("routes.connectionAccessHint")} />
      <RateLimitSettings passesOn={true} />
      <BandwidthSettings hint={t("routes.connectionBandwidthHint")} />
      <Group title={t("routes.limits")}>
        <ConcurrencySetting passesOn={true} />
      </Group>
    </>
  )
}

/** The settings of a route for the requests of HTTP listeners. */
function RequestSettings() {
  const { t } = useTranslation()
  const jwt = useNames("jwt")
  const upstreams = useNames("upstreams")
  return (
    <>
      <Group title={t("routes.match")} hint={t("routes.matchHint")}>
        <LinesSetting
          path="match.hosts"
          label={t("routes.hosts")}
          hint={t("routes.hostsHint")}
          placeholder={"example.com\n*.example.com"}
        />
        <PathsSetting />
        <LinesSetting
          path="match.methods"
          label={t("routes.methods")}
          hint={t("routes.methodsHint")}
          placeholder={"GET\nPOST"}
        />
        <ConditionsSetting
          path="match.headers"
          label={t("routes.headers")}
          hint={t("routes.headersHint")}
          placeholder="X-Canary"
        />
        <ConditionsSetting
          path="match.query"
          label={t("routes.query")}
          hint={t("routes.queryHint")}
          placeholder="version"
        />
        <LinesSetting
          path="match.client_ips"
          label={t("routes.clientIps")}
          hint={t("routes.clientIpsHint")}
          placeholder="10.0.0.0/8"
        />
      </Group>
      <ActionSetting passesOn={false} />
      <Section
        path="rewrite"
        title={t("routes.rewrite")}
        hint={t("routes.rewriteHint")}
        initial={{}}
      >
        <TextSetting
          path="rewrite.strip_prefix"
          label={t("routes.stripPrefix")}
          hint={t("routes.stripPrefixHint")}
          placeholder="/v1"
        />
        <TextSetting
          path="rewrite.add_prefix"
          label={t("routes.addPrefix")}
          placeholder="/api"
        />
        <TextSetting
          path="rewrite.path"
          label={t("routes.newPath")}
          hint={t("routes.newPathHint")}
          placeholder="/article.php?id={1}"
        />
      </Section>
      <HeaderRulesSettings
        path="request_headers"
        title={t("routes.requestHeaders")}
        hint={t("routes.requestHeadersHint")}
      />
      <HeaderRulesSettings
        path="response_headers"
        title={t("routes.responseHeaders")}
        hint={t("routes.responseHeadersHint")}
      />
      <AccessSettings hint={t("routes.accessHint")} />
      <Section
        path="auth"
        title={t("routes.auth")}
        hint={t("routes.authHint")}
        initial={{ api_key: true }}
      >
        <SwitchSetting
          path="auth.basic"
          label={t("routes.basic")}
          hint={t("routes.basicHint")}
        />
        <ApiKeySetting />
        <SelectSetting
          path="auth.jwt"
          label={t("routes.jwt")}
          hint={t("routes.jwtHint")}
          options={jwt.map((name) => ({ value: name, label: name }))}
          fallback={t("routes.noJwt")}
        />
        <SwitchSetting
          path="auth.certificate"
          label={t("routes.certificate")}
          hint={t("routes.certificateHint")}
        />
        <Section
          path="auth.forward"
          title={t("routes.forward")}
          hint={t("routes.forwardHint")}
          initial={{ upstream: upstreams[0] ?? "", path: "/" }}
        >
          <SelectSetting
            path="auth.forward.upstream"
            label={t("routes.upstream")}
            options={upstreams.map((name) => ({ value: name, label: name }))}
            fallback={t("form.choose")}
          />
          <TextSetting
            path="auth.forward.path"
            label={t("routes.forwardPath")}
            hint={t("routes.forwardPathHint")}
            placeholder="/api/authz/forward-auth"
          />
          <LinesSetting
            path="auth.forward.copy_headers"
            label={t("routes.copyHeaders")}
            hint={t("routes.copyHeadersHint")}
            placeholder={"Remote-User\nRemote-Groups"}
          />
          <TextSetting
            path="auth.forward.consumer_header"
            label={t("routes.consumerHeader")}
            hint={t("routes.consumerHeaderHint")}
            placeholder="Remote-User"
          />
        </Section>
        <LinesSetting
          path="auth.consumers"
          label={t("routes.consumers")}
          hint={t("routes.consumersHint")}
        />
      </Section>
      <RateLimitSettings passesOn={false} />
      <BandwidthSettings hint={t("routes.bandwidthHint")} />
      <Group title={t("routes.limits")}>
        <ConcurrencySetting passesOn={false} />
        <TextSetting
          path="max_body_size"
          label={t("routes.maxBody")}
          hint={t("routes.maxBodyHint")}
          placeholder="10MiB"
        />
      </Group>
      <Group title={t("routes.errors")}>
        <ErrorPagesSetting
          path="error_pages"
          hint={t("routes.errorPagesHint")}
        />
        <SwitchSetting
          path="intercept_errors"
          label={t("routes.intercept")}
          hint={t("routes.interceptHint")}
        />
      </Group>
      <SwitchSetting
        path="compress"
        label={t("routes.compress")}
        hint={t("routes.compressHint")}
      />
    </>
  )
}

/** How many requests, or connections if the route passes those on, may come per period. */
function RateLimitSettings({ passesOn }: { passesOn: boolean }) {
  const { t } = useTranslation()
  return (
    <Section
      path="rate_limit"
      title={t("routes.rateLimit")}
      hint={t(passesOn ? "routes.connectionRateHint" : "routes.rateLimitHint")}
      initial={{ requests: 100, per: "1s" }}
    >
      <NumberSetting path="rate_limit.requests" label={t("routes.requests")} />
      <TextSetting
        path="rate_limit.per"
        label={t("routes.per")}
        placeholder="1s"
      />
      <NumberSetting
        path="rate_limit.burst"
        label={t("routes.burst")}
        hint={t("routes.burstHint")}
      />
      <RateKeySetting passesOn={passesOn} />
      {!passesOn && (
        <SwitchSetting
          path="rate_limit.headers"
          label={t("routes.rateHeaders")}
          hint={t("routes.rateHeadersHint")}
        />
      )}
    </Section>
  )
}

/** How fast clients are sent what comes from the upstream. */
function BandwidthSettings({ hint }: { hint: string }) {
  const { t } = useTranslation()
  return (
    <Section
      path="bandwidth_limit"
      title={t("routes.bandwidth")}
      hint={hint}
      initial={{ rate: "1MiB" }}
    >
      <TextSetting
        path="bandwidth_limit.rate"
        label={t("routes.bandwidthRate")}
        placeholder="1MiB"
      />
      <TextSetting
        path="bandwidth_limit.after"
        label={t("routes.bandwidthAfter")}
        hint={t("routes.bandwidthAfterHint")}
        placeholder="10MiB"
      />
    </Section>
  )
}

/** The path conditions: each a prefix, an exact path or a regular expression. */
function PathsSetting() {
  const { t } = useTranslation()
  const kinds = [
    { value: "prefix", label: t("routes.prefix") },
    { value: "exact", label: t("routes.exact") },
    { value: "regex", label: t("routes.regex") },
  ]
  /** A path condition of `kind` for `text`. */
  const make = (kind: string, text: string): Json =>
    kind === "prefix" ? text : { [kind]: text }
  return (
    <RowsSetting
      path="match.paths"
      label={t("routes.paths")}
      hint={t("routes.pathsHint")}
      fresh="/"
      render={(item, change, readOnly) => {
        const kind = isObject(item)
          ? "exact" in item
            ? "exact"
            : "regex"
          : "prefix"
        const text = isObject(item)
          ? String(item.exact ?? item.regex ?? "")
          : String(item)
        return (
          <>
            <NativeSelect
              value={kind}
              className="shrink-0"
              disabled={readOnly}
              aria-label={t("routes.pathKind")}
              onChange={(event) => change(make(event.target.value, text))}
            >
              {kinds.map((option) => (
                <NativeSelectOption key={option.value} value={option.value}>
                  {option.label}
                </NativeSelectOption>
              ))}
            </NativeSelect>
            <Input
              value={text}
              className="font-mono"
              disabled={readOnly}
              aria-label={t("routes.paths")}
              onChange={(event) => change(make(kind, event.target.value))}
            />
          </>
        )
      }}
    />
  )
}

/** The changes to the headers of the messages at `path`. */
function HeaderRulesSettings({
  path,
  title,
  hint,
}: {
  path: string
  title: string
  hint: string
}) {
  const { t } = useTranslation()
  return (
    <Group title={title} hint={hint}>
      <PairsSetting
        path={`${path}.set`}
        label={t("routes.headerSet")}
        hint={t("routes.headerSetHint")}
        nameLabel={t("routes.headerName")}
        valueLabel={t("routes.headerValue")}
        placeholders={["X-Client", "{client_ip}"]}
      />
      <PairsSetting
        path={`${path}.add`}
        label={t("routes.headerAdd")}
        nameLabel={t("routes.headerName")}
        valueLabel={t("routes.headerValue")}
      />
      <LinesSetting
        path={`${path}.remove`}
        label={t("routes.headerRemove")}
        hint={t("routes.headerRemoveHint")}
      />
    </Group>
  )
}

/** A condition being edited: the name of a header or a parameter, and what to hold it to. */
interface ConditionRow {
  name: string
  mode: "equals" | "regex" | "present" | "absent"
  value: string
}

/** Turns conditions on values into rows. */
function conditionRows(conditions: Json | undefined): ConditionRow[] {
  if (!isObject(conditions)) {
    return []
  }
  return Object.entries(conditions).map(([name, condition]) => {
    if (typeof condition === "string") {
      return { name, mode: "equals", value: condition }
    }
    if (isObject(condition)) {
      return { name, mode: "regex", value: String(condition.regex ?? "") }
    }
    return { name, mode: condition === false ? "absent" : "present", value: "" }
  })
}

/** Turns rows back into conditions; rows without a name are left out. */
function conditionsOf(rows: ConditionRow[]): JsonObject | undefined {
  const named = rows.filter((row) => row.name !== "")
  if (named.length === 0) {
    return undefined
  }
  /** The condition of a row. */
  const condition = (row: ConditionRow): Json =>
    row.mode === "equals"
      ? row.value
      : row.mode === "regex"
        ? { regex: row.value }
        : row.mode === "present"
  return Object.fromEntries(named.map((row) => [row.name, condition(row)]))
}

/** Conditions on values, by name: equal to a text, matching an expression, present or absent. */
function ConditionsSetting({
  path,
  label,
  hint,
  placeholder,
}: {
  path: string
  label: string
  hint: string
  placeholder: string
}) {
  const { t } = useTranslation()
  const id = useId()
  const { value, set, messages, readOnly } = useSetting(path)
  const [rows, setRows] = useState(() => conditionRows(value))
  const written = JSON.stringify(value ?? null)
  // Takes changes made elsewhere, such as in the JSON tab, unless the rows say the same.
  useEffect(() => {
    setRows((current) =>
      JSON.stringify(conditionsOf(current) ?? null) === written
        ? current
        : conditionRows(JSON.parse(written) as Json)
    )
  }, [written])
  /** Replaces the rows and the conditions they make. */
  function replace(next: ConditionRow[]) {
    setRows(next)
    set(conditionsOf(next))
  }
  /** Changes the row at `index`. */
  function change(index: number, changed: Partial<ConditionRow>) {
    replace(rows.map((row, i) => (i === index ? { ...row, ...changed } : row)))
  }
  const modes = [
    { value: "equals", label: t("routes.valueEquals") },
    { value: "regex", label: t("routes.valueMatches") },
    { value: "present", label: t("routes.valuePresent") },
    { value: "absent", label: t("routes.valueAbsent") },
  ]
  return (
    <Field data-invalid={messages.length > 0}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <div id={id} className="flex flex-col gap-2">
        {rows.map((row, index) => (
          <div
            // biome-ignore lint/suspicious/noArrayIndexKey: rows have no identity but their place
            key={index}
            className="flex items-center gap-2"
          >
            <Input
              value={row.name}
              placeholder={placeholder}
              className="font-mono"
              disabled={readOnly}
              aria-label={t("routes.valueName")}
              onChange={(event) => change(index, { name: event.target.value })}
            />
            <NativeSelect
              value={row.mode}
              className="shrink-0"
              disabled={readOnly}
              aria-label={t("routes.valueMode")}
              onChange={(event) =>
                change(index, {
                  mode: event.target.value as ConditionRow["mode"],
                })
              }
            >
              {modes.map((mode) => (
                <NativeSelectOption key={mode.value} value={mode.value}>
                  {mode.label}
                </NativeSelectOption>
              ))}
            </NativeSelect>
            {(row.mode === "equals" || row.mode === "regex") && (
              <Input
                value={row.value}
                className="font-mono"
                disabled={readOnly}
                aria-label={t("routes.headerValue")}
                onChange={(event) =>
                  change(index, { value: event.target.value })
                }
              />
            )}
            <Button
              variant="ghost"
              size="icon"
              disabled={readOnly}
              aria-label={t("form.remove")}
              onClick={() => replace(rows.filter((_, i) => i !== index))}
            >
              <Trash2Icon />
            </Button>
          </div>
        ))}
        <Button
          variant="outline"
          size="sm"
          className="w-fit"
          disabled={readOnly}
          onClick={() =>
            setRows([...rows, { name: "", mode: "equals", value: "" }])
          }
        >
          <PlusIcon />
          {t("form.add")}
        </Button>
      </div>
      <FieldDescription>{hint}</FieldDescription>
      <FieldError errors={messages.map((message) => ({ message }))} />
    </Field>
  )
}

/** The letters of a path that nobody guesses. */
const SECRET_PATH = 12

/** What the route does: pass requests on to an upstream or to one of several, redirect them,
 * answer them, answer them with files, hand out subscriptions, or let clients into a proxy.
 * Connections can only be passed on. */
function ActionSetting({ passesOn }: { passesOn: boolean }) {
  const { t } = useTranslation()
  const upstreams = useNames("upstreams")
  const listeners = useEntities("listeners")
  const proxies = Object.keys(listeners)
    .filter((name) => takesWebSocket(listeners[name]?.protocol))
    .sort()
  const { draft, update } = useDraft()
  const action =
    "redirect" in draft
      ? "redirect"
      : "respond" in draft
        ? "respond"
        : "files" in draft
          ? "files"
          : "subscription" in draft
            ? "subscription"
            : "proxy" in draft
              ? "proxy"
              : "split" in draft
                ? "split"
                : "upstream"
  /** Switches to another action, leaving out the settings of the others. */
  function choose(next: string) {
    update((current) => {
      const rest = without(current, [
        "upstream",
        "split",
        "split_key",
        "redirect",
        "respond",
        "files",
        "subscription",
        "proxy",
      ])
      if (next === "split") {
        return { ...rest, split: [] }
      }
      if (next === "redirect") {
        return { ...rest, redirect: { to: "https://{host}{uri}" } }
      }
      if (next === "respond") {
        return { ...rest, respond: { status: 200 } }
      }
      if (next === "files") {
        return { ...rest, files: { root: "" } }
      }
      if (next === "subscription") {
        const paths = getIn(rest, "match.paths") ?? ["/sub/"]
        return { ...setIn(rest, "match.paths", paths), subscription: {} }
      }
      if (next === "proxy") {
        const paths = getIn(rest, "match.paths") ?? [
          `/${randomText(SECRET_PATH)}`,
        ]
        return {
          ...setIn(rest, "match.paths", paths),
          proxy: proxies[0] ?? "",
        }
      }
      return rest
    })
  }
  return (
    <Group title={t("routes.action")}>
      <Choice
        label={t("routes.actionKind")}
        value={action}
        options={[
          { value: "upstream", label: t("routes.toUpstream") },
          { value: "split", label: t("routes.toSplit") },
          ...(passesOn
            ? []
            : [
                { value: "redirect", label: t("routes.redirect") },
                { value: "respond", label: t("routes.respond") },
                { value: "files", label: t("routes.files") },
                { value: "subscription", label: t("routes.subscription") },
                { value: "proxy", label: t("routes.toProxy") },
              ]),
        ]}
        onChange={choose}
      />
      {action === "upstream" && (
        <SelectSetting
          path="upstream"
          label={t("routes.upstream")}
          options={upstreams.map((name) => ({ value: name, label: name }))}
          fallback={t("form.choose")}
        />
      )}
      {action === "split" && (
        <>
          <RowsSetting
            path="split"
            label={t("routes.split")}
            hint={t("routes.splitHint")}
            fresh={{ upstream: upstreams[0] ?? "", weight: 1 }}
            keep={true}
            render={(item, change, readOnly) => {
              const part = isObject(item) ? item : {}
              return (
                <>
                  <NativeSelect
                    value={String(part.upstream ?? "")}
                    className="w-full"
                    disabled={readOnly}
                    aria-label={t("routes.upstream")}
                    onChange={(event) =>
                      change({ ...part, upstream: event.target.value })
                    }
                  >
                    {[
                      ...new Set([...upstreams, String(part.upstream ?? "")]),
                    ].map((name) => (
                      <NativeSelectOption key={name} value={name}>
                        {name}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                  <Input
                    type="number"
                    value={typeof part.weight === "number" ? part.weight : ""}
                    className="w-24 shrink-0"
                    disabled={readOnly}
                    aria-label={t("upstreams.weight")}
                    onChange={(event) =>
                      change({ ...part, weight: Number(event.target.value) })
                    }
                  />
                </>
              )
            }}
          />
          <KeySetting
            path="split_key"
            label={t("routes.splitKey")}
            hint={t("routes.splitKeyHint")}
            none={t("routes.splitKeyNone")}
            onlyClient={passesOn}
          />
        </>
      )}
      {action === "redirect" && (
        <>
          <TextSetting
            path="redirect.to"
            label={t("routes.redirectTo")}
            hint={t("routes.redirectToHint")}
            placeholder="https://{host}{uri}"
          />
          <NumberSetting
            path="redirect.status"
            label={t("routes.status")}
            placeholder="302"
          />
        </>
      )}
      {action === "respond" && (
        <>
          <NumberSetting path="respond.status" label={t("routes.status")} />
          <TextSetting
            path="respond.body"
            label={t("routes.body")}
            hint={t("routes.bodyHint")}
            multiline={true}
          />
        </>
      )}
      {action === "files" && (
        <>
          <TextSetting
            path="files.root"
            label={t("routes.root")}
            hint={t("routes.rootHint")}
            placeholder="dist"
          />
          <LinesSetting
            path="files.index"
            label={t("routes.index")}
            hint={t("routes.indexHint")}
            placeholder="index.html"
          />
          <LinesSetting
            path="files.extensions"
            label={t("routes.extensions")}
            hint={t("routes.extensionsHint")}
            placeholder="html"
          />
          <TextSetting
            path="files.fallback"
            label={t("routes.fallback")}
            hint={t("routes.fallbackHint")}
            placeholder="/index.html"
          />
          <TextSetting
            path="files.not_found"
            label={t("routes.notFound")}
            hint={t("routes.notFoundHint")}
            placeholder="/404.html"
          />
          <SwitchSetting
            path="files.precompressed"
            label={t("routes.precompressed")}
            hint={t("routes.precompressedHint")}
          />
        </>
      )}
      {action === "subscription" && <SubscriptionSettings />}
      {action === "proxy" && <ProxySetting names={proxies} />}
    </Group>
  )
}

/** The proxy whose clients come in through the route, one of `names`. */
function ProxySetting({ names }: { names: string[] }) {
  const { t } = useTranslation()
  const { draft } = useDraft()
  const known = [...new Set([...names, String(draft.proxy)])]
  return (
    <SelectSetting
      path="proxy"
      label={t("routes.proxy")}
      hint={t(names.length === 0 ? "routes.noProxies" : "routes.proxyHint")}
      options={known.map((name) => ({
        value: name,
        label: name || t("form.choose"),
      }))}
    />
  )
}

/** What a route with a subscription tells the apps of the consumers. */
function SubscriptionSettings() {
  const { t } = useTranslation()
  const listeners = useEntities("listeners")
  const proxies = Object.keys(listeners).filter((name) =>
    isProxy(listeners[name]?.protocol)
  )
  return (
    <>
      <FieldDescription>{t("routes.subscriptionHint")}</FieldDescription>
      <TextSetting
        path="subscription.title"
        label={t("routes.subscriptionTitle")}
        hint={t("routes.subscriptionTitleHint")}
      />
      <NamesSetting
        path="subscription.listeners"
        label={t("routes.subscriptionListeners")}
        hint={t("routes.subscriptionListenersHint")}
        names={proxies}
      />
      <TextSetting
        path="subscription.host"
        label={t("routes.subscriptionHost")}
        hint={t("routes.subscriptionHostHint")}
        placeholder="proxy.example.com"
      />
      <TextSetting
        path="subscription.update_interval"
        label={t("routes.subscriptionInterval")}
        hint={t("routes.subscriptionIntervalHint")}
        placeholder="24h"
      />
      <TextSetting
        path="subscription.clash"
        label={t("routes.subscriptionClash")}
        hint={t("routes.subscriptionClashHint")}
        placeholder="templates/clash.yaml"
      />
      <TextSetting
        path="subscription.sing_box"
        label={t("routes.subscriptionSingBox")}
        hint={t("routes.subscriptionSingBoxHint")}
        placeholder="templates/sing-box.json"
      />
    </>
  )
}

/** API keys: on or off, and the header they come in, `X-API-Key` unless set. */
function ApiKeySetting() {
  const { t } = useTranslation()
  const id = useId()
  const { value, set, messages, readOnly } = useSetting("auth.api_key")
  const on = value === true || isObject(value)
  const header =
    isObject(value) && typeof value.header === "string" ? value.header : ""
  return (
    <Field data-invalid={messages.length > 0}>
      <div className="flex items-center gap-2">
        <Switch
          id={id}
          checked={on}
          disabled={readOnly}
          onCheckedChange={(next) =>
            set(next ? (header === "" ? true : { header }) : undefined)
          }
        />
        <FieldLabel htmlFor={id}>{t("routes.apiKey")}</FieldLabel>
      </div>
      {on && (
        <Input
          value={header}
          placeholder="X-API-Key"
          className="font-mono"
          disabled={readOnly}
          aria-label={t("routes.apiKeyHeader")}
          onChange={(event) =>
            set(
              event.target.value === "" ? true : { header: event.target.value }
            )
          }
        />
      )}
      <FieldDescription>{t("routes.apiKeyHint")}</FieldDescription>
      <FieldError errors={messages.map((message) => ({ message }))} />
    </Field>
  )
}

/** What a limit counts by: the client IP address, a header, the consumer, or nothing, so that the
 * whole route counts together. Connections that are passed on have no headers and no consumer. */
function LimitKeyInput({
  id,
  value,
  disabled,
  passesOn,
  onChange,
}: {
  id?: string
  value: Json
  disabled: boolean
  passesOn: boolean
  onChange: (next: Json) => void
}) {
  const { t } = useTranslation()
  const kind = isObject(value) ? "header" : String(value)
  const header =
    isObject(value) && typeof value.header === "string" ? value.header : ""
  const kinds = [
    { value: "client_ip", label: t("routes.keyClientIp") },
    { value: "header", label: t("routes.keyHeader") },
    { value: "consumer", label: t("routes.keyConsumer") },
    { value: "route", label: t("routes.keyRoute") },
  ].filter(
    ({ value }) =>
      !passesOn || value === "client_ip" || value === "route" || value === kind
  )
  return (
    <>
      <NativeSelect
        id={id}
        value={kind}
        className="shrink-0"
        disabled={disabled}
        aria-label={t("routes.key")}
        onChange={(event) => {
          const next = event.target.value
          onChange(next === "header" ? { header } : next)
        }}
      >
        {kinds.map((option) => (
          <NativeSelectOption key={option.value} value={option.value}>
            {option.label}
          </NativeSelectOption>
        ))}
      </NativeSelect>
      {kind === "header" && (
        <Input
          value={header}
          placeholder="X-Tenant"
          className="font-mono"
          disabled={disabled}
          aria-label={t("routes.keyHeader")}
          onChange={(event) => onChange({ header: event.target.value })}
        />
      )}
    </>
  )
}

/** What the rate limit counts by: the client IP address unless set. */
function RateKeySetting({ passesOn }: { passesOn: boolean }) {
  const { t } = useTranslation()
  const id = useId()
  const { value, set, messages, readOnly } = useSetting("rate_limit.key")
  return (
    <Field data-invalid={messages.length > 0}>
      <FieldLabel htmlFor={id}>{t("routes.key")}</FieldLabel>
      <div className="flex gap-2">
        <LimitKeyInput
          id={id}
          value={value ?? "client_ip"}
          disabled={readOnly}
          passesOn={passesOn}
          onChange={(next) => set(next === "client_ip" ? undefined : next)}
        />
      </div>
      <FieldError errors={messages.map((message) => ({ message }))} />
    </Field>
  )
}

/** The requests or connections in progress at once: a number for the whole route, or a table with
 * a key. */
function ConcurrencySetting({ passesOn }: { passesOn: boolean }) {
  const { t } = useTranslation()
  const id = useId()
  const { value, set, messages, readOnly } = useSetting("concurrency_limit")
  const requests = isObject(value) ? value.requests : value
  const key = (isObject(value) ? value.key : undefined) ?? "route"
  /** Writes the limit in its short form if it is for the whole route. */
  const write = (count: Json | undefined, by: Json) =>
    set(
      count === undefined || by === "route"
        ? count
        : { requests: count, key: by }
    )
  return (
    <Field data-invalid={messages.length > 0}>
      <FieldLabel htmlFor={id}>
        {t(passesOn ? "routes.connections" : "routes.concurrency")}
      </FieldLabel>
      <div className="flex gap-2">
        <Input
          id={id}
          type="number"
          value={typeof requests === "number" ? requests : ""}
          className="w-32 shrink-0"
          disabled={readOnly}
          onChange={(event) =>
            write(
              event.target.value === ""
                ? undefined
                : Number(event.target.value),
              key
            )
          }
        />
        <LimitKeyInput
          value={key}
          disabled={readOnly || requests === undefined}
          passesOn={passesOn}
          onChange={(next) => write(requests, next)}
        />
      </div>
      <FieldDescription>
        {t(passesOn ? "routes.connectionsHint" : "routes.concurrencyHint")}
      </FieldDescription>
      <FieldError errors={messages.map((message) => ({ message }))} />
    </Field>
  )
}
