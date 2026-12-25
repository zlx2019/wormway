import { useId } from "react"
import { useTranslation } from "react-i18next"
import { useParams } from "react-router"

import {
  Choice,
  Group,
  LinesSetting,
  PairsSetting,
  RowsSetting,
  SecretSetting,
  Section,
  SelectSetting,
  SwitchSetting,
  TextSetting,
  useDraft,
  useSetting,
} from "@/components/draft"
import { useNames } from "@/components/entity"
import { randomPassword } from "@/components/password"
import {
  Field,
  FieldDescription,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Switch } from "@/components/ui/switch"
import { DEFAULT_METHOD, METHODS } from "@/forms/listener"
import { TlsSection } from "@/forms/upstream"
import type { JsonObject } from "@/lib/api"
import { without } from "@/lib/draft"

/** What it takes to sign in to another proxy that knows its clients by a name. */
const CREDENTIALS = ["username", "password"]

/** What outbounds that do not lead to another proxy have nothing to do with. */
const OF_PROXIES = [
  "address",
  ...CREDENTIALS,
  "method",
  "hysteria2",
  "tls",
  "websocket",
  "udp",
  "pipelining",
]

/** The protocols of outbounds, and the settings that each one does not have. */
const PROTOCOLS = {
  socks5: ["group", "method", "hysteria2", "websocket"],
  http_proxy: [
    "group",
    "method",
    "hysteria2",
    "websocket",
    "udp",
    "pipelining",
  ],
  shadowsocks: [
    "group",
    "username",
    "hysteria2",
    "tls",
    "websocket",
    "pipelining",
  ],
  trojan: ["group", "username", "method", "hysteria2", "pipelining"],
  vless: ["group", "username", "method", "hysteria2", "pipelining"],
  hysteria2: ["group", "username", "method", "websocket", "pipelining"],
  tunnel: [
    "group",
    "bind",
    "address",
    "username",
    "method",
    "hysteria2",
    "tls",
    "websocket",
    "pipelining",
  ],
  direct: ["group", ...OF_PROXIES],
  group: ["bind", ...OF_PROXIES],
} as const

/** A protocol of an outbound. */
type Protocol = keyof typeof PROTOCOLS

/** Those of proxies that know their clients by nothing but a password. */
const SEALED = ["shadowsocks", "trojan", "vless", "hysteria2"] as const

/** One of those. */
type Sealed = (typeof SEALED)[number]

/** Whether proxies that speak `protocol` know their clients by nothing but a password. */
function isSealed(protocol: Protocol): protocol is Sealed {
  return SEALED.some((sealed) => sealed === protocol)
}

/** The form of a way out for connections. */
export function OutboundForm() {
  const { t } = useTranslation()
  const { draft, update } = useDraft()
  const protocol =
    typeof draft.protocol === "string" && draft.protocol in PROTOCOLS
      ? (draft.protocol as Protocol)
      : "socks5"
  /** Switches the protocol, leaving out the settings that it does not have. */
  function choose(next: Protocol) {
    update((current) => {
      const rest = without(current, PROTOCOLS[next])
      const changed: JsonObject = { ...rest, protocol: next }
      if (next === "tunnel" || current.protocol === "tunnel") {
        // What machines sign in with here is nothing to show to other proxies.
        delete changed.password
      }
      if (next === "group") {
        changed.group ??= { members: [] }
      } else if (next === "tunnel") {
        changed.password = randomPassword()
      } else if (isSealed(next)) {
        changed.password ??= { env: "" }
      } else if (changed.username === undefined) {
        // One without a name is for the other protocols.
        delete changed.password
      }
      return changed
    })
  }
  const hints = {
    direct: t("outbounds.directHint"),
    group: t("outbounds.groupHint"),
    tunnel: t("outbounds.tunnelHint"),
  }
  const isProxy =
    protocol !== "direct" && protocol !== "group" && protocol !== "tunnel"
  return (
    <FieldGroup>
      <Choice
        label={t("outbounds.protocol")}
        hint={isProxy ? t("outbounds.proxyHint") : hints[protocol]}
        value={protocol}
        options={[
          { value: "socks5", label: t("outbounds.socks5") },
          { value: "http_proxy", label: t("outbounds.httpProxy") },
          { value: "shadowsocks", label: t("outbounds.shadowsocks") },
          { value: "trojan", label: t("outbounds.trojan") },
          { value: "vless", label: t("outbounds.vless") },
          { value: "hysteria2", label: t("outbounds.hysteria2") },
          { value: "tunnel", label: t("outbounds.tunnel") },
          { value: "direct", label: t("outbounds.direct") },
          { value: "group", label: t("outbounds.group") },
        ]}
        onChange={(next) => choose(next as Protocol)}
      />
      {protocol === "group" && <GroupSettings />}
      {isProxy && (
        <>
          <TextSetting
            path="address"
            label={t("outbounds.address")}
            hint={t("outbounds.addressHint")}
            placeholder={
              isSealed(protocol)
                ? "proxy.example.com:443"
                : "proxy.example.com:1080"
            }
          />
          {isSealed(protocol) ? (
            <PasswordSettings protocol={protocol} />
          ) : (
            <CredentialSettings />
          )}
        </>
      )}
      {protocol === "hysteria2" && <Hysteria2Settings />}
      {protocol === "tunnel" && (
        <SecretSetting
          path="password"
          label={t("outbounds.password")}
          hint={t("outbounds.passwordHints.tunnel")}
          variable="HOME_PASSWORD"
          file="secrets/home.password"
          generate={randomPassword}
        />
      )}
      {(protocol === "tunnel" || isProxy) && protocol !== "http_proxy" && (
        <SwitchSetting
          path="udp"
          label={t("outbounds.udp")}
          hint={t(`outbounds.udpHints.${protocol}`)}
          fallback={protocol !== "socks5" || draft.tls === undefined}
        />
      )}
      {protocol === "socks5" && (
        <SwitchSetting
          path="pipelining"
          label={t("outbounds.pipelining")}
          hint={t("outbounds.pipeliningHint")}
        />
      )}
      {protocol !== "group" && protocol !== "tunnel" && (
        <LinesSetting
          path="bind"
          label={t("outbounds.bind")}
          hint={t("outbounds.bindHint")}
          placeholder="192.0.2.10"
        />
      )}
      {(protocol === "socks5" || protocol === "http_proxy") && (
        <TlsSection hint={t("outbounds.tlsHint")} />
      )}
      {(protocol === "trojan" || protocol === "vless") && (
        <>
          <WebSocketSection hint={t("outbounds.websocketHint")} />
          <TlsSection hint={t("outbounds.tlsNeededHint")} needed={true} />
        </>
      )}
      {protocol === "hysteria2" && (
        <TlsSection hint={t("outbounds.tlsQuicHint")} needed={true} />
      )}
    </FieldGroup>
  )
}

/** The ways in which a group chooses among its members. */
const PICKS = ["fastest", "first", "round_robin", "consistent_hash"] as const

/** The members of a group, how it chooses among them, and how it finds out which of them work. */
function GroupSettings() {
  const { t } = useTranslation()
  // A group is no member of itself.
  const { name: own } = useParams()
  const names = useNames("outbounds").filter((name) => name !== own)
  const outbounds = [...names, "direct"]
  const { value } = useSetting("group.members")
  const chosen = Array.isArray(value) ? value : []
  const pick = useSetting("group.pick").value
  const current = PICKS.find((known) => known === pick) ?? "fastest"
  return (
    <>
      <RowsSetting
        path="group.members"
        label={t("outbounds.members")}
        hint={t("outbounds.membersHint")}
        fresh={outbounds.find((name) => !chosen.includes(name)) ?? "direct"}
        keep={true}
        render={(item, change, readOnly) => (
          <NativeSelect
            value={String(item)}
            className="w-full"
            disabled={readOnly}
            aria-label={t("outbounds.member")}
            onChange={(event) => change(event.target.value)}
          >
            {[...new Set([...outbounds, String(item)])].map((name) => (
              <NativeSelectOption key={name} value={name}>
                {name === "direct" ? t("rules.direct") : name}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        )}
      />
      <SelectSetting
        path="group.pick"
        label={t("outbounds.pick")}
        hint={t(`outbounds.pickHints.${current}`)}
        options={PICKS.map((value) => ({
          value,
          label: t(`outbounds.picks.${value}`),
        }))}
        implied="fastest"
      />
      <Group title={t("outbounds.checks")} hint={t("outbounds.checksHint")}>
        <TextSetting
          path="group.url"
          label={t("outbounds.url")}
          hint={t("outbounds.urlHint")}
          placeholder="https://www.gstatic.com/generate_204"
        />
        <TextSetting
          path="group.interval"
          label={t("outbounds.interval")}
          hint={t("outbounds.intervalHint")}
          placeholder="5m"
        />
        <TextSetting
          path="group.timeout"
          label={t("outbounds.timeout")}
          hint={t("outbounds.timeoutHint")}
          placeholder="5s"
        />
      </Group>
    </>
  )
}

/** What a proxy that speaks `protocol` knows its clients by, and how Shadowsocks encrypts. */
function PasswordSettings({ protocol }: { protocol: Sealed }) {
  const { t } = useTranslation()
  return (
    <>
      {protocol === "shadowsocks" && (
        <SelectSetting
          path="method"
          label={t("outbounds.method")}
          hint={t("outbounds.methodHint")}
          options={Object.keys(METHODS).map((value) => ({
            value,
            label: value,
          }))}
          implied={DEFAULT_METHOD}
        />
      )}
      <SecretSetting
        path="password"
        label={t(
          protocol === "vless" ? "outbounds.uuid" : "outbounds.password"
        )}
        hint={t(`outbounds.passwordHints.${protocol}`)}
        variable="OFFICE_PASSWORD"
        file="secrets/office.password"
      />
    </>
  )
}

/** How fast the way to a server for Hysteria 2 is, and what hides it. */
function Hysteria2Settings() {
  const { t } = useTranslation()
  return (
    <Group title="Hysteria 2" hint={t("outbounds.hysteria2Hint")}>
      <TextSetting
        path="hysteria2.send"
        label={t("outbounds.send")}
        hint={t("outbounds.sendHint")}
        placeholder="5MiB"
      />
      <TextSetting
        path="hysteria2.receive"
        label={t("outbounds.receive")}
        hint={t("outbounds.receiveHint")}
        placeholder="25MiB"
      />
      <SecretSetting
        path="hysteria2.salamander"
        label={t("listeners.salamander")}
        hint={t("outbounds.salamanderHint")}
        variable="SALAMANDER_PASSWORD"
        file="secrets/salamander.txt"
      />
    </Group>
  )
}

/** How something behind a web server or a CDN is asked for, if it is, as `hint` explains. */
export function WebSocketSection({ hint }: { hint: string }) {
  const { t } = useTranslation()
  return (
    <Section
      path="websocket"
      title="WebSocket"
      hint={hint}
      initial={{ path: "/" }}
    >
      <TextSetting
        path="websocket.path"
        label={t("outbounds.path")}
        hint={t("outbounds.pathHint")}
        placeholder="/"
      />
      <TextSetting
        path="websocket.host"
        label={t("outbounds.host")}
        hint={t("outbounds.hostHint")}
        placeholder="www.example.com"
      />
      <TextSetting
        path="websocket.early_data"
        label={t("outbounds.earlyData")}
        hint={t("outbounds.earlyDataHint")}
        placeholder="2KiB"
      />
      <PairsSetting
        path="websocket.headers"
        label={t("outbounds.headers")}
        hint={t("outbounds.headersHint")}
        nameLabel={t("routes.headerName")}
        valueLabel={t("routes.headerValue")}
      />
    </Section>
  )
}

/** Whether to sign in to the other proxy, and with what. */
function CredentialSettings() {
  const { t } = useTranslation()
  const id = useId()
  const { draft, update, readOnly } = useDraft()
  const on = CREDENTIALS.some((name) => draft[name] !== undefined)
  /** Starts with empty credentials, or leaves them out. */
  function toggle(next: boolean) {
    update((current) =>
      next
        ? { ...current, username: "", password: { env: "" } }
        : without(current, CREDENTIALS)
    )
  }
  return (
    <>
      <Field orientation="horizontal">
        <Switch
          id={id}
          checked={on}
          disabled={readOnly}
          onCheckedChange={toggle}
        />
        <div className="flex flex-col gap-1">
          <FieldLabel htmlFor={id}>{t("outbounds.signIn")}</FieldLabel>
          <FieldDescription>{t("outbounds.signInHint")}</FieldDescription>
        </div>
      </Field>
      {on && (
        <>
          <TextSetting path="username" label={t("outbounds.username")} />
          <SecretSetting
            path="password"
            label={t("outbounds.password")}
            hint={t("outbounds.passwordHint")}
            variable="OFFICE_PASSWORD"
            file="secrets/office.password"
          />
        </>
      )}
    </>
  )
}
