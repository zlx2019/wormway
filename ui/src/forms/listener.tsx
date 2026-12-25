import { useTranslation } from "react-i18next"

import {
  AccessSettings,
  Choice,
  ErrorPagesSetting,
  Group,
  LinesSetting,
  NamesSetting,
  NumberSetting,
  RowsSetting,
  SecretSetting,
  Section,
  SelectSetting,
  SwitchSetting,
  TextSetting,
  useDraft,
} from "@/components/draft"
import { useEntities, useNames } from "@/components/entity"
import { randomKey } from "@/components/password"
import { FieldGroup } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import type { Json, JsonObject } from "@/lib/api"
import { getIn, isObject, setIn, without } from "@/lib/draft"

/** The protocols of listeners, and the settings that each one does not have. */
const PROTOCOLS = {
  http: ["proxy", "shadowsocks", "hysteria2", "fallback"],
  tcp: ["public", "http", "proxy", "shadowsocks", "hysteria2", "fallback"],
  tls: [
    "public",
    "http",
    "proxy",
    "shadowsocks",
    "hysteria2",
    "fallback",
    "tls",
  ],
  udp: [
    "public",
    "http",
    "proxy",
    "shadowsocks",
    "hysteria2",
    "fallback",
    "tls",
    "trusted_proxies",
    "proxy_protocol",
  ],
  mixed: ["http", "shadowsocks", "hysteria2", "fallback"],
  socks5: ["http", "shadowsocks", "hysteria2", "fallback"],
  http_proxy: ["http", "shadowsocks", "hysteria2", "fallback"],
  shadowsocks: ["http", "hysteria2", "fallback", "tls"],
  trojan: ["http", "shadowsocks", "hysteria2"],
  vless: ["http", "shadowsocks", "hysteria2"],
  hysteria2: ["http", "shadowsocks", "trusted_proxies", "proxy_protocol"],
  tunnel: ["http", "proxy", "shadowsocks", "hysteria2", "fallback", "tls"],
} as const

/** A protocol of a listener. */
type Protocol = keyof typeof PROTOCOLS

/** Whether listeners with `protocol` are proxies, whose clients name their destinations. */
export function isProxy(protocol: Json | undefined): boolean {
  return (
    protocol === "mixed" ||
    protocol === "socks5" ||
    protocol === "http_proxy" ||
    protocol === "shadowsocks" ||
    isDisguised(protocol)
  )
}

/** Whether listeners with `protocol` leave it to routes where everything goes. */
export function takesRoutes(protocol: Json | undefined): boolean {
  return !isProxy(protocol) && protocol !== "tunnel"
}

/** Whether the clients of listeners with `protocol` can come in over WebSocket, through a route. */
export function takesWebSocket(protocol: Json | undefined): boolean {
  return protocol === "trojan" || protocol === "vless" || protocol === "tunnel"
}

/** Whether listeners with `protocol` look like a web server to those who do not know a
 * password. */
function isDisguised(protocol: Json | undefined): boolean {
  return (
    protocol === "trojan" || protocol === "vless" || protocol === "hysteria2"
  )
}

/** The methods of Shadowsocks, with the bytes that the key of the listener has; the older ones
 * make it from a password. */
export const METHODS: Record<string, number | undefined> = {
  "2022-blake3-aes-128-gcm": 16,
  "2022-blake3-aes-256-gcm": 32,
  "aes-128-gcm": undefined,
  "aes-256-gcm": undefined,
  "chacha20-ietf-poly1305": undefined,
}
/** The method where none is set. */
export const DEFAULT_METHOD = "2022-blake3-aes-128-gcm"

/** The protocol of a listener. Another one takes the settings away that it does not have. */
function ProtocolSetting({ protocol }: { protocol: Protocol }) {
  const { t } = useTranslation()
  const { update } = useDraft()
  const certificates = useNames("certificates")
  /** Switches to protocol `next`. */
  function choose(next: Protocol) {
    update((current) => {
      const rest = without(current, PROTOCOLS[next])
      let changed: JsonObject = { ...rest, protocol: next }
      if (next !== "tcp" && isObject(changed.tls)) {
        changed = setIn(changed, "tls.alpn", undefined)
      }
      if (next === "shadowsocks" || isDisguised(next)) {
        for (const setting of ["udp_ports", "udp_address"]) {
          changed = setIn(changed, `proxy.${setting}`, undefined)
        }
      }
      if (next === "shadowsocks") {
        changed.shadowsocks ??= { key: randomKey(16) }
      }
      if (isDisguised(next)) {
        changed = setIn(changed, "proxy.auth", undefined)
        changed.tls ??= { certificates: certificates.slice(0, 1) }
      }
      return changed
    })
  }
  return (
    <Choice
      label={t("listeners.protocol")}
      hint={t(`listeners.protocolHints.${protocol}`)}
      value={protocol}
      options={[
        { value: "http", label: "HTTP" },
        { value: "tcp", label: "TCP" },
        { value: "tls", label: t("listeners.tlsPassed") },
        { value: "udp", label: "UDP" },
        { value: "mixed", label: t("listeners.mixed") },
        { value: "socks5", label: t("listeners.socks5") },
        { value: "http_proxy", label: t("listeners.httpProxy") },
        { value: "shadowsocks", label: t("listeners.shadowsocks") },
        { value: "trojan", label: t("listeners.trojan") },
        { value: "vless", label: t("listeners.vless") },
        { value: "hysteria2", label: t("listeners.hysteria2") },
        { value: "tunnel", label: t("listeners.tunnel") },
      ]}
      onChange={(next) => choose(next as Protocol)}
    />
  )
}

/** How clients that speak Shadowsocks encrypt, and the key of the listener if there is one. */
function ShadowsocksSettings() {
  const { t } = useTranslation()
  const { draft, update } = useDraft()
  const settings = isObject(draft.shadowsocks) ? draft.shadowsocks : {}
  const method = String(settings.method ?? DEFAULT_METHOD)
  const length = METHODS[method]
  const shared = isObject(draft.proxy) && draft.proxy.auth === false
  /** Switches to the method `next`, and to a key that it can use. */
  function choose(next: string) {
    update((current) => {
      const changed = setIn(
        current,
        "shadowsocks.method",
        next === DEFAULT_METHOD ? undefined : next
      )
      const bytes = METHODS[next]
      if (bytes === length || isObject(settings.key)) return changed
      const key = bytes === undefined ? undefined : randomKey(bytes)
      return setIn(changed, "shadowsocks.key", key)
    })
  }
  return (
    <Group title="Shadowsocks" hint={t("listeners.shadowsocksHint")}>
      <Choice
        label={t("listeners.method")}
        hint={t("listeners.methodHint")}
        value={method}
        options={Object.keys(METHODS).map((value) => ({ value, label: value }))}
        onChange={choose}
      />
      {(length !== undefined || shared || settings.key !== undefined) && (
        <SecretSetting
          path="shadowsocks.key"
          label={t("listeners.key")}
          hint={t(shared ? "listeners.keySharedHint" : "listeners.keyHint")}
          variable="SHADOWSOCKS_KEY"
          file="secrets/shadowsocks.key"
          generate={() => randomKey(length ?? 16)}
        />
      )}
    </Group>
  )
}

/** How fast a listener with Hysteria 2 sends, and whether anyone can see what it is. */
function Hysteria2Settings() {
  const { t } = useTranslation()
  return (
    <Group title="Hysteria 2" hint={t("listeners.hysteria2Hint")}>
      <TextSetting
        path="hysteria2.max_send"
        label={t("listeners.maxSend")}
        hint={t("listeners.maxSendHint")}
        placeholder="25MiB"
      />
      <TextSetting
        path="hysteria2.max_receive"
        label={t("listeners.maxReceive")}
        hint={t("listeners.maxReceiveHint")}
        placeholder="25MiB"
      />
      <SwitchSetting
        path="hysteria2.ignore_client_bandwidth"
        label={t("listeners.ignoreSpeed")}
        hint={t("listeners.ignoreSpeedHint")}
      />
      <SecretSetting
        path="hysteria2.salamander"
        label={t("listeners.salamander")}
        hint={t("listeners.salamanderHint")}
        variable="SALAMANDER_PASSWORD"
        file="secrets/salamander.txt"
        generate={() => randomKey(16)}
      />
    </Group>
  )
}

/** The listener that answers whoever is no client of the proxy, one of those that speak HTTP. */
function FallbackSetting() {
  const { t } = useTranslation()
  const { draft } = useDraft()
  const listeners = useEntities("listeners")
  const names = Object.keys(listeners).filter(
    (name) => listeners[name]?.protocol === "http"
  )
  return (
    <SelectSetting
      path="fallback"
      label={t("listeners.fallback")}
      hint={t("listeners.fallbackHint")}
      options={names.sort().map((name) => ({ value: name, label: name }))}
      fallback={t(
        draft.protocol === "hysteria2"
          ? "listeners.noFallbackPages"
          : "listeners.noFallback"
      )}
    />
  )
}

/** The text that says what TLS is for with `protocol`. */
function tlsHint(protocol: Protocol) {
  switch (protocol) {
    case "http":
      return "listeners.tlsHint"
    case "trojan":
    case "vless":
      return "listeners.tlsDisguisedHint"
    case "hysteria2":
      return "listeners.tlsQuicHint"
    default:
      return isProxy(protocol)
        ? "listeners.tlsProxyHint"
        : "listeners.tlsEndHint"
  }
}

/** The text that says how datagrams come in with `protocol`. */
function udpHint(protocol: Protocol) {
  switch (protocol) {
    case "shadowsocks":
      return "listeners.udpHereHint"
    case "trojan":
    case "vless":
    case "hysteria2":
      return "listeners.udpInsideHint"
    default:
      return "listeners.udpHint"
  }
}

/** The text that says what to listen on with `protocol`. */
function listenHint(protocol: Protocol) {
  if (protocol === "tunnel") {
    return "listeners.listenTunnelHint"
  }
  return takesWebSocket(protocol)
    ? "listeners.listenOrRouteHint"
    : "listeners.listenHint"
}

/** The text that says what public addresses are for with `protocol`. */
function publicHint(protocol: Protocol) {
  switch (protocol) {
    case "http":
      return "listeners.publicHttpHint"
    case "hysteria2":
      return "listeners.publicPortsHint"
    case "tunnel":
      return "listeners.publicTunnelHint"
    default:
      return "listeners.publicHint"
  }
}

/** The settings of a proxy with `protocol`: who may use it, how far it goes, and what it does
 * with datagrams. */
function ProxySettings({ protocol }: { protocol: Protocol }) {
  const { t } = useTranslation()
  const { draft } = useDraft()
  const consumers = useNames("consumers")
  const socks = protocol === "mixed" || protocol === "socks5"
  return (
    <Group title={t("listeners.proxy")} hint={t("listeners.proxyHint")}>
      {!isDisguised(protocol) && (
        <SwitchSetting
          path="proxy.auth"
          label={t("listeners.proxyAuth")}
          hint={t(
            protocol === "shadowsocks"
              ? "listeners.proxyKeysHint"
              : "listeners.proxyAuthHint"
          )}
          fallback={true}
        />
      )}
      <NamesSetting
        path="proxy.consumers"
        label={t("listeners.proxyConsumers")}
        hint={t("listeners.proxyConsumersHint")}
        names={consumers}
      />
      <SwitchSetting
        path="proxy.private_networks"
        label={t("listeners.privateNetworks")}
        hint={t("listeners.privateNetworksHint")}
      />
      <TextSetting
        path="proxy.connect_timeout"
        label={t("listeners.connectTimeout")}
        hint={t("listeners.connectTimeoutHint")}
        placeholder="10s"
      />
      <TextSetting
        path="proxy.idle_timeout"
        label={t("listeners.idleTimeout")}
        hint={t("listeners.idleTimeoutHint")}
        placeholder="10m"
      />
      {protocol !== "http_proxy" && (
        <SwitchSetting
          path="proxy.udp"
          label={t("listeners.udp")}
          hint={t(udpHint(protocol))}
          fallback={!socks || draft.tls === undefined}
        />
      )}
      {socks && (
        <>
          <TextSetting
            path="proxy.udp_ports"
            label={t("listeners.udpPorts")}
            hint={t("listeners.udpPortsHint")}
            placeholder="40000-40999"
          />
          <TextSetting
            path="proxy.udp_address"
            label={t("listeners.udpAddress")}
            hint={t("listeners.udpAddressHint")}
            placeholder="203.0.113.5"
          />
        </>
      )}
    </Group>
  )
}

/** Where others reach a listener with `protocol`, for the links of the consumers or the machines:
 * each an address, with what they call it if that is another name than the one of the listener. */
function PublicSetting({ protocol }: { protocol: Protocol }) {
  const { t } = useTranslation()
  const nameLabel = t(
    protocol === "tunnel" ? "entity.name" : "listeners.publicName"
  )
  return (
    <RowsSetting
      path="public"
      label={t("listeners.public")}
      hint={t(publicHint(protocol))}
      fresh=""
      render={(item, change, readOnly) => {
        const table = isObject(item) ? item : { address: item }
        const [address, name] = [table.address, table.name ?? ""].map(String)
        /** Writes the short form as long as there is no name. */
        const write = (address: string, name: string) =>
          change(name === "" ? address : { address, name })
        return (
          <>
            <Input
              value={address}
              className="font-mono"
              placeholder="proxy.example.com:8443"
              disabled={readOnly}
              aria-label={t("listeners.public")}
              onChange={(event) => write(event.target.value, name)}
            />
            {protocol !== "http" && (
              <Input
                value={name}
                className="w-2/5 shrink-0"
                placeholder={nameLabel}
                disabled={readOnly}
                aria-label={nameLabel}
                onChange={(event) => write(address, event.target.value)}
              />
            )}
          </>
        )
      }}
    />
  )
}

/** The form of a listener. */
export function ListenerForm() {
  const { t } = useTranslation()
  const certificates = useNames("certificates")
  const { draft } = useDraft()
  const protocol =
    typeof draft.protocol === "string" && draft.protocol in PROTOCOLS
      ? (draft.protocol as Protocol)
      : "http"
  /** Whether listeners of this protocol have `setting`. */
  const has = (setting: string) =>
    !(PROTOCOLS[protocol] as readonly string[]).includes(setting)
  /** Whether nobody else gets an answer, whom a web server could give one. */
  const hides = getIn(draft, "hysteria2.salamander") !== undefined
  return (
    <FieldGroup>
      <LinesSetting
        path="listen"
        label={t("listeners.listen")}
        hint={t(listenHint(protocol))}
        placeholder={
          protocol === "tunnel"
            ? "0.0.0.0:7443\n[::]:7443"
            : "0.0.0.0:80\n[::]:80"
        }
        keep={true}
      />
      <ProtocolSetting protocol={protocol} />
      {has("public") && <PublicSetting protocol={protocol} />}
      {has("tls") && (
        <Section
          path="tls"
          title={t("listeners.tls")}
          hint={t(tlsHint(protocol))}
          initial={{ certificates: [] }}
        >
          <RowsSetting
            path="tls.certificates"
            label={t("listeners.certificates")}
            hint={t("listeners.certificatesHint")}
            fresh={certificates[0] ?? ""}
            keep={true}
            render={(item, change, readOnly) => (
              // In order: the first that covers a host name is presented.
              <NativeSelect
                value={String(item)}
                className="w-full"
                disabled={readOnly}
                aria-label={t("listeners.certificates")}
                onChange={(event) => change(event.target.value)}
              >
                {[...new Set([...certificates, String(item)])].map((name) => (
                  <NativeSelectOption key={name} value={name}>
                    {name}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            )}
          />
          <SelectSetting
            path="tls.unknown_sni"
            label={t("listeners.unknownSni")}
            hint={t("listeners.unknownSniHint")}
            options={[
              { value: "default", label: t("listeners.sniDefault") },
              { value: "reject", label: t("listeners.sniReject") },
            ]}
            implied="default"
          />
          <Section
            path="tls.client_auth"
            title={t("listeners.clientAuth")}
            hint={t("listeners.clientAuthHint")}
            initial={{ ca: "" }}
          >
            <TextSetting
              path="tls.client_auth.ca"
              label={t("listeners.clientCa")}
              hint={t("listeners.clientCaHint")}
              placeholder="certs/clients.pem"
            />
            <SwitchSetting
              path="tls.client_auth.optional"
              label={t("listeners.clientOptional")}
              hint={t("listeners.clientOptionalHint")}
            />
          </Section>
          {protocol === "tcp" && (
            <LinesSetting
              path="tls.alpn"
              label={t("listeners.alpn")}
              hint={t("listeners.alpnHint")}
              placeholder="h2"
            />
          )}
        </Section>
      )}
      {has("shadowsocks") && <ShadowsocksSettings />}
      {has("hysteria2") && <Hysteria2Settings />}
      {has("fallback") && (!hides || draft.fallback !== undefined) && (
        <FallbackSetting />
      )}
      {has("proxy") && <ProxySettings protocol={protocol} />}
      {has("trusted_proxies") && (
        <Group title={t("listeners.proxies")} hint={t("listeners.proxiesHint")}>
          <LinesSetting
            path="trusted_proxies"
            label={t("listeners.trusted")}
            hint={t("listeners.trustedHint")}
            placeholder={"10.0.0.0/8\n2001:db8::1"}
          />
          {has("http") && (
            <TextSetting
              path="http.client_ip_header"
              label={t("listeners.clientIpHeader")}
              hint={t("listeners.clientIpHeaderHint")}
              placeholder="X-Forwarded-For"
            />
          )}
          <SwitchSetting
            path="proxy_protocol"
            label={t("listeners.proxyProtocol")}
            hint={t("listeners.proxyProtocolHint")}
          />
        </Group>
      )}
      <AccessSettings hint={t("listeners.accessHint")} />
      <NumberSetting
        path="max_connections"
        label={t("listeners.maxConnections")}
        hint={t(
          protocol === "udp"
            ? "listeners.maxFlowsHint"
            : "listeners.maxConnectionsHint"
        )}
        placeholder={protocol === "udp" ? "16384" : undefined}
      />
      {has("http") && (
        <Group title="HTTP">
          <TextSetting
            path="http.keepalive_timeout"
            label={t("listeners.keepalive")}
            hint={t("listeners.keepaliveHint")}
            placeholder="75s"
          />
          <NumberSetting
            path="http.keepalive_requests"
            label={t("listeners.keepaliveRequests")}
            hint={t("listeners.keepaliveRequestsHint")}
            placeholder="1000"
          />
          <TextSetting
            path="http.body_timeout"
            label={t("listeners.bodyTimeout")}
            hint={t("listeners.bodyTimeoutHint")}
            placeholder="60s"
          />
          <TextSetting
            path="http.send_timeout"
            label={t("listeners.sendTimeout")}
            hint={t("listeners.sendTimeoutHint")}
            placeholder="60s"
          />
          <SwitchSetting
            path="http.h2c"
            label={t("listeners.h2c")}
            hint={t("listeners.h2cHint")}
          />
          <ErrorPagesSetting
            path="http.error_pages"
            hint={t("listeners.errorPagesHint")}
          />
        </Group>
      )}
    </FieldGroup>
  )
}
