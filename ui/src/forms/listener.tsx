import { useTranslation } from "react-i18next"

import {
  AccessSettings,
  Choice,
  ErrorPagesSetting,
  Group,
  LinesSetting,
  NumberSetting,
  RowsSetting,
  Section,
  SelectSetting,
  SwitchSetting,
  TextSetting,
  useDraft,
} from "@/components/draft"
import { useNames } from "@/components/entity"
import { FieldGroup } from "@/components/ui/field"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import type { JsonObject } from "@/lib/api"
import { isObject, setIn, without } from "@/lib/draft"

/** The protocols of listeners, and the settings that each one does not have. */
const PROTOCOLS = {
  http: [],
  tcp: ["http"],
  tls: ["http", "tls"],
  udp: ["http", "tls", "trusted_proxies", "proxy_protocol"],
} as const

/** A protocol of a listener. */
type Protocol = keyof typeof PROTOCOLS

/** The protocol of a listener. Another one takes the settings away that it does not have. */
function ProtocolSetting({ protocol }: { protocol: Protocol }) {
  const { t } = useTranslation()
  const { update } = useDraft()
  /** Switches to protocol `next`. */
  function choose(next: Protocol) {
    update((current) => {
      const rest = without(current, PROTOCOLS[next])
      const changed: JsonObject = { ...rest, protocol: next }
      return next !== "tcp" && isObject(changed.tls)
        ? setIn(changed, "tls.alpn", undefined)
        : changed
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
      ]}
      onChange={(next) => choose(next as Protocol)}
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
  return (
    <FieldGroup>
      <LinesSetting
        path="listen"
        label={t("listeners.listen")}
        hint={t("listeners.listenHint")}
        placeholder={"0.0.0.0:80\n[::]:80"}
        keep={true}
      />
      <ProtocolSetting protocol={protocol} />
      {has("tls") && (
        <Section
          path="tls"
          title={t("listeners.tls")}
          hint={t(
            protocol === "http" ? "listeners.tlsHint" : "listeners.tlsEndHint"
          )}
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
