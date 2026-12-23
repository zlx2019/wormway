import { useId } from "react"
import { useTranslation } from "react-i18next"

import {
  Choice,
  LinesSetting,
  SecretSetting,
  SelectSetting,
  SwitchSetting,
  TextSetting,
  useDraft,
} from "@/components/draft"
import {
  Field,
  FieldDescription,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
import { Switch } from "@/components/ui/switch"
import { DEFAULT_METHOD, METHODS } from "@/forms/listener"
import { TlsSection } from "@/forms/upstream"
import type { JsonObject } from "@/lib/api"
import { without } from "@/lib/draft"

/** What it takes to sign in to another proxy that knows its clients by a name. */
const CREDENTIALS = ["username", "password"]

/** The protocols of outbounds, and the settings that each one does not have. */
const PROTOCOLS = {
  socks5: ["method"],
  http_proxy: ["method", "udp", "pipelining"],
  shadowsocks: ["username", "tls", "pipelining"],
  trojan: ["username", "method", "pipelining"],
  vless: ["username", "method", "pipelining"],
  direct: ["address", ...CREDENTIALS, "method", "tls", "udp", "pipelining"],
} as const

/** A protocol of an outbound. */
type Protocol = keyof typeof PROTOCOLS

/** Those of proxies that know their clients by nothing but a password. */
type Sealed = "shadowsocks" | "trojan" | "vless"

/** Whether proxies that speak `protocol` know their clients by nothing but a password. */
function isSealed(protocol: Protocol): protocol is Sealed {
  return (
    protocol === "shadowsocks" || protocol === "trojan" || protocol === "vless"
  )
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
      if (isSealed(next)) {
        changed.password ??= { env: "" }
      } else if (changed.username === undefined) {
        // One without a name is for the other protocols.
        delete changed.password
      }
      return changed
    })
  }
  return (
    <FieldGroup>
      <Choice
        label={t("outbounds.protocol")}
        hint={t(
          protocol === "direct" ? "outbounds.directHint" : "outbounds.proxyHint"
        )}
        value={protocol}
        options={[
          { value: "socks5", label: t("outbounds.socks5") },
          { value: "http_proxy", label: t("outbounds.httpProxy") },
          { value: "shadowsocks", label: t("outbounds.shadowsocks") },
          { value: "trojan", label: t("outbounds.trojan") },
          { value: "vless", label: t("outbounds.vless") },
          { value: "direct", label: t("outbounds.direct") },
        ]}
        onChange={(next) => choose(next as Protocol)}
      />
      {protocol !== "direct" && (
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
      {protocol !== "direct" && protocol !== "http_proxy" && (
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
      <LinesSetting
        path="bind"
        label={t("outbounds.bind")}
        hint={t("outbounds.bindHint")}
        placeholder="192.0.2.10"
      />
      {(protocol === "socks5" || protocol === "http_proxy") && (
        <TlsSection hint={t("outbounds.tlsHint")} />
      )}
      {(protocol === "trojan" || protocol === "vless") && (
        <TlsSection hint={t("outbounds.tlsNeededHint")} needed={true} />
      )}
    </FieldGroup>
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
