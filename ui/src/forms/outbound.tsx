import { useId } from "react"
import { useTranslation } from "react-i18next"

import {
  Choice,
  LinesSetting,
  SecretSetting,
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
import { TlsSection } from "@/forms/upstream"
import { without } from "@/lib/draft"

/** What it takes to sign in to another proxy. */
const CREDENTIALS = ["username", "password"]

/** The form of a way out for connections. */
export function OutboundForm() {
  const { t } = useTranslation()
  const { draft, update } = useDraft()
  const protocol =
    typeof draft.protocol === "string" ? draft.protocol : "socks5"
  /** Switches the protocol, leaving out the settings that it does not have. */
  function choose(next: string) {
    const unused = {
      direct: ["address", ...CREDENTIALS, "tls", "udp", "pipelining"],
      http_proxy: ["udp", "pipelining"],
    }[next]
    update((current) => ({
      ...without(current, unused ?? []),
      protocol: next,
    }))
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
          { value: "direct", label: t("outbounds.direct") },
        ]}
        onChange={choose}
      />
      {protocol !== "direct" && (
        <>
          <TextSetting
            path="address"
            label={t("outbounds.address")}
            hint={t("outbounds.addressHint")}
            placeholder="proxy.example.com:1080"
          />
          <CredentialSettings />
        </>
      )}
      {protocol === "socks5" && (
        <>
          <SwitchSetting
            path="udp"
            label={t("outbounds.udp")}
            hint={t("outbounds.udpHint")}
            fallback={draft.tls === undefined}
          />
          <SwitchSetting
            path="pipelining"
            label={t("outbounds.pipelining")}
            hint={t("outbounds.pipeliningHint")}
          />
        </>
      )}
      <LinesSetting
        path="bind"
        label={t("outbounds.bind")}
        hint={t("outbounds.bindHint")}
        placeholder="192.0.2.10"
      />
      {protocol !== "direct" && <TlsSection hint={t("outbounds.tlsHint")} />}
    </FieldGroup>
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
