import { useId, useState } from "react"
import { useTranslation } from "react-i18next"

import {
  LinesSetting,
  SecretSetting,
  SelectSetting,
  SwitchSetting,
  TextSetting,
  useDraft,
} from "@/components/draft"
import { useNames } from "@/components/entity"
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { WebSocketSection } from "@/forms/outbound"
import { TlsSection } from "@/forms/upstream"
import { without } from "@/lib/draft"
import { LINKED, readTunnelLink } from "@/lib/tunnel"

/** The form of a tunnel that this machine makes. */
export function TunnelForm() {
  const { t } = useTranslation()
  const { draft, readOnly } = useDraft()
  const outbounds = useNames("outbounds")
  return (
    <FieldGroup>
      {!readOnly && <LinkField />}
      <TextSetting
        path="address"
        label={t("tunnels.address")}
        hint={t("tunnels.addressHint")}
        placeholder="example.com:7443"
      />
      <TextSetting
        path="name"
        label={t("tunnels.name")}
        hint={t("tunnels.nameHint")}
        placeholder="home"
      />
      <SecretSetting
        path="password"
        label={t("tunnels.password")}
        hint={t("tunnels.passwordHint")}
        variable="TUNNEL_PASSWORD"
        file="secrets/tunnel.password"
      />
      <LinesSetting
        path="allow"
        label={t("tunnels.allow")}
        hint={t("tunnels.allowHint")}
        placeholder={"192.168.1.10:5000\nnas.lan:80,443"}
        keep={true}
      />
      <SwitchSetting
        path="udp"
        label={t("tunnels.udp")}
        hint={t("tunnels.udpHint")}
        fallback={true}
      />
      <SelectSetting
        path="transport"
        label={t("tunnels.transport")}
        hint={t("tunnels.transportHint")}
        options={[
          { value: "auto", label: t("tunnels.auto") },
          { value: "quic", label: t("tunnels.quic") },
          { value: "tcp", label: t("tunnels.tcp") },
        ]}
        implied="auto"
      />
      <SelectSetting
        path="outbound"
        label={t("tunnels.through")}
        hint={t("tunnels.throughHint")}
        options={[
          { value: "direct", label: t("rules.direct") },
          ...outbounds.map((name) => ({ value: name, label: name })),
        ]}
        implied="direct"
      />
      <WebSocketSection hint={t("tunnels.websocketHint")} />
      {(draft.websocket !== undefined || draft.tls !== undefined) && (
        <TlsSection hint={t("tunnels.tlsHint")} />
      )}
    </FieldGroup>
  )
}

/** Takes the link that the page of the outbound at the other end shows, and fills in the settings
 * that it stands for. */
function LinkField() {
  const { t } = useTranslation()
  const id = useId()
  const { update } = useDraft()
  const [text, setText] = useState("")
  const invalid = text !== ""
  /** Fills in what `link` stands for, or keeps it there if that is nothing. */
  function take(link: string) {
    const settings = readTunnelLink(link)
    if (settings !== null) {
      update((current) => ({ ...without(current, LINKED), ...settings }))
    }
    setText(settings === null ? link : "")
  }
  return (
    <Field data-invalid={invalid}>
      <FieldLabel htmlFor={id}>{t("tunnels.link")}</FieldLabel>
      <Input
        id={id}
        value={text}
        autoComplete="off"
        className="font-mono"
        placeholder="wormway://home:…@example.com:7443"
        aria-invalid={invalid}
        onChange={(event) => take(event.target.value)}
      />
      <FieldDescription>{t("tunnels.pasteHint")}</FieldDescription>
      {invalid && <FieldError>{t("tunnels.pasteInvalid")}</FieldError>}
    </Field>
  )
}
