import { useTranslation } from "react-i18next"

import {
  AccessSettings,
  ErrorPagesSetting,
  Group,
  LinesSetting,
  NumberSetting,
  RowsSetting,
  Section,
  SelectSetting,
  SwitchSetting,
  TextSetting,
} from "@/components/draft"
import { useNames } from "@/components/entity"
import { FieldGroup } from "@/components/ui/field"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"

/** The form of a listener. */
export function ListenerForm() {
  const { t } = useTranslation()
  const certificates = useNames("certificates")
  return (
    <FieldGroup>
      <LinesSetting
        path="listen"
        label={t("listeners.listen")}
        hint={t("listeners.listenHint")}
        placeholder={"0.0.0.0:80\n[::]:80"}
        keep={true}
      />
      <SelectSetting
        path="protocol"
        label={t("listeners.protocol")}
        options={[{ value: "http", label: "HTTP" }]}
      />
      <Section
        path="tls"
        title={t("listeners.tls")}
        hint={t("listeners.tlsHint")}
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
      </Section>
      <Group title={t("listeners.proxies")} hint={t("listeners.proxiesHint")}>
        <LinesSetting
          path="trusted_proxies"
          label={t("listeners.trusted")}
          hint={t("listeners.trustedHint")}
          placeholder={"10.0.0.0/8\n2001:db8::1"}
        />
        <TextSetting
          path="http.client_ip_header"
          label={t("listeners.clientIpHeader")}
          hint={t("listeners.clientIpHeaderHint")}
          placeholder="X-Forwarded-For"
        />
        <SwitchSetting
          path="proxy_protocol"
          label={t("listeners.proxyProtocol")}
          hint={t("listeners.proxyProtocolHint")}
        />
      </Group>
      <AccessSettings hint={t("listeners.accessHint")} />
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
    </FieldGroup>
  )
}
