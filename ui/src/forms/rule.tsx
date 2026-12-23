import { useTranslation } from "react-i18next"

import {
  Group,
  LinesSetting,
  NamesSetting,
  NumberSetting,
  RowsSetting,
  SelectSetting,
} from "@/components/draft"
import { useEntities, useNames } from "@/components/entity"
import { FieldGroup } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { isProxy } from "@/forms/listener"
import type { Json } from "@/lib/api"
import { isObject } from "@/lib/draft"

/** The form of a rule of the proxies. */
export function RuleForm() {
  const { t } = useTranslation()
  const listeners = useEntities("listeners")
  const proxies = Object.keys(listeners).filter((name) =>
    isProxy(listeners[name]?.protocol)
  )
  const consumers = useNames("consumers")
  const outbounds = useNames("outbounds")
  return (
    <FieldGroup>
      <SelectSetting
        path="outbound"
        label={t("rules.outbound")}
        hint={t("rules.outboundHint")}
        options={[
          { value: "direct", label: t("rules.direct") },
          { value: "block", label: t("rules.block") },
          ...outbounds.map((name) => ({ value: name, label: name })),
        ]}
      />
      <NumberSetting
        path="priority"
        label={t("rules.priority")}
        hint={t("rules.priorityHint")}
        placeholder="0"
      />
      <Group title={t("rules.destination")} hint={t("rules.matchHint")}>
        <DomainsSetting />
        <LinesSetting
          path="match.ips"
          label={t("rules.ips")}
          hint={t("rules.ipsHint")}
          placeholder={"203.0.113.0/24\n2001:db8::/32"}
        />
        <LinesSetting
          path="match.ports"
          label={t("rules.ports")}
          hint={t("rules.portsHint")}
          placeholder={"25\n6881-6889"}
        />
        <NamesSetting
          path="match.transports"
          label={t("rules.transports")}
          hint={t("rules.transportsHint")}
          names={["tcp", "udp"]}
        />
      </Group>
      <Group title={t("rules.client")}>
        <NamesSetting
          path="match.listeners"
          label={t("rules.listeners")}
          hint={t("rules.listenersHint")}
          names={proxies.sort()}
        />
        <NamesSetting
          path="match.consumers"
          label={t("rules.consumers")}
          hint={t("rules.consumersHint")}
          names={consumers}
        />
        <LinesSetting
          path="match.client_ips"
          label={t("rules.clientIps")}
          hint={t("rules.clientIpsHint")}
          placeholder="10.0.0.0/8"
        />
      </Group>
    </FieldGroup>
  )
}

/** The names of destinations that a rule is for. */
function DomainsSetting() {
  const { t } = useTranslation()
  const kinds = [
    { value: "domain", label: t("rules.domain") },
    { value: "exact", label: t("rules.exact") },
    { value: "regex", label: t("rules.regex") },
  ]
  /** The condition of `kind` with `text`. */
  const make = (kind: string, text: string): Json =>
    kind === "domain" ? text : { [kind]: text }
  return (
    <RowsSetting
      path="match.domains"
      label={t("rules.domains")}
      hint={t("rules.domainsHint")}
      fresh=""
      render={(item, change, readOnly) => {
        const kind = isObject(item)
          ? "exact" in item
            ? "exact"
            : "regex"
          : "domain"
        const text = isObject(item)
          ? String(item.exact ?? item.regex ?? "")
          : String(item)
        return (
          <>
            <NativeSelect
              value={kind}
              className="shrink-0"
              disabled={readOnly}
              aria-label={t("rules.domainKind")}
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
              placeholder="example.com"
              disabled={readOnly}
              aria-label={t("rules.domains")}
              onChange={(event) => change(make(kind, event.target.value))}
            />
          </>
        )
      }}
    />
  )
}
