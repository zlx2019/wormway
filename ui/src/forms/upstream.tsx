import { useId } from "react"
import { useTranslation } from "react-i18next"

import {
  Group,
  LinesSetting,
  NumberSetting,
  RowsSetting,
  Section,
  SelectSetting,
  SwitchSetting,
  TextSetting,
  useSetting,
} from "@/components/draft"
import { useNames } from "@/components/entity"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import type { Json, JsonObject } from "@/lib/api"
import { isObject } from "@/lib/draft"
import { useTunnels } from "@/lib/queries"

/** Returns the destinations that the machines let others get to which have signed in for the
 * outbound of the upstream, if it is for machines. */
function useOffers(): string[] {
  const outbound = useSetting("outbound").value
  const outbounds = useTunnels().data?.outbounds ?? []
  const machines =
    outbounds.find(({ name }) => name === outbound)?.machines ?? []
  return [...new Set(machines.flatMap((machine) => machine.allow))].sort()
}

/** The form of an upstream. */
export function UpstreamForm() {
  const { t } = useTranslation()
  const id = useId()
  const balance = useSetting("balance").value
  const outbounds = useNames("outbounds")
  const offers = useOffers()
  return (
    <FieldGroup>
      <RowsSetting
        path="targets"
        label={t("upstreams.targets")}
        hint={t("upstreams.targetsHint")}
        fresh=""
        keep={true}
        render={(item, change, readOnly) => (
          <TargetRow
            item={item}
            change={change}
            readOnly={readOnly}
            offers={id}
          />
        )}
      />
      <datalist id={id}>
        {offers.filter(isTarget).map((offer) => (
          <option key={offer} value={offer} />
        ))}
      </datalist>
      <SelectSetting
        path="balance"
        label={t("upstreams.balance")}
        options={[
          { value: "round_robin", label: t("upstreams.roundRobin") },
          { value: "random", label: t("upstreams.random") },
          { value: "least_conn", label: t("upstreams.leastConn") },
          { value: "consistent_hash", label: t("upstreams.consistentHash") },
        ]}
        implied="round_robin"
      />
      {balance === "consistent_hash" && <HashKeySetting />}
      <SelectSetting
        path="protocol"
        label={t("upstreams.protocol")}
        hint={t("upstreams.protocolHint")}
        options={[
          { value: "h1", label: "HTTP/1.1" },
          { value: "h2", label: t("upstreams.h2") },
          { value: "h2c", label: t("upstreams.h2c") },
        ]}
        implied="h1"
      />
      <NumberSetting
        path="retries"
        label={t("upstreams.retries")}
        hint={t("upstreams.retriesHint")}
        placeholder="1"
      />
      <SwitchSetting
        path="retry_on_reset"
        label={t("upstreams.retryOnReset")}
        hint={t("upstreams.retryOnResetHint")}
      />
      <LinesSetting
        path="retry_on_status"
        label={t("upstreams.retryOnStatus")}
        hint={t("upstreams.retryOnStatusHint")}
        numbers={true}
        placeholder={"502\n503"}
      />
      <LinesSetting
        path="bind"
        label={t("upstreams.bind")}
        hint={t("upstreams.bindHint")}
      />
      <SelectSetting
        path="outbound"
        label={t("upstreams.outbound")}
        hint={
          offers.length === 0
            ? t("upstreams.outboundHint")
            : t("upstreams.offers", { allow: offers.join(", ") })
        }
        options={[
          { value: "direct", label: t("rules.direct") },
          ...outbounds.map((name) => ({ value: name, label: name })),
        ]}
        implied="direct"
      />
      <Group title={t("upstreams.timeouts")}>
        <TextSetting
          path="timeouts.connect"
          label={t("upstreams.connect")}
          placeholder="10s"
        />
        <TextSetting
          path="timeouts.read"
          label={t("upstreams.read")}
          placeholder="60s"
        />
        <TextSetting
          path="timeouts.write"
          label={t("upstreams.write")}
          placeholder="60s"
        />
        <TextSetting
          path="timeouts.idle"
          label={t("upstreams.idle")}
          placeholder="60s"
        />
      </Group>
      <Section
        path="health_check"
        title={t("upstreams.healthCheck")}
        hint={t("upstreams.healthCheckHint")}
        initial={{ kind: "http" }}
      >
        <SelectSetting
          path="health_check.kind"
          label={t("upstreams.checkKind")}
          options={[
            { value: "http", label: "HTTP" },
            { value: "tcp", label: "TCP" },
          ]}
        />
        <NumberSetting
          path="health_check.port"
          label={t("upstreams.checkPort")}
          hint={t("upstreams.checkPortHint")}
        />
        <TextSetting
          path="health_check.path"
          label={t("upstreams.checkPath")}
          placeholder="/"
        />
        <TextSetting
          path="health_check.host"
          label={t("upstreams.checkHost")}
          hint={t("upstreams.checkHostHint")}
        />
        <LinesSetting
          path="health_check.status"
          label={t("upstreams.checkStatus")}
          hint={t("upstreams.checkStatusHint")}
          numbers={true}
          placeholder={"200\n204"}
        />
        <TextSetting
          path="health_check.interval"
          label={t("upstreams.interval")}
          placeholder="5s"
        />
        <TextSetting
          path="health_check.timeout"
          label={t("upstreams.checkTimeout")}
          placeholder="2s"
        />
        <NumberSetting
          path="health_check.healthy"
          label={t("upstreams.healthy")}
          placeholder="2"
        />
        <NumberSetting
          path="health_check.unhealthy"
          label={t("upstreams.unhealthy")}
          placeholder="3"
        />
      </Section>
      <Section
        path="passive"
        title={t("upstreams.passive")}
        hint={t("upstreams.passiveHint")}
        initial={{}}
      >
        <NumberSetting
          path="passive.max_fails"
          label={t("upstreams.maxFails")}
          placeholder="1"
        />
        <TextSetting
          path="passive.fail_timeout"
          label={t("upstreams.failTimeout")}
          placeholder="10s"
        />
      </Section>
      <TlsSection hint={t("upstreams.tlsHint")} />
    </FieldGroup>
  )
}

/** TLS to the servers of an entity, explained by `hint`: the name and the authorities to check
 * them against, and the certificate for those that ask for one. It cannot be switched off if it is
 * `needed`. */
export function TlsSection({
  hint,
  needed = false,
}: {
  hint: string
  needed?: boolean
}) {
  const { t } = useTranslation()
  return (
    <Section
      path="tls"
      title={t("upstreams.tls")}
      hint={hint}
      initial={{}}
      always={needed}
    >
      <TextSetting
        path="tls.sni"
        label={t("upstreams.sni")}
        hint={t("upstreams.sniHint")}
      />
      <SwitchSetting
        path="tls.verify"
        label={t("upstreams.verify")}
        fallback={true}
      />
      <TextSetting
        path="tls.ca"
        label={t("upstreams.ca")}
        hint={t("upstreams.caHint")}
        placeholder="certs/ca.pem"
      />
      <LinesSetting
        path="tls.pins"
        label={t("upstreams.pins")}
        hint={t("upstreams.pinsHint")}
        placeholder="sha256:9F:86:D0:81:88:4C:7D:65:9A:2F:EA:A0:C5:5A:…"
      />
      <TextSetting
        path="tls.cert"
        label={t("upstreams.clientCert")}
        placeholder="certs/client.crt"
      />
      <TextSetting
        path="tls.key"
        label={t("upstreams.clientKey")}
        placeholder="certs/client.key"
      />
    </Section>
  )
}

/** Whether `offer`, what a machine lets others get to, is one address with one port. */
function isTarget(offer: string): boolean {
  return /^([^:*/[\]]+|\[[^\]/]+\]):\d+$/.test(offer)
}

/** A target of the upstream: its address, and the settings that differ from the defaults. The list
 * `offers` has addresses to choose from. */
function TargetRow({
  item,
  change,
  readOnly,
  offers,
}: {
  item: Json
  change: (next: Json) => void
  readOnly: boolean
  offers: string
}) {
  const { t } = useTranslation()
  const id = useId()
  const target: JsonObject = isObject(item)
    ? item
    : { address: typeof item === "string" ? item : "" }
  /** Changes some settings; a target with an address only is written as the address. */
  function edit(changed: Record<string, Json | undefined>) {
    const next = Object.fromEntries(
      Object.entries({ ...target, ...changed }).filter(
        ([key, value]) =>
          value !== undefined &&
          value !== false &&
          !(key === "weight" && value === 1)
      )
    ) as JsonObject
    change(Object.keys(next).length === 1 ? (next.address ?? "") : next)
  }
  /** The number typed, or undefined for the default. */
  const number = (text: string) => (text === "" ? undefined : Number(text))
  return (
    <>
      <Input
        value={String(target.address ?? "")}
        list={offers}
        placeholder="10.0.0.1:8080"
        className="font-mono"
        disabled={readOnly}
        aria-label={t("upstreams.address")}
        onChange={(event) => edit({ address: event.target.value })}
      />
      <Input
        type="number"
        value={typeof target.weight === "number" ? target.weight : ""}
        placeholder={t("upstreams.weight")}
        className="w-24 shrink-0"
        disabled={readOnly}
        aria-label={t("upstreams.weight")}
        onChange={(event) => edit({ weight: number(event.target.value) })}
      />
      <Input
        type="number"
        value={
          typeof target.concurrency_limit === "number"
            ? target.concurrency_limit
            : ""
        }
        placeholder={t("upstreams.limit")}
        className="w-24 shrink-0"
        disabled={readOnly}
        aria-label={t("upstreams.limit")}
        onChange={(event) =>
          edit({ concurrency_limit: number(event.target.value) })
        }
      />
      <Checkbox
        id={id}
        checked={target.backup === true}
        disabled={readOnly}
        onCheckedChange={(on) => edit({ backup: on })}
      />
      <FieldLabel htmlFor={id} className="shrink-0 font-normal">
        {t("upstreams.backup")}
      </FieldLabel>
    </>
  )
}

/** What consistent hashing hashes: the client IP address unless set, the URI, a header or a
 * cookie. */
function HashKeySetting() {
  const { t } = useTranslation()
  return <KeySetting path="hash_key" label={t("upstreams.hashKey")} />
}

/** What a request is told apart by, set at `path`: the client IP address unless set, the URI, a
 * header or a cookie. With `none`, a first choice so named leaves the setting out instead. With
 * `onlyClient`, there is nothing but the client to go by. */
export function KeySetting({
  path,
  label,
  hint,
  none,
  onlyClient = false,
}: {
  path: string
  label: string
  hint?: string
  none?: string
  onlyClient?: boolean
}) {
  const { t } = useTranslation()
  const id = useId()
  const { value, set, messages, readOnly } = useSetting(path)
  const implied = none === undefined ? "client_ip" : ""
  const kind = isObject(value)
    ? "header" in value
      ? "header"
      : "cookie"
    : typeof value === "string"
      ? value
      : implied
  const name = isObject(value) ? String(value.header ?? value.cookie ?? "") : ""
  const kinds = [
    ...(none === undefined ? [] : [{ value: "", label: none }]),
    { value: "client_ip", label: t("upstreams.hashClientIp") },
    { value: "uri", label: t("upstreams.hashUri") },
    { value: "header", label: t("upstreams.hashHeader") },
    { value: "cookie", label: t("upstreams.hashCookie") },
  ].filter(
    ({ value }) =>
      !onlyClient || value === "" || value === "client_ip" || value === kind
  )
  return (
    <Field data-invalid={messages.length > 0}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <div className="flex gap-2">
        <NativeSelect
          id={id}
          value={kind}
          className="shrink-0"
          disabled={readOnly}
          onChange={(event) => {
            const next = event.target.value
            set(
              next === implied
                ? undefined
                : next === "header" || next === "cookie"
                  ? { [next]: name }
                  : next
            )
          }}
        >
          {kinds.map((option) => (
            <NativeSelectOption key={option.value} value={option.value}>
              {option.label}
            </NativeSelectOption>
          ))}
        </NativeSelect>
        {(kind === "header" || kind === "cookie") && (
          <Input
            value={name}
            className="font-mono"
            disabled={readOnly}
            aria-label={t("upstreams.hashName")}
            onChange={(event) => set({ [kind]: event.target.value })}
          />
        )}
      </div>
      {hint && <FieldDescription>{hint}</FieldDescription>}
      <FieldError errors={messages.map((message) => ({ message }))} />
    </Field>
  )
}
