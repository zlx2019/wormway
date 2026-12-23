import { useTranslation } from "react-i18next"

import {
  Group,
  NumberSetting,
  Section,
  SelectSetting,
  SwitchSetting,
  TextSetting,
  TimeSetting,
} from "@/components/draft"
import { FieldGroup } from "@/components/ui/field"

/** The settings of a consumer besides its credentials: whether it may come in, and how much it may
 * use. */
export function ConsumerForm() {
  const { t } = useTranslation()
  return (
    <FieldGroup>
      <SwitchSetting
        path="enabled"
        label={t("consumers.enabled")}
        hint={t("consumers.enabledHint")}
        fallback={true}
      />
      <TimeSetting
        path="expires_at"
        label={t("consumers.expires")}
        hint={t("consumers.expiresHint")}
      />
      <TextSetting
        path="uuid"
        label={t("consumers.uuid")}
        hint={t("consumers.uuidHint")}
        placeholder="b831381d-6324-4d53-ad4f-8cda48b30811"
      />
      <Group title={t("consumers.limits")} hint={t("consumers.limitsHint")}>
        <NumberSetting
          path="limits.connections"
          label={t("consumers.connections")}
        />
        <TextSetting
          path="limits.bandwidth"
          label={t("consumers.bandwidth")}
          hint={t("consumers.bandwidthHint")}
          placeholder="10MiB"
        />
      </Group>
      <Section
        path="quota"
        title={t("consumers.quota")}
        hint={t("consumers.quotaHint")}
        initial={{ traffic: "100GiB" }}
      >
        <TextSetting
          path="quota.traffic"
          label={t("consumers.traffic")}
          hint={t("consumers.trafficHint")}
        />
        <SelectSetting
          path="quota.per"
          label={t("consumers.per")}
          hint={t("consumers.perHint")}
          options={[
            { value: "day", label: t("consumers.day") },
            { value: "week", label: t("consumers.week") },
            { value: "month", label: t("consumers.month") },
            { value: "total", label: t("consumers.total") },
          ]}
          implied="month"
        />
      </Section>
    </FieldGroup>
  )
}
