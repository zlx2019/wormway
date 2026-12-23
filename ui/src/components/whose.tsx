import { useTranslation } from "react-i18next"
import { useSearchParams } from "react-router"

import { useNames } from "@/components/entity"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import type { Whose } from "@/lib/api"

/** The choice of every consumer or listener, which is no name. */
const ALL = "*"

/** Returns whose usage or connections the address of the page asks for, and what changes a part
 * of it: to a name, or to all with `undefined`. */
export function useWhose(): [
  Whose,
  (part: keyof Whose, name: string | undefined) => void,
] {
  const [params, setParams] = useSearchParams()
  const whose: Whose = {}
  for (const part of ["consumer", "listener"] as const) {
    const name = params.get(part)
    if (name !== null) {
      whose[part] = name
    }
  }
  return [
    whose,
    (part, name) =>
      setParams(
        (current) => {
          if (name === undefined) {
            current.delete(part)
          } else {
            current.set(part, name)
          }
          return current
        },
        { replace: true }
      ),
  ]
}

/** Chooses a consumer and a listener. */
export function WhoseSelect() {
  const { t } = useTranslation()
  const [whose, choose] = useWhose()
  return (
    <>
      <NameSelect
        label={t("whose.consumer")}
        all={t("whose.everybody")}
        names={useNames("consumers")}
        nobody={t("whose.nobody")}
        value={whose.consumer}
        onChange={(name) => choose("consumer", name)}
      />
      <NameSelect
        label={t("whose.listener")}
        all={t("whose.everywhere")}
        names={useNames("listeners")}
        value={whose.listener}
        onChange={(name) => choose("listener", name)}
      />
    </>
  )
}

/** Chooses one of `names`, nobody if there is a word for that, or all. */
function NameSelect({
  label,
  all,
  names,
  nobody,
  value,
  onChange,
}: {
  label: string
  all: string
  names: string[]
  nobody?: string
  value: string | undefined
  onChange: (name: string | undefined) => void
}) {
  // One that is not in the configuration any longer can still be asked for.
  const gone = value !== undefined && value !== "" && !names.includes(value)
  return (
    <NativeSelect
      size="sm"
      aria-label={label}
      value={value ?? ALL}
      onChange={(event) => {
        const name = event.target.value
        onChange(name === ALL ? undefined : name)
      }}
    >
      <NativeSelectOption value={ALL}>{all}</NativeSelectOption>
      {nobody !== undefined && (
        <NativeSelectOption value="">{nobody}</NativeSelectOption>
      )}
      {(gone ? [value, ...names] : names).map((name) => (
        <NativeSelectOption key={name} value={name}>
          {name}
        </NativeSelectOption>
      ))}
    </NativeSelect>
  )
}
