import { CopyIcon, DicesIcon, EyeIcon, EyeOffIcon } from "lucide-react"
import { type ReactNode, useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldLabel,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"

/** A new password, and whether the configuration is to hold it rather than a hash of it. */
export interface NewPassword {
  text: string
  readable: boolean
}

/** What passwords are made of: characters that survive URLs, shells and being read out loud. */
const LETTERS = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
/** How many of them are more than anybody can guess. */
const LENGTH = 24

/** Makes a random text of `length` letters and digits, for passwords and the like. */
export function randomText(length: number): string {
  let text = ""
  while (text.length < length) {
    for (const byte of crypto.getRandomValues(new Uint8Array(length))) {
      // Bytes above the last full round would make some letters more likely than others.
      if (byte < 256 - (256 % LETTERS.length) && text.length < length) {
        text += LETTERS.charAt(byte % LETTERS.length)
      }
    }
  }
  return text
}

/** Makes a random password. */
export function randomPassword(): string {
  return randomText(LENGTH)
}

/** Makes a random key of `length` bytes, in Base64. */
export function randomKey(length: number): string {
  return btoa(
    String.fromCharCode(...crypto.getRandomValues(new Uint8Array(length)))
  )
}

/** Copies `text`, and says so for as long as the button is there. */
export function CopyButton({ text }: { text: string }) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)
  return (
    <Button
      type="button"
      variant="outline"
      onClick={() =>
        void navigator.clipboard
          .writeText(text)
          // Without the clipboard, the text stays there to copy by hand.
          .then(
            () => setCopied(true),
            () => setCopied(false)
          )
      }
    >
      <CopyIcon />
      {copied ? t("consumers.copied") : t("consumers.copy")}
    </Button>
  )
}

/** A button that shows and hides a password. */
export function Reveal({
  shown,
  onChange,
}: {
  shown: boolean
  onChange: (shown: boolean) => void
}) {
  const { t } = useTranslation()
  return (
    <Button
      type="button"
      variant="outline"
      size="icon"
      aria-label={shown ? t("consumers.hide") : t("consumers.show")}
      onClick={() => onChange(!shown)}
    >
      {shown ? <EyeOffIcon /> : <EyeIcon />}
    </Button>
  )
}

/** Asks for a new password, or makes one, and for how it is to be kept. */
export function PasswordFields({
  value,
  onChange,
}: {
  value: NewPassword
  onChange: (value: NewPassword) => void
}) {
  const { t } = useTranslation()
  const [shown, setShown] = useState(false)
  const id = useId()
  return (
    <>
      <Field>
        <FieldLabel htmlFor={`${id}-text`}>
          {t("consumers.newPassword")}
        </FieldLabel>
        <div className="flex gap-2">
          <Input
            id={`${id}-text`}
            type={shown ? "text" : "password"}
            autoComplete="new-password"
            className={shown ? "font-mono" : undefined}
            value={value.text}
            onChange={(event) =>
              onChange({ ...value, text: event.target.value })
            }
          />
          <Reveal shown={shown} onChange={setShown} />
          <Button
            type="button"
            variant="outline"
            onClick={() => {
              setShown(true)
              onChange({ ...value, text: randomPassword() })
            }}
          >
            <DicesIcon />
            {t("consumers.generate")}
          </Button>
        </div>
      </Field>
      <Field orientation="horizontal">
        <Checkbox
          id={`${id}-readable`}
          checked={value.readable}
          onCheckedChange={(checked) =>
            onChange({ ...value, readable: checked === true })
          }
        />
        <FieldContent>
          <FieldLabel htmlFor={`${id}-readable`}>
            {t("consumers.readable")}
          </FieldLabel>
          <FieldDescription>{t("consumers.readableHint")}</FieldDescription>
        </FieldContent>
      </Field>
    </>
  )
}

/** Shows the secret `text`, such as a password that the configuration holds, once somebody asks to
 * see it. More buttons can follow. */
export function SecretText({
  label,
  text,
  children,
}: {
  label: string
  text: string
  children?: ReactNode
}) {
  const [shown, setShown] = useState(false)
  return (
    <div className="flex gap-2">
      <Input
        readOnly
        type={shown ? "text" : "password"}
        // Not one to sign in with here.
        autoComplete="off"
        className="font-mono text-xs"
        aria-label={label}
        value={text}
        onFocus={(event) => event.target.select()}
      />
      <Reveal shown={shown} onChange={setShown} />
      {children}
      <CopyButton text={text} />
    </div>
  )
}
