import { cn } from "cn"
import { ExternalLinkIcon, QrCodeIcon } from "lucide-react"
import { type ReactNode, useId, useState } from "react"
import { useTranslation } from "react-i18next"
import { Link } from "react-router"

import { NEW, useEntities } from "@/components/entity"
import { ErrorAlert } from "@/components/error-alert"
import { SecretText } from "@/components/password"
import { Button, buttonVariants } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  Field,
  FieldDescription,
  FieldError,
  FieldLabel,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Skeleton } from "@/components/ui/skeleton"
import { isProxy } from "@/forms/listener"
import { ApiError, type Code, type JsonObject } from "@/lib/api"
import { useLinks } from "@/lib/queries"

/** Something for a phone to read, with what it is. */
interface Shown {
  title: string
  code: Code
}

/** Returns what to say about the links of `consumer`: that they hold its password, or why there are
 * none that do. */
function about(consumer: JsonObject) {
  if (consumer.password !== undefined || consumer.uuid !== undefined) {
    return "links.hint"
  }
  return consumer.password_hash === undefined
    ? "links.noPassword"
    : "links.hashed"
}

/** What the apps of `consumer`, which is called `name`, need to use the proxies: where to fetch
 * everything, and a link to each listener. Without proxies there is nothing to tell. */
export function ConsumerLinks({
  name,
  consumer,
}: {
  name: string
  consumer: JsonObject
}) {
  const { t } = useTranslation()
  const listeners = useEntities("listeners")
  const [host, setHost] = useState<string>()
  const links = useLinks(name, host)
  const [shown, setShown] = useState<Shown | null>(null)
  if (!Object.values(listeners).some((one) => isProxy(one.protocol))) {
    return null
  }
  const invalid = links.error instanceof ApiError && links.error.status === 400
  const hint = about(consumer)
  const { subscriptions = [], links: single = [] } = links.data ?? {}
  // Listeners that let everybody in need no password in their links.
  const isKnown = hint === "links.hint" || single.length > 0 || invalid
  return (
    <Card className="mb-6">
      <CardHeader>
        <CardTitle>{t("links.title")}</CardTitle>
        <CardDescription>{t(hint)}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-6 empty:hidden">
        {links.isPending && <Skeleton className="h-40" />}
        {!links.isPending && isKnown && (
          <HostField
            key={links.data?.host}
            host={links.data?.host ?? host ?? ""}
            invalid={invalid}
            onChange={setHost}
          />
        )}
        {links.isError && !invalid && <ErrorAlert error={links.error} />}
        {links.data && isKnown && (
          <>
            <Section
              title={t("links.subscriptions")}
              hint={t("links.subscriptionsHint")}
            >
              {subscriptions.map(({ route, url, code }) => (
                <Row key={route} title={route} text={url}>
                  {code && (
                    <CodeButton
                      onClick={() => setShown({ title: route, code })}
                    />
                  )}
                  <a
                    href={url}
                    target="_blank"
                    rel="noreferrer"
                    aria-label={t("links.open")}
                    className={cn(
                      buttonVariants({ variant: "outline", size: "icon" })
                    )}
                  >
                    <ExternalLinkIcon />
                  </a>
                </Row>
              ))}
              {subscriptions.length === 0 && (
                <p className="text-muted-foreground text-sm">
                  {t("links.noSubscriptions")}{" "}
                  <Link to={`/routes/${NEW}`} className="underline">
                    {t("routes.new")}
                  </Link>
                </p>
              )}
            </Section>
            <Section title={t("links.links")} hint={t("links.linksHint")}>
              {single.map(({ protocol, name, url, code }) => (
                <Row key={url} title={name} detail={protocol} text={url}>
                  {code && (
                    <CodeButton
                      onClick={() => setShown({ title: name, code })}
                    />
                  )}
                </Row>
              ))}
              {single.length === 0 && (
                <p className="text-muted-foreground text-sm">
                  {t("links.noLinks")}
                </p>
              )}
            </Section>
          </>
        )}
      </CardContent>
      <CodeDialog shown={shown} onClose={() => setShown(null)} />
    </Card>
  )
}

/** Whether `host` leads to the computer of whoever asks for it. */
function isLocal(host: string): boolean {
  return host === "localhost" || host === "::1" || host.startsWith("127.")
}

/** Asks for the `host` that leads to this server, which takes effect once it is confirmed. */
export function HostField({
  host,
  invalid,
  onChange,
}: {
  host: string
  invalid: boolean
  onChange: (host: string | undefined) => void
}) {
  const { t } = useTranslation()
  const id = useId()
  const [text, setText] = useState(host)
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault()
        onChange(text.trim() || undefined)
      }}
    >
      <Field data-invalid={invalid} className="max-w-md">
        <FieldLabel htmlFor={id}>{t("links.host")}</FieldLabel>
        <div className="flex gap-2">
          <Input
            id={id}
            value={text}
            className="font-mono"
            placeholder="proxy.example.com"
            aria-invalid={invalid}
            onChange={(event) => setText(event.target.value)}
          />
          <Button type="submit" variant="outline" disabled={text === host}>
            {t("links.useHost")}
          </Button>
        </div>
        <FieldDescription>
          {t(isLocal(host) ? "links.localHost" : "links.hostHint")}
        </FieldDescription>
        {invalid && <FieldError>{t("links.invalidHost")}</FieldError>}
      </Field>
    </form>
  )
}

/** Addresses under a title. */
function Section({
  title,
  hint,
  children,
}: {
  title: string
  hint: string
  children: ReactNode
}) {
  return (
    <section className="flex flex-col gap-3">
      <div className="flex flex-col gap-1">
        <h3 className="font-medium text-sm">{title}</h3>
        <p className="text-muted-foreground text-sm">{hint}</p>
      </div>
      {children}
    </section>
  )
}

/** The secret `text`, such as an address with a password, under a title, with what can be done with
 * it. */
export function Row({
  title,
  detail,
  text,
  children,
}: {
  title: string
  detail?: string
  text: string
  children?: ReactNode
}) {
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-baseline gap-2 text-sm">
        <span className="break-all">{title}</span>
        {detail && (
          <span className="text-muted-foreground text-xs">{detail}</span>
        )}
      </div>
      <SecretText label={title} text={text}>
        {children}
      </SecretText>
    </div>
  )
}

/** A button that shows a QR code. */
function CodeButton({ onClick }: { onClick: () => void }) {
  const { t } = useTranslation()
  return (
    <Button
      type="button"
      variant="outline"
      size="icon"
      aria-label={t("links.code")}
      onClick={onClick}
    >
      <QrCodeIcon />
    </Button>
  )
}

/** Shows a QR code, dark on light whatever the dashboard looks like. */
function CodeDialog({
  shown,
  onClose,
}: {
  shown: Shown | null
  onClose: () => void
}) {
  const { t } = useTranslation()
  const { size, path } = shown?.code ?? { size: 0, path: "" }
  return (
    <Dialog open={shown !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle className="break-all">{shown?.title}</DialogTitle>
          <DialogDescription>{t("links.codeHint")}</DialogDescription>
        </DialogHeader>
        <svg
          viewBox={`0 0 ${size} ${size}`}
          shapeRendering="crispEdges"
          role="img"
          aria-label={t("links.code")}
          className="mx-auto w-full max-w-xs rounded-lg bg-white fill-black"
        >
          <path d={path} />
        </svg>
      </DialogContent>
    </Dialog>
  )
}
