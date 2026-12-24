import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import {
  ArrowLeftIcon,
  InfoIcon,
  KeyRoundIcon,
  PlusIcon,
  SaveIcon,
  Trash2Icon,
} from "lucide-react"
import { useState } from "react"
import { useTranslation } from "react-i18next"
import { Link, useNavigate, useParams } from "react-router"

import { DraftProvider } from "@/components/draft"
import { EntityList, useReadOnly } from "@/components/entity"
import { ErrorAlert } from "@/components/error-alert"
import { ConsumerLinks } from "@/components/links"
import { PageHeader } from "@/components/page-header"
import {
  CopyButton,
  type NewPassword,
  PasswordFields,
  SecretText,
} from "@/components/password"
import { Alert, AlertDescription } from "@/components/ui/alert"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  Field,
  FieldDescription,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Skeleton } from "@/components/ui/skeleton"
import { ConsumerState, ConsumerUsage, QuotaUse } from "@/components/usage"
import { ConsumerForm } from "@/forms/consumer"
import {
  ApiError,
  api,
  type JsonObject,
  type NewApiKey,
  type Tagged,
} from "@/lib/api"
import { issuePath, without } from "@/lib/draft"
import { useConsumers } from "@/lib/queries"

/** The settings of a consumer that have controls of their own, which take effect at once. */
const CREDENTIALS = ["password", "password_hash", "api_keys"]

/** The consumers with what they use and their credentials, and the settings that check JWTs. */
export function ConsumersPage() {
  const { t } = useTranslation()
  const report = useConsumers()
  const statuses = new Map(
    report.data?.consumers.map((status) => [status.name, status]) ?? []
  )
  return (
    <>
      <EntityList
        table="consumers"
        path="/consumers"
        title={t("consumers.title")}
        description={t("consumers.description")}
        columns={[
          {
            title: t("consumers.state"),
            render: (_, name) => {
              const status = statuses.get(name)
              return status ? <ConsumerState consumer={status} /> : "—"
            },
          },
          {
            title: t("consumers.traffic"),
            render: (_, name) => {
              const status = statuses.get(name)
              return status ? <QuotaUse consumer={status} /> : "—"
            },
          },
          {
            title: t("usage.open"),
            render: (_, name) => statuses.get(name)?.connections ?? "—",
          },
          {
            title: t("consumers.password"),
            render: (consumer) =>
              consumer.password !== undefined
                ? t("consumers.passwordKnown")
                : consumer.password_hash !== undefined
                  ? t("consumers.passwordSet")
                  : "—",
          },
          {
            title: t("consumers.apiKeys"),
            render: (consumer) =>
              Array.isArray(consumer.api_keys)
                ? String(consumer.api_keys.length)
                : "0",
          },
        ]}
      />
      <EntityList
        table="jwt"
        path="/jwt"
        title={t("jwt.title")}
        description={t("jwt.description")}
        columns={[
          {
            title: t("jwt.algorithm"),
            render: (settings) => String(settings.algorithm),
          },
          {
            title: t("jwt.issuer"),
            render: (settings) =>
              typeof settings.issuer === "string" ? settings.issuer : "—",
          },
        ]}
      />
    </>
  )
}

/** The page of one consumer, or of a new one. */
export function ConsumerPage() {
  const name = useParams().name
  return name === undefined ? (
    <NewConsumer />
  ) : (
    <Consumer key={name} name={name} />
  )
}

/** A link back to the consumers. */
function BackLink() {
  const { t } = useTranslation()
  return (
    <Link
      to="/consumers"
      className="mb-4 inline-flex items-center gap-1 text-muted-foreground text-sm hover:text-foreground"
    >
      <ArrowLeftIcon className="size-4" />
      {t("consumers.title")}
    </Link>
  )
}

/** Creates a consumer, with a password if one is given. */
function NewConsumer() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [name, setName] = useState("")
  const [password, setPassword] = useState({ text: "", readable: false })
  const create = useMutation({
    mutationFn: async () => {
      const known: JsonObject =
        password.readable && password.text !== ""
          ? { password: password.text }
          : {}
      const created = await api.saveEntity("consumers", name, known, null)
      if (!password.readable && password.text !== "") {
        await api.setPassword(name, password.text, created.etag ?? "*")
      }
    },
    onSettled: () => void queryClient.invalidateQueries(),
    onSuccess: () => void navigate(`/consumers/${name}`),
  })
  return (
    <>
      <BackLink />
      <PageHeader title={t("consumers.new")} />
      {create.isError && <ErrorAlert error={create.error} />}
      <form
        className="max-w-md"
        onSubmit={(event) => {
          event.preventDefault()
          create.mutate()
        }}
      >
        <FieldGroup>
          <Field>
            <FieldLabel htmlFor="consumer-name">{t("entity.name")}</FieldLabel>
            <Input
              id="consumer-name"
              value={name}
              placeholder="alice"
              onChange={(event) => setName(event.target.value)}
            />
            <FieldDescription>{t("consumers.nameHint")}</FieldDescription>
          </Field>
          <PasswordFields value={password} onChange={setPassword} />
          <Button type="submit" className="w-fit" disabled={create.isPending}>
            <PlusIcon />
            {t("consumers.create")}
          </Button>
        </FieldGroup>
      </form>
    </>
  )
}

/** Consumer `name`: its password, its API keys, and its removal. */
function Consumer({ name }: { name: string }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const readOnly = useReadOnly()
  const loaded = useQuery({
    queryKey: ["entity", "consumers", name],
    queryFn: () => api.entity("consumers", name),
  })
  const [settingPassword, setSettingPassword] = useState(false)
  const [newKey, setNewKey] = useState<NewApiKey | null>(null)
  const [deleting, setDeleting] = useState(false)
  // What was edited of the settings besides the credentials, until it is saved.
  const [draft, setDraft] = useState<JsonObject | null>(null)
  // Every change goes through here, so that one error shows at a time.
  const change = useMutation({
    mutationFn: (
      action: (consumer: Tagged<JsonObject>) => Promise<unknown>
    ) => {
      if (loaded.data === undefined) {
        return Promise.reject(new Error(t("entity.notLoaded")))
      }
      return action(loaded.data)
    },
    onSettled: () => void queryClient.invalidateQueries(),
  })

  if (loaded.error instanceof ApiError && loaded.error.status === 404) {
    return <ErrorAlert error={new Error(t("entity.notFound", { name }))} />
  }
  if (loaded.isPending) {
    return <Skeleton className="h-64" />
  }
  if (loaded.isError) {
    return <ErrorAlert error={loaded.error} />
  }

  const consumer = loaded.data.value
  const keys = Array.isArray(consumer.api_keys)
    ? consumer.api_keys.map(String)
    : []
  const known = consumer.password
  const hasPassword =
    known !== undefined || consumer.password_hash !== undefined
  const etag = loaded.data.etag
  const conflict =
    change.error instanceof ApiError && change.error.status === 412

  const issues =
    change.error instanceof ApiError
      ? change.error.details.map((issue) => ({
          ...issue,
          path: issuePath(issue, "consumers", name),
        }))
      : []

  /** Saves `next` in place of the consumer. */
  const replace = (next: JsonObject) =>
    change.mutate(() => api.saveEntity("consumers", name, next, etag))
  /** Saves what was edited, with the credentials as they are now. */
  const saveDraft = (edited: JsonObject) =>
    change.mutate(async () => {
      const credentials = Object.fromEntries(
        Object.entries(consumer).filter(([key]) => CREDENTIALS.includes(key))
      )
      const next = { ...without(edited, CREDENTIALS), ...credentials }
      await api.saveEntity("consumers", name, next, etag)
      setDraft(null)
    })
  return (
    <>
      <BackLink />
      <PageHeader title={name} description={t("consumers.basicUser", { name })}>
        {!readOnly && (
          <Button variant="outline" onClick={() => setDeleting(true)}>
            <Trash2Icon />
            {t("entity.delete")}
          </Button>
        )}
      </PageHeader>
      {readOnly && (
        <Alert className="mb-4">
          <InfoIcon />
          <AlertDescription>{t("entity.fileMode")}</AlertDescription>
        </Alert>
      )}
      {change.isError && (
        <ErrorAlert
          error={change.error}
          message={conflict ? t("consumers.conflict") : undefined}
        />
      )}
      <ConsumerUsage name={name} />
      <Card className="mb-6">
        <CardHeader>
          <CardTitle>{t("consumers.password")}</CardTitle>
          <CardDescription>
            {known !== undefined
              ? t("consumers.passwordKnown")
              : hasPassword
                ? t("consumers.passwordSet")
                : t("consumers.noPassword")}
          </CardDescription>
          {!readOnly && (
            <CardAction className="flex gap-2">
              {hasPassword && (
                <Button
                  variant="outline"
                  size="sm"
                  disabled={change.isPending}
                  onClick={() =>
                    replace(without(consumer, ["password", "password_hash"]))
                  }
                >
                  {t("consumers.removePassword")}
                </Button>
              )}
              <Button
                variant="outline"
                size="sm"
                onClick={() => setSettingPassword(true)}
              >
                <KeyRoundIcon />
                {t("consumers.setPassword")}
              </Button>
            </CardAction>
          )}
        </CardHeader>
        {known !== undefined && (
          <CardContent>
            {typeof known === "string" ? (
              <div className="max-w-md">
                <SecretText label={t("consumers.password")} text={known} />
              </div>
            ) : (
              // It is somewhere else, and only Wormway reads it.
              <code className="text-xs">{JSON.stringify(known)}</code>
            )}
          </CardContent>
        )}
      </Card>
      <ConsumerLinks name={name} consumer={consumer} />
      <Card className="mb-6">
        <CardHeader>
          <CardTitle>{t("consumers.apiKeys")}</CardTitle>
          <CardDescription>{t("consumers.apiKeysHint")}</CardDescription>
          {!readOnly && (
            <CardAction>
              <Button
                variant="outline"
                size="sm"
                disabled={change.isPending}
                onClick={() =>
                  change.mutate(async (current) => {
                    const answer = await api.addApiKey(
                      name,
                      current.etag ?? "*"
                    )
                    setNewKey(answer.value)
                  })
                }
              >
                <PlusIcon />
                {t("consumers.newKey")}
              </Button>
            </CardAction>
          )}
        </CardHeader>
        <CardContent>
          {keys.length === 0 ? (
            <p className="text-muted-foreground">{t("consumers.noKeys")}</p>
          ) : (
            <ul className="flex flex-col gap-2">
              {keys.map((key) => (
                <li key={key} className="flex items-center gap-2">
                  <code className="truncate text-xs">{key}</code>
                  {!readOnly && (
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      disabled={change.isPending}
                      aria-label={t("consumers.removeKey")}
                      onClick={() => {
                        const rest = keys.filter((other) => other !== key)
                        replace(
                          rest.length === 0
                            ? without(consumer, ["api_keys"])
                            : { ...consumer, api_keys: rest }
                        )
                      }}
                    >
                      <Trash2Icon />
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
      <Card className="mb-6">
        <CardHeader>
          <CardTitle>{t("consumers.access")}</CardTitle>
          <CardDescription>{t("consumers.accessHint")}</CardDescription>
          {!readOnly && (
            <CardAction>
              <Button
                variant="outline"
                size="sm"
                disabled={draft === null || change.isPending}
                onClick={() => draft !== null && saveDraft(draft)}
              >
                <SaveIcon />
                {t("entity.save")}
              </Button>
            </CardAction>
          )}
        </CardHeader>
        <CardContent>
          <DraftProvider
            draft={draft ?? consumer}
            update={(edit) => setDraft((current) => edit(current ?? consumer))}
            issues={issues}
            readOnly={readOnly}
          >
            <ConsumerForm />
          </DraftProvider>
        </CardContent>
      </Card>
      <PasswordDialog
        open={settingPassword}
        readable={known !== undefined}
        onOpenChange={setSettingPassword}
        onSubmit={({ text, readable }) => {
          setSettingPassword(false)
          if (readable) {
            const rest = without(consumer, ["password_hash"])
            replace({ ...rest, password: text })
          } else {
            change.mutate((current) =>
              api.setPassword(name, text, current.etag ?? "*")
            )
          }
        }}
      />
      <KeyDialog apiKey={newKey} onClose={() => setNewKey(null)} />
      <AlertDialog open={deleting} onOpenChange={setDeleting}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("entity.deleteTitle", { name })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("entity.deleteText", { name })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("entity.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                setDeleting(false)
                change.mutate(async () => {
                  await api.deleteEntity("consumers", name, etag)
                  // The consumer is gone: it is forgotten rather than loaded again.
                  queryClient.removeQueries({
                    queryKey: ["entity", "consumers", name],
                  })
                  await navigate("/consumers")
                })
              }}
            >
              {t("entity.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}

/** Asks for a new password. */
function PasswordDialog({
  open,
  readable,
  onOpenChange,
  onSubmit,
}: {
  open: boolean
  readable: boolean
  onOpenChange: (open: boolean) => void
  onSubmit: (password: NewPassword) => void
}) {
  const { t } = useTranslation()
  const [password, setPassword] = useState({ text: "", readable })
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setPassword({ text: "", readable })
        onOpenChange(next)
      }}
    >
      <DialogContent className="sm:max-w-lg">
        <form
          className="grid gap-4"
          onSubmit={(event) => {
            event.preventDefault()
            onSubmit(password)
            setPassword({ text: "", readable: password.readable })
          }}
        >
          <DialogHeader>
            <DialogTitle>{t("consumers.setPassword")}</DialogTitle>
            <DialogDescription>{t("consumers.passwordHint")}</DialogDescription>
          </DialogHeader>
          <PasswordFields value={password} onChange={setPassword} />
          <DialogFooter>
            <Button type="submit" disabled={password.text === ""}>
              {t("consumers.savePassword")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

/** Shows a new API key, the only time that it can be seen. */
function KeyDialog({
  apiKey,
  onClose,
}: {
  apiKey: NewApiKey | null
  onClose: () => void
}) {
  const { t } = useTranslation()
  return (
    <Dialog
      open={apiKey !== null}
      onOpenChange={(open) => {
        if (!open) {
          onClose()
        }
      }}
    >
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{t("consumers.keyTitle")}</DialogTitle>
          <DialogDescription>{t("consumers.keyOnce")}</DialogDescription>
        </DialogHeader>
        <div className="flex gap-2">
          <Input
            readOnly
            value={apiKey?.key ?? ""}
            className="font-mono text-xs"
            aria-label={t("consumers.apiKeys")}
            onFocus={(event) => event.target.select()}
          />
          <CopyButton key={apiKey?.key} text={apiKey?.key ?? ""} />
        </div>
      </DialogContent>
    </Dialog>
  )
}
