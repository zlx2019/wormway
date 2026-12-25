import type { JsonObject } from "@/lib/api"

/** The settings of a tunnel that its link has. */
export const LINKED = [
  "address",
  "name",
  "password",
  "transport",
  "websocket",
  "tls",
]

/** The form of the link of a tunnel: the name, the password, the address and the settings. */
const LINK =
  /^wormway:\/\/([^:@/?#]+):([^?#]+)@([^@/?#]+:\d+)\/?(?:\?([^#]*))?(?:#.*)?$/

/** Returns the settings that `link` stands for, as `wormway agent` takes it; null if it is not the
 * link of a tunnel, or one with settings that nobody knows here. */
export function readTunnelLink(link: string): JsonObject | null {
  const found = LINK.exec(link.trim())
  if (found === null) {
    return null
  }
  const [, name, password, address, query = ""] = found
  const [settings, websocket, tls]: JsonObject[] = [{ address, name }, {}, {}]
  try {
    settings.password = decodeURIComponent(password)
    for (const setting of query.split("&").filter((one) => one !== "")) {
      const [key, text = ""] = setting.split("=", 2)
      const value = decodeURIComponent(text)
      if (key === "transport") {
        settings.transport = value
      } else if (key === "websocket") {
        websocket.path = value
      } else if (key === "host") {
        websocket.host = value
      } else if (key === "sni") {
        tls.sni = value
      } else if (key === "pin") {
        tls.pins = [...(Array.isArray(tls.pins) ? tls.pins : []), value]
      } else {
        return null
      }
    }
  } catch {
    // Some of it stands for nothing.
    return null
  }
  if (Object.keys(websocket).length > 0) {
    settings.websocket = websocket
  }
  if (Object.keys(tls).length > 0) {
    settings.tls = tls
  }
  return settings
}

/** Returns `text` as one word for a shell. */
function quote(text: string): string {
  return `'${text.replaceAll("'", "'\\''")}'`
}

/** Returns the command that connects a machine with `link` and lets others get to the destinations
 * in `allow`, which has spaces in between. */
export function agentCommand(link: string, allow: string): string {
  const words = allow.split(/\s+/).filter((word) => word !== "")
  return `WORMWAY_TUNNEL=${quote(link)} wormway agent --allow ${words.map(quote).join(" ")}`
}
