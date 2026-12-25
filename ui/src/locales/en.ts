/** English texts. The other languages must have the same keys. */
export const en = {
  app: {
    signOut: "Sign out",
    otherLanguage: "中文",
  },
  nav: {
    overview: "Overview",
    usage: "Usage",
    connections: "Connections",
    routes: "Routes",
    upstreams: "Upstreams",
    listeners: "Listeners",
    certificates: "Certificates",
    consumers: "Consumers",
    rules: "Proxy rules",
    outbounds: "Outbounds",
    tunnels: "Tunnels",
    config: "Config",
    versions: "Versions",
  },
  common: {
    failed: "Request failed",
  },
  source: {
    db: "Database",
    file: "File",
    api: "API",
    ui: "Dashboard",
    cli: "Command line",
  },
  login: {
    title: "Sign in to Wormway",
    description:
      "Enter the Admin API token. Wormway keeps it in admin.token in its data directory, unless WORMWAY_ADMIN_TOKEN is set.",
    token: "Token",
    submit: "Sign in",
    wrongToken: "This token is not accepted.",
  },
  overview: {
    title: "Overview",
    version: "Wormway version",
    uptime: "Uptime",
    config: "Configuration",
    configVersion: "{{source}}, version {{version}}",
    configNoVersion: "{{source}}, no saved version",
    snapshot: "Snapshot",
    listeners: "Listeners",
    name: "Name",
    protocol: "Protocol",
    addresses: "Addresses",
    noListeners: "No listeners are configured.",
    instance: "Instance {{id}}",
    traffic: "Traffic",
    trafficHint: "The requests of the last minute, second by second.",
    requests: "Requests",
    errors: "Errors",
    errorRate: "Error rate",
    perSecond: "Requests per second",
    latency: "Duration",
    byRoute: "By route",
    byUpstream: "By upstream",
    quiet: "Without requests in the last minute: {{count}}",
    lastMinute: "Last minute",
    sparkline: "Requests of {{name}} in the last minute",
    targetsDown: "Upstream targets that are unhealthy or taken out: {{count}}",
    tunnelsDown: "Tunnels of this machine that are not connected: {{count}}",
    outboundsDeserted:
      "Outbounds for machines that no machine is connected for: {{count}}",
    certificatesTroubled:
      "Certificates to look at, missing, expiring or failing to renew: {{count}}",
  },
  charts: {
    ago: "{{count}}s ago",
    now: "now",
    sum: "Total",
  },
  whose: {
    consumer: "Consumer",
    everybody: "Everybody",
    nobody: "Unidentified clients",
    listener: "Listener",
    everywhere: "Every listener",
  },
  usage: {
    title: "Usage",
    about:
      "Traffic through the listeners; for HTTP, the bodies of requests and responses. Saved every minute, and kept by the hour for five weeks, by the day after that.",
    chart: "Traffic",
    download: "Download",
    upload: "Upload",
    connections: "Connections and requests",
    open: "Open connections",
    day: "24 hours",
    week: "7 days",
    month: "30 days",
    year: "12 months",
    byConsumer: "By consumer",
    byListener: "By listener",
    none: "Nothing in this time.",
    active: "Active",
    turned_off: "Turned off",
    expired: "Expired",
    used_up: "Quota used up",
    quota: "Quota used",
    of: "{{used}} of {{most}}",
    lastMonth: "The traffic of the last 30 days, and the quota.",
    thisMonth: "This month",
    quotaUsed: "{{share}} of the quota",
    period: "{{since}} – {{until}}",
    noPeriod: "The quota does not come back.",
    reset: "Reset the quota",
  },
  connections: {
    title: "Connections",
    about:
      "The connections open right now through the proxies and the TCP, TLS and UDP listeners. Requests that the HTTP gateway handles are not listed.",
    search: "Client or destination",
    total: "Open: {{total}}",
    latest: "Open: {{total}}. These are the latest {{count}}.",
    client: "Client",
    destination: "Destination",
    way: "Through",
    age: "Open for",
    close: "Close",
    closeAll: "Close all",
    closeTitle: "Close {{total}} connections?",
    closeText:
      "Every connection of the consumer and the listener chosen above ends at once, even those that the search hides. Clients can connect again.",
  },
  health: {
    healthy: "healthy",
    unhealthy: "unhealthy",
    ejected: "taken out",
    since: "since {{time}}",
    until: "until {{time}}",
  },
  groups: {
    up: "works",
    down: "does not work",
    unknown: "not checked yet",
    picked: "in use",
    checked: "checked {{time}}",
    check: "Check now",
  },
  config: {
    title: "Configuration",
    description: "The dynamic settings in effect.",
    version: "Version {{version}}",
    noVersion: "No saved version",
    fileMode:
      "These settings come from the configuration file. Edit the file and send SIGHUP to Wormway to change them.",
  },
  versions: {
    title: "Versions",
    description:
      "Every change is saved as a new version. A rollback saves the settings of an older version as a new one.",
    id: "Version",
    savedAt: "Saved at",
    source: "Source",
    comment: "Comment",
    inEffect: "In effect",
    empty: "No version saved yet.",
    more: "Load more",
    fileMode:
      "The settings come from the configuration file, so saved versions are not used and cannot be rolled back to.",
  },
  version: {
    title: "Version {{id}}",
    back: "All versions",
    rollback: "Roll back to this version",
    confirmTitle: "Roll back to version {{id}}?",
    confirmText:
      "The settings of version {{id}} are saved as a new version and take effect at once.",
    confirm: "Roll back",
    cancel: "Cancel",
    rolledBack: "Rolled back: version {{version}} is in effect.",
    unchanged: "These settings are already in effect.",
    conflict:
      "The configuration changed in the meantime. Check the versions and try again.",
    notFound: "Version {{id}} does not exist.",
  },
  form: {
    add: "Add",
    remove: "Remove",
    noNames: "None defined yet.",
    choose: "Choose…",
    secretKind: "Where the secret is",
    text: "Text",
    generate: "Generate",
    env: "Environment variable",
    file: "File",
    access: "Access by address",
    allow: "Allow only",
    allowHint: "One IP address or network per line. Every address when empty.",
    deny: "Refuse",
    denyHint: "Refused even if they are in the list above.",
    errorPages: "Error pages",
    errorStatus: "Status, 4xx or 5xx",
  },
  entity: {
    new: "New",
    empty: "None yet.",
    name: "Name",
    nameHint: "Lowercase letters, digits, - and _, up to 64 of them.",
    notFound: "{{name}} does not exist.",
    notLoaded: "It is not loaded yet.",
    save: "Save",
    delete: "Delete",
    cancel: "Cancel",
    fileMode:
      "These settings come from the configuration file: they can be looked at here, and changed in the file.",
    created: "Created as version {{version}}.",
    saved: "Saved as version {{version}}.",
    unchanged: "Nothing changed.",
    conflict:
      "It changed in the meantime. Reload to see it as it is now; your edits are lost.",
    taken: "The name is taken already.",
    inUse:
      "Other settings still refer to it. Change or delete the settings below first.",
    reload: "Reload",
    form: "Form",
    jsonHint:
      "Every setting, as Wormway keeps it. The form shows the common ones; the others are changed here.",
    notObject: "The JSON must be an object.",
    invalidJson: "This is not valid JSON: {{error}}",
    deleteTitle: "Delete {{name}}?",
    deleteText: "{{name}} is removed at once, as a new version.",
  },
  routes: {
    title: "Routes",
    description:
      "Which requests go where: each route takes the requests that meet its conditions.",
    new: "New route",
    listeners: "Listeners",
    listenersHint:
      "Where the route takes requests from: every HTTP listener when none is chosen. On TCP, TLS and UDP listeners, which have to be chosen, it takes whole connections, or flows of datagrams, instead.",
    priority: "Priority",
    priorityHint:
      "When several routes match, a higher priority comes first; 0 by default.",
    connectionMatchHint:
      "A connection must meet every condition that is set; without any, the route takes every connection.",
    sniHint:
      "The host name that the client asks for with TLS, one per line, such as example.com, or *.example.com for one label in front; any when empty. UDP listeners and TCP listeners without TLS learn none.",
    proxyProtocol: "PROXY protocol",
    proxyProtocolHint:
      "Tells the upstream the address of the client at the start of every connection, or, with version 2, of every datagram. The upstream has to expect it.",
    proxyNone: "Do not tell",
    proxyV1: "Version 1 (text)",
    proxyV2: "Version 2 (binary)",
    idle: "Idle time limit",
    idleHint: "How long both sides may be silent before the connection closes.",
    responses: "Answers per datagram",
    responsesHint:
      "How many datagrams the upstream answers each one of the client with, such as 1 for DNS: the flow then ends as soon as they have come, and a target that sends none counts as failed. Unknown when empty.",
    connectionAccessHint:
      "Which client addresses may use the route; the connections of the others are closed.",
    connectionRateHint:
      "More connections than this per period are closed right away.",
    connectionBandwidthHint:
      "How fast each client is sent what comes from the upstream at most.",
    connections: "Connections at once",
    connectionsHint:
      "The most connections at once, of the whole route or of each client; more are closed right away.",
    match: "Conditions",
    matchHint:
      "A request must meet every condition that is set; without any, the route takes every request.",
    hosts: "Hosts",
    hostsHint:
      "One per line, such as example.com, or *.example.com for one label in front; any host when empty.",
    paths: "Paths",
    pathsHint:
      "A prefix such as /api/, an exact path, or a regular expression; any path when empty.",
    pathKind: "Kind of path condition",
    prefix: "Prefix",
    exact: "Exact",
    regex: "Regular expression",
    methods: "Methods",
    methodsHint: "One per line, such as GET; any method when empty.",
    headers: "Headers",
    headersHint:
      "Each header must equal the value, match a regular expression, be present, or be absent; names are not case-sensitive.",
    query: "Query parameters",
    queryHint:
      "Likewise for the parameters of the query, such as version in /?version=beta.",
    clientIps: "Client addresses",
    clientIpsHint: "One IP address or network per line; any client when empty.",
    valueName: "Name",
    valueMode: "Condition",
    valueEquals: "Equals",
    valueMatches: "Matches",
    valuePresent: "Is present",
    valueAbsent: "Is absent",
    headerName: "Header",
    headerValue: "Value",
    rewrite: "Rewrite the path",
    rewriteHint:
      "For requests passed on to an upstream, and for the files looked up: change the prefix, or set a new path.",
    stripPrefix: "Remove in front",
    stripPrefixHint:
      "Such as /v1, so that /v1/users becomes /users; /v10 stays.",
    addPrefix: "Add in front",
    newPath: "New path",
    newPathHint:
      "In place of the two above, with placeholders: {1} is the first group of the regular expression that the path matched, {path.name} a named one. The query of the request follows, unless this ends with ?.",
    requestHeaders: "Headers for the upstream",
    requestHeadersHint:
      "Changes to the headers of the requests passed on to an upstream.",
    responseHeaders: "Headers of answers",
    responseHeadersHint:
      "Changes to the headers of the answers. Replacing parts of values is in the JSON.",
    headerSet: "Set",
    headerSetHint:
      "In place of the values there are. Placeholders such as {client_ip}, {host}, {uri} or {header.X-Name} stand for what the request holds; a value that comes out empty is not sent.",
    headerAdd: "Add",
    headerRemove: "Remove",
    headerRemoveHint: "One per line.",
    action: "Action",
    actionKind: "What the route does",
    toUpstream: "Pass on to an upstream",
    toSplit: "Share between upstreams",
    toProxy: "Let in clients of a proxy, or tunnels (WebSocket)",
    proxy: "Listener",
    proxyHint:
      "Its clients or machines come in here over WebSocket, next to a website at the same address or through a CDN; the links of the consumers, and those for machines, tell them how. The path had better be one that nobody guesses. Requests there that ask for no WebSocket get 404.",
    noProxies:
      "There is none yet. First make a listener for Trojan, VLESS or tunnels; it needs neither an address nor TLS.",
    subscription: "Subscription",
    subscriptionHint:
      "The apps of the consumers fetch what they need to use the proxies, and keep up with changes: links, or a whole configuration for those made of Clash or sing-box. Browsers get a page with codes to scan. The path has to be a prefix such as /sub/, which the token of a consumer follows; the page of each consumer shows its address. The answers hold passwords, so use TLS.",
    subscriptionTitle: "Title",
    subscriptionTitleHint:
      "What the apps call it. Empty: the host name that they ask at.",
    subscriptionListeners: "Proxies to tell of",
    subscriptionListenersHint:
      "Each consumer is told of those that it may use. None chosen: all that encrypt by themselves, which SOCKS5 and HTTP do not.",
    subscriptionHost: "Server address",
    subscriptionHostHint:
      "The host name or the IP address that leads to the proxies without a public address. Empty: the one that the subscription is asked for at.",
    subscriptionInterval: "Ask again after",
    subscriptionIntervalHint: "In whole hours, such as 12h.",
    subscriptionClash: "Template for Clash",
    subscriptionClashHint:
      "A YAML file with rules and groups of your own, relative to the configuration file. The proxies are added to it; its groups take them with include-all: true.",
    subscriptionSingBox: "Template for sing-box",
    subscriptionSingBoxHint:
      'A JSON file, relative to the configuration file. The proxies are added to its outbounds; its groups take them where they name "*".',
    split: "Upstreams",
    splitHint:
      "Each gets a share of the requests by its weight, such as 5 and 95 to try a new version on a few of them. Put the one that is to grow first.",
    splitKey: "Keep together",
    splitKeyHint:
      "Requests with the same value go to the same upstream; those without it go by their client address.",
    splitKeyNone: "Every request on its own",
    redirect: "Redirect",
    respond: "Answer",
    upstream: "Upstream",
    redirectTo: "Redirect to",
    redirectToHint:
      "A URL or a path, with placeholders: {scheme}, {host}, {uri} (path and query), {path}, {query}, or {1} for the first group of the regular expression that the path matched.",
    status: "Status",
    body: "Body",
    bodyHint: "Placeholders such as {client_ip} are filled in.",
    files: "Files",
    root: "Directory",
    rootHint:
      "Relative to the configuration file. Files under a segment that starts with a dot are never sent, except under .well-known.",
    index: "Index files",
    indexHint: "Tried in order for a path that ends with /. Empty: index.html.",
    extensions: "Extensions to try",
    extensionsHint:
      "One per line, such as html: /about then sends about.html when no file has that name.",
    fallback: "Fallback",
    fallbackHint:
      "A file in the directory, such as /index.html, sent with 200 for paths without a file: the page of a single-page application.",
    notFound: "Page for 404",
    notFoundHint:
      "A file in the directory, such as /404.html, sent with 404 for paths without a file. Set this or the fallback.",
    precompressed: "Precompressed copies",
    precompressedHint:
      "Send app.js.br, app.js.zst or app.js.gz in place of app.js to clients that accept them.",
    auth: "Authentication",
    authHint: "Requests must show the credentials of a consumer, or get 401.",
    basic: "Basic",
    basicHint: "The user name is the name of the consumer.",
    apiKey: "API key",
    apiKeyHeader: "Header of the API key",
    apiKeyHint:
      "The key comes in the X-API-Key header, unless another header is given.",
    jwt: "JWT",
    jwtHint:
      "Tokens come in Authorization: Bearer and are checked with these settings.",
    noJwt: "No JWT",
    certificate: "Client certificate",
    certificateHint:
      "The certificate that the client shows the listener, which has to ask for one. Its common name is the consumer.",
    forward: "Authentication service",
    forwardHint:
      "Asks a service such as Authelia, Authentik or oauth2-proxy about every request without such credentials.",
    forwardPath: "Path of the service",
    forwardPathHint:
      "What the service is asked for. A status of 2xx lets the request pass; any other answer goes to the client.",
    copyHeaders: "Headers for the upstream",
    copyHeadersHint:
      "Headers of its answer to pass on, one per line. What clients send under these names is removed.",
    consumerHeader: "Header with the consumer",
    consumerHeaderHint: "Without it, requests pass without a consumer.",
    consumers: "Allowed consumers",
    consumersHint:
      "One per line; every consumer when empty. Names from tokens, client certificates and the authentication service count too.",
    rateLimit: "Rate limit",
    rateLimitHint: "More requests than this per period get 429.",
    requests: "Requests",
    per: "Per",
    key: "Counted by",
    keyClientIp: "Client IP address",
    keyHeader: "Header",
    keyConsumer: "Consumer",
    keyRoute: "Whole route",
    burst: "At once",
    burstHint:
      "The most requests that may come at once. Empty: as many as per period.",
    rateHeaders: "Tell clients where they stand",
    rateHeadersHint:
      "In X-RateLimit-Limit, X-RateLimit-Remaining and X-RateLimit-Reset.",
    bandwidth: "Bandwidth limit",
    bandwidthHint: "How fast each response is sent at most.",
    bandwidthRate: "Per second",
    bandwidthAfter: "Full speed until",
    bandwidthAfterHint:
      "How much of each response goes out at full speed first. Empty: nothing.",
    limits: "Limits",
    concurrency: "Requests in progress",
    concurrencyHint:
      "The most requests in progress at once, of the whole route or of each client; more get 503.",
    maxBody: "Largest request body",
    maxBodyHint: "Such as 10MiB; larger ones get 413.",
    compress: "Compress answers",
    compressHint:
      "Text-like answers with gzip, Brotli or zstd, the first that the client accepts.",
    accessLog: "Write requests to the access log",
    accessHint: "Which client addresses may use the route; the others get 403.",
    errors: "Errors",
    errorPagesHint:
      "Files, relative to the configuration file, to send with the errors that Wormway answers with: by status, or 4xx and 5xx for the others.",
    intercept: "Also in place of the errors of the upstream",
    interceptHint: "Statuses without a page keep the answer of the upstream.",
  },
  upstreams: {
    title: "Upstreams",
    description:
      "The servers that routes pass requests on to, and how requests are spread over them.",
    new: "New upstream",
    targets: "Targets",
    targetsHint:
      "An IP address or a host name with a port, such as 10.0.0.1:8080, or a Unix socket, such as unix:/run/app.sock. The weight is its share of the requests, 1 by default; the limit is the most requests it has in progress at once. A backup only gets requests that no other target can take.",
    address: "Address",
    weight: "Weight",
    limit: "Limit",
    backup: "Backup",
    balance: "Load balancing",
    roundRobin: "Round robin",
    random: "Random",
    leastConn: "Fewest requests in progress",
    consistentHash: "Consistent hashing",
    hashKey: "Hash by",
    hashClientIp: "Client IP address",
    hashUri: "URI",
    hashHeader: "Header",
    hashCookie: "Cookie",
    hashName: "Name of the header or cookie",
    protocol: "Protocol",
    protocolHint:
      "HTTP/2 over TLS needs the TLS settings below; h2c is HTTP/2 without TLS.",
    h2: "HTTP/2 over TLS",
    h2c: "HTTP/2 without TLS (h2c)",
    retries: "Retries",
    retriesHint:
      "How many other targets a request tries when connecting fails, or when the connection is reset with the switch below; 1 by default.",
    retryOnReset: "Retry when the connection is reset",
    retryOnResetHint:
      "Also sends GET, PUT, DELETE and other idempotent requests to another target when the target closes the new connection before answering, as when it exits. The target may have started on them, so they can run twice.",
    retryOnStatus: "Retry on these statuses",
    retryOnStatusHint:
      "One per line, such as 503: idempotent requests that a target answers with one of them go on to another target, within the retries.",
    bind: "Connect from",
    bindHint:
      "Addresses of this machine, one per line, used in turn; the system chooses when empty.",
    outbound: "Outbound",
    outboundHint:
      "How to get to the targets. Another proxy or a machine that has connected here may lead into their network, and looks up their host names then.",
    offers: "The machines there let this one get to: {{allow}}",
    timeouts: "Time limits",
    connect: "Connect",
    read: "Read",
    write: "Write",
    idle: "Idle connections",
    healthCheck: "Health check",
    healthCheckHint: "Probes every target; unhealthy targets get no requests.",
    checkKind: "Probe",
    checkPort: "Port",
    checkPortHint:
      "Probes this port in place of that of the target, such as a port for administration, or a TCP port next to a service on UDP.",
    checkPath: "Path",
    checkHost: "Host header",
    checkHostHint: "The host name of the target by default, or its IP address.",
    checkStatus: "Healthy status codes",
    checkStatusHint: "One per line; 200 to 399 by default.",
    interval: "Every",
    checkTimeout: "Time limit",
    healthy: "Healthy after successes in a row",
    unhealthy: "Unhealthy after failures in a row",
    passive: "Passive check",
    passiveHint: "Takes a target out for a while once requests to it fail.",
    maxFails: "Failures",
    failTimeout: "Within, and out for",
    tls: "TLS",
    tlsHint: "Connects to the targets over TLS.",
    sni: "Server name",
    sniHint: "The host name of the server by default.",
    verify: "Check the certificates of the servers",
    ca: "Certificate authorities",
    caHint:
      "A PEM file that replaces the authorities of the system, relative to the configuration file.",
    pins: "Fingerprints",
    pinsHint:
      "The only certificates that will do, whoever issued them, one per line: sha256: and the digits that openssl x509 -noout -fingerprint -sha256 prints. This is for servers that have signed theirs themselves.",
    clientCert: "Client certificate",
    clientKey: "Client key",
    checks: "Checks",
  },
  listeners: {
    title: "Listeners",
    description:
      "The addresses that Wormway accepts connections on, with or without TLS.",
    new: "New listener",
    listen: "Addresses",
    listenHint:
      "One per line, an IP address with a port, such as 0.0.0.0:443 or [::]:443.",
    listenOrRouteHint:
      "One per line, an IP address with a port, such as 0.0.0.0:443 or [::]:443. None are needed if clients come in through a route, over WebSocket; switch TLS off below then, since it is up to the listener of the route.",
    listenTunnelHint:
      "One per line, an IP address with a port, such as 0.0.0.0:7443 or [::]:7443. Machines connect over UDP, or over TCP where that does not get through, so firewalls have to let both in. None are needed if they come in through a route, over WebSocket.",
    through: "through route {{route}}",
    protocol: "Protocol",
    tlsPassed: "TLS, passed on",
    public: "Public addresses",
    publicHint:
      "Where clients reach this listener, if that is another host or port than here, as behind address translation, a relay or a CDN. Each goes into the links of the consumers, under the name of the listener unless it has one of its own. Empty: the host that the links are asked for at, with the port above.",
    publicPortsHint:
      "Where clients reach this listener, if that is another host or port than here. Each goes into the links of the consumers. More ports can follow, as in hy.example.com:443,20000-30000: clients change between them, and a firewall has to pass all of them on to this listener.",
    publicHttpHint:
      "Where browsers and apps reach this listener, if that is another host or port than here. The dashboard shows the addresses of subscriptions with it.",
    publicTunnelHint:
      "Where machines reach this listener, if that is another host or port than here, as behind address translation or a relay. Each goes into the links for machines. Empty: the host that the links are asked for at, with the port above.",
    publicName: "Name in the apps",
    protocolHints: {
      http: "HTTP/1.1 and HTTP/2; each request goes by the routes.",
      tcp: "Connections of any protocol, passed on by routes that choose this listener.",
      tls: "TLS connections, passed on without decrypting them by routes that choose this listener, such as by the host name that clients ask for.",
      udp: "Datagrams, passed on by routes that choose this listener, and the answers back. What comes from one address and port belongs together, as a flow that ends once both sides are silent.",
      mixed:
        "A proxy for clients that speak SOCKS5 or HTTP, at the same addresses. They name their destinations, and the proxy rules say how to get there.",
      socks5:
        "A SOCKS5 proxy. Clients name their destinations, and the proxy rules say how to get there.",
      http_proxy:
        "An HTTP proxy, for CONNECT and plain requests. Clients name their destinations, and the proxy rules say how to get there.",
      shadowsocks:
        "A Shadowsocks server, over TCP and UDP at the same addresses. Clients name their destinations, and the proxy rules say how to get there.",
      trojan:
        "A Trojan server, over TLS. Clients show the password of their consumer; to everyone else it looks like the web server chosen below.",
      vless:
        "A VLESS server, over TLS. Clients show the UUID of their consumer; to everyone else it looks like the web server chosen below.",
      hysteria2:
        "A Hysteria 2 server, over QUIC, which stays fast where much gets lost on the way. Clients show the password of their consumer; to everyone else it looks like the web server chosen below, over HTTP/3. Firewalls have to let UDP in at these addresses.",
      tunnel:
        "Machines that nobody can connect to, such as those behind address translation, connect here instead and sign in for an outbound. Upstreams and proxy rules that choose that one get to destinations near them. Everything is encrypted, without a certificate.",
    },
    mixed: "Proxy: SOCKS5 and HTTP",
    socks5: "Proxy: SOCKS5",
    httpProxy: "Proxy: HTTP",
    shadowsocks: "Proxy: Shadowsocks",
    trojan: "Proxy: Trojan",
    vless: "Proxy: VLESS",
    hysteria2: "Proxy: Hysteria 2",
    tunnel: "Tunnels of other machines",
    fallback: "Web server for everyone else",
    fallbackHint:
      "The HTTP listener that answers whoever does not show a password, as if they had connected there: with its routes, access rules and limits.",
    noFallback: "None: their connections are closed",
    noFallbackPages: "None: there are no pages (404)",
    hysteria2Hint: "How fast it sends, and whether anyone can see what it is.",
    maxSend: "Fastest to each client",
    maxSendHint:
      "Per second, such as 25MiB. Clients say how fast they can receive, and get everything at that speed however much gets lost. No limit when empty.",
    maxReceive: "Fastest from each client",
    maxReceiveHint:
      "Per second. Clients are told, and keep to it. No limit when empty.",
    ignoreSpeed: "Find out the speed",
    ignoreSpeedHint:
      "Sends as fast as the way to each client allows, whatever speed that says, which does not press others aside on a line that many share. Clients that say none are served like this anyway.",
    salamander: "Password that hides it (Salamander)",
    salamanderHint:
      "Makes everything look like random bytes, for networks that block QUIC or slow it down. Clients need it besides their own password, and nobody else gets an answer. Not hidden when empty.",
    shadowsocksHint: "How clients encrypt; they need the same settings.",
    method: "Method",
    methodHint:
      "Those that start with 2022 are quicker with many consumers, and see through what is sent again. The others are for clients that do not have them.",
    key: "Key of the listener",
    keyHint:
      "Random bytes in Base64. Clients put it in front of the key of their consumer, with a colon in between.",
    keySharedHint: "Whoever knows it may use the proxy.",
    proxy: "Proxy",
    proxyHint: "Who may use the proxy, and how far it goes.",
    proxyAuth: "Clients sign in",
    proxyAuthHint:
      "With the name and the password of a consumer. Without it, everyone who can connect may use the proxy, so it takes loopback addresses or allowed addresses then.",
    proxyKeysHint:
      "Each consumer has a key of its own, which comes from the password. Without it, the key of the listener is all that clients need.",
    proxyConsumers: "Consumers",
    proxyConsumersHint:
      "Those that may use the proxy; every one with a password when none is chosen.",
    privateNetworks: "Private networks",
    privateNetworksHint:
      "Lets clients reach addresses that are not on the internet as well, such as those of this machine and its network, whatever names stand for them.",
    connectTimeout: "Connect time limit",
    connectTimeoutHint:
      "How long getting to a destination may take, with looking up its name.",
    idleTimeout: "Idle time limit",
    idleTimeoutHint:
      "How long both sides of a connection may be silent before it is closed.",
    udp: "Datagrams (UDP)",
    udpHint:
      "Clients that speak SOCKS5 get a UDP port of their own when they ask for one. Datagrams are not encrypted, so this is off by default with TLS.",
    udpHereHint: "Datagrams come in at the same addresses, over UDP.",
    udpInsideHint: "Datagrams come in over the connections of the clients.",
    udpPorts: "UDP ports",
    udpPortsHint:
      "Where clients send their datagrams, one port for each client at a time; firewalls have to let them in. Any free port when empty.",
    udpAddress: "UDP address",
    udpAddressHint:
      "The IP address that clients are told to send their datagrams to; the one that they have connected to when empty.",
    tls: "TLS",
    tlsHint:
      "Serves HTTPS with the certificates chosen; HTTP/2 is agreed on in the handshake.",
    tlsProxyHint:
      "Clients speak TLS with the proxy itself, with the certificates chosen; HTTP clients may use HTTP/2 then.",
    tlsDisguisedHint:
      "Needed for clients that connect to the addresses above: the protocol goes inside of a TLS connection like that of any web server, with the certificates chosen.",
    tlsQuicHint:
      "The protocol needs it: QUIC encrypts everything, with the certificates chosen.",
    tlsEndHint:
      "Ends TLS here with the certificates chosen; the upstream gets what the connection carries.",
    alpn: "Application protocols",
    alpnHint:
      "One per line, such as h2 for a gRPC server behind the listener: what to agree on in the handshake (ALPN). None when empty.",
    certificates: "Certificates",
    certificatesHint:
      "In order: each handshake gets the first one whose names cover the host name that the client sends.",
    unknownSni: "Unknown host names",
    unknownSniHint: "For host names that no certificate covers.",
    sniDefault: "Present the first certificate",
    sniReject: "Refuse the handshake",
    clientAuth: "Client certificates",
    clientAuthHint:
      "Asks clients for a certificate too (mutual TLS); every connection takes a full handshake then.",
    clientCa: "Certificate authorities",
    clientCaHint:
      "PEM file with the authorities that client certificates must come from, relative to the configuration file.",
    clientOptional: "Let clients without a certificate in",
    clientOptionalHint: "Routes can still ask for one under authentication.",
    keepalive: "Keep-alive time limit",
    keepaliveHint:
      "How long an idle connection stays open; 0s closes it after each request.",
    keepaliveRequests: "Requests per connection",
    keepaliveRequestsHint:
      "An HTTP/1.1 connection closes after this many requests; HTTP/2 has no such limit.",
    bodyTimeout: "Request body time limit",
    bodyTimeoutHint:
      "How long a client may pause while it sends a request body over HTTP/1.1; then it gets 408.",
    sendTimeout: "Response time limit",
    sendTimeoutHint:
      "How long a client may take in nothing more of a response before its connection closes.",
    h2c: "HTTP/2 without TLS (h2c)",
    h2cHint: "Takes HTTP/2 from clients that start with it, besides HTTP/1.1.",
    proxies: "Behind proxies",
    proxiesHint:
      "When a load balancer or a CDN is in front of Wormway: how to learn who the client is. It decides rate limits by client, the access rules, the logs and what upstreams are told.",
    trusted: "Trusted proxies",
    trustedHint:
      "One IP address or network per line. Only these are believed about the address of the client; anyone else is taken for the client.",
    clientIpHeader: "Header with the client address",
    clientIpHeaderHint: "Such as CF-Connecting-IP. X-Forwarded-For when empty.",
    proxyProtocol: "PROXY protocol",
    proxyProtocolHint:
      "The trusted proxies start every connection with a PROXY protocol header, version 1 or 2.",
    accessHint:
      "Which addresses may connect; the connections of the others are closed.",
    maxConnections: "Connections at once",
    maxConnectionsHint: "More are closed right away. No limit when empty.",
    maxFlowsHint:
      "The most flows at once, one for each address and port that sends; datagrams of more are dropped.",
    errorPagesHint:
      "Files, relative to the configuration file, to send with the errors that Wormway answers with: by status, or 4xx and 5xx for the others. Those of the route come first.",
  },
  certificates: {
    title: "Certificates",
    description:
      "The certificates of the TLS listeners: from files, or issued and renewed through ACME.",
    new: "New certificate",
    source: "Source",
    files: "Files",
    covers: "Covers",
    cert: "Certificate file",
    certHint:
      "PEM files relative to the configuration file: the chain, leaf first, and its private key.",
    key: "Private key file",
    domains: "Host names",
    domainsHint: "One per line; *.example.com needs DNS-01.",
    challenge: "Challenge",
    challengeHint:
      "HTTP-01 needs a listener on port 80; DNS-01 adds TXT records through the DNS provider.",
    dns: "DNS provider",
    provider: "Provider",
    apiToken: "API token",
    apiTokenHint:
      "Whoever can read the configuration can read a text; with an environment variable or a file, it only says where the token is.",
    expires: "Expires",
    none: "Not issued yet",
    expired: "Expired",
    daysLeft: "{{count}}d left",
    waiting: "Waiting for its first order",
    ordering: "Ordering…",
    failing: "Failed {{count}}× in a row, next try {{time}}",
    renewsAt: "Renews {{time}}",
    renew: "Renew now",
    requested: "Renewal requested",
  },
  consumers: {
    title: "Consumers",
    description:
      "The clients of the proxies and of the routes with authentication, known by name.",
    new: "New consumer",
    nameHint:
      "Lowercase letters, digits, - and _; the proxies and Basic authentication take it as the user name.",
    create: "Create",
    basicUser: "Signs in to proxies and with Basic authentication as {{name}}.",
    password: "Password",
    passwordSet: "Set",
    passwordKnown: "Set, and kept",
    noPassword:
      "No password: the consumer can use neither the proxies nor Basic authentication.",
    passwordHint:
      "It replaces the one that the consumer has now, everywhere and at once.",
    setPassword: "Set password",
    removePassword: "Remove password",
    newPassword: "New password",
    generate: "Make one",
    show: "Show",
    hide: "Hide",
    readable: "Keep the password itself",
    readableHint:
      "Shadowsocks, Trojan and VLESS need it, and clients of Hysteria 2 that show the password without the name. Whoever can read the configuration can read it too; otherwise Wormway keeps a hash only, of up to 72 bytes.",
    savePassword: "Save password",
    uuid: "UUID",
    uuidHint:
      "What VLESS knows the consumer by. When empty, the one that stands for the password, which clients take for it as well.",
    apiKeys: "API keys",
    apiKeysHint: "Wormway keeps the SHA-256 of each key only.",
    noKeys: "No API key.",
    newKey: "New API key",
    removeKey: "Remove the key",
    keyTitle: "New API key",
    keyOnce:
      "Copy the key now: only its hash is kept, so it cannot be shown again.",
    copy: "Copy",
    copied: "Copied",
    conflict:
      "The consumer changed in the meantime, and shows as it is now. Try again.",
    state: "State",
    access: "Access and limits",
    accessHint:
      "Whether the consumer may come in, until when, and how much it may use.",
    enabled: "May come in",
    enabledHint:
      "Turned off, its credentials count no longer, and neither does its name in a JWT, in a client certificate or from an authentication service.",
    expires: "Until",
    expiresHint:
      "In the time zone of this browser. From then on the consumer counts as turned off; never when empty.",
    limits: "Connections",
    limitsHint:
      "What its connections through the proxies may take together. They are not for requests on routes, which have limits of their own.",
    connections: "The most at once",
    bandwidth: "Bandwidth",
    bandwidthHint: "The most per second each way, such as 10MiB.",
    quota: "Traffic quota",
    quotaHint:
      "Once the traffic is used up, its requests get 429 and its connections end, until the next period starts.",
    traffic: "Traffic",
    trafficHint: "What it sends and gets together, such as 200GiB or 1TiB.",
    per: "Period",
    perHint: "Periods start at midnight UTC.",
    day: "A day",
    week: "A week, from Monday on",
    month: "A month",
    total: "In total",
  },
  links: {
    title: "Ways in",
    hint: "What the apps of this consumer need to use the proxies. All of it holds the password, so hand it on with the same care.",
    hashed:
      "Wormway keeps only a hash of the password, so it cannot write links with it. Set a password and keep it itself, or give the consumer a UUID for VLESS.",
    noPassword:
      "Links hold the password of the consumer: set one first, and keep the password itself.",
    host: "Server address",
    hostHint:
      "The host name or the IP address that leads to this server, for the listeners without a public address.",
    localHost:
      "This one leads to the computer that asks. Give the host name or the IP address that other devices reach this server at.",
    invalidHost: "This is neither a host name nor an IP address.",
    useHost: "Use",
    subscriptions: "Subscriptions",
    subscriptionsHint:
      "Apps fetch everything here and keep up with changes. Browsers get a page with codes to scan.",
    noSubscriptions:
      'No route hands out subscriptions yet. Add one with the action "Subscription":',
    links: "Links",
    linksHint: "One for each listener, for apps that take no subscriptions.",
    noLinks:
      "There is no listener that this consumer can use from elsewhere. Those that listen on this computer only do not count.",
    code: "QR code",
    codeHint: "Scan it with the app on the phone.",
    open: "Open",
  },
  rules: {
    title: "Proxy rules",
    description:
      "Where the connections of the proxies go. Of the rules that match, the one with the highest priority decides, then the first by name; without any, connections go straight to their destination.",
    new: "New rule",
    outbound: "Outbound",
    outboundHint:
      "Where the connections go that the rule is for: straight on, nowhere, or through one of the outbounds.",
    direct: "direct: straight to the destination",
    block: "block: refused",
    priority: "Priority",
    priorityHint: "Higher comes first; 0 by default.",
    destination: "Destination",
    matchHint:
      "A connection must meet every condition that is set, here and below; without any, the rule is for all of them.",
    domains: "Domains",
    domainsHint:
      "example.com stands for the names below it too, unless it is exact. Regular expressions see names in lowercase.",
    domainKind: "Kind of domain condition",
    domain: "Domain",
    exact: "Exact name",
    regex: "Regular expression",
    ips: "Networks",
    ipsHint:
      "One IP address or network per line. Names are looked up first, and match with any of their addresses.",
    ports: "Ports",
    portsHint: "One port or range per line, such as 25 or 6881-6889.",
    transports: "Transports",
    transportsHint: "tcp for connections, udp for datagrams; both when none.",
    client: "Client",
    listeners: "Listeners",
    listenersHint:
      "Those that the connections come in on; any proxy when none.",
    consumers: "Consumers",
    consumersHint: "Those that the connections are from; anyone when none.",
    clientIps: "Client addresses",
    clientIpsHint: "One IP address or network per line; any client when empty.",
  },
  outbounds: {
    title: "Outbounds",
    description:
      "Ways out for connections, which proxy rules and upstreams choose: through another proxy, through a machine that has connected here, from certain addresses of this machine, or through whichever of several others works best.",
    new: "New outbound",
    protocol: "Kind",
    socks5: "Another proxy, with SOCKS5",
    httpProxy: "Another proxy, with HTTP (CONNECT)",
    shadowsocks: "Another proxy, with Shadowsocks",
    trojan: "Another proxy, with Trojan",
    vless: "Another proxy, with VLESS",
    hysteria2: "Another proxy, with Hysteria 2",
    tunnel: "A machine that connects here (tunnel)",
    direct: "Straight, from certain addresses",
    group: "A group of other outbounds",
    leadsTo: "Leads to",
    proxyHint:
      "The other proxy looks names up itself, and decides who gets where: the private networks setting of listeners does not hold for it.",
    tunnelHint:
      "A machine that nobody can connect to, such as one behind address translation, connects to a listener for tunnels here and signs in for this outbound. It leads to destinations near that machine, as far as the machine lets others in. Several machines can sign in: each connection goes through the one with the least to do.",
    directHint:
      "Connections go straight to their destination, from the addresses below.",
    groupHint:
      "Each connection goes through one of the members. When that one does not work, another one steps in at once.",
    members: "Members",
    member: "Member",
    membersHint:
      "Other outbounds, groups included, or straight. The order counts where the first one that works is used.",
    pick: "Use",
    picks: {
      fastest: "The fastest one",
      first: "The first one that works",
      round_robin: "One after the other",
      consistent_hash: "One for each site",
    },
    pickHints: {
      fastest:
        "The one that answers in the shortest time. Another one takes its place when it is 50 ms faster.",
      first: "Those further down are for when it does not work.",
      round_robin: "Connections are spread evenly over those that work.",
      consistent_hash:
        "Everything that goes to the same site goes through the same one, so that the site sees one address only.",
    },
    checks: "Checks",
    checksHint:
      "Something is fetched through every member now and then, to find out which of them work and how long they take.",
    url: "Address",
    urlHint:
      "Starts with http:// or https://. The answer has to have a status from 200 to 399.",
    interval: "Every",
    intervalHint:
      "For as long as something goes through the group. Members that do not work are tried again every 30 seconds.",
    timeout: "Time limit",
    timeoutHint: "Members that take longer do not count as working.",
    address: "Address",
    addressHint:
      "The host name or IP address of the other proxy, with its port.",
    signIn: "Sign in",
    signInHint: "For proxies that want a name and a password.",
    username: "Name",
    password: "Password",
    passwordHint:
      "Whoever can read the configuration can read a text; with an environment variable or a file, it only says where the password is.",
    uuid: "UUID",
    passwordHints: {
      shadowsocks:
        "For the methods that start with 2022, the key of the server, or that key, a colon and the key of the client if each one has its own. $t(outbounds.passwordHint)",
      trojan: "What the other proxy knows you by. $t(outbounds.passwordHint)",
      vless:
        "What the other proxy knows you by, or a text that stands for one. $t(outbounds.passwordHint)",
      hysteria2:
        "What the other proxy knows you by. Some want a name, a colon and the password here. $t(outbounds.passwordHint)",
      tunnel:
        "What machines sign in with, next to the name of this outbound: 16 characters or more. $t(outbounds.passwordHint)",
    },
    method: "Method",
    methodHint: "The one that the other proxy is set up for.",
    udp: "Pass datagrams on",
    udpHints: {
      socks5:
        "They are not encrypted, so with TLS this is off by default. Without it, datagrams that a rule sends here are dropped.",
      shadowsocks:
        "They go to the same port over UDP, encrypted as well. Without it, datagrams that a rule sends here are dropped.",
      trojan:
        "They go inside of a connection. Without it, datagrams that a rule sends here are dropped.",
      vless:
        "They go inside of a connection. Without it, datagrams that a rule sends here are dropped.",
      hysteria2:
        "They go over the same connection as everything else, without waiting for one another. Without it, datagrams that a rule sends here are dropped.",
      tunnel:
        "They go over the same connection as everything else, to machines that take them. Without it, datagrams that a rule sends here are dropped.",
    },
    hysteria2Hint:
      "One connection over QUIC carries everything, which stays fast where much gets lost on the way.",
    send: "Upload speed",
    sendHint:
      "How much can leave from here per second, such as 5MiB. It leaves at that speed however much gets lost, unless the other proxy wants less. Found out when empty.",
    receive: "Download speed",
    receiveHint:
      "How much can come in here per second, which the other proxy is told. With more than there is room for, the rest gets lost and has to come again. Found out when empty.",
    salamanderHint:
      "The one that the other proxy is set up for, if it has one: everything looks like random bytes then. With a wrong one, it does not answer.",
    websocketHint:
      "For a proxy behind a web server or a CDN, which takes connections for it over WebSocket.",
    path: "Path",
    pathHint: "The one that leads to the proxy there.",
    host: "Host",
    hostHint:
      "What the web server or the CDN goes by, if that is not the server name of TLS or the host of the address.",
    earlyData: "Early data",
    earlyDataHint:
      "How much may go along with the request, such as 2KiB, which saves a round trip. Only for proxies that expect it, as Wormway and Xray do: nothing gets through to others then. None when empty.",
    headers: "More headers",
    headersHint:
      "Sent with the request. Without a User-Agent here, it is that of a browser.",
    pipelining: "Send everything at once",
    pipeliningHint:
      "Saves two round trips for each connection, which counts when the proxy is far away. A few simple proxies cannot take it.",
    bind: "Connect from",
    bindHint:
      "Addresses of this machine, one per line, used in turn. Destinations are reached with the versions of IP among them only. Any when empty.",
    tlsHint: "Speak TLS with the other proxy.",
    tlsNeededHint:
      "Everything goes over TLS here. Without settings, the certificate has to come from an authority that the system knows, for the host name in the address.",
    tlsQuicHint:
      "QUIC encrypts everything. Without settings, the certificate has to come from an authority that the system knows, for the host name in the address.",
  },
  tunnels: {
    title: "Tunnels",
    own: "Tunnels of this machine",
    description:
      "Connections from here to another Wormway, which gets to destinations near this machine that way, even if nobody can connect to this one.",
    new: "New tunnel",
    machines: "Machines",
    machinesHint:
      "Machines that nobody can connect to, such as those behind address translation, connect here and sign in for an outbound. Upstreams and proxy rules that choose it get to destinations near them.",
    newOutbound: "New outbound for machines",
    noOutbounds:
      "No outbound is for machines yet. The page of one shows how to connect them.",
    noListener: "There is no listener yet that other machines can connect to.",
    nobody: "No machine is connected",
    outbound: "Outbound",
    machine: "Machine",
    state: "State",
    up: "connected",
    silent: "does not answer",
    leaving: "about to leave",
    down: "not connected",
    starting: "connecting",
    since: "since {{time}}",
    connection: "Connection",
    allow: "Destinations",
    noDatagrams: "no datagrams (UDP)",
    open: "In use",
    received: "Received",
    sent: "Sent",
    traffic: "Traffic",
    connect: "Connect a machine",
    connectHint:
      "What this outbound leads through. Upstreams and proxy rules that choose it get to the destinations that these machines let others in to.",
    way: "Way in",
    wantedHint:
      "Where this server gets to through the machine, and nowhere else: addresses, networks and names, with ports or without, and spaces in between.",
    command: "Command",
    commandHint: "for a machine that needs nothing but this program",
    link: "Link",
    linkHint: "for a machine with a dashboard of its own, under Tunnels",
    pasteHint:
      "The page of the outbound at the other end shows it. It fills in the settings below.",
    pasteInvalid: "This is not the link of a tunnel.",
    address: "Leads to",
    addressHint:
      "The listener for tunnels of the other Wormway, or the web server in front of it: a host name or an IP address, with the port.",
    as: "as {{name}}",
    name: "Outbound at the other end",
    nameHint:
      "The one there that leads here. Several machines can have the same one.",
    password: "Password",
    passwordHint: "The one of that outbound. $t(outbounds.passwordHint)",
    allowHint:
      "Where the other end gets to, and nowhere else. One per line: an address, a network or a name, with ports or without, such as 192.168.1.10:5000, 10.0.0.0/24:80,443, nas.lan or *.home.lan.",
    udp: "Pass datagrams on",
    udpHint:
      "For destinations that take UDP. Without it, only connections go through.",
    transport: "Transport",
    transportHint:
      "QUIC goes over UDP and stays fast where much gets lost on the way; TLS goes over TCP and takes less of the processor. It is always TLS through an outbound or over WebSocket.",
    auto: "QUIC, or TLS if that does not get through",
    quic: "QUIC",
    tcp: "TLS",
    through: "Connect through",
    throughHint: "One of the outbounds here, such as the proxy of a company.",
    websocketHint:
      "For a Wormway behind a web server or a CDN, where a route lets tunnels in. What goes through is encrypted for that Wormway alone.",
    tlsHint:
      "With that web server. Without settings, its certificate has to come from an authority that the system knows, for the host name in the address.",
  },
  jwt: {
    title: "JWT settings",
    description:
      "How the tokens of routes with JWTs are checked: the algorithm, the key, the issuer and the audience.",
    new: "New JWT settings",
    algorithm: "Algorithm",
    algorithmHint: "Tokens signed with another algorithm are refused.",
    secret: "Shared secret",
    secretHint:
      "For the HS algorithms, read from an environment variable or a file.",
    publicKey: "Public key file",
    publicKeyHint: "PEM, relative to the configuration file.",
    issuer: "Issuer",
    issuerHint: "When set, tokens must have it as iss.",
    audience: "Audience",
    audienceHint:
      "One per line; when set, tokens must name one of them in aud.",
    consumerClaim: "Consumer claim",
    consumerClaimHint: "The claim that names the consumer; sub by default.",
  },
  uptime: {
    days: "{{count}}d",
    hours: "{{count}}h",
    minutes: "{{count}}m",
    seconds: "{{count}}s",
  },
  notFound: {
    title: "Page not found",
    back: "Back to the overview",
  },
}

/** Shape of the texts of one language. */
export type Messages = typeof en
