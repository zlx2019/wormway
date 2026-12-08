# Frontend

Wormway serving a single-page application, as Nginx with `root` and `try_files` would: the built
files in `dist/`, the page of the application for the paths that it routes in the browser, and
`/api/` passed on to its backend, all in `wormway.toml`.

## Run it

From the repository root:

```sh
cargo build -p wormway
target/debug/wormway run -c examples/frontend/wormway.toml
```

Then, in another terminal:

```sh
curl -i http://127.0.0.1:8080/                       # 200, dist/index.html
curl -i http://127.0.0.1:8080/settings/profile       # 200, the same page, which routes the path
curl -i http://127.0.0.1:8080/assets/app-3f2a9c.js   # 200, kept by browsers for a year
curl -i http://127.0.0.1:8080/assets/missing.js      # 404, not the page
curl -i http://127.0.0.1:8080/api/hello              # passed on to 127.0.0.1:3000
```

Without a backend on port 3000, `/api/` gets 502. Or open <http://127.0.0.1:8080/> in a browser.

## Use it for your application

- Put the build of your application in `dist/`, or set `root` to where it is, such as
  `root = "/srv/app/dist"`. Vite, for one, writes `index.html` and the files with a hash in their
  names in `assets/`; with another tool, change `/assets/` to the directory of its hashed files.
- Point `upstreams.backend` at your backend, and `routes.api` at the prefix of its paths.
- A new build takes effect at once, since Wormway looks the files up for each request. To switch
  all of them at once, deploy each build to a directory of its own and point a symbolic link at
  it: `root = "current"`, with `current` linking to `releases/2026-12-08`.
- Copies compressed when you build, such as `app-3f2a9c.js.br` or `app-3f2a9c.js.gz` (from a
  plugin of your build tool, or `brotli -k` and `gzip -k`), go to the browsers that accept them.

## What Wormway does with the files

- It answers `GET` and `HEAD`; other methods get 405.
- Every file has an `ETag` and a `Last-Modified`, so that browsers check for a new version and get
  304 while there is none; media players and downloads get ranges of bytes.
- Paths with a segment that starts with `.`, such as `/.git/config` or `/.env`, have no file,
  except under `/.well-known/`.
- Wormway refuses a root that holds its configuration file, its data directory or its access log.
- The `response_headers` of a route with files go to the files, to 304 and to redirects, not to
  errors, so that the year of cache of `/assets/` does not keep a 404.
