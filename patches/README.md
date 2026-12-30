# Patches for the submodules

The application code lives in the `PipePipeClient` and `PipePipeExtractor` submodules. This
directory holds patches for changes that have not been merged upstream yet.

## YouTube domain fronting and proxy (`PipePipeClient/`)

Patches (apply in order):

* `PipePipeClient/0001-feat-built-in-YouTube-domain-fronting-opt-in.patch`: domain fronting.
* `PipePipeClient/0002-feat-optional-proxy-for-app-traffic.patch`: optional proxy.

Base: `PipePipeClient` at `994c63d` (v5.7.1), the commit pinned by this repository.

### Apply

```sh
cd PipePipeClient
git checkout -b youtube-domain-fronting 994c63d
git am ../patches/PipePipeClient/*.patch
```

### What it does

* Adds an opt-in switch, **Settings → Advanced → YouTube domain fronting** (off by default).
* When on, TLS connections to YouTube and Google hosts are opened with SNI `www.google.com`. The host list is the `SNI_REWRITE_SUFFIXES` list from MasterHttpRelayVPN-RUST, plus `youtubei.googleapis.com`. `googlevideo.com` is excluded: the front returns 421 for its video nodes, which broke SABR playback. The HTTP `Host` header and certificate check still use the real host (see the note below), so no user CA or local MITM proxy is needed.
* Covers the extractor/API OkHttp client (`App.getDownloader`, and the debug build's client),
  Picasso thumbnails (`PicassoHelper`) and the HttpsURLConnection-based playback source
  (`YoutubeHttpDataSource`).

### Optional proxy (`0002`)

* Adds **Settings → Advanced → Use proxy** (off by default), with an address field:
  `http://host:port` (HTTP CONNECT) or `socks5://host:port`.
* **Proxy only googlevideo.com** (off by default): when on, only `googlevideo.com` and its
  subdomains (the video streams) use the proxy, and everything else keeps the default route. When
  off, all app traffic goes through the proxy.
* Covers the OkHttp clients (`ProxySelector` in `CustomProxy.configure`, used by the downloader,
  the debug build and Picasso) and the playback source (`YoutubeHttpDataSource.openConnection`).
* An empty or invalid address means the default route is used.

### Status: not compiled, not tested against Google

The patch was written and checked in a sandbox with no JDK, no Android SDK, and no route to Google's
edge. Only the Java syntax (via a Python parser) and the XML were checked. Before merging, it needs:

1. A build (`./gradlew assembleDebug`) and a lint run.
2. A test on a real network where YouTube is SNI-blocked, with the switch on and off.
3. Confirmation that the certificate presented for `www.google.com` is also valid for the YouTube
   hosts. If it isn't, OkHttp and HttpsURLConnection will reject the connection.

### Known limitations

* **Android 6.0 and older (API ≤ 23):** OkHttp calls `setHostname(realHost)` on the socket, which
  overrides the front SNI. Fronting has no effect on these versions.
* **DNS for the playback source is not overridden.** `YoutubeHttpDataSource` still resolves the real
  hostname with the system resolver, so poisoned DNS sends it to the wrong IP. OkHttp clients use
  the front IP for fronted hosts (no lookup of the real host).
* **SOCKS proxies and DNS.** With a SOCKS proxy, OkHttp resolves the target hostname locally
  (through the same resolver) before handing it to the proxy. With poisoned DNS, a SOCKS route can
  go to the wrong IP. HTTP proxies receive the hostname and resolve it themselves.
* **Front domain is fixed** at `www.google.com`. Google can block a single front, and there is no
  fallback list.
* Toggling the switch affects new connections. Pooled connections keep the old SNI until closed.
* The new strings have English text only. Other locales fall back to English.
