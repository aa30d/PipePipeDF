# Patches for the submodules

The application code lives in the `PipePipeClient` and `PipePipeExtractor` submodules. This
directory holds patches for changes that have not been merged upstream yet.

## YouTube domain fronting (`PipePipeClient/`)

Patch: `PipePipeClient/0001-feat-built-in-YouTube-domain-fronting-opt-in.patch`
Base: `PipePipeClient` at `994c63d` (v5.7.1), the commit pinned by this repository.

### Apply

```sh
cd PipePipeClient
git checkout -b youtube-domain-fronting 994c63d
git am ../patches/PipePipeClient/0001-feat-built-in-YouTube-domain-fronting-opt-in.patch
```

### What it does

* Adds an opt-in switch, **Settings → Advanced → YouTube domain fronting** (off by default).
* When on, TLS connections to YouTube and Google hosts are opened with SNI `www.google.com`. The host list is the `SNI_REWRITE_SUFFIXES` list from MasterHttpRelayVPN-RUST, plus `googlevideo.com` and `youtubei.googleapis.com`. The HTTP `Host` header and certificate check still use the real host (see the note below), so no user CA or local MITM proxy is needed.
* Covers the extractor/API OkHttp client (`App.getDownloader`, and the debug build's client),
  Picasso thumbnails (`PicassoHelper`) and the HttpsURLConnection-based playback source
  (`YoutubeHttpDataSource`).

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
* **DNS is not overridden.** The real hostnames are still resolved by the system resolver. If DNS
  is poisoned, the connection goes to the wrong IP.
* **Front domain is fixed** at `www.google.com`. Google can block a single front, and there is no
  fallback list.
* **`googlevideo.com` is untested.** It is included, but may not be served through the same front.
* Toggling the switch affects new connections. Pooled connections keep the old SNI until closed.
* The new strings have English text only. Other locales fall back to English.
