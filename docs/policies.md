---
title: Policies
nav_order: 4
---

# Policies
{: .no_toc }

1. TOC
{:toc}

A policy is a set of filtering rules for a group of clients. Each policy is
one JSON file in `policies_dir` (default `./policies`). Files are watched,
so edits on disk apply immediately. The policy editor in the UI writes the
same files.

![Policy editor]({{ '/screenshots/policy-editor.png' | relative_url }})

## Choosing a policy for a client

For each connection, the client is matched in this order:

1. **MAC address** (`source_macs`): only for clients on the same network
   segment as the filter. Follows a device across IP changes.
2. **Exact IP** in `source_ips`.
3. **CIDR range** in `source_ips`: the longest prefix wins.
4. **Catch-all**: a policy with empty `source_ips` and `source_macs`. A
   policy that lists only MAC addresses is not a catch-all: it applies to
   those devices alone.
5. `default_policy` from the settings, for clients nothing above matched.

Within a tier, a policy with an active schedule outranks one without a
schedule.

A policy file that cannot be parsed is skipped and reported on the Policies
page and the dashboard; the other policies keep working. If the file loaded
before, its last good version stays in force until it is fixed. Inactive policies (`"inactive": true`), and policies outside their
schedule, are skipped. **Tools → Policy simulator** in the UI shows which
policy a given client and URL would get, and why.

## Schedules

```json
"schedule": {
  "enabled": true,
  "active_windows": [
    { "days": [0, 1, 2, 3, 4], "start": "08:00", "end": "15:30" }
  ]
}
```

Days run from `0` = Monday to `6` = Sunday. A scheduled policy only applies
inside its windows. Outside them, the client falls through to the next
matching policy.

## Filters

Filters run in this order. Every filter supports `exclude` (hosts it skips)
and `include_only` (if set, the only hosts it runs on), unless noted.

### MITM (`mitm`)

| Key | |
|---|---|
| `mode` | `exclude` (default): decrypt everything except `sites`. `include`: decrypt only `sites` |
| `sites` | Hosts that are spliced through without decryption (for example `chase.com`) |
| `ua_mode`, `user_agents` | Also decide by client User-Agent (`off` / `exclude` / `include`) |

Hosts that aren't decrypted can still be blocked by URL filter and DoH
rules, which work on the hostname.

### URL filter (`url_filter`)

| Key | |
|---|---|
| `mode` | `blacklist` (default): allow unless blocked. `whitelist`: block unless allowed |
| `allow`, `block` | Domains (subdomains included) or URL prefixes. `example.com` and `*.example.com` both cover the domain and every subdomain. Case and a trailing dot (`example.com.`) do not matter |
| `category_actions` | `{"porn": "block", "education": "allow"}`. Categories are downloaded from **Settings → URL Category Lists**, the policy editor, or `webfilter categories update` |
| `block_quic` | Strip `Alt-Svc` and refuse QUIC/DoT/DoQ so traffic stays on inspectable TCP (default `true`) |

### Ad and tracker blocking (`adblock`)

| Key | Default | |
|---|---|---|
| `lists` | `["easylist", "easyprivacy"]` | Lists to apply (built-in names, or `custom_lists` from settings) |
| `cosmetic` | `true` | Element-hiding rules |
| `allow` | `[]` | Hosts that are never ad-blocked |

### DNS-over-HTTPS (`doh`)

Looks up each host through a filtering DoH resolver, for example
`https://1.1.1.3/dns-query` (Cloudflare for Families), and blocks hosts the
resolver refuses.

### SafeSearch (`safesearch`)

Forces SafeSearch on Google, Bing, DuckDuckGo, Yahoo, YouTube, Brave and
Yandex. `engines` turns engines on or off one at a time. The
`block_images_tab`, `block_videos_tab` and `block_ai_tab` options block those
search tabs entirely.

### YouTube (`youtube`)

| Key | |
|---|---|
| `mode`, `channels` | `blacklist` or `whitelist` of channel IDs or handles |
| `block_home` | Hide the home feed |
| `remove_comments`, `remove_recommendations` | Strip those sections from pages |

### Text classifier (`text_classifier`)

An embedded Bayesian adult-text classifier. A page is blocked when it has
at least three adult keywords and one per 250 words, or when its Bayesian
score reaches `threshold`; that score weighs the adult terms per 300 words,
so a long article that mentions a few of them is not blocked. Pages with
under 100 characters of text are not scored.

| Key | Default | |
|---|---|---|
| `mode` | `block` | `block` pages above `threshold`, `censor` profanity in place, or `both` |
| `threshold` | `0.8` | |
| `censor_words` | `[]` | Extra words to mask |
| `censor_languages` | `[]` | Censor word-list languages to use. Empty = the page's language, then English |

### Image classifier (`image_classifier`)

An embedded MobileNetV2 NSFW model. It scores images (JPEG, PNG, GIF, WebP
and AVIF; several frames of animated GIF and WebP) and inline `data:` images.

| Key | Default | |
|---|---|---|
| `action` | `blur` | `blur`, `block` or `checkerboard` |
| `threshold` | `0.45` | Score = porn + hentai probability of the most explicit frame. Lower catches more; suggestive images (lingerie, swimwear) mostly score below it |
| `min_dimension` | `100` | Smaller images are skipped |
| `escalate_after` | `10` | Once this many images on one site are flagged for a client, and they are at least a quarter of the images scored there, everything that site's pages load is handled without scoring: images are replaced (`action`) and video (hover previews, the player) gets an empty 403. The site is the `Referer` host, so CDN-hosted thumbnails count for the page that shows them. Lasts until 10 minutes after the last image from that site. `0` turns it off |
| `block_undecodable` | `false` | Replace images the filter cannot decode (unsupported formats such as JPEG XL or HEIC, tiled AVIF, broken files) with a checkerboard instead of letting them through. SVG and icons are never affected |

For image requests the filter also drops the request's conditional and range
headers (`If-None-Match`, `If-Modified-Since`, `Range`, ...), so the origin
always sends the whole image: a `304` would let the browser show a copy it
cached before filtering applied, and a partial body can't be checked.

### Block page (`block_page`)

`template` (`default`) and a custom `message`. Blocked pages get an HTTP 200
response with the reason, the filter that matched, and the policy name:

![Block page]({{ '/screenshots/block-page.png' | relative_url }})

## Editing policies through the API

`PUT /api/policies/{name}` replaces the whole policy. Any section you leave
out goes back to its defaults, so send the full object: `GET` it, change
it, then `PUT` it back. See the [API](api.html).
