![Beacon indicator triage banner with animated radar sweep](docs/beacon-banner.gif)

![Browser-based](https://img.shields.io/badge/Browser--based-0F766E?style=flat-square)
![Public feeds](https://img.shields.io/badge/Public%20feeds-2563EB?style=flat-square)
![Synthetic demo](https://img.shields.io/badge/Synthetic%20demo-7C3AED?style=flat-square)
![Optional IP context](https://img.shields.io/badge/Optional%20IP%20context-D97706?style=flat-square)

# Beacon

**Browser-based phishing triage with optional IP network context**

Beacon compares individual indicators or batches against public phishing lists in the current tab. It needs no backend, sign-in, API key or dependency installation. The release contains application files, documentation and synthetic examples only.

**Start with Try demo batch.** It uses reserved examples and makes no feed or network-detail requests. For public matching, choose **Public feeds** and then **Load feeds**, review the download disclosure and confirm. Analyze one indicator per line, up to 200 lines of 4,096 characters each. Expand **Evidence** and **Feed coverage** to inspect the result.

## Synthetic demo

These screenshots use reserved examples and synthetic listings, not live feed results.

![Beacon demo workspace with synthetic input and feed coverage](docs/beacon-demo.png)

![Synthetic demo results with expanded evidence](docs/beacon-results.png)

## How it works

![Pages serves application files. Confirming Load feeds retrieves complete lists into browser memory. Local IPtoASN files and indicators stay in the tab.](docs/flow.svg)

## What leaves your browser

| Action | Recipient | Data involved |
| --- | --- | --- |
| Open Beacon | Hosting service | App and local artwork requests, ordinary connection metadata |
| Load feeds | GitHub API and raw file hosts | Public repository metadata and complete list files. Requests are independent of entered values. |
| Analyze or try the demo | No external recipient | Local normalization, exact membership checks and URL host comparisons |
| Offline ASN lookup | No external recipient | A file you select and one eligible IP are processed locally |

No automatic feed loading, bulk API submissions, tracking, saved history, export, browser database, service worker or application cache. Requests use no-store, omit credentials and suppress referrers. Hosts can still observe requests. Extensions, browser recovery and operating system behavior are outside Beacon's control. Avoid sensitive case material.

**Clear** removes inputs and results. **Clear all & unload feeds** also drops list references and stops the reader. Switching to demo discards public lists. Closing or leaving the page ends the session. Memory reclamation is browser controlled. The app cannot erase copies or browser history created by older releases. Use a clean origin for review.

## Matching and uncertainty

![An exact entry supports an exact match. A listed URL host provides weaker context. A miss requires checking coverage and never proves safety.](docs/decisions.svg)

| Result | Interpretation |
| --- | --- |
| Exact match | The normalized entry appears in a checked list. Review its provenance and potential false positives. |
| Host match | Only the URL's exact host matched. Other paths on shared infrastructure may be unrelated. |
| No match | Absent from applicable loaded primary lists. **Safety remains unknown.** |
| Inconclusive | A source was missing, limited, stale or retained after failure. |
| Unavailable | No usable applicable primary source and no matching evidence. |
| Unsupported | No IPv6 address or MD5/SHA256 reputation feed. An eligible IPv6 address may still have network details. |
| Restricted or invalid | Private, special-use or local address, or invalid syntax. No ASN lookup. |

Domain names are case normalized with IDNA support. Observed underscore names are matched literally. Defanged schemes and separators are restored in the authority, leaving path and query text intact. HTTP(S) serialization removes fragments and default ports, resolves dot segments and normalizes percent escape case. Query order and path case matter. No DNS resolution, target visits, parent-domain inference or numerical risk scores.

## Optional public data

[Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) publishes the ACTIVE lists under its [MIT license](https://github.com/Phishing-Database/Phishing.Database/blob/master/LICENSE). No upstream rows, fingerprints, snapshots or indexes are distributed. The browser worker builds temporary sets only after consent. It receives prior counts and shard counts, never the input box. The UI compares inputs locally.

A load uses three GitHub metadata requests and one raw download per numbered shard. Expect roughly **16 MB or more** of list text based on an earlier observation. Size varies and memory usage can be substantially higher. Low-memory devices may fail. No automatic retries or schedule.

~~~text
https://api.github.com/repos/Phishing-Database/Phishing.Database/git/ref/heads/master
https://api.github.com/repos/Phishing-Database/Phishing.Database/git/commits/{commit}
https://api.github.com/repos/Phishing-Database/Phishing.Database/git/trees/{tree}?recursive=1
https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/{commit}/phishing-{kind}-ACTIVE/phishing-{kind}-ACTIVE{n}.txt
~~~

The worker discovers contiguous numbered shards for IPs, domains and links at one revision. It requires at least one, two and one shards respectively. It checks complete tree metadata, Git blob identity, byte lengths, UTF-8, expected types and count floors. Limits include 45 seconds per request, 8 MB per metadata response, 32 MB per shard, 48 MB per list and 1.4 million primary keys. A list fails on empty or malformed data, excessive deviations, lost shards or a drop below half its previous count. Smaller omissions are classified and shown as Limited.

Embedded IPv4 and URL records in the domain source remain separate exact evidence. Overlap is compared with the actual IP set, including retained entries. Missing IP coverage leaves overlap unknown. Supplementary evidence cannot turn an unavailable primary check into an ordinary miss.

A failed refresh retains the last usable copy for that source in this tab only. A cold failure leaves it unavailable. Staleness is evaluated on analysis after 48 hours from fetch or 72 hours from repository commit. Neither timestamp is an individual sighting. A Git commit may describe unrelated changes.

GitHub documents [REST CORS](https://docs.github.com/en/rest/using-the-rest-api/using-cors-and-jsonp-to-make-cross-origin-requests) and a [60-request hourly unauthenticated REST allowance per originating IP](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api). Shared connections may run out sooner. Raw files are a separate service. CORS, filtering, upstream changes, throttling or timeouts can prevent downloads. Beacon does not proxy requests or bypass limits.

## Local country and ASN

In **Public feeds** mode, analyze a public IP on its own line. You can do this before loading any feeds. Under the IP result, expand **Offline ASN lookup** and select an existing [IPtoASN](https://iptoasn.com/) IPv4 or IPv6 TSV or gzip file. Obtain it separately under [PDDL 1.0](https://opendatacommons.org/licenses/pddl/1-0/). Use literal ranges with five tab-separated fields for start, end, ASN, network country and description. Maximum file size is 64 MB and decoded content is limited to 180 million characters. Gzip requires browser decompression support. Scanning may take time. File age and authenticity are unverified. No file is uploaded or bundled.

### Why a flag may be missing

* Choose ip2asn-v4.tsv.gz for IPv4 or ip2asn-v6.tsv.gz for IPv6. Demo results, URLs, restricted addresses and addresses outside the supported public ranges have no file picker.
* A missing range or ASN zero yields no assignment. An unknown country code leaves the ASN visible without a flag.
* Beacon shows the two letter code alongside available local [FAMFAMFAM artwork](https://tkrotoff.github.io/famfamfam_flags/). The historic sprite may be outdated or incomplete. Disabled images or missing artwork can leave text only. Antarctica (AQ) is shown as text.
* The country describes a network registration. It cannot establish a person's location or an indicator's reputation.

## Run and verify

Use Node.js 24 and a modern browser. No package installation is required.

~~~sh
node --test
node smoke.mjs
node preview.mjs
~~~

Open [the local preview](http://localhost:8080/) and stop it with Ctrl+C. The optional smoke test uses an existing Chromium browser with a temporary profile. Set CHROME to its executable path when needed. Synthetic fixtures use reserved domains and documentation ranges; local-reader tests also use 8.8.8.x examples, not captured indicators. The tests do not call upstream services.

**Release checks.** Offline tests cover local range matching, gzip, cancellation, request isolation, no-store behavior, errors, timeouts, integrity checks, shard gaps, retained coverage, normalization, special addresses and the site allowlist. A Windows Edge smoke test checks project-subpath loading, demo mode, cancellation, unsupported and restricted results, a simulated worker quota failure, local sprite decoding and clearing.

**Unverified.** Live browser access to the upstream files, actual CORS and quota headers, full external offline datasets, visual correctness of every flag, mobile-device performance and hosted Actions/Pages deployment require independent review. Synthetic results are only demonstrations.

## GitHub Pages after review

1. Start with a new, empty public repository on main. Copy only this release, including its hidden workflow directory. Do not import earlier history, releases, data files or build outputs.
2. In Settings → Pages, select GitHub Actions. Permit the github-pages environment to deploy main. Review the workflow permissions and source allowlist first.
3. When authorized, manually run **Static Pages release** on main. There is no push or schedule trigger. The workflow tests the app and copies twelve explicitly permitted assets into an isolated Pages artifact. Only the deploy job receives Pages and identity permissions. Checkout is read-only and credentials are not persisted. There is no Actions cache, upstream download, repository write or user-supplied secret.
4. Verify the project URL and browser Network panel. Check that opening the page and analyzing examples never contact GitHub feed endpoints. Confirm the source requests only after consent.

The ignore list helps prevent accidental additions. It does not remove previously tracked files or replace a pre-publication review. See [Pages workflow documentation](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages) and [hosting limits](https://docs.github.com/en/pages/getting-started-with-github-pages/github-pages-limits).
