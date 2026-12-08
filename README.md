# STG - SASE Traffic Generator

STG generates realistic web traffic from a laptop so you can test or demo a
SASE client. It visits sites across ten URL categories, works out whether each
one was allowed, blocked or warned, and reports the result. It is built for
FortiSASE first, and the detection rules are plain YAML so other vendors can
be added.

It is one small program with a built-in web UI. There is nothing to install
besides the binary. For the browser modes it uses the Chrome, Chromium or Edge
already on the machine; it never downloads a browser.

## Quick start

1. Download the file for your platform from the
   [releases page](https://github.com/cstrat/STG/releases):
   - **Ubuntu or Debian:** the `.deb` (`arm64` or `amd64`). Install it with
     `sudo apt install ./stg_<version>_linux_<arch>.deb`.
   - **Windows:** the `.zip`, which holds `stg.exe`.
   - **macOS, or any other Linux:** the `.tar.gz`. An `.rpm` is also provided.
2. Run `stg` (`stg.exe` on Windows). With the `.deb` or `.rpm` installed, STG
   is also in the applications menu; it opens in a terminal window, and
   closing that window stops it.
3. The UI opens in your browser at <http://stg.localhost:7840/>.
4. On the **Campaign** tab pick a mode and categories, then **Start campaign**.
5. Watch the **Live** tab. When it finishes, open the report from **History**.

Press Ctrl+C in the terminal to stop STG. The UI listens on this computer
only (127.0.0.1) and makes no outside requests of its own.

On macOS, a downloaded binary may be quarantined. Clear it with
`xattr -d com.apple.quarantine ./stg`.

## What it measures

Every request ends with one of four verdicts:

| Verdict | Meaning |
|---|---|
| Allowed | The real site answered. |
| Blocked | A block page or DNS block was recognised. |
| Warned | A warning page with a "proceed" option was recognised. |
| Failed | No usable answer. The reason is recorded: dns, connection reset, tls, timeout, http error or other. |

Blocks are recognised from the content of the response, never from the HTTP
status code alone. When a site fails with a certificate error, STG makes one
extra, isolated request to that host to read the block page behind it. That
probe sends no cookies or credentials and is used only for classification.
Certificate checking is never turned off for normal traffic or in the browser.

The header shield shows whether traffic is going through the SASE tunnel
(checked against `speed.fortisase.com` by default; change it in Settings).
Each run records the tunnel state and the egress IP.

## Traffic modes

| Mode | What it does | Needs a browser |
|---|---|---|
| Hit | Fast plain requests, several at once. | No |
| Preview | Loads each page in a real browser and stays a moment. | Yes |
| Crawl | Loads the page, waits, then clicks through same-site links. Each page followed is recorded under the site it came from. | Yes |
| Stream | Opens a page with video or audio, confirms it is really playing, and keeps it playing. | Yes |

Options worth knowing:

- **Browser tabs at once** runs Preview and Crawl on several tabs. **With
  several tabs** chooses how they share the work: all tabs working down one
  category together, or each tab taking a category of its own.
- **Continuous traffic** repeats the whole campaign until you stop it, or
  until a time limit. Use it to keep traffic flowing so it shows up in your
  portal's application and traffic views.
- **Retry HTTP errors** tries a site again after a short wait when it
  answers 403, 429 or a 5xx, which some sites do to a first visit. Blocks and
  warnings are never retried.
- **On a warning page** either stops and records "warned" (the default) or
  clicks through.
- **Expected verdict** per category turns a campaign into a pass/fail test.

STG drives its own browser with its own profile, so your personal logins,
cookies and history are never involved.

## Comparing two runs

Run the same campaign twice, for example with the tunnel off and then on, or
before and after a policy change. In **History**, tick both runs and press
**Compare selected**. You get the tallies side by side, and the list of sites
whose verdict changed. The comparison exports as CSV or JSON.

## Security simulations

These are optional, off by default, and safe by design:

| Simulation | What it sends | You provide |
|---|---|---|
| DLP upload | Invented credit card numbers (on the card schemes' test prefixes) and checksum-valid Australian tax file and Medicare numbers, and random numbers in Australian passport format, posted to dlptest.com (a public DLP test site that discards uploads) over HTTPS and HTTP. Each type is sent on its own as a text file, JSON and two kinds of web form (you choose which), then together, so the results show which DLP rule caught what. Every number has a plain-word label beside it (such as `Tax File Number (TFN)`), because DLP rules for these numbers usually need that keyword to match. STG has no code that reads your files. | Nothing |
| Anti-malware test file | Downloads the harmless EICAR test file, plain and zipped, and the two AMTSO test programs. Held in memory, never written to disk, never run. | Nothing |
| Port scan | Ordinary TCP connections, rate limited, with a cap on ports. | Target hosts, and a confirmation on every run |
| Beaconing | Small regular check-ins to httpbin.org, a public echo service. | Nothing |
| DNS lookups | Long random names, like DNS tunnelling. | A domain you control |

To send the DLP uploads and beacons to a server of your own instead, set
**Your own upload URL** in Settings. The DNS domain is set there too. Only
scan hosts you are authorised to test.

In the DLP test, tick which kinds of number to upload (credit cards, tax file
numbers, Medicare numbers, Australian passports) and how to send them: as a text file, as JSON, as
an ordinary web form, or as a multipart form. Each kind goes up once by each
method, so the results show which rule caught what and by which route.
**Show what is sent** opens examples of every upload before you run it, and
each DLP result in the Live log and the report has a link that shows exactly
what that upload contained. In a campaign file the choices are
`data: [card, tfn, medicare, passport]` and `methods: [file, json, form, multipart]`.

A DLP product may treat web form fields as message content and files as
files, with separate rules for each. In FortiSASE a DLP rule has a Type of
File or Message: if uploads as files are blocked but web forms get through,
check that a Message rule for HTTP-POST exists as well.

For DLP to see an upload, the policy needs deep (SSL) inspection and a DLP
profile; the built-in patterns usually cover card numbers, while tax file and
Medicare numbers may need a custom pattern.

## Command line

```
stg                                    start the UI
stg --port 8080 --no-open              another port, do not open a browser
stg run campaign.yaml --report out.html
stg run campaign.yaml --csv out.csv --json out.json --theme retro
stg runs                               list stored runs
stg compare 3 5 --csv changes.csv      what changed between two runs
stg categories                         print the category bundles as YAML
stg paths                              where STG keeps its files
```

`stg run` exits with 0 on success, 1 on error, 2 if any expected verdict
failed, and 130 if interrupted, so it fits into scripts. A campaign with a
port scan also needs `--confirm-portscan`.

Build a campaign in the UI and use **Download YAML**, or start from
[examples/campaign.yaml](examples/campaign.yaml).

## Files and settings

Run `stg paths` to see the exact locations on your machine.

| What | Linux | macOS | Windows |
|---|---|---|---|
| Settings (`config.yaml`), category overrides | `~/.config/stg` | `~/Library/Application Support/stg` | `%AppData%\stg` |
| Results database, screenshots | `~/.local/share/stg` | `~/Library/Application Support/stg` | `%LocalAppData%\stg` |

`STG_CONFIG_DIR` and `STG_DATA_DIR` override these.

Useful settings:

- **Custom token**: a unique string you add to your block and warning
  replacement messages. It is the most reliable way to recognise them.
- **Limits**: most requests at once, most browser tabs, requests per minute,
  and a total bandwidth cap (2 GB by default) that stops a campaign.
- **Extra signature files**: YAML rules for other vendors. The built-in
  Fortinet rules in `assets/signatures/fortinet.yaml` show the format.
- **URL categories**: edit, import, export or reset the ten bundles.

The UI has two themes, Clean and Retro. They are the same pages with
different styling, and verdicts always carry an icon and a label as well as a
colour.

## Troubleshooting

- **Only Hit mode is offered.** No browser was found. Install Chrome,
  Chromium or Edge, or set **Browser path** in Settings.
- **"The STG browser profile is already in use."** Another STG is running a
  browser campaign. Stop it first.
- **Everything shows Allowed.** Check the shield: the tunnel is probably down.
- **`stg.localhost` does not open.** Use the `http://127.0.0.1:<port>/`
  address printed at start-up.
- **Chromium installed as a snap (Ubuntu).** STG keeps its browser profile
  under `~/snap/chromium/common/`, because the snap cannot use other folders.

## Building from source

Needs Go only. No Node, no C compiler.

```
make build      # bin/stg for this machine
make test       # unit tests and the local block-page simulator
make cross      # dist/ binaries for linux, macOS and Windows
make snapshot   # release archives with GoReleaser (needs a git repository)
```

`go test -short ./...` skips the tests that need an installed browser.

## Licence

STG is released under the [MIT License](LICENSE).

The embedded fonts (Inter, VT323, Press Start 2P) are under the SIL Open Font
License; the licence texts are in `third_party/fonts/`.
