# Parity with agent-reach

An honest accounting, because "safer" is easy to claim by simply doing less.

`agent-reach` advertises 15 platforms. The table below is what vedetta covers,
what it does not, and — where it does not — whether that is a deliberate
tradeoff or a gap still open.

## Covered

| Capability | agent-reach | vedetta | Notes |
|---|---|---|---|
| Web search | Exa (API key, free tier) | `search` | DuckDuckGo lite → Mojeek fallback. **No key at all.** |
| Read any web page | Jina Reader | `web` | Direct fetch. agent-reach routes every URL you read through `r.jina.ai`, a third party that therefore sees your whole reading list. |
| RSS / Atom | feedparser | `feed` | Stdlib parser; documents declaring XML entities are refused. |
| GitHub | `gh` CLI | `repo`, `repos` | Facts + README, fenced. Optional token only raises rate limits. |
| Hacker News | — | `hn`, `hn-item` | agent-reach has no HN. Threads come with their comment tree. |
| Stack Exchange | — | `so` | With answer bodies. Not in agent-reach. |
| Lobsters | — | `lobsters` | Not in agent-reach. |
| V2EX | ✅ | `v2ex` | Hot topics. See gaps for search. |
| Scholarly papers | — | `papers` | OpenAlex. Not in agent-reach. |
| PyPI / npm / crates | — | `pypi`, `npm`, `crates` | Not in agent-reach at all, and the most useful thing here for vetting a dependency: `npm` reports `has_install_scripts`. |
| Reddit | OpenCLI / rdt-cli + cookie | `reddit` | Needs `vedetta auth set reddit`; Reddit refuses anonymous clients for both tools. |
| Twitter / X | twitter-cli + browser cookies | `tweet`, `x` | **Anonymous.** Single tweets via the endpoint X's own embed widget uses; timelines via the syndication host. No cookies needed at all. |
| YouTube | yt-dlp | `yt`, `yt-info` | Metadata is anonymous. **Transcript text needs `yt-dlp` already on the machine** — see the note below. |
| Bilibili | bili-cli | `bili` | Video search. Needs `Referer` + a `Mozilla/5.0`-prefixed UA — not the `buvid3` cookie the folklore calls for. See the throttling note. |
| Wikipedia | — | `wiki` | Not in agent-reach. |

## Deliberately not covered

These are choices, not oversights.

| Capability | Why not |
|---|---|
| **Installing upstream tools** | agent-reach's main job is installing `twitter-cli`, `mcporter@latest`, `bili-cli`, `opencli`, `mcp-server-linkedin@latest` and a Docker image. Each is a separate maintainer with write access to your machine. vedetta installs nothing and depends on nothing. |
| **Reading browser cookie stores** | agent-reach extracts cookies from Chrome, Firefox, Edge, Brave and Opera. vedetta reads no browser profile; you paste a value in, one platform at a time. A test asserts no module learns to. |
| **Writing anything** | No posting, commenting, liking or following. `fetch()` has no `method` parameter, so the write path does not exist to be tricked into running. agent-reach also targets reads only, but nothing in its structure prevents a write being added. |
| **Self-update** | agent-reach's skill tells the agent to fetch `docs/update.md` and follow it after every task. vedetta has no update command; `git pull` is your update command, and you can read the diff. |

## Still open

Named plainly rather than buried.

| Capability | agent-reach | vedetta | Status |
|---|---|---|---|
| Instagram / Facebook | OpenCLI + Chrome session | ✗ | Both require a live browser session. A credential slot exists for Instagram; the channel is unwritten. |
| LinkedIn | `mcp-server-linkedin` | credential slot only | Same. |
| XiaoHongShu | OpenCLI / MCP + Docker | ✗ | Needs the Docker container or a controlled Chrome session. Out of scope for a zero-dependency tool. |
| Xueqiu | cookie | credential slot only | Channel unwritten. |
| Xiaoyuzhou podcast | Groq/OpenAI Whisper | ✗ | Requires a paid transcription key. |
| V2EX search | ✅ | ✗ (`v2ex` hot only) | Measured: V2EX exposes no public search. `/api/search` and `/api/topics/search.json` return 404, the v2 API returns 401 without a personal token, and real search is delegated to `sov2ex.com`. Refuses with that explanation rather than filtering the hot list and calling it search. |

The pattern: everything reachable through a public endpoint is covered, and in
several places agent-reach has nothing at all — Stack Exchange, Lobsters,
Wikipedia, OpenAlex, and the three package registries that make dependency
vetting possible. What is still missing needs a live browser session, a Docker
container, or a paid key: the three things this tool exists to avoid.

`vedetta doctor` currently reports **15 of 16 sources reachable**, with Reddit
the only block — and it names the command that lifts it.

## The YouTube caveat, stated plainly

`vedetta yt-info` is fully anonymous: the watch page returns title, channel,
duration and view count to a plain request.

`vedetta yt` — the transcript text — is not. YouTube still lists the caption
tracks in that same page, but fetching a track's `baseUrl` returns
**HTTP 200 with `Content-Length: 0`**: not a refusal, an empty success. That
holds across `fmt=json3`, `fmt=vtt`, `fmt=srv3` and the bare XML form, with and
without a browser User-Agent or Referer, on every video tried. The signed URL
carries no `pot` proof-of-origin token, which YouTube now mints inside its own
JS runtime; nothing in the standard library can produce one.

So transcripts fall through to `yt-dlp` **if it is already installed**, invoked
read-only with an argument list, `--skip-download --no-config`, and a timeout.
vedetta does not install it and never will — if it is absent you get a clear
refusal explaining how to install it yourself. `meta["transcript_via"]` always
reports which path ran, so you are never guessing.

This is the one place vedetta depends on something outside its own source, and
it is optional, external, and disclosed rather than silently assumed.

## The Bilibili throttling note

`bili` works — verified live, returning real results with `total: 1000`. The
fix was header-only: `api.bilibili.com` answers a plain request with HTTP 412
`request was banned`, and needs *both* a `Referer` and a User-Agent beginning
`Mozilla/5.0`. Notably the UA does not have to be a browser's, so vedetta still
identifies itself honestly rather than impersonating Chrome.

Bilibili's gateway then rate-limits per IP, and it is sticky: after a burst of
development probing, this machine has been serving 412 for that host well past
the point where a per-minute limit would have reset. Nothing to fix in the
code — it is the same 412, now meaning "this address, for a while" rather than
"these headers". Expect it to come back on its own or from another network.

## The one thing that is not a tradeoff

Both tools pour third-party text into an agent's context. Only one of them
marks it. That is the whole reason this exists, and no amount of platform count
substitutes for it.
