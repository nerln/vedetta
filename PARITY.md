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
| Twitter / X | twitter-cli + cookie | credential slot exists, no channel yet | `vedetta auth set twitter` stores it; the read channel is unwritten. |
| Instagram / Facebook | OpenCLI + Chrome session | ✗ | Both require a live browser session. A credential slot exists for Instagram. |
| LinkedIn | `mcp-server-linkedin` | credential slot only | Same. |
| XiaoHongShu | OpenCLI / MCP + Docker | ✗ | Needs the Docker container or a controlled Chrome session. Out of scope for a zero-dependency tool. |
| Xueqiu | cookie | credential slot only | Channel unwritten. |
| Xiaoyuzhou podcast | Groq/OpenAI Whisper | ✗ | Requires a paid transcription key. |
| V2EX search | ✅ | ✗ (`v2ex_hot` only) | Measured: V2EX exposes no public search. `/api/search` and `/api/topics/search.json` return 404, the v2 API returns 401 without a personal token, and the site delegates search to `sov2ex.com`. Refuses with that explanation rather than filtering the hot list and calling it search. |

The pattern: everything that needs only a public endpoint is covered and then
some. Everything still missing needs either a live browser session, a Docker
container, or a paid key — the three things this tool exists to avoid.

## The one thing that is not a tradeoff

Both tools pour third-party text into an agent's context. Only one of them
marks it. That is the whole reason this exists, and no amount of platform count
substitutes for it.
