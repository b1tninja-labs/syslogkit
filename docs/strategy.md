# Strategy

The completeness matrix is [../ROADMAP.md](../ROADMAP.md). This document is *why* the rows
are ordered the way they are, and the rules that order has to respect.

## The constitution

1. **The core is the specification implementation.** `syslogkit/` holds codecs, state machines
   and the vocabulary of syslogkit. New core code appears when a document defines the
   behaviour, or when an ordering rule with no document earns an explicit convention label.
2. **Sans-IO before sockets.** Anything decidable from data plus a clock is implemented
   without touching a socket, so every timeout, retry and rollover is testable without
   sleeping or networking.
3. **Dependency-free by default.** An exception needs a sentence in README.md explaining why
   the rule was broken, and a floor with no ceiling.
4. **Positioning is correctness and legibility, not throughput.** The incumbents in this
   corner are usually stale, untyped, or welded to a product. This is the implementation that
   says how it knows what it claims.
5. **Every answer carries its provenance.** Verified or cached, which document, refused or
   believed. An answer without provenance is a guess with a confident type.

## The three tiers

| Tier | Home | Contents | Rule |
|---|---|---|---|
| Core | `syslogkit/` | codecs, state machines, policy objects | RFC-cited or convention-labelled |
| Apps | `syslogkit/apps/` | reusable assemblies that compose core | no new protocol surface |
| Examples | `examples/` | one runnable script per use case | configures; never restates logic |

## Interface grammar

One engine, three drives, never parallel implementations:

- **await** -- the native asyncio surface.
- **blocking** -- a facade owning a private loop, so a call from inside a caller's running
  loop works instead of deadlocking.
- **callback** -- plain callables, no third-party promise type.

## Naming

One string everywhere: the distribution, the import and the console script. A name that
means one thing in the installer, in `import` and on `PATH` is the only arrangement that
cannot surprise anyone, and it is also why this project does not sit one edit away from a
project that already exists.

## The one runtime dependency

`idnawire` (D:\code\idnawire, IDNA 2008, standard library only) is the only runtime dependency, added
for `tls.name_matches`. RFC 5425 sec. 5.2 requires a locally configured internationalized host name to
be converted "to the ASCII Compatible Encoding (ACE) format for performing comparisons, as specified
in Section 7 of [RFC5280]"; RFC 5280 sec. 7 was moved to IDNA 2008 (RFC 5890) by RFC 8399 and now by
RFC 9549. The standard library cannot do that: its `idna` codec is IDNA 2003, which maps U+00DF to
"ss" (so `faß.de` equals `fass.de`), splits a name at U+3002 and maps full-width letters, and a
certificate name that IDNA 2008 keeps apart then matches. Writing a second IDNA implementation here
would be the failure the portfolio has one home for the conversion to avoid. The dependency is
unpublished, so it resolves from the sibling checkout (`pythonpath` and `mypy_path` in
`pyproject.toml`) and CI checks it out into `.deps/`, as pkix and registrata do. A floor with no
ceiling applies once it publishes.
