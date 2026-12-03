# Version Bump Checklist

When bumping the version, update ALL of these files:

## Product crate versions (package version)
- [ ] `lorica/Cargo.toml` - `version`
- [ ] `lorica-api/Cargo.toml` - `version`
- [ ] `lorica-metrics/Cargo.toml` - `version` (follows product since v1.6.0)
- [ ] `lorica-config/Cargo.toml` - `version`
- [ ] `lorica-dashboard/Cargo.toml` - `version`
- [ ] `lorica-bench/Cargo.toml` - `version`
- [ ] `lorica-worker/Cargo.toml` - `version`
- [ ] `lorica-command/Cargo.toml` - `version`
- [ ] `lorica-shmem/Cargo.toml` - `version`
- [ ] `lorica-geoip/Cargo.toml` - `version` (follows product since v1.4.0)
- [ ] `lorica-challenge/Cargo.toml` - `version` (follows product since v1.4.0)
- [ ] `lorica-waf/Cargo.toml` - `version` (first-party; follows product since v1.6.0)
- [ ] `lorica-notify/Cargo.toml` - `version` (first-party; follows product since v1.6.0)
- [ ] `lorica-acme/Cargo.toml` - `version` (first-party; follows product since v1.6.0)
- [ ] `lorica-cluster/Cargo.toml` - `version` (first-party; follows product since v1.7.0)
- [ ] `lorica-mcp/Cargo.toml` - `version` (first-party; follows product since v1.9.0)
- [ ] `lorica-automation-policy/Cargo.toml` - `version` (first-party; follows product since v1.9.0)
- [ ] `lorica-adcs/Cargo.toml` - `version` (first-party; follows product since v1.10.0)
- [ ] `lorica-fleet/Cargo.toml` - `version` (first-party; follows product since v1.11.0)
- [ ] `lorica-stream/Cargo.toml` - `version` (first-party; follows product since v1.11.0)

## Internal dependency references (cross-crate deps)
- [ ] `lorica/Cargo.toml` - lorica-config, lorica-api, lorica-adcs, lorica-bench, lorica-worker, lorica-command, lorica-cluster, lorica-fleet, lorica-stream, lorica-shmem, lorica-geoip, lorica-challenge, lorica-waf, lorica-notify, lorica-mcp, lorica-automation-policy versions
- [ ] `lorica-api/Cargo.toml` - lorica-acme, lorica-adcs, lorica-config, lorica-dashboard, lorica-bench, lorica-cluster, lorica-fleet, lorica-stream, lorica-metrics, lorica-waf, lorica-notify, lorica-mcp, lorica-automation-policy versions
- [ ] `lorica-config/Cargo.toml` - lorica-automation-policy version
- [ ] `lorica-mcp/Cargo.toml` - lorica-automation-policy version
- [ ] `lorica-fleet/Cargo.toml` - lorica-cluster, lorica-config versions
- [ ] `lorica-stream/Cargo.toml` - lorica-config, lorica-worker, lorica-shmem versions
- [ ] `lorica-bench/Cargo.toml` - lorica-config, lorica-metrics, lorica-notify versions
- [ ] `lorica-notify/Cargo.toml` - lorica-metrics version
- [ ] `Cargo.lock` - the product crates' own entries. The next `cargo build`
      rewrites them from the manifests; commit them with the bump, since a
      lockfile left at the old version is rewritten by the first build after
      the merge

## Frontend and API spec
- [ ] `lorica-dashboard/frontend/package.json` - `version`
- [ ] `lorica-dashboard/frontend/package-lock.json` - the root `version`, twice: once at the top of the file and once in the `packages.""` entry (`pnpm-lock.yaml` does not record it). **Do not blind-replace**: a dependency can carry the same version string (at 1.7.0 it was `node_modules/esquery`), so replace the two root entries and leave the rest.
- [ ] `lorica-api/openapi.yaml` - `version`
- [ ] `lorica-api/openapi-automation.yaml` - `version` (added in v1.8.0; it is a
      second spec with its own `info.version`, easy to leave behind)

## Documentation
- [ ] `README.md` - version badge
- [ ] `docs/roadmap.md` - the roadmap table: the shipped row moves to
      `Shipped`, and the next version gets its own row
- [ ] `CONTRIBUTING.md` - the test counts and the version that opens their
      paragraph ("At x.y.z the two product-crate steps run ...", under
      "Running Tests"), and the two test badges in `README.md`: recount
      them as "Drift checks" below says
- [ ] `CHANGELOG.md` - move `[Unreleased]` to `[x.y.z] - YYYY-MM-DD`
- [ ] `SECURITY.md` - the supported line in "Supported Versions", on a minor or
      major bump. It said `1.7.x` until 1.11.0 because nothing on this list
      pointed at it
- [ ] `COMPARISON.md` - the `Last updated` line (date and version), and any
      table row the cycle moved. It sat at v1.6.0 until v1.8.0 because nothing
      on this list pointed at it: a feature comparison ages silently, no test
      fails and no reader of the repo can tell it is two releases behind

## Packaging
- [ ] `dist/rpm/lorica.spec` - `Version` field

## NOT bumped (forked crates stay at their own version)
- lorica-core, lorica-proxy, lorica-http, lorica-error, lorica-pool,
  lorica-timeout, lorica-header-serde, lorica-runtime, lorica-ketama,
  lorica-lb, lorica-cache, lorica-memory-cache, lorica-lru, lorica-limits,
  lorica-tls, tinyufo

## Shared-memory layout versions (NOT bumped with the product)

`lorica-shmem` carries one layout version per region, each checked by
every process that maps that region. Neither follows the product version,
and neither moves because the other did:

- `LAYOUT_VERSION` (`lorica-shmem/src/region.rs`): the WAF region, which
  since v1.11.0 also carries the published stream breaker states. Bumped
  on any change to `WAF_SLOTS` or `BREAKER_SLOTS`, to the layout of
  `SharedRegion` or of its tables, or to the ABI of `Slot` or
  `BreakerCell`.
- `STREAM_CAPS_LAYOUT_VERSION` (`lorica-shmem/src/stream_caps.rs`, since
  v1.11.0): the stream-caps region. Bumped on any change to its header,
  its parts, their order or the ABI of its cells.

At release time, check whether the cycle changed either layout and, if it
did, that the matching constant moved in the same commit. Bumping one
without a layout change only makes its check lie. The current values live
in the constants; this file does not repeat them.

## Release tag (signed)

Once the release commit is on `main`, the tag is **annotated and GPG-signed**.
Never lightweight, never unsigned.

**Cut it from the `Tag Release` workflow**, not from a workstation. Run it
from the Actions tab with the version (no leading `v`); it checks that
`lorica/Cargo.toml` already says that version, signs the tag with the project
key, verifies the signature against the published public key before pushing
anything, and pushes. The push is what starts the release pipeline.

The reason it lives there: the key's passphrase exists only as a repository
secret, and nobody holds a readable copy, so a job with access to that secret
is the only place the tag can be signed. See the note at the end of this
section.

The local form stays documented for whoever holds the passphrase:

```bash
git tag -s -a vX.Y.Z -m "vX.Y.Z: <merge commit subject, without the PR number>"
git push origin vX.Y.Z
```

The key is `B6E37EA916841674` (`Rwx-G (Lorica Project on Github)`): the same
key CI uses to sign the `.deb` and `.rpm`, and the same one published at
`docs/lorica-signing-key.asc` so operators can verify those packages. Signing
the tag extends that chain back from the artifact to the commit it was built
from.

Set once per clone, so the flag is not something to remember:

```bash
git config user.signingkey B6E37EA916841674
git config tag.gpgsign true
```

Enforcement lives in the `verify-tag` job of `.github/workflows/ci.yml`: on a
`v*` tag push it imports the published key and the Release job does not run
unless the tag is an annotated object carrying a good signature from that key.

Tags up to and including `v1.7.2` predate this and are unsigned; `v1.6.0` is
lightweight, and the signature visible on it belongs to GitHub's web-flow key
on the squash-merge commit it points at, not to the project key. v1.7.3 was
never tagged (its content ships in v1.7.4), so signed tags start at `v1.7.4`.

**Why the workflow exists.** The passphrase for `B6E37EA916841674` is in the
repository secrets as `GPG_PASSPHRASE` and in no other place anyone can read:
the local copy was lost, and GitHub secrets cannot be read back. CI has used
it on every release to sign the `.deb` and `.rpm`, so the key still works;
what no longer exists is a person able to sign at a terminal. Two consequences
worth stating rather than discovering:

- the project's ability to sign now depends on a secret nobody can read. If
  GitHub loses it, or something needs signing outside CI, that ability is
  gone. Rotating to a key whose passphrase is held somewhere readable is the
  only state where this cannot recur, and it is worth scheduling.
- the old public key must stay published whatever happens next, because every
  release from v1.2.0 to v1.7.2 is signed with it and those signatures are
  what operators verify.

`Tag Release` needs two things configured, once:

- a `release` environment with required reviewers. Without them the gate is a
  label, and anyone who can run a workflow can mint a tag signed by the
  project key, which is a larger power than merging.
- a `RELEASE_TAG_TOKEN` secret: a fine-grained PAT with `Contents: write` on
  this repository. A tag pushed with the default `GITHUB_TOKEN` starts no
  workflow run, so the release pipeline would never fire and the tag would sit
  there alone. The workflow refuses to start without it rather than producing
  that silence.

## Drift checks (v1.5.2 audit M-15)

A handful of user-visible numbers live in code AND in marketing-style docs, and the docs have drifted twice in the past. Re-run these greps when editing `lorica-waf/` or bumping the version, and update the docs if the numbers moved :

```bash
# Test counts quoted in CONTRIBUTING.md (the paragraph after the
# commands under "Running Tests": product-crate steps, forked-crate
# step, rustls build, Vitest cases and files, and the next paragraph's
# end-to-end binary count). Nothing else quotes them. They drift every
# cycle that adds a test and nothing recomputes them. Sum the per-binary
# results rather than trusting the last edit.
#
# The product-crate figure is written TWICE, in that paragraph and in
# the `Lorica%20Tests-N` shields badge at the top of README.md, and the
# forked figure twice too, in the paragraph and in the
# `Pingora%20Tests-N` badge. The badges are the ones that get
# missed: the product badge was left behind three separate times during
# the v1.9.0 cycle, and the forked badge and comment disagreed at its
# end. Grep for the OLD numbers after editing, not for the new ones,
# and expect zero hits:
#   grep -n '<old count>' README.md CONTRIBUTING.md
# The figures are those of the CI `Test` job's own steps, whose crate
# lists CONTRIBUTING.md prints rather than copies: the product figure sums the
# product-crate step and the binary-crate step, the forked figure is the
# forked-crate step alone (the rustls build, quoted on its own, reruns
# most of `lorica-core`'s and `lorica-lb`'s tests). Run each step and sum
# its per-binary results:
grep -E '^\s+run: cargo test' .github/workflows/ci.yml | sed -E 's/^\s+run: //'
<one step> 2>&1 \
  | grep -oE 'test result: ok\. [0-9]+ passed' | grep -oE '[0-9]+' \
  | python3 -c 'import sys; print(sum(int(x) for x in sys.stdin))'
# `ls lorica/tests/*.rs | wc -l` counts the end-to-end binaries. The
# Vitest figure is the last lines of `npx vitest run` ("Test Files" and
# "Tests"). A package named in a step is case-sensitive: `-p TinyUFO`,
# not `-p tinyufo`.

# WAF rule count (code = 49 today : 46 general in `RuleSet::rules` +
# 3 header-scoped in `RuleSet::header_scoped` since v1.5.2 H-3).
# Authoritative source is `lorica-waf/src/rules.rs` ; one
# `description: "..."` per rule struct (both vecs).
grep -c 'description: "' lorica-waf/src/rules.rs
grep -rn 'OWASP-inspired\|OWASP CRS' README.md COMPARISON.md docs/
# The dashboard tour quotes the count without naming OWASP:
grep -n '[0-9]\+ WAF rules\|[0-9]\+ rule toggles' docs/dashboard.md

# Crate counts quoted in README.md and CONTRIBUTING.md ("a Rust
# workspace with N crates: F forked from Cloudflare Pingora and P
# product crates"). They drift the day a workspace member is added and
# nothing recomputes them. Derive all three rather than editing one:
# a forked crate is pinned below the product line, a product crate
# follows it. `tinyufo` is forked and carries its own upstream version,
# so counting "not 0.1.0" as product is wrong by one.
for d in $(sed -n '/^members = \[/,/^]/p' Cargo.toml \
    | grep -o '"[^"]*"' | tr -d '"'); do
  printf "%-22s %s\n" "$d" \
    "$(grep -m1 '^version' "$d/Cargo.toml" | cut -d'"' -f2)"
done | sort -k2
grep -n 'workspace with .* crates' README.md CONTRIBUTING.md

# IP blocklist size (~80k today, sourced from Data-Shield IPv4
# Blocklist). The ~80k figure tracks the upstream feed ; if a
# major refresh moves the count by an order of magnitude, the
# docs follow.
grep -rn '80k\|800k\|known malicious IPs' README.md docs/ CHANGELOG.md
```

Past drifts caught by this audit :
- threat-model.md said `18 rules` and `800k+ IPs` for ~6 months while code was `49` and `~80k`.
- source-tree.md said `18 OWASP-inspired regex rules` and `800k+ IPs` (same shape).
- hardening-guide.md said `800k+`.

CHANGELOG entries are immutable history (a v1.0.0 entry that says `39 rules` is correct - that was the count then) and stay as written.
