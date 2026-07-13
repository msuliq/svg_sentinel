# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `SvgSentinel.scan` and `SvgSentinel.safe?`.
- `SvgSentinel.sanitize` rewrites an SVG into a safe one (allowlist-based),
  returning the cleaned String, or nil when the threat is structural and
  cannot be rewritten (DTD, use bomb, oversize, malformed, non-<svg> root).
- Detection of scripts, event handlers, javascript:/vbscript:/data: URIs,
  foreign objects, scriptable `data:` media types, nested-`<use>` render
  bombs, and SMIL `<animate>`/`<set>` that target a sensitive attribute
  (an `on*` handler, `href`, or `style`).
- External-reference detection across URI attributes, presentation-attribute
  `url()` (fill, filter, mask, ...), and CSS `url()` and `@import` (both the
  `url()` and string forms).
- DOCTYPE / ENTITY refusal to prevent XXE and entity-expansion attacks.
- Strict profile is an allowlist: elements outside a conservative static-SVG
  set are reported (`:disallowed_element`). A general profile keeps every
  security check but drops the cosmetic ones.
- Findings carry a `severity` (`:critical` / `:warning`), a `category`
  (`:security` / `:policy`), and the element `path` where they occurred.
  `Result#security_findings` / `Result#policy_findings` filter by category.
- Rendering context: `scan(svg, context:)` re-rates findings for how the SVG
  will be used. `:inline` (default) and `:standalone` keep full severity;
  `:img` and `:css_background` downgrade scripting/external findings that a
  browser runs inert in secure-static mode. XXE, use bombs, and size limits
  are never downgraded.
- Hostile-input hardening: input is normalised to valid UTF-8 (invalid bytes
  become a `:malformed` finding, never an exception); a hard byte cap
  (`hard_max_bytes`) and streaming structural limits (`max_depth`, `max_nodes`,
  `max_attributes`) refuse pathological payloads before the tree parser runs.
- Configuration via `.svg_sentinel.yml` (auto-discovered, or `--config PATH`):
  profile, context, limits, per-code `severity` overrides, and `disabled`
  codes.
- `svg_sentinel` command-line tool with CI-friendly exit codes (0 safe,
  1 unsafe, 2 error), STDIN support, `--sanitize`, `--context`, and
  `--format text|json|sarif` (SARIF 2.1.0 for GitHub code scanning).
- A YAML payload corpus (`spec/fixtures/payloads.yml`) of known XSS/XXE
  vectors and benign controls, plus a differential-oracle harness that
  cross-checks against a real renderer when `SVG_SENTINEL_ORACLE` is set.

### Robustness

- A size/structural limit of `0` (or negative) means "disabled" everywhere,
  decided in one place, so config, CLI, and library agree.
- `scan` and `sanitize` convert a stack overflow from pathologically nested
  input into a finding / nil instead of raising, even with limits disabled.
- A malformed or non-mapping `.svg_sentinel.yml` raises `SvgSentinel::ConfigError`
  (CLI: a clean message and exit 2) instead of leaking a Psych stack trace.
- CLI gained `--max-attributes`; config discovery from the working directory
  is documented as a trust boundary for security-gate use.
