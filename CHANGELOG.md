# Changelog

All notable changes to this project are written here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `CheckRequest.Context` (`Kind`, `Title`, `Parent`) says what the content replies to or belongs to. The API gives it to the AI stage as a hint. The SDK cuts the values to the API limits on a character boundary, cleans `Kind`, and sends nothing when the context is empty. New constants `ContextForumReply`, `ContextComment`, `ContextEmail` and `MaxContext*Bytes`.
- `CheckRequest.Signals` (`*ClientSignals`) sends optional declared form/account context in `Check` and in batches. Pointer fields keep an omitted field distinct from a real `false` or `0`; `nil` or an empty `ClientSignals` omits the object. The backend emits `CLIENT_*` symbols at weight 0 and never changes the score or verdict.
- `Result.Degraded` and `Result.MissingStages` expose the partial-verdict fields from `/scan/check` and `/scan/batch`. They are false/empty when an older server or skipped result does not send them.

### Fixed

- `CheckRequest.Content`, `Context.Title` and `Context.Parent` with invalid UTF-8 are repaired before being cut to the API byte limits. Previously `json.Marshal` replaced bad bytes with U+FFFD after the cut, which could push the encoded request over the limit. `Context.Title` and `Context.Parent` that contain only whitespace are now omitted like in the PHP SDK. Valid UTF-8 produces the same payload as before.

## [0.2.0] - 2026-12-19

### Added

- `CheckRequest.DisabledChecks` (`disabled_checks`) turns off the `rbl` or `ai` check for an item, in `Check` and in batches. Use the `CheckRBL` and `CheckAI` constants. The field is left out when empty, so the default is the same as before. The SDK returns `ErrInvalidRequest` for an unknown or repeated value.

## [0.1.1] - 2026-12-01

- Refer to the [Spamtroll limits and quotas FAQ](https://spamtroll.io/faq#limits) for current scan allowances and reset times.

## [Unreleased]

### Changed
- The README and the `SubmitFeedback` comment no longer state the feedback limits. They change with the plan, so both now link to the [FAQ](https://spamtroll.io/faq#limits).

### Added
- First version of the SDK, with no dependencies outside the standard library.
- `Check` and `CheckOrHam` for `POST /scan/check`.
- `CheckBatch` and `CheckBatchOrHam` for `POST /scan/batch`.
- `SubmitFeedback` for `POST /scan/feedback` and `Status` for `GET /scan/status`.
- Fail-open results: every problem gives a skipped result with a reason in `SkipCategory`.
- `Result.NormalizedScore()` and `WithScoreDenominator`: the score as a number from 0 to 1,
  the same as `getSpamScore()` in the PHP SDK.
- Retries with a total time budget, an `Idempotency-Key` on every POST, no redirects
  and a 1 MiB limit for answers.
