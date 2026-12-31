# Spamtroll Go SDK

Maintained by [Przemek Peron](https://github.com/przemekperon).

[![CI](https://github.com/spamtroll/spamtroll-go-sdk/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/spamtroll/spamtroll-go-sdk/actions/workflows/ci.yml)
[![Vulnerability check](https://github.com/spamtroll/spamtroll-go-sdk/actions/workflows/vulncheck.yml/badge.svg?branch=main)](https://github.com/spamtroll/spamtroll-go-sdk/actions/workflows/vulncheck.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/spamtroll/spamtroll-go-sdk.svg)](https://pkg.go.dev/github.com/spamtroll/spamtroll-go-sdk)
[![License: MIT](https://img.shields.io/github/license/spamtroll/spamtroll-go-sdk)](LICENSE)

Go client for the [Spamtroll](https://spamtroll.io) spam detection API. It has
no dependencies outside the standard library and needs Go 1.22 or newer.

```bash
go get github.com/spamtroll/spamtroll-go-sdk
```

## Scan limits

See [Limits and quotas](https://spamtroll.io/faq#limits) for current scan allowances, reset times and
request limits.

## Quick start

```go
package main

import (
	"context"
	"log"

	spamtroll "github.com/spamtroll/spamtroll-go-sdk"
)

func main() {
	client := spamtroll.NewClient("your-api-key")

	res := client.CheckOrHam(context.Background(), &spamtroll.CheckRequest{
		Content:   "Buy cheap pills now!!!",
		Source:    spamtroll.SourceComment,
		IPAddress: "203.0.113.5",
	})

	if res.Skipped {
		log.Printf("scan skipped (%s): %v", res.SkipCategory, res.Err)
	}
	if res.ShouldBlock() {
		// reject the content
	} else if res.ShouldModerate() {
		// hold it for review
	}
}
```

## Context

A short reply can be fine in one place and spam in another. "Thanks, that
worked!" under a real question is normal, but the same words under a thread
about something else are not. Tell the API what the content belongs to with
`Context`:

```go
res := client.CheckOrHam(ctx, &spamtroll.CheckRequest{
	Content: post.Body,
	Source:  spamtroll.SourceForum,
	Context: &spamtroll.Context{
		Kind:   spamtroll.ContextForumReply,
		Title:  thread.Title,
		Parent: thread.FirstPost, // or the post being answered
	},
})
```

All three fields are optional: `Kind` (a short lowercase word, such as
`forum_reply`, `comment` or `email`), `Title` (the thread, the item, or the
e-mail subject, for example "Photo published on example.com") and `Parent` (the
text being replied to). The SDK repairs invalid UTF-8 and cuts long values to the API limits (32 bytes, 500
bytes and 8 KB), cleans `Kind`, and omits blank `Title` or `Parent`, so a
long thread never makes a scan fail.

Only the AI stage reads the context, and only when the other checks cannot
decide. It is a hint: it never makes spam safe. The text is treated as untrusted,
like `Content`. It needs a backend that supports it; an older backend ignores the
field.

## Fail-open

An integration must never block real users because Spamtroll has a problem.
`CheckOrHam` and `CheckBatchOrHam` never return an error. If the API key is
missing, the network is down, the answer is wrong or the quota is used up, you
get a result with `Skipped` set to `true`. A skipped result is never blocked:
`ShouldBlock()` returns `false` and `IsSafe()` returns `true`.

Use `SkipCategory` and `Err` to write the reason to your log. The categories are
`not_configured`, `auth`, `quota`, `rate_limit`, `rejected`, `redirected`,
`transport` and `no_verdict`.

If you want to handle errors yourself, use `Check`, `CheckBatch`,
`SubmitFeedback` and `Status`. `SubmitFeedback` and `Status` return an error for
every problem. `Check` and `CheckBatch` follow the PHP SDK:

- When the API answered but gave no verdict (402, 403, 429, another 4xx, a
  redirect, or a body that is not a verdict), you get a skipped result and a
  `nil` error. For `CheckBatch` every item is skipped.
- When the call itself failed (no API key, 401, 5xx, a network error or an
  invalid request), you get an error, and an `*APIError` when the API answered
  with a failure status:

```go
res, err := client.Check(ctx, req)
var apiErr *spamtroll.APIError
if errors.As(err, &apiErr) {
	log.Printf("API error %d %s (request %s)", apiErr.StatusCode, apiErr.Code, apiErr.RequestID)
}
```

If you get an error, let the content through.

## Score

`Result.SpamScore` is the raw score from the API. It has no upper limit, and
the API counts about 15 as spam. `Result.NormalizedScore()` gives a number from
0 to 1 (the raw score divided by 30, at most 1), which is the same as
`getSpamScore()` in the PHP SDK. Change the divisor with
`WithScoreDenominator`. Show the score to people if you like, but let `Status`
decide what to do with the content.

## Scanning many items

```go
results := client.CheckBatchOrHam(ctx, []spamtroll.CheckRequest{
	{Content: "first comment"},
	{Content: "second comment"},
})
for i, r := range results {
	if r.ShouldBlock() { /* item i is spam */ }
}
```

A batch can have up to 100 items and the API counts it as one scan for your
scan quota. The results are in the same order as the items. If the API could
not scan one item, that item is a skipped result and the others are normal.

## Turning off checks

By default every check runs. To turn off one check for an item, set
`DisabledChecks`. The allowed values are `spamtroll.CheckRBL` (`"rbl"`) and
`spamtroll.CheckAI` (`"ai"`). Use each value at most once.

```go
res := client.CheckOrHam(ctx, &spamtroll.CheckRequest{
	Content:        "hello",
	IPAddress:      "203.0.113.5",
	DisabledChecks: []string{spamtroll.CheckRBL, spamtroll.CheckAI},
})
```

It works the same for each item of a batch. If a value is unknown or repeated,
`Check` and `CheckBatch` return `ErrInvalidRequest` and send nothing. `CheckOrHam`
and `CheckBatchOrHam` return skipped results with `SkipRejected`, as always.

## Declared form signals

`CheckRequest.Signals` is an optional, declared form/account context. Leave a
field `nil` to omit it; a real `false` or `0` is sent. The fields are
`HoneypotFilled`, `FillTimeMs` (0–86400000), `AccountAgeSeconds`
(0–3153600000), `PriorPosts` (0–10000000), `PostsLastHour` (0–10000, not counting the current post) and
`LinkCount` (0–10000). Whole numbers outside a range are sent as-is and treated
by the backend as unknown, never an error.

```go
honeypot := false
fill := int64(4200)
prior := int64(12)
signals := &spamtroll.ClientSignals{
	HoneypotFilled: &honeypot,
	FillTimeMs:     &fill,
	PriorPosts:     &prior,
}

res := client.CheckOrHam(ctx, &spamtroll.CheckRequest{
	Content: "hello",
	Signals: signals,
})
```

The values are unverified and emit informational `CLIENT_*` symbols (category
`form`, weight 0); the server's e-mail domain check can likewise emit
`EMAIL_DISPOSABLE` or `EMAIL_NO_MX` (category `email`, weight 0). None of them
change the score or verdict; read them through `Result.Symbols` if you log
them. Leaving `Signals` nil or empty omits the field, so older integrations
and older servers behave exactly as before.

When a stage fails or panics, the API returns a partial verdict with
`Result.Degraded` set to `true` and the failed stage names in
`Result.MissingStages`. Older servers do not send these fields: `Degraded` is
then `false` and `MissingStages` is empty. `Degraded` does not change the
verdict or fail-open behaviour.

## Moderator feedback

```go
err := client.SubmitFeedback(ctx, &spamtroll.FeedbackRequest{
	SubmissionID: res.SubmissionID,
	CorrectLabel: spamtroll.LabelHam,
})
```

Feedback is limited per API key and per platform each day, and the daily limit depends on your plan. See [Limits and quotas](https://spamtroll.io/faq#limits) for the current numbers. Over a limit the API answers with 429.

## Options

```go
client := spamtroll.NewClient("your-api-key",
	spamtroll.WithTimeout(2*time.Second),      // one attempt, default 3s
	spamtroll.WithMaxRetries(3),               // attempts per call, default 2
	spamtroll.WithTotalBudget(5*time.Second),  // whole call, default 6s
	spamtroll.WithBaseURL("https://api.spamtroll.io/api/v1"),
	spamtroll.WithHTTPClient(myHTTPClient),
	spamtroll.WithUserAgent("my-plugin/1.0"),
)
```

- A call is retried after a network error or a 5xx answer. A POST that got a
  5xx is sent at most twice, with the same `Idempotency-Key`.
- Errors like 401, 402, 422 and 429 are not retried.
- The total budget is exact in this SDK. The PHP SDK can pass it by less than one
  second, because curl takes whole seconds there.
- Redirects are not followed, so your API key is never sent to another host.
- Content longer than 64 KiB is cut on a character boundary before it is sent.
- The client reads at most 1 MiB of an answer.

## Development

```bash
go vet ./...
go test -race ./...
```

## License

MIT. See [LICENSE](LICENSE).
