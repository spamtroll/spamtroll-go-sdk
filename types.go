package spamtroll

import (
	"fmt"
	"math"
	"strings"
	"unicode/utf8"
)

// Source tells the API what kind of content you are scanning.
const (
	SourceForum        = "forum"
	SourceComment      = "comment"
	SourceMessage      = "message"
	SourceRegistration = "registration"
	SourceContactForm  = "contact_form"
	// SourceEmail switches the API to the e-mail model.
	SourceEmail   = "email"
	SourceGeneric = "generic"
)

// Limits of the API.
const (
	// MaxContentBytes is the longest content the API accepts for one item.
	// The SDK cuts longer content on a character boundary.
	MaxContentBytes = 64 * 1024
	// MaxBatchItems is the most items in one batch.
	MaxBatchItems = 100
	// MaxContextKindBytes, MaxContextTitleBytes and MaxContextParentBytes are
	// the longest values the API accepts in a Context. The SDK cuts longer
	// ones on a character boundary, so that a long parent text never makes the
	// whole scan fail.
	MaxContextKindBytes   = 32
	MaxContextTitleBytes  = 500
	MaxContextParentBytes = 8 * 1024
)

// Common values for Context.Kind. Any short lowercase word is allowed.
const (
	ContextForumReply = "forum_reply"
	ContextComment    = "comment"
	ContextEmail      = "email"
)

// Verdicts in Result.Status.
const (
	StatusBlocked    = "blocked"
	StatusSuspicious = "suspicious"
	StatusSafe       = "safe"
)

// Checks that you can turn off with CheckRequest.DisabledChecks.
const (
	// CheckRBL is the check against IP block lists.
	CheckRBL = "rbl"
	// CheckAI is the AI check.
	CheckAI = "ai"
)

// CheckRequest is one item to scan.
type CheckRequest struct {
	// Content is the text to scan. It is required.
	Content string `json:"content"`
	// Source is one of the Source constants. It defaults to SourceGeneric.
	Source string `json:"source,omitempty"`
	// IPAddress is the IP of the author. It is strongly recommended.
	IPAddress string `json:"ip_address,omitempty"`
	Username  string `json:"username,omitempty"`
	Email     string `json:"email,omitempty"`
	// RawMessage is the full RFC 822 message, for real DKIM checks.
	RawMessage string `json:"raw_message,omitempty"`
	// Headers are e-mail headers, such as From and Subject.
	Headers map[string]string `json:"headers,omitempty"`
	// DisabledChecks turns off checks for this item. The allowed values are
	// CheckRBL and CheckAI, each at most once. When it is empty, all checks
	// run. Check and CheckBatch return ErrInvalidRequest for other values.
	DisabledChecks []string `json:"disabled_checks,omitempty"`
	// Context says what the content replies to or belongs to. It is optional.
	// The AI stage uses it to judge whether a short reply fits its topic.
	Context *Context `json:"context,omitempty"`
	// Signals carries optional declared form/account context, read only by
	// the form_signals stage. Nil omits the field, so old requests keep the
	// exact response. A field left nil is omitted; false and 0 are sent.
	// The values are unverified and emit CLIENT_* symbols with weight 0.
	Signals *ClientSignals `json:"signals,omitempty"`
}

// Context describes what the scanned content belongs to. All fields are
// optional. The API treats the text as untrusted, like Content, and uses it
// only as a hint: it never makes a spam message safe.
type Context struct {
	// Kind is a short lowercase word, such as ContextForumReply,
	// ContextComment or ContextEmail. The SDK turns any other character into
	// an underscore and cuts the word to MaxContextKindBytes.
	Kind string `json:"kind,omitempty"`
	// Title names the thread, the item or the e-mail subject, for example
	// "Photo published on example.com".
	Title string `json:"title,omitempty"`
	// Parent is the text being replied to: the first post of a thread, the
	// post the author answers, or the description of the commented item.
	Parent string `json:"parent,omitempty"`
}

// ClientSignals is the optional, declared form/account context.
//
// Every field is a pointer so "omitted" is distinct from a real false or zero.
// The integration asserts these values, Spamtroll cannot verify them. They
// emit CLIENT_* symbols (category "form", hard shadow weight 0) and do not
// change the score or verdict. Whole numbers outside the documented ranges
// are sent as-is and treated by the backend as unknown, never an error:
// honeypot_filled (bool), fill_time_ms (0–86400000), account_age_seconds
// (0–3153600000), prior_posts (0–10000000), posts_last_hour (0–10000, not counting
// the current post) and
// link_count (0–10000).
type ClientSignals struct {
	HoneypotFilled    *bool  `json:"honeypot_filled,omitempty"`
	FillTimeMs        *int64 `json:"fill_time_ms,omitempty"`
	AccountAgeSeconds *int64 `json:"account_age_seconds,omitempty"`
	PriorPosts        *int64 `json:"prior_posts,omitempty"`
	PostsLastHour     *int64 `json:"posts_last_hour,omitempty"`
	LinkCount         *int64 `json:"link_count,omitempty"`
}

func (s *ClientSignals) isEmpty() bool {
	return s == nil || (s.HoneypotFilled == nil && s.FillTimeMs == nil && s.AccountAgeSeconds == nil &&
		s.PriorPosts == nil && s.PostsLastHour == nil && s.LinkCount == nil)
}

func (s *ClientSignals) clone() *ClientSignals {
	c := *s
	if c.HoneypotFilled != nil {
		v := *c.HoneypotFilled
		c.HoneypotFilled = &v
	}
	for _, p := range []**int64{&c.FillTimeMs, &c.AccountAgeSeconds, &c.PriorPosts, &c.PostsLastHour, &c.LinkCount} {
		if *p != nil {
			v := **p
			*p = &v
		}
	}
	return &c
}

// validate checks the values of the request that the API would refuse.
func (r *CheckRequest) validate() error {
	seen := make(map[string]bool, len(r.DisabledChecks))
	for _, name := range r.DisabledChecks {
		if name != CheckRBL && name != CheckAI {
			return fmt.Errorf("%w: disabled check %q must be %q or %q", ErrInvalidRequest, name, CheckRBL, CheckAI)
		}
		if seen[name] {
			return fmt.Errorf("%w: disabled check %q is listed twice", ErrInvalidRequest, name)
		}
		seen[name] = true
	}
	return nil
}

// ContentTruncated reports whether the content is longer than MaxContentBytes.
func (r *CheckRequest) ContentTruncated() bool {
	return len(strings.ToValidUTF8(r.Content, "\uFFFD")) > MaxContentBytes
}

// payload returns a copy of the request that is safe to send.
func (r *CheckRequest) payload() CheckRequest {
	p := *r
	// Copy the list, so a change by the caller cannot alter the payload.
	if len(p.DisabledChecks) > 0 {
		p.DisabledChecks = append([]string(nil), p.DisabledChecks...)
	} else {
		p.DisabledChecks = nil
	}
	if p.Signals.isEmpty() {
		p.Signals = nil
	} else {
		p.Signals = p.Signals.clone()
	}
	if p.Source == "" {
		p.Source = SourceGeneric
	}
	// json.Marshal replaces bytes that are not valid UTF-8 with U+FFFD, so
	// repair them first; otherwise the encoded text can exceed the API limit.
	p.Content = cutBytes(strings.ToValidUTF8(p.Content, "\uFFFD"), MaxContentBytes)
	p.Context = r.Context.payload()
	return p
}

// payload returns a copy of the context that fits the API limits, or nil when
// there is nothing to send. Like the content, it is cut instead of rejected, so
// a long thread never turns a scan into an error.
func (c *Context) payload() *Context {
	if c == nil {
		return nil
	}
	p := Context{
		Kind:   cleanKind(c.Kind),
		Title:  cleanTextField(c.Title, MaxContextTitleBytes),
		Parent: cleanTextField(c.Parent, MaxContextParentBytes),
	}
	if p.Kind == "" && p.Title == "" && p.Parent == "" {
		return nil
	}
	return &p
}

// cleanTextField repairs invalid UTF-8, drops a value that is only whitespace
// like the PHP SDK, and cuts the rest to max bytes without splitting a
// character.
func cleanTextField(s string, max int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if strings.TrimSpace(s) == "" {
		return ""
	}
	return cutBytes(s, max)
}

// cleanKind lowercases a kind and replaces every run of characters the API
// does not allow ([a-z0-9_-], starting with a letter or digit) with one
// underscore.
func cleanKind(kind string) string {
	var b strings.Builder
	gap := false
	for _, r := range strings.ToLower(strings.TrimSpace(kind)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			if gap && b.Len() > 0 {
				b.WriteByte('_')
			}
			gap = false
			b.WriteRune(r)
		case (r == '_' || r == '-') && b.Len() > 0 && !gap:
			b.WriteRune(r)
		default:
			gap = true
		}
	}
	return strings.TrimRight(cutBytes(b.String(), MaxContextKindBytes), "_-")
}

// cutBytes shortens s to at most max bytes without splitting a character.
func cutBytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// Symbol is one rule that matched the content.
type Symbol struct {
	Name        string  `json:"name"`
	Score       float64 `json:"score"`
	Description string  `json:"description,omitempty"`
	Category    string  `json:"category,omitempty"`
}

// scanData is the verdict part of an API answer.
type scanData struct {
	SubmissionID     string   `json:"submission_id"`
	Status           string   `json:"status"`
	SpamScore        float64  `json:"spam_score"`
	PreAIScore       float64  `json:"pre_ai_score"`
	Symbols          []Symbol `json:"symbols"`
	ThreatCategories []string `json:"threat_categories"`
	StagesPassed     []string `json:"stages_passed"`
	DecidingStage    string   `json:"deciding_stage"`
	AIUsed           bool     `json:"ai_used"`
	AIModel          string   `json:"ai_model"`
	AIClassification string   `json:"ai_classification"`
	AIConfidence     float64  `json:"ai_confidence"`
	AIThreatType     string   `json:"ai_threat_type"`
	Degraded         bool     `json:"degraded"`
	MissingStages    []string `json:"missing_stages"`
	ProcessingTimeMs int64    `json:"processing_time_ms"`
}

// Result is the answer to one scan.
//
// A result with Skipped set to true has no verdict. It never blocks anything.
type Result struct {
	// Status is StatusBlocked, StatusSuspicious or StatusSafe. When the scan
	// was skipped it is StatusSafe.
	Status string
	// SubmissionID is needed to send feedback. It can be empty.
	SubmissionID string
	// SpamScore is the raw score from the API. It is open-ended: the API
	// counts a score of about 15 as spam by default. Use Status to decide.
	SpamScore        float64
	Symbols          []Symbol
	ThreatCategories []string
	StagesPassed     []string
	DecidingStage    string
	AIUsed           bool
	AIModel          string
	AIClassification string
	AIConfidence     float64
	AIThreatType     string
	// Degraded is true when at least one stage failed or panicked and the
	// verdict is partial. MissingStages names those stages. Older servers do
	// not send these fields, so Degraded is false and MissingStages is empty.
	Degraded         bool
	MissingStages    []string
	ProcessingTimeMs int64

	// Skipped is true when there is no verdict.
	Skipped bool
	// SkipCategory says why. It is SkipNone when Skipped is false.
	SkipCategory SkipCategory
	// Err is the reason for a skipped result. It is nil otherwise.
	Err error

	scoreDivisor float64
}

// NormalizedScore is SpamScore as a number from 0 to 1: the raw score divided
// by the client's score denominator (30 by default), at most 1. It is 0 for a
// skipped result. Use it to show a score. Status is what decides.
func (r *Result) NormalizedScore() float64 {
	if r.Skipped || r.SpamScore <= 0 {
		return 0
	}
	d := r.scoreDivisor
	if d <= 0 {
		d = DefaultScoreDenominator
	}
	return math.Min(1, r.SpamScore/d)
}

// ShouldBlock is true only for an explicit "blocked" verdict.
func (r *Result) ShouldBlock() bool { return !r.Skipped && r.Status == StatusBlocked }

// ShouldModerate is true only for an explicit "suspicious" verdict.
func (r *Result) ShouldModerate() bool { return !r.Skipped && r.Status == StatusSuspicious }

// IsSafe is true for a "safe" verdict and for every skipped result.
func (r *Result) IsSafe() bool { return r.Skipped || r.Status == StatusSafe }

func newResult(d *scanData, scoreDivisor float64) *Result {
	return &Result{
		scoreDivisor:     scoreDivisor,
		Status:           d.Status,
		SubmissionID:     d.SubmissionID,
		SpamScore:        d.SpamScore,
		Symbols:          d.Symbols,
		ThreatCategories: d.ThreatCategories,
		StagesPassed:     d.StagesPassed,
		DecidingStage:    d.DecidingStage,
		AIUsed:           d.AIUsed,
		AIModel:          d.AIModel,
		AIClassification: d.AIClassification,
		AIConfidence:     d.AIConfidence,
		AIThreatType:     d.AIThreatType,
		Degraded:         d.Degraded,
		MissingStages:    d.MissingStages,
		ProcessingTimeMs: d.ProcessingTimeMs,
	}
}

func skippedResult(err error) *Result {
	return &Result{
		Status:       StatusSafe,
		Skipped:      true,
		SkipCategory: categoryOf(err),
		Err:          err,
	}
}

func validStatus(s string) bool {
	return s == StatusBlocked || s == StatusSuspicious || s == StatusSafe
}

// Feedback labels.
const (
	LabelSpam = "spam"
	LabelHam  = "ham"
)

// FeedbackRequest is a moderator's correction of a verdict.
type FeedbackRequest struct {
	// SubmissionID comes from Result.SubmissionID.
	SubmissionID string `json:"submission_id"`
	// CorrectLabel is LabelSpam or LabelHam.
	CorrectLabel  string `json:"correct_label"`
	ReviewerNotes string `json:"reviewer_notes,omitempty"`
}
