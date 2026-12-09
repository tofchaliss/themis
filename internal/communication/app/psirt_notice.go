package app

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Telling people about PSIRT ties (EDR-PSIRT-02 D9; step I8 part 2). Knowledge publishes
// knowledge.psirt_associated.v1 when a tie enters a state worth telling (O7). The reader only
// keeps the fact here; the summary worker sends, per release, one summary at most every window
// (the owner's choice, 2026-12-07: one summary per release per hour), as a webhook on the
// `psirt_associated` route and a mail to the PSIRT audience (the evaluation audience unless set
// apart by THEMIS_COMMUNICATION_PSIRT_AUDIENCE).
//
// A summary names the release's product, project and version. When the Registry cannot name the
// release, the release's notices WAIT (D9: delayed, never dropped, never sent blind): they stay
// kept, the worker tries again with a growing pause, and the waiting set shows since when and
// why. A person may close a release's waiting notices as undeliverable, with a reason. Nothing
// expires by itself.

// WebhookPSIRTAssociated is the webhook kind of the PSIRT summary. Opt-in like every kind.
const WebhookPSIRTAssociated = "psirt_associated"

// notificationPSIRTSummary marks the mail that carries a release's PSIRT summary.
const notificationPSIRTSummary = "psirt_summary"

// Snapshot keys of a PSIRT summary (written by the summary worker, read by the renderers).
const (
	SnapshotPSIRTLabel       = "psirt_release_label" // "Product / Project v1.2", read once by the worker
	SnapshotPSIRTCount       = "psirt_count"
	SnapshotPSIRTMatches     = "psirt_matches"
	SnapshotPSIRTConfirmed   = "psirt_confirmed"
	SnapshotPSIRTEscalations = "psirt_escalations"
	SnapshotPSIRTToldAgain   = "psirt_told_again"
	SnapshotPSIRTCVEs        = "psirt_cves"  // comma-separated, sorted, capped
	SnapshotPSIRTLines       = "psirt_lines" // one line per notice, "\n"-separated, capped
)

// PSIRTSummaryLineLimit caps the lines and CVEs a summary carries; the counts stay whole.
const PSIRTSummaryLineLimit = 30

// The pause before the worker tries again to name a release: it doubles from the first value up
// to the last, so an outage is retried soon and a release that never resolves costs one read an
// hour.
const (
	psirtRetryFirst = 5 * time.Minute
	psirtRetryMax   = time.Hour
)

// PSIRTStuckAttempts is the number of failed tries after which a waiting release is shown as
// stuck: past a short outage, so a person should look (D9: "after a bounded number of attempts").
const PSIRTStuckAttempts = 3

// IsPSIRTSummaryNotification reports whether this mail carries a release's PSIRT summary.
func (i Intent) IsPSIRTSummaryNotification() bool {
	return i.Snapshot[snapshotKeyNotification] == notificationPSIRTSummary
}

// ErrPSIRTResolveInvalid refuses a request to close waiting notices that names no release, no
// actor or no reason.
var ErrPSIRTResolveInvalid = errors.New("invalid request to close PSIRT notices")

// ErrPSIRTNothingWaiting — the release has no notice waiting.
var ErrPSIRTNothingWaiting = errors.New("no PSIRT notice is waiting for this release")

// ErrPSIRTNoticesUnavailable — this node does not keep PSIRT notices (outward delivery is off).
var ErrPSIRTNoticesUnavailable = errors.New("PSIRT notices are not kept on this node")

// PSIRTNotice is one told state of a PSIRT tie, kept until its release's summary.
type PSIRTNotice struct {
	EventID               string
	ReleaseID             string
	FaultlineID           string
	CVE                   string
	AssociationID         int64
	AssociationState      string
	Rung                  int
	PreviousRung          int
	StateKey              string
	Evidence              string
	VersionStatus         string
	PreviousVersionStatus string
	Reannounced           bool
	ReannounceReason      string
	OccurredAt            time.Time
	RecordedAt            time.Time
	// Why the release could not be named, when it could not.
	ResolveAttempts int
	FirstFailedAt   time.Time
	LastError       string
	NextAttemptAt   time.Time
	// The release's name as its summary said it, and when the summary went (sent notices only).
	ReleaseLabel string
	SentAt       time.Time
}

// PSIRTNoticeStore keeps the notices.
type PSIRTNoticeStore interface {
	// RecordPSIRTNotice keeps one notice, once per event id. It joins the inbox transaction.
	RecordPSIRTNotice(ctx context.Context, n PSIRTNotice) error
	// WaitingPSIRTNotices returns the notices neither sent nor closed, oldest first.
	WaitingPSIRTNotices(ctx context.Context) ([]PSIRTNotice, error)
	// MarkPSIRTNoticesSent stamps the notices of one summary, with the release's name it said.
	MarkPSIRTNoticesSent(ctx context.Context, eventIDs []string, digestID, label string, at time.Time) error
	// SentPSIRTNotices returns the notices sent in a summary in (from, to], by release name, then
	// by when they were sent.
	SentPSIRTNotices(ctx context.Context, from, to time.Time) ([]PSIRTNotice, error)
	// RecordPSIRTResolveFailure records a failed try to name a release on all its waiting
	// notices: the count of tries, since when, why and when to try again.
	RecordPSIRTResolveFailure(ctx context.Context, f PSIRTResolveFailure) error
	// ClosePSIRTNoticesUndeliverable closes a release's waiting notices as undeliverable, with
	// who and why, and returns how many it closed.
	ClosePSIRTNoticesUndeliverable(ctx context.Context, releaseID, actor, reason string, at time.Time) (int, error)
}

// PSIRTResolveFailure is one failed try to name a release, written on all its waiting notices.
type PSIRTResolveFailure struct {
	ReleaseID     string
	Attempts      int
	FirstFailedAt time.Time
	Reason        string
	NextAttemptAt time.Time
}

// PSIRTWaitingRelease is one release with notices waiting: how many, since when, and, when the
// release could not be named, how often, since when and why.
type PSIRTWaitingRelease struct {
	ReleaseID       string
	Notices         int
	OldestRecorded  time.Time
	ResolveAttempts int
	FirstFailedAt   time.Time
	LastError       string
	NextAttemptAt   time.Time
	// FailingFor is how long the release has failed to resolve; zero when it never failed.
	FailingFor time.Duration
	Stuck      bool
}

// PSIRTDigestPass is what one pass did.
type PSIRTDigestPass struct {
	Sent    int // releases told
	Waiting int // releases that could not be named and keep waiting
	// DailyMail is the number of ties the daily mail of this pass carried; 0 = no daily mail.
	DailyMail int
}

// PSIRTDigest keeps the notices and sends the summaries.
type PSIRTDigest struct {
	store    PSIRTNoticeStore
	intents  *DeliveryIntentService
	identity ReleaseIdentityReader
	ids      IDGenerator
	clock    Clock
	window   time.Duration
	// The daily mail (owner's choice 2026-12-09): when daily is set, the summaries go out as
	// webhooks only, and one mail a day at dailyAt (minutes after midnight in loc) carries every
	// summary of the day before it. lastDaily is the last slot handled by this process.
	daily     bool
	dailyAt   int
	loc       *time.Location
	lastDaily time.Time
}

// notificationPSIRTDaily marks the daily PSIRT mail.
const notificationPSIRTDaily = "psirt_daily"

// Snapshot keys of the daily PSIRT mail. The counts reuse the summary's keys.
const (
	SnapshotPSIRTDailyDay      = "psirt_daily_day"      // the slot's date in the mail's zone, 2006-01-02
	SnapshotPSIRTDailyFrom     = "psirt_daily_from"     // RFC 3339, the window's start (excluded)
	SnapshotPSIRTDailyTo       = "psirt_daily_to"       // RFC 3339, the window's end (included)
	SnapshotPSIRTDailyReleases = "psirt_daily_releases" // releases in the mail
	SnapshotPSIRTDailySections = "psirt_daily_sections" // one block per release, "\n"-separated
)

// IsPSIRTDailyNotification reports whether this mail is the daily PSIRT mail.
func (i Intent) IsPSIRTDailyNotification() bool {
	return i.Snapshot[snapshotKeyNotification] == notificationPSIRTDaily
}

// WithDailyMail sends the PSIRT mail once a day at hour:minute in loc instead of with every
// summary. The Teams card keeps the summary's pace. A nil loc means UTC.
func (d *PSIRTDigest) WithDailyMail(hour, minute int, loc *time.Location) *PSIRTDigest {
	if loc == nil {
		loc = time.UTC
	}
	d.daily, d.dailyAt, d.loc = true, hour*60+minute, loc
	return d
}

// dailySlot is the latest daily mail time at or before now.
func (d *PSIRTDigest) dailySlot(now time.Time) time.Time {
	local := now.In(d.loc)
	slot := time.Date(local.Year(), local.Month(), local.Day(), d.dailyAt/60, d.dailyAt%60, 0, 0, d.loc)
	if slot.After(local) {
		slot = slot.AddDate(0, 0, -1)
	}
	return slot
}

// NewPSIRTDigest wires the summary. window is the shortest time between two summaries of one
// release; a non-positive one means an hour.
func NewPSIRTDigest(store PSIRTNoticeStore, intents *DeliveryIntentService, identity ReleaseIdentityReader, ids IDGenerator, clock Clock, window time.Duration) *PSIRTDigest {
	if window <= 0 {
		window = time.Hour
	}
	return &PSIRTDigest{store: store, intents: intents, identity: identity, ids: ids, clock: clock, window: window}
}

// Record keeps one notice for its release's next summary. A notice with no release or no CVE
// names nothing anyone could be told about; it is not kept and not retried.
func (d *PSIRTDigest) Record(ctx context.Context, n PSIRTNotice) error {
	if strings.TrimSpace(n.EventID) == "" || strings.TrimSpace(n.ReleaseID) == "" || strings.TrimSpace(n.CVE) == "" {
		return nil
	}
	if n.RecordedAt.IsZero() {
		n.RecordedAt = d.clock.Now()
	}
	return d.store.RecordPSIRTNotice(ctx, n)
}

type psirtGroup struct {
	release     string
	rows        []PSIRTNotice
	oldest      time.Time
	next        time.Time
	attempts    int
	firstFailed time.Time
	lastError   string
}

// Run sends the summaries that are due. A release is due when its oldest waiting notice is at
// least one window old and no retry pause holds it. A release the Registry cannot name keeps
// waiting, with the failure counted on its notices.
func (d *PSIRTDigest) Run(ctx context.Context) (PSIRTDigestPass, error) {
	var pass PSIRTDigestPass
	waiting, err := d.store.WaitingPSIRTNotices(ctx)
	if err != nil {
		return pass, fmt.Errorf("read waiting PSIRT notices: %w", err)
	}
	now := d.clock.Now()
	for _, g := range groupPSIRT(waiting) {
		if now.Sub(g.oldest) < d.window || (!g.next.IsZero() && now.Before(g.next)) {
			continue
		}
		label, err := d.name(ctx, g.release)
		if err != nil {
			f := PSIRTResolveFailure{ReleaseID: g.release, Attempts: g.attempts + 1, FirstFailedAt: g.firstFailed, Reason: err.Error()}
			if f.FirstFailedAt.IsZero() {
				f.FirstFailedAt = now
			}
			f.NextAttemptAt = now.Add(psirtRetryPause(f.Attempts))
			if ferr := d.store.RecordPSIRTResolveFailure(ctx, f); ferr != nil {
				return pass, fmt.Errorf("record PSIRT resolve failure for %s: %w", g.release, ferr)
			}
			pass.Waiting++
			continue
		}
		if err := d.send(ctx, g, label, now); err != nil {
			return pass, err
		}
		pass.Sent++
	}
	if d.daily {
		n, err := d.runDaily(ctx, now)
		if err != nil {
			return pass, err
		}
		pass.DailyMail = n
	}
	return pass, nil
}

// runDaily sends the daily mail of the latest slot once: every summary sent in the day that ends
// at the slot, grouped by release. A day with nothing sent sends no mail. The mail is keyed on
// the slot, so a restart, or a second node, cannot send it twice.
func (d *PSIRTDigest) runDaily(ctx context.Context, now time.Time) (int, error) {
	slot := d.dailySlot(now)
	if slot.Equal(d.lastDaily) {
		return 0, nil
	}
	from := slot.AddDate(0, 0, -1)
	rows, err := d.store.SentPSIRTNotices(ctx, from, slot)
	if err != nil {
		return 0, fmt.Errorf("read sent PSIRT notices: %w", err)
	}
	if len(rows) > 0 {
		day := slot.Format("2006-01-02")
		origin := "psirt-daily:" + day
		snap := psirtDailySnapshot(rows)
		snap[SnapshotPSIRTDailyDay] = day
		snap[SnapshotPSIRTDailyFrom] = from.UTC().Format(time.RFC3339)
		snap[SnapshotPSIRTDailyTo] = slot.UTC().Format(time.RFC3339)
		lineage := IntentLineage{SourceContext: "knowledge", EventType: "knowledge.psirt_associated", EventID: origin, EventTime: slot}
		if _, err := d.intents.EnqueuePSIRTDailyMail(ctx, lineage, origin, snap); err != nil {
			return 0, fmt.Errorf("enqueue PSIRT daily mail %s: %w", day, err)
		}
	}
	d.lastDaily = slot
	return len(rows), nil
}

// name reads the release's names, and, when a webhook route by tag exists for the summary, its
// tags: a summary is never sent to a route chosen without them.
func (d *PSIRTDigest) name(ctx context.Context, releaseID string) (string, error) {
	if d.identity == nil {
		return "", errors.New("no Registry read seam on this node")
	}
	ref, err := d.identity.ReleaseIdentity(ctx, releaseID)
	if err != nil {
		return "", err
	}
	if err := d.intents.webhookTagsReadable(ctx, WebhookPSIRTAssociated, releaseID); err != nil {
		return "", err
	}
	return ref.Product + " / " + ref.Project + " v" + ref.Version, nil
}

func (d *PSIRTDigest) send(ctx context.Context, g psirtGroup, label string, now time.Time) error {
	digestID := "psirt-digest:" + d.ids.NewID()
	snap := psirtSnapshot(g.rows, label)
	lineage := IntentLineage{SourceContext: "knowledge", EventType: "knowledge.psirt_associated", EventID: digestID, EventTime: now}
	if _, _, err := d.intents.EnqueueWebhook(ctx, lineage, digestID, WebhookPSIRTAssociated, g.release, "", "", "", snap); err != nil {
		return fmt.Errorf("enqueue PSIRT summary webhook for %s: %w", g.release, err)
	}
	if !d.daily {
		if _, err := d.intents.EnqueuePSIRTSummaryMail(ctx, lineage, digestID, g.release, snap); err != nil {
			return fmt.Errorf("enqueue PSIRT summary mail for %s: %w", g.release, err)
		}
	}
	ids := make([]string, len(g.rows))
	for i, n := range g.rows {
		ids[i] = n.EventID
	}
	if err := d.store.MarkPSIRTNoticesSent(ctx, ids, digestID, label, now); err != nil {
		return fmt.Errorf("mark PSIRT summary for %s: %w", g.release, err)
	}
	return nil
}

// Waiting lists the releases with notices waiting, the oldest first.
func (d *PSIRTDigest) Waiting(ctx context.Context) ([]PSIRTWaitingRelease, error) {
	waiting, err := d.store.WaitingPSIRTNotices(ctx)
	if err != nil {
		return nil, err
	}
	now := d.clock.Now()
	groups := groupPSIRT(waiting)
	out := make([]PSIRTWaitingRelease, 0, len(groups))
	for _, g := range groups {
		w := PSIRTWaitingRelease{
			ReleaseID: g.release, Notices: len(g.rows), OldestRecorded: g.oldest,
			ResolveAttempts: g.attempts, FirstFailedAt: g.firstFailed, LastError: g.lastError,
			NextAttemptAt: g.next, Stuck: g.attempts >= PSIRTStuckAttempts,
		}
		if !g.firstFailed.IsZero() {
			w.FailingFor = now.Sub(g.firstFailed)
		}
		out = append(out, w)
	}
	return out, nil
}

// CloseUndeliverable closes a release's waiting notices as undeliverable: a person decided that
// nobody will be told, and why (D9's second move). It is recorded on every closed notice.
func (d *PSIRTDigest) CloseUndeliverable(ctx context.Context, releaseID, actor, reason string) (int, error) {
	releaseID, actor, reason = strings.TrimSpace(releaseID), strings.TrimSpace(actor), strings.TrimSpace(reason)
	switch {
	case releaseID == "":
		return 0, fmt.Errorf("%w: a release id is required", ErrPSIRTResolveInvalid)
	case actor == "":
		return 0, fmt.Errorf("%w: an actor is required", ErrPSIRTResolveInvalid)
	case reason == "":
		return 0, fmt.Errorf("%w: a reason is required", ErrPSIRTResolveInvalid)
	}
	n, err := d.store.ClosePSIRTNoticesUndeliverable(ctx, releaseID, actor, reason, d.clock.Now())
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, fmt.Errorf("%w: %s", ErrPSIRTNothingWaiting, releaseID)
	}
	return n, nil
}

// RunEvery runs a pass every tick until ctx is cancelled.
func (d *PSIRTDigest) RunEvery(ctx context.Context, every time.Duration, report func(PSIRTDigestPass, error)) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p, err := d.Run(ctx)
			if report != nil {
				report(p, err)
			}
		}
	}
}

// groupPSIRT groups waiting notices by release. The store returns them oldest first, so a
// release's first notice is its oldest and the groups come out ordered by it.
func groupPSIRT(rows []PSIRTNotice) []psirtGroup {
	idx := map[string]int{}
	var out []psirtGroup
	for _, n := range rows {
		i, ok := idx[n.ReleaseID]
		if !ok {
			i = len(out)
			idx[n.ReleaseID] = i
			out = append(out, psirtGroup{release: n.ReleaseID, oldest: n.RecordedAt})
		}
		g := &out[i]
		g.rows = append(g.rows, n)
		if n.NextAttemptAt.After(g.next) {
			g.next = n.NextAttemptAt
		}
		if n.ResolveAttempts > g.attempts {
			g.attempts, g.lastError = n.ResolveAttempts, n.LastError
		}
		if !n.FirstFailedAt.IsZero() && (g.firstFailed.IsZero() || n.FirstFailedAt.Before(g.firstFailed)) {
			g.firstFailed = n.FirstFailedAt
		}
	}
	return out
}

// psirtRetryPause is the pause after the given number of failed tries.
func psirtRetryPause(attempts int) time.Duration {
	pause := psirtRetryFirst
	for i := 1; i < attempts && pause < psirtRetryMax; i++ {
		pause *= 2
	}
	if pause > psirtRetryMax {
		pause = psirtRetryMax
	}
	return pause
}

// psirtSnapshot is what a summary says: the counts whole, the CVEs and lines capped.
func psirtSnapshot(rows []PSIRTNotice, label string) map[string]string {
	var matches, confirmed, escalations, again int
	cves := map[string]bool{}
	lines := make([]string, 0, len(rows))
	for _, n := range rows {
		switch {
		case n.Reannounced:
			again++
		case strings.HasPrefix(n.StateKey, "verdict:"):
			escalations++
		case n.AssociationState == "match":
			matches++
		default:
			confirmed++
		}
		cves[n.CVE] = true
		lines = append(lines, PSIRTLine(n))
	}
	return map[string]string{
		SnapshotPSIRTLabel:       label,
		SnapshotPSIRTCount:       strconv.Itoa(len(rows)),
		SnapshotPSIRTMatches:     strconv.Itoa(matches),
		SnapshotPSIRTConfirmed:   strconv.Itoa(confirmed),
		SnapshotPSIRTEscalations: strconv.Itoa(escalations),
		SnapshotPSIRTToldAgain:   strconv.Itoa(again),
		SnapshotPSIRTCVEs:        strings.Join(capList(sortedKeys(cves), PSIRTSummaryLineLimit), ","),
		SnapshotPSIRTLines:       strings.Join(capList(lines, PSIRTSummaryLineLimit), "\n"),
	}
}

// PSIRTLine says one notice in one line: the CVE, what happened, and what tied what.
func PSIRTLine(n PSIRTNotice) string {
	var what string
	switch {
	case strings.HasPrefix(n.StateKey, "verdict:"):
		what = "version verdict now " + words(n.VersionStatus) + " (was " + words(firstNonBlank(n.PreviousVersionStatus, "unknown")) + ")"
	case n.AssociationState == "match":
		what = "matched, version " + words(firstNonBlank(n.VersionStatus, "unknown"))
	default:
		what = "tied by a confirmed name, not judged yet"
	}
	line := n.CVE + ": " + what
	if e := strings.TrimSpace(n.Evidence); e != "" {
		line += "; " + e
	}
	if n.Reannounced {
		line += "; sent again by an admin, reason: " + firstNonBlank(strings.TrimSpace(n.ReannounceReason), "none given")
	}
	return line
}

func words(status string) string { return strings.ReplaceAll(status, "_", " ") }

// psirtDailySnapshot is what the daily mail says: the counts over every release, then one block
// per release (its name and counts, then its lines, capped like a summary).
func psirtDailySnapshot(rows []PSIRTNotice) map[string]string {
	var order []string
	byRelease := map[string][]PSIRTNotice{}
	for _, n := range rows {
		if _, ok := byRelease[n.ReleaseID]; !ok {
			order = append(order, n.ReleaseID)
		}
		byRelease[n.ReleaseID] = append(byRelease[n.ReleaseID], n)
	}
	total := psirtSnapshot(rows, "")
	var b strings.Builder
	for i, rel := range order {
		group := byRelease[rel]
		s := psirtSnapshot(group, "")
		if i > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "%s: %s change(s): %s new match(es), %s by a confirmed name, %s verdict(s) got worse, %s sent again\n",
			firstNonBlank(strings.TrimSpace(group[0].ReleaseLabel), "release "+rel),
			s[SnapshotPSIRTCount], s[SnapshotPSIRTMatches], s[SnapshotPSIRTConfirmed], s[SnapshotPSIRTEscalations], s[SnapshotPSIRTToldAgain])
		for _, line := range strings.Split(s[SnapshotPSIRTLines], "\n") {
			b.WriteString("  " + line + "\n")
		}
		if len(group) > PSIRTSummaryLineLimit {
			fmt.Fprintf(&b, "  ... and %d more on the release's PSIRT page\n", len(group)-PSIRTSummaryLineLimit)
		}
	}
	return map[string]string{
		SnapshotPSIRTCount:         total[SnapshotPSIRTCount],
		SnapshotPSIRTMatches:       total[SnapshotPSIRTMatches],
		SnapshotPSIRTConfirmed:     total[SnapshotPSIRTConfirmed],
		SnapshotPSIRTEscalations:   total[SnapshotPSIRTEscalations],
		SnapshotPSIRTToldAgain:     total[SnapshotPSIRTToldAgain],
		SnapshotPSIRTDailyReleases: strconv.Itoa(len(order)),
		SnapshotPSIRTDailySections: strings.TrimRight(b.String(), "\n"),
	}
}
