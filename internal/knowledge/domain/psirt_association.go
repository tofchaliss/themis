package domain

import (
	"errors"
	"sort"
	"strings"
	"time"
)

// The alias list and the stored associations of the PSIRT ladder (EDR-PSIRT-02 D5, D6; step
// I3).
//
// An ALIAS is a statement about names: "this source name means this component of ours". It is
// about no CVE, so it is reused across every release and product. It is never an issue
// correlation (D12): confirming an alias joins no source records and opens nothing.
//
// An ASSOCIATION is a stored tie between a CVE of the world index and one component of one
// release, with its rung. Its id is given once and never changes: the rung moves, the row is
// retired and reactivated, the identity stays (D9). It is never deleted.

// Alias states (D6).
const (
	AliasProposed  = "proposed"  // on record, changes nothing
	AliasConfirmed = "confirmed" // raises every tie of the pair to rung 3
	AliasRejected  = "rejected"  // removes the pair from the name rung for good
)

// AliasEndSuperseded is why an alias statement stopped being in force: a later statement about
// the same pair took its place.
const AliasEndSuperseded = "superseded"

// ErrAliasInvalid is returned for an alias statement that cannot be recorded.
var ErrAliasInvalid = errors.New("alias: a source name, a component identity, a state, a reason and an actor are required")

// AliasPair is the two names an alias statement is about: the source's (vendor and product,
// or a package name with no vendor) and our component's identity (ComponentIdentity).
type AliasPair struct {
	SourceVendor      string
	SourceName        string
	ComponentIdentity string
}

// Alias is one statement about a pair: its state, and who said it, when and why. A statement
// is never rewritten: a later one about the same pair ends it (EndedAt, EndedBy, EndCause) and
// both stay.
type Alias struct {
	ID       int64
	Pair     AliasPair
	State    string
	ActorID  string
	SetAt    time.Time
	Reason   string
	EndedAt  time.Time
	EndedBy  string
	EndCause string
}

// InForce reports whether the statement is the one that counts for its pair.
func (a Alias) InForce() bool { return a.EndedAt.IsZero() }

// NewAliasStatement builds a statement in normal form. The source names are compared the way
// the ladder compares them (NormalizeProductName; an "n/a" vendor reads as none), the
// component identity may be given as a purl, and a reason is required, also for a rejection.
// A source name the ladder would never match on (shorter than three characters) is refused:
// the statement could never take effect.
func NewAliasStatement(vendor, name, identity, state, reason, actor string, at time.Time) (Alias, error) {
	pair := AliasPair{SourceVendor: NormalizeProductName(vendor), SourceName: NormalizeProductName(name)}
	if pair.SourceVendor == "n/a" {
		pair.SourceVendor = ""
	}
	pair.ComponentIdentity = strings.ToLower(strings.TrimSpace(identity))
	if id := PackageIdentity(identity); id != "" {
		pair.ComponentIdentity = id
	}
	state = strings.ToLower(strings.TrimSpace(state))
	reason, actor = strings.TrimSpace(reason), strings.TrimSpace(actor)
	switch state {
	case AliasProposed, AliasConfirmed, AliasRejected:
	default:
		return Alias{}, ErrAliasInvalid
	}
	if len(pair.SourceName) < minMatchNameLen || pair.SourceName == "n/a" || pair.ComponentIdentity == "" || reason == "" || actor == "" {
		return Alias{}, ErrAliasInvalid
	}
	return Alias{Pair: pair, State: state, ActorID: actor, SetAt: at.UTC(), Reason: reason}, nil
}

// AliasBook is the statements in force, as the ladder asks about them.
type AliasBook struct {
	state     map[AliasPair]string
	confirmed map[[2]string][]string // source vendor and name -> the identities confirmed for it
}

// NewAliasBook reads the statements in force; an ended statement counts for nothing.
func NewAliasBook(aliases []Alias) AliasBook {
	b := AliasBook{state: map[AliasPair]string{}, confirmed: map[[2]string][]string{}}
	for _, a := range aliases {
		if !a.InForce() {
			continue
		}
		b.state[a.Pair] = a.State
		if a.State == AliasConfirmed {
			k := [2]string{a.Pair.SourceVendor, a.Pair.SourceName}
			b.confirmed[k] = append(b.confirmed[k], a.Pair.ComponentIdentity)
		}
	}
	for k := range b.confirmed {
		sort.Strings(b.confirmed[k])
	}
	return b
}

// State is the state in force for a pair; "" when nobody has said anything about it.
func (b AliasBook) State(p AliasPair) string { return b.state[p] }

func (b AliasBook) confirmedFor(vendor, name string) []string {
	return b.confirmed[[2]string{vendor, name}]
}

// AssociationKey is what makes an association the same one or a new one: the CVE, the release
// and the component's key within it (D9).
type AssociationKey struct {
	CVE          string
	ReleaseID    string
	ComponentKey string
}

func (k AssociationKey) less(o AssociationKey) bool {
	if k.CVE != o.CVE {
		return k.CVE < o.CVE
	}
	if k.ReleaseID != o.ReleaseID {
		return k.ReleaseID < o.ReleaseID
	}
	return k.ComponentKey < o.ComponentKey
}

// Why an association was retired.
const (
	RetireNoLongerTied  = "no_longer_tied" // the release was read and nothing ties the pair any more
	RetireAliasRejected = "alias_rejected" // its only tie was a name a person rejected
	RetireReleaseGone   = "release_gone"   // the estate no longer has the release
)

// Association is one stored tie. ProductID and ProductName are the release's product as the
// last pass read it; they are shown, and are no part of the identity.
type Association struct {
	ID                int64
	Key               AssociationKey
	ComponentName     string
	ComponentPURL     string
	ComponentIdentity string
	ProductID         string
	ProductName       string
	Evidence          Evidence
	// PreviousRung is the rung before the last change of rung; 0 when it never changed.
	PreviousRung      int
	FirstAssociatedAt time.Time
	RungSince         time.Time
	RetiredAt         time.Time
	RetireCause       string
	// CheckRequestedAt and CheckRequestedBy record a person's action on a rung-4 tie: "fetch
	// the card and let the engine look" (D5 item 2). Zero when nobody asked. A pass that ties
	// the index never writes them.
	CheckRequestedAt time.Time
	CheckRequestedBy string
	// Judgement is the engine's answer about this tie, or why it has none yet (step I4 part
	// 2). It is written by the judging pass only; a pass that ties the index carries it along
	// unchanged.
	Judgement AssociationJudgement
	// EngineCode is the reason code of the engine's own match of this component (rung 1). It
	// is read with the tie from the match table and is never stored on the tie.
	EngineCode VerdictReasonCode
}

// Active reports whether the association is in force (not retired).
func (a Association) Active() bool { return a.RetiredAt.IsZero() }

// Answer is what a page states about the version for this tie: the reason code of the engine's
// verdict, and what the tie waits for when there is none. Rung 1 reads the engine's own match.
// A tie the engine is asked about reads its stored answer. A rung-4 tie nobody asked to check
// waits for a person, and an answer it kept from an earlier rung is not shown: nothing
// refreshes it any more.
func (a Association) Answer() (code VerdictReasonCode, pending string) {
	switch {
	case a.Evidence.Rung == RungMatch:
		return a.EngineCode, ""
	case a.Judgeable():
		return a.Judgement.Code, a.Judgement.Pending
	case a.Active() && a.Evidence.Rung == RungName:
		return "", PendingPerson
	default:
		return "", ""
	}
}

// DesiredAssociation is a tie a pass found: what the stored row must say after it.
type DesiredAssociation struct {
	Key               AssociationKey
	ComponentName     string
	ComponentPURL     string
	ComponentIdentity string
	ProductID         string
	ProductName       string
	Evidence          Evidence
}

// AssociationScope says what a pass was able to look at, so that "not found" is only acted on
// where the pass really looked (D4: no match is not proof of absence).
type AssociationScope struct {
	// Checked are the releases whose inventory this pass read. An association of a release
	// that was not read is left as it is.
	Checked map[string]struct{}
	// Estate are all the releases the estate has. nil when the pass did not read the estate.
	Estate map[string]struct{}
	// RejectedOnly are the ties whose only evidence was a name a person rejected.
	RejectedOnly map[AssociationKey]struct{}
}

// Kinds of change a pass makes to the stored associations.
const (
	ChangeCreate = "create"
	ChangeUpdate = "update" // the row's content changed; a retired row is active again
	ChangeRetire = "retire"
)

// AssociationChange is one row as it must be after a pass. A new row has no id yet.
type AssociationChange struct {
	Kind        string
	Association Association
}

// PlanAssociations compares the stored associations with what a pass found and returns the
// changes, in key order.
//
//   - A tie with no row is created: first associated now, on its rung since now.
//   - A tie with a row keeps the row and its id. A retired row is reactivated, with its history;
//     a change of rung records the rung before it and when it changed.
//   - A row with no tie is retired only when the pass looked at its release: the release is
//     gone from the estate, or its inventory was read and nothing ties the pair any more. A
//     row of a release that could not be read stays as it is.
//
// Nothing is ever deleted.
func PlanAssociations(existing []Association, desired []DesiredAssociation, scope AssociationScope, now time.Time) []AssociationChange {
	now = now.UTC()
	byKey := make(map[AssociationKey]Association, len(existing))
	for _, a := range existing {
		byKey[a.Key] = a
	}
	want := make(map[AssociationKey]struct{}, len(desired))
	var out []AssociationChange
	for _, d := range desired {
		if _, dup := want[d.Key]; dup {
			continue
		}
		want[d.Key] = struct{}{}
		cur, ok := byKey[d.Key]
		if !ok {
			out = append(out, AssociationChange{Kind: ChangeCreate, Association: Association{
				Key: d.Key, ComponentName: d.ComponentName, ComponentPURL: d.ComponentPURL, ComponentIdentity: d.ComponentIdentity,
				ProductID: d.ProductID, ProductName: d.ProductName, Evidence: d.Evidence,
				FirstAssociatedAt: now, RungSince: now,
			}})
			continue
		}
		next := cur
		next.ComponentName, next.ComponentPURL, next.ComponentIdentity = d.ComponentName, d.ComponentPURL, d.ComponentIdentity
		next.ProductID, next.ProductName, next.Evidence = d.ProductID, d.ProductName, d.Evidence
		next.RetiredAt, next.RetireCause = time.Time{}, ""
		if d.Evidence.Rung != cur.Evidence.Rung {
			next.PreviousRung, next.RungSince = cur.Evidence.Rung, now
		}
		if next != cur {
			out = append(out, AssociationChange{Kind: ChangeUpdate, Association: next})
		}
	}
	for _, cur := range existing {
		if _, tied := want[cur.Key]; tied || !cur.Active() {
			continue
		}
		cause := ""
		if _, known := scope.Estate[cur.Key.ReleaseID]; scope.Estate != nil && !known {
			cause = RetireReleaseGone
		} else if _, read := scope.Checked[cur.Key.ReleaseID]; read {
			cause = RetireNoLongerTied
			if _, rejected := scope.RejectedOnly[cur.Key]; rejected {
				cause = RetireAliasRejected
			}
		}
		if cause == "" {
			continue
		}
		cur.RetiredAt, cur.RetireCause = now, cause
		out = append(out, AssociationChange{Kind: ChangeRetire, Association: cur})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Association.Key.less(out[j].Association.Key) })
	return out
}
