package domain

import (
	"strings"
	"time"
)

// Duplicate consolidation (EDR-PSIRT-02 D14; step I9 part 3). Two open cases for one issue exist
// only after a merge of two issues that had each opened one. A person names the case that stays;
// it links what the other holds, and the other closes as a duplicate. Nothing is moved and
// nothing is deleted: the duplicate keeps its own workstreams, exposures and history, and a split
// of the merge undoes the links and reopens it.

// LinkFrom links into c, the surviving case, what the duplicate holds, on D14's four rules: a
// workstream only for a product c has none for; a missing exposure under c's own workstream for
// its product; the duplicate left as it is; every link naming the case it came from. An
// exposure c already holds in force is covered and not linked again.
func (c *Case) LinkFrom(dup Case, reason, actor string, at time.Time) error {
	actor, err := c.change(actor, at)
	if err != nil {
		return err
	}
	reason = strings.TrimSpace(reason)
	switch {
	case dup.ID == "" || dup.ID == c.ID:
		return invalidCase("a consolidation names another case, the duplicate")
	case dup.State == CaseClosed:
		return invalidCase("case %s is closed: only an open case is consolidated", dup.ID)
	case reason == "":
		return invalidCase("a consolidation needs a reason")
	}
	at = at.UTC()
	from := "linked from case " + string(dup.ID)
	for _, dw := range dup.Workstreams {
		w := c.workstream(dw.ProductID)
		if w == nil {
			c.Workstreams = append(c.Workstreams, Workstream{ProductID: dw.ProductID, ProductName: dw.ProductName, State: WorkstreamOpen, AddedAt: at})
			w = &c.Workstreams[len(c.Workstreams)-1]
			c.record(at, actor, CaseEventWorkstreamAdded, dw.ProductID, "", string(WorkstreamOpen), from)
		}
		for _, e := range dw.Exposures {
			if !e.InForce() {
				continue
			}
			link := e
			link.LinkedFrom = dup.ID
			i := sameExposure(w.Exposures, e)
			switch {
			case i >= 0 && w.Exposures[i].InForce():
				continue // covered
			case i >= 0:
				// An exposure c held once and ended comes back as the link: one row per exposure.
				link.AddedAt = w.Exposures[i].AddedAt
				w.Exposures[i] = link
			default:
				link.AddedAt = at
				w.Exposures = append(w.Exposures, link)
			}
			c.record(at, actor, CaseEventExposureLinked, dw.ProductID, string(dup.ID), string(e.Evidence), linkNote(e)+" ("+from+")")
		}
	}
	c.record(at, actor, CaseEventConsolidated, "", "", string(dup.ID), reason)
	c.sortExposures()
	return nil
}

// CloseConsolidated closes c as the duplicate of survivor. It is the person's consolidation, so
// it carries their reason; the closing guard does not apply, because nothing is abandoned: the
// work continues on the survivor, which links everything c holds.
func (c *Case) CloseConsolidated(survivor CaseID, reason, actor string, at time.Time) error {
	actor, err := c.change(actor, at)
	if err != nil {
		return err
	}
	reason = strings.TrimSpace(reason)
	switch {
	case survivor == "" || survivor == c.ID:
		return invalidCase("a duplicate names the other case, the one that stays")
	case reason == "":
		return invalidCase("a consolidation needs a reason")
	}
	at = at.UTC()
	note := string(ClosureDuplicate) + ": consolidated into case " + string(survivor) + ": " + reason
	c.record(at, actor, CaseEventClosed, "", string(c.State), string(CaseClosed), note)
	c.State = CaseClosed
	c.Closure = CaseClosure{Reason: ClosureDuplicate, Evidence: reason, DuplicateOf: survivor, By: actor, At: at}
	return nil
}

// Unlink ends, on the survivor, every exposure in force that a consolidation linked in from dup,
// when the merge behind it is split (D12, D14). The rows stay, ended; a workstream the link
// created stays with its own history. It is recorded whether the survivor is open or closed.
func (c *Case) Unlink(dup CaseID, reason, actor string, at time.Time) error {
	actor, reason = strings.TrimSpace(actor), strings.TrimSpace(reason)
	switch {
	case actor == "" || at.IsZero():
		return invalidCase("a change to a case needs an actor and a time")
	case dup == "":
		return invalidCase("undoing a consolidation names the duplicate")
	case reason == "":
		return invalidCase("undoing a consolidation needs a reason")
	}
	at = at.UTC()
	for wi := range c.Workstreams {
		w := &c.Workstreams[wi]
		for ei := range w.Exposures {
			e := &w.Exposures[ei]
			if e.InForce() && e.LinkedFrom == dup {
				e.EndedAt = at
				c.record(at, actor, CaseEventExposureEnded, w.ProductID, string(e.Evidence), "", linkNote(*e)+" (the consolidation was undone)")
			}
		}
	}
	c.record(at, actor, CaseEventConsolidationUndone, "", string(dup), "", reason)
	return nil
}

// sameExposure finds the exposure of list with e's identity: release, component, CVE and
// reference.
func sameExposure(list []Exposure, e Exposure) int {
	for i := range list {
		if list[i].ReleaseID == e.ReleaseID && list[i].ComponentKey == e.ComponentKey && list[i].CVE == e.CVE && list[i].Ref == e.Ref {
			return i
		}
	}
	return -1
}

// linkNote names an exposure in a history entry.
func linkNote(e Exposure) string {
	if e.IsReport() {
		return reportNote(e)
	}
	what := e.ReleaseID + " " + e.ComponentKey
	if e.CVE != "" {
		what = e.CVE + " " + what
	}
	return what
}
