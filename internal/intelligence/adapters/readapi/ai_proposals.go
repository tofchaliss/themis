package readapi

import (
	"context"
	"net/url"
	"time"

	"github.com/themis-project/themis/internal/intelligence/app"
)

var _ app.AIProposalReader = (*PrecedentClient)(nil)

// aiProposerKind mirrors governance domain.ActorAI.
const aiProposerKind = "ai"

// AIProposals returns the AI's own proposals on one Finding and what became of them, for the AI
// health page. A Finding Governance no longer has carries none.
func (c *PrecedentClient) AIProposals(ctx context.Context, findingID string) ([]app.AIProposal, error) {
	var finding struct {
		Proposals []struct {
			ProposerKind string    `json:"proposer_kind"`
			Stance       string    `json:"stance"`
			Status       string    `json:"status"`
			RaisedAt     time.Time `json:"raised_at"`
		} `json:"proposals"`
	}
	err := c.getJSON(ctx, c.baseURL+"/api/v1/findings/"+url.PathEscape(findingID), &finding)
	if err == errNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []app.AIProposal
	for _, p := range finding.Proposals {
		if p.ProposerKind == aiProposerKind {
			out = append(out, app.AIProposal{Stance: p.Stance, Status: p.Status, RaisedAt: p.RaisedAt})
		}
	}
	return out, nil
}
