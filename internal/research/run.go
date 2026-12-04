package research

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/periodic"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Run runs the campaigns that are due, at once and every minute, until the context ends.
func (r *Runner) Run(ctx context.Context) {
	if err := r.Store.FailInterruptedCampaigns(); err != nil {
		r.Log.Error("research campaigns left running", "err", err)
	}
	periodic.Run(ctx, time.Minute, func() {
		due, err := r.Store.DueCampaigns(store.Now())
		if err != nil {
			r.Log.Error("research campaigns due", "err", err)
		}
		for _, c := range due {
			if ctx.Err() != nil {
				return
			}
			r.execute(ctx, c)
		}
	})
}

func (r *Runner) execute(ctx context.Context, c store.Campaign) {
	var plan Plan
	if err := json.Unmarshal(c.Plan, &plan); err != nil {
		r.Store.FinishCampaign(c.ID, nil, fmt.Errorf("its plan does not parse: %w", err), "")
		return
	}
	if err := r.Store.StartCampaign(c.ID); err != nil {
		r.Log.Error("starting a research campaign", "campaign", c.ID, "err", err)
		return
	}
	r.Log.Info("research campaign started", "campaign", c.ID, "name", c.Name, "packages", len(plan.Packages),
		"searches", plan.Searches)
	began := time.Now()
	res, err := r.Execute(ctx, c.ID, store.Within(c.ProjectID), plan)
	res.Seconds = time.Since(began).Seconds()
	if r.Metrics != nil {
		r.Metrics.ResearchCampaigns.Inc(metrics.Result(err))
		r.Metrics.ResearchSeconds.Observe(res.Seconds)
	}
	next := ""
	if c.EveryS > 0 {
		next = store.Stamp(time.Now().Add(time.Duration(c.EveryS) * time.Second))
	}
	raw, encodeErr := json.Marshal(res)
	if encodeErr != nil {
		r.Log.Error("encoding a research campaign's results", "campaign", c.ID, "err", encodeErr)
	}
	if ferr := r.Store.FinishCampaign(c.ID, raw, err, next); ferr != nil {
		r.Log.Error("recording a research campaign", "campaign", c.ID, "err", ferr)
	}
	r.Log.Info("research campaign finished", "campaign", c.ID, "queries", res.Queries, "articles", res.Articles,
		"read", res.Read, "findings", res.Findings, "err", err)
}

// Execute runs a plan: each package in each search, until the budget is spent, what is
// found taken through the article watch's pipeline and recorded as the campaign's.  The
// findings counted are those of the scope's branches, the campaign's project's.
func (r *Runner) Execute(ctx context.Context, campaign int64, scope store.Scope, plan Plan) (Results, error) {
	var res Results
	since := time.Now().Add(-time.Duration(plan.WindowDays) * 24 * time.Hour)
	left := plan.Budget
	found := map[int64]bool{}
	for _, p := range plan.Packages {
		for _, name := range plan.Searches {
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
			switch {
			case res.Queries >= plan.Budget.Queries:
				res.Stopped = "the budget's queries are spent"
			case left.Articles <= 0 || left.Tokens <= 0:
				res.Stopped = "the budget's articles or tokens are spent"
			}
			if res.Stopped != "" {
				return res, r.findings(scope, &res, found)
			}
			search := r.Searches[name]
			items, query, err := search.Find(ctx, p, since)
			res.Queries++
			if r.Metrics != nil {
				r.Metrics.ResearchQueries.Inc(name, metrics.Result(err))
			}
			if err != nil {
				res.Failures = append(res.Failures, fmt.Sprintf("%s %s: %v", name, p.Name, err))
				continue
			}
			res.Candidates += len(items)
			if r.Metrics != nil {
				r.Metrics.ResearchCandidates.Add(float64(len(items)))
			}
			in, err := r.Watcher.Ingest(ctx, articles.Source{Name: "research:" + name}, items,
				articles.Budget{Articles: left.Articles, Tokens: left.Tokens}, since)
			if err != nil && ctx.Err() == nil {
				res.Failures = append(res.Failures, fmt.Sprintf("reading what %s found of %s: %v", name, p.Name, err))
			}
			left.Articles -= in.Read
			left.Tokens -= in.Tokens
			res.Read += in.Read
			res.Tokens += in.Tokens
			res.Deferred += in.Deferred
			var ds []store.Discovery
			for _, id := range in.Articles {
				if !found[id] {
					found[id] = true
					res.Articles++
				}
				ds = append(ds, store.Discovery{CampaignID: campaign, ArticleID: id, Search: name, Query: query, FoundAt: store.Now()})
			}
			if err := r.Store.AddDiscoveries(ds); err != nil {
				return res, err
			}
		}
	}
	return res, r.findings(scope, &res, found)
}

// findings counts the articles found that a model read as reporting a vulnerability in a
// package some branch of the scope installs: research's candidates for threats, not
// verified ones.
func (r *Runner) findings(scope store.Scope, res *Results, found map[int64]bool) error {
	matches, err := r.Store.ArticleMatches(scope, store.ArticleMatchQuery{})
	if err != nil {
		return err
	}
	matched := map[int64]bool{}
	for _, m := range matches {
		if found[m.ArticleID] {
			matched[m.ArticleID] = true
		}
	}
	res.Findings = len(matched)
	if r.Metrics != nil {
		r.Metrics.ResearchFindings.Add(float64(res.Findings))
	}
	return nil
}
