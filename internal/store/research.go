package store

import (
	"database/sql"
	"encoding/json"
	"errors"
)

// Campaign states.
const (
	CampaignPlanned = "planned"
	CampaignRunning = "running"
	CampaignDone    = "done"
	CampaignFailed  = "failed"
)

// Campaign is a research campaign as recorded: its plan and results are the research
// package's, kept as JSON.
type Campaign struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	// ProjectID is the project whose assets it researches, and Project its slug.
	ProjectID  int64           `json:"-"`
	Project    string          `json:"project"`
	Plan       json.RawMessage `json:"plan"`
	EveryS     int64           `json:"every_s,omitempty"`
	State      string          `json:"state"`
	CreatedBy  string          `json:"created_by,omitempty"`
	CreatedAt  string          `json:"created_at"`
	StartedAt  string          `json:"started_at,omitempty"`
	FinishedAt string          `json:"finished_at,omitempty"`
	NextAt     string          `json:"next_at,omitempty"`
	Results    json.RawMessage `json:"results,omitempty"`
	Error      string          `json:"error,omitempty"`
}

// Discovery is an article a campaign's search returned.
type Discovery struct {
	CampaignID int64  `json:"campaign_id"`
	ArticleID  int64  `json:"article_id"`
	Search     string `json:"search"`
	Query      string `json:"query"`
	FoundAt    string `json:"found_at"`
}

const campaignCols = `id, name, project_id, coalesce((SELECT slug FROM project WHERE project.id = project_id), ''), plan, every_s, state, coalesce(created_by, ''), created_at, coalesce(started_at, ''),
	coalesce(finished_at, ''), coalesce(next_at, ''), results, coalesce(error, '')`

func scanCampaign(sc interface{ Scan(...any) error }) (Campaign, error) {
	var c Campaign
	var plan string
	var results sql.NullString
	if err := sc.Scan(&c.ID, &c.Name, &c.ProjectID, &c.Project, &plan, &c.EveryS, &c.State, &c.CreatedBy, &c.CreatedAt, &c.StartedAt,
		&c.FinishedAt, &c.NextAt, &results, &c.Error); err != nil {
		return Campaign{}, err
	}
	c.Plan = json.RawMessage(plan)
	if results.Valid {
		c.Results = json.RawMessage(results.String)
	}
	return c, nil
}

// AddCampaign records a campaign, planned.
func (s *Store) AddCampaign(c Campaign) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO research_campaign (name, project_id, plan, every_s, state, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, c.Name, c.ProjectID, string(c.Plan), c.EveryS, CampaignPlanned, nullable(c.CreatedBy), Now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// Campaigns returns the campaigns of the scope's projects, the most recent first.
func (s *Store) Campaigns(scope Scope) ([]Campaign, error) {
	where, args := scope.filter("project_id")
	return queryAll(s.db, scanCampaign, `SELECT `+campaignCols+` FROM research_campaign WHERE 1 = 1`+where+` ORDER BY id DESC`, args...)
}

// CampaignByID returns one campaign.
func (s *Store) CampaignByID(id int64) (Campaign, error) {
	c, err := scanCampaign(s.db.QueryRow(`SELECT `+campaignCols+` FROM research_campaign WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Campaign{}, ErrNotFound
	}
	return c, err
}

// DueCampaigns returns the campaigns to run: planned, or repeating and come due.
func (s *Store) DueCampaigns(now string) ([]Campaign, error) {
	return queryAll(s.db, scanCampaign, `SELECT `+campaignCols+` FROM research_campaign
		WHERE state = ? OR (every_s > 0 AND state IN (?, ?) AND next_at <= ?) ORDER BY id`,
		CampaignPlanned, CampaignDone, CampaignFailed, now)
}

// StartCampaign marks a campaign running.
func (s *Store) StartCampaign(id int64) error {
	_, err := s.db.Exec(`UPDATE research_campaign SET state = ?, started_at = ?, finished_at = NULL, error = NULL
		WHERE id = ?`, CampaignRunning, Now(), id)
	return err
}

// FinishCampaign records what a run found, and when the campaign runs next, if it repeats.
func (s *Store) FinishCampaign(id int64, results json.RawMessage, failure error, next string) error {
	state, msg := CampaignDone, ""
	if failure != nil {
		state, msg = CampaignFailed, failure.Error()
	}
	_, err := s.db.Exec(`UPDATE research_campaign SET state = ?, finished_at = ?, results = ?, error = ?, next_at = ?
		WHERE id = ?`, state, Now(), string(results), nullable(msg), nullable(next), id)
	return err
}

// PlanCampaign asks a campaign to run again at once.
func (s *Store) PlanCampaign(id int64) error {
	res, err := s.db.Exec(`UPDATE research_campaign SET state = ? WHERE id = ? AND state <> ?`,
		CampaignPlanned, id, CampaignRunning)
	if err != nil {
		return err
	}
	return changed(res)
}

// FailInterruptedCampaigns marks the campaigns a stopped server left running as failed.
func (s *Store) FailInterruptedCampaigns() error {
	_, err := s.db.Exec(`UPDATE research_campaign SET state = ?, finished_at = ?, error = ? WHERE state = ?`,
		CampaignFailed, Now(), "interrupted by a server restart", CampaignRunning)
	return err
}

// AddDiscoveries records what a campaign's searches returned.
func (s *Store) AddDiscoveries(ds []Discovery) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, d := range ds {
		if _, err := tx.Exec(`INSERT INTO research_discovery (campaign_id, article_id, search, query, found_at)
			VALUES (?, ?, ?, ?, ?) ON CONFLICT (campaign_id, article_id) DO NOTHING`,
			d.CampaignID, d.ArticleID, d.Search, d.Query, d.FoundAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Discoveries returns what a campaign found, or every campaign when zero.
func (s *Store) Discoveries(campaignID int64) ([]Discovery, error) {
	q := `SELECT campaign_id, article_id, search, query, found_at FROM research_discovery`
	var args []any
	if campaignID != 0 {
		q += ` WHERE campaign_id = ?`
		args = append(args, campaignID)
	}
	return queryAll(s.db, func(row rowScanner) (Discovery, error) {
		var d Discovery
		err := row.Scan(&d.CampaignID, &d.ArticleID, &d.Search, &d.Query, &d.FoundAt)
		return d, err
	}, q+` ORDER BY campaign_id, article_id`, args...)
}
