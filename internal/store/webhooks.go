package store

import (
	"database/sql"
	"errors"
	"strings"
)

// IncomingWebhook is a forge whose deliveries the server reads, as the settings page keeps
// it.  Secret is sealed: the store never holds it in clear.
type IncomingWebhook struct {
	Forge  string `json:"forge"`
	Secret string `json:"-"`
	// SecretHint is the secret's last characters, which tell one secret from another.
	SecretHint string   `json:"secret_hint"`
	Events     []string `json:"events"`
	// Hosts are those the forge's repositories are on, which its deliveries may have
	// checked; none is the forge's public host, if it has one.
	Hosts     []string `json:"hosts"`
	UpdatedBy string   `json:"updated_by"`
	UpdatedAt string   `json:"updated_at"`
}

// OutgoingWebhookSettings are where a branch's webhook targets may post, and the secret,
// sealed, that signs what they are sent; empty, nothing is signed.
type OutgoingWebhookSettings struct {
	Hosts      []string `json:"hosts"`
	Secret     string   `json:"-"`
	SecretHint string   `json:"secret_hint"`
	UpdatedBy  string   `json:"updated_by"`
	UpdatedAt  string   `json:"updated_at"`
}

// AuditWebhooks is a forge's webhook added, changed or removed, or a change of where the
// webhook targets may post.
const AuditWebhooks = "webhooks"

// list reads a comma-separated column, an empty one as none.
func list(column string) []string {
	if column == "" {
		return nil
	}
	return strings.Split(column, ",")
}

func scanIncomingWebhook(row rowScanner) (IncomingWebhook, error) {
	var h IncomingWebhook
	var events, hosts string
	err := row.Scan(&h.Forge, &h.Secret, &h.SecretHint, &events, &hosts, &h.UpdatedBy, &h.UpdatedAt)
	h.Events, h.Hosts = list(events), list(hosts)
	return h, err
}

const incomingWebhookCols = `forge, secret, secret_hint, events, hosts, updated_by, updated_at`

// IncomingWebhooks are the forges whose deliveries are read, by name.
func (s *Store) IncomingWebhooks() ([]IncomingWebhook, error) {
	return queryAll(s.db, scanIncomingWebhook, `SELECT `+incomingWebhookCols+` FROM incoming_webhook ORDER BY forge`)
}

// IncomingWebhookOf is one forge's webhook, ErrNotFound when its deliveries are not read.
func (s *Store) IncomingWebhookOf(forge string) (IncomingWebhook, error) {
	h, err := scanIncomingWebhook(s.db.QueryRow(`SELECT `+incomingWebhookCols+` FROM incoming_webhook
		WHERE forge = ?`, forge))
	if errors.Is(err, sql.ErrNoRows) {
		return h, ErrNotFound
	}
	return h, err
}

// SetIncomingWebhook keeps a forge's webhook, replacing the one kept.
func (s *Store) SetIncomingWebhook(h IncomingWebhook) error {
	_, err := s.db.Exec(`INSERT INTO incoming_webhook (`+incomingWebhookCols+`) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (forge) DO UPDATE SET secret = excluded.secret, secret_hint = excluded.secret_hint,
		events = excluded.events, hosts = excluded.hosts, updated_by = excluded.updated_by,
		updated_at = excluded.updated_at`,
		h.Forge, h.Secret, h.SecretHint, strings.Join(h.Events, ","), strings.Join(h.Hosts, ","), h.UpdatedBy, Now())
	return err
}

// DeleteIncomingWebhook stops reading a forge's deliveries.
func (s *Store) DeleteIncomingWebhook(forge string) error {
	res, err := s.db.Exec(`DELETE FROM incoming_webhook WHERE forge = ?`, forge)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

// OutgoingWebhookSettingsKept reads the settings the page saved, and reports whether it saved
// any: until it does, the configuration's apply.
func (s *Store) OutgoingWebhookSettingsKept() (OutgoingWebhookSettings, bool, error) {
	var o OutgoingWebhookSettings
	var hosts string
	err := s.db.QueryRow(`SELECT hosts, secret, secret_hint, updated_by, updated_at FROM outgoing_webhook_settings
		WHERE id = 1`).Scan(&hosts, &o.Secret, &o.SecretHint, &o.UpdatedBy, &o.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return o, false, nil
	}
	o.Hosts = list(hosts)
	return o, err == nil, err
}

// SetOutgoingWebhookSettings keeps the settings the page saves.
func (s *Store) SetOutgoingWebhookSettings(o OutgoingWebhookSettings) error {
	_, err := s.db.Exec(`INSERT INTO outgoing_webhook_settings (id, hosts, secret, secret_hint, updated_by, updated_at)
		VALUES (1, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET hosts = excluded.hosts, secret = excluded.secret,
		secret_hint = excluded.secret_hint, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
		strings.Join(o.Hosts, ","), o.Secret, o.SecretHint, o.UpdatedBy, Now())
	return err
}
