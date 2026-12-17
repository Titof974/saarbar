package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/webhooks"
)

var errNoWebhookSettings = errors.New("this server keeps no webhook settings")

// webhookHosts are where a webhook target may post, as the settings say now: none where the
// server keeps no settings.
func (s *Server) webhookHosts() ([]string, error) {
	if s.Webhooks == nil {
		return nil, nil
	}
	hosts, _, _, err := s.Webhooks.Outgoing()
	return hosts, err
}

// webhookSettingsOnly answers a request an admin did not make, or one to a server without
// webhook settings, and reports whether it may go on.
func (s *Server) webhookSettingsOnly(w http.ResponseWriter, r *http.Request) bool {
	return s.adminOnly(w, r) && s.keepsWebhookSettings(w)
}

// keepsWebhookSettings answers a request to a server without webhook settings, and reports
// whether it may go on.
func (s *Server) keepsWebhookSettings(w http.ResponseWriter) bool {
	if s.Webhooks == nil {
		s.fail(w, http.StatusNotFound, errNoWebhookSettings)
		return false
	}
	return true
}

// failWebhookSettings answers a change of the webhook settings refused, by why.
func (s *Server) failWebhookSettings(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, webhooks.ErrInvalid):
		s.fail(w, http.StatusBadRequest, err)
	case errors.Is(err, store.ErrNotFound):
		s.fail(w, http.StatusNotFound, errors.New("the server reads no webhook of this forge"))
	case errors.Is(err, webhooks.ErrNoKey):
		s.fail(w, http.StatusConflict, err)
	default:
		s.fail(w, http.StatusInternalServerError, err)
	}
}

// handleWebhookSettings answers the forges whose deliveries are read and where the webhook
// targets may post, without a secret: GET /v1/settings/webhooks, for an admin.
func (s *Server) handleWebhookSettings(w http.ResponseWriter, r *http.Request) {
	if !s.webhookSettingsOnly(w, r) {
		return
	}
	s.answerWebhookSettings(w, "")
}

// answerWebhookSettings answers the settings, with the secret just made, the only answer
// that holds it.
func (s *Server) answerWebhookSettings(w http.ResponseWriter, made string) {
	overview, err := s.Webhooks.Overview()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	body := map[string]any{"encryption": overview.Encryption, "forges": overview.Forges,
		"outgoing": overview.Outgoing}
	if made != "" {
		body["secret"] = made
	}
	writeJSON(w, http.StatusOK, body)
}

// handleSetIncomingWebhook reads a forge's deliveries, or changes the events acted on or
// the secret: PUT /v1/settings/webhooks/incoming/{forge}.  A secret made is answered once.
func (s *Server) handleSetIncomingWebhook(w http.ResponseWriter, r *http.Request) {
	if !s.webhookSettingsOnly(w, r) {
		return
	}
	var in webhooks.IncomingInput
	if !s.decode(w, r, &in) {
		return
	}
	forge := r.PathValue("forge")
	made, err := s.Webhooks.SetIncoming(forge, in, s.who(r))
	if err != nil {
		s.failWebhookSettings(w, err)
		return
	}
	events := "every event"
	if len(in.Events) > 0 {
		events = strings.Join(in.Events, " and ")
	}
	detail := fmt.Sprintf("the webhook of %s acts on %s", forge, events)
	if made != "" {
		detail += ", with a new secret"
	}
	s.Log.Info("incoming webhook set", "forge", forge, "events", events, "new_secret", made != "", "by", s.who(r))
	s.audit(store.AuditWebhooks, s.who(r), r, detail)
	s.answerWebhookSettings(w, made)
}

// handleRemoveIncomingWebhook stops reading a forge's deliveries: DELETE
// /v1/settings/webhooks/incoming/{forge}.
func (s *Server) handleRemoveIncomingWebhook(w http.ResponseWriter, r *http.Request) {
	if !s.webhookSettingsOnly(w, r) {
		return
	}
	forge := r.PathValue("forge")
	if err := s.Webhooks.RemoveIncoming(forge); err != nil {
		s.failWebhookSettings(w, err)
		return
	}
	s.Log.Info("incoming webhook removed", "forge", forge, "by", s.who(r))
	s.audit(store.AuditWebhooks, s.who(r), r, "the webhook of "+forge+" removed")
	s.answerWebhookSettings(w, "")
}

// handleSetOutgoingWebhooks changes where the webhook targets may post and what signs
// their bodies: PUT /v1/settings/webhooks/outgoing.  A secret made is answered once.  Only
// an owner may: the hosts are where the server itself posts, which config.yaml decides
// otherwise, and an owner is whom config.yaml names.
func (s *Server) handleSetOutgoingWebhooks(w http.ResponseWriter, r *http.Request) {
	if !s.ownerOnly(w, r) || !s.keepsWebhookSettings(w) {
		return
	}
	var in webhooks.OutgoingInput
	if !s.decode(w, r, &in) {
		return
	}
	made, err := s.Webhooks.SetOutgoing(in, s.who(r))
	if err != nil {
		s.failWebhookSettings(w, err)
		return
	}
	hosts, signing, _, err := s.Webhooks.Outgoing()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	detail := "webhook targets may post to " + strings.Join(hosts, ", ")
	if len(hosts) == 0 {
		detail = "webhook targets may post nowhere"
	}
	switch {
	case made != "":
		detail += ", signed with a new secret"
	case signing == "":
		detail += ", unsigned"
	}
	s.Log.Info("outgoing webhooks changed", "hosts", hosts, "new_secret", made != "", "by", s.who(r))
	s.audit(store.AuditWebhooks, s.who(r), r, detail)
	s.answerWebhookSettings(w, made)
}
