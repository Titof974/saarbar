package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/notify"
	"github.com/canarytech-io/saarbar/internal/store"
)

// handleTestTarget sends one of a branch's targets a test message, so whoever set it up
// sees that it is reached.  The target is named by its medium and its id, or an e-mail
// address by itself, as GET …/notify lists them.
func (s *Server) handleTestTarget(w http.ResponseWriter, r *http.Request) {
	b, ok := s.branchAs(w, r, r.PathValue("repository"), r.PathValue("branch"), store.PermNotify)
	if !ok {
		return
	}
	if s.Notifier == nil {
		s.fail(w, http.StatusServiceUnavailable, errors.New("this server sends no notification"))
		return
	}
	var body struct {
		Medium  string `json:"medium"`
		ID      int64  `json:"id"`
		Address string `json:"address"`
	}
	if !s.decode(w, r, &body) {
		return
	}
	targets, err := s.Store.Targets(b.ID)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	i := slices.IndexFunc(targets, func(t store.Target) bool {
		return t.Medium == body.Medium && ((body.ID != 0 && t.ID == body.ID) || (body.Address != "" && t.Address == body.Address))
	})
	if i < 0 {
		s.fail(w, http.StatusNotFound, errors.New("the branch notifies no such target"))
		return
	}
	// A medium the server does not send by sends nothing to bound: it is answered why.
	_, sends := s.Notifier.Transports[targets[i].Medium]
	if sends {
		// One mailbox is one target, whichever branches notify it and however it is written.
		target := targets[i].Medium + " " + strings.ToLower(targets[i].Address)
		if wait := s.tests.take(s.who(r), target, time.Now()); wait > 0 {
			seconds := int(math.Ceil(wait.Seconds()))
			w.Header().Set("Retry-After", strconv.Itoa(seconds))
			s.fail(w, http.StatusTooManyRequests, fmt.Errorf(
				"a target is sent one test a minute, and you may send %d: try again in %d seconds", testsPerCaller, seconds))
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	err = s.Notifier.SendTest(ctx, b, targets[i], callerOf(r).login)
	if sends {
		outcome := "sent"
		if err != nil {
			outcome = "could not send"
		}
		s.audit(store.AuditNotifications, s.who(r), r, fmt.Sprintf("%s %s/%s's %s target %s a test",
			outcome, b.Repository, b.Name, targets[i].Medium, notify.Label(targets[i])))
	}
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, notify.ErrNoTransport) {
			status = http.StatusConflict
		}
		s.fail(w, status, err)
		return
	}
	s.Log.Info("test notification sent", "repository", b.Repository, "branch", b.Name, "medium", body.Medium)
	writeJSON(w, http.StatusOK, map[string]any{"sent": true})
}

// handleTargets answers the targets a branch notifies: the e-mail addresses, and the Google
// Chat webhooks by their label, never by their URL.
func (s *Server) handleTargets(w http.ResponseWriter, r *http.Request) {
	b, ok := s.branchAs(w, r, r.PathValue("repository"), r.PathValue("branch"), store.PermNotify)
	if !ok {
		return
	}
	s.writeTargets(w, b)
}

// handleSetTargets replaces the e-mail addresses a branch notifies.  The addresses are
// normalised and validated as when the branch is added.
func (s *Server) handleSetTargets(w http.ResponseWriter, r *http.Request) {
	b, ok := s.branchAs(w, r, r.PathValue("repository"), r.PathValue("branch"), store.PermNotify)
	if !ok {
		return
	}
	var body struct {
		Notify []string `json:"notify"`
	}
	if !s.decode(w, r, &body) {
		return
	}
	addresses, err := emailAddresses(body.Notify)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	if err := s.Store.SetTargets(b.ID, store.MediumEmail, addresses); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.Log.Info("notification targets", "repository", b.Repository, "branch", b.Name,
		"notify", addresses)
	s.writeTargets(w, b)
}

// handleAddWebhook adds one Google Chat webhook to a branch.  The URL is validated as when
// the branch is added, and is not given back.
func (s *Server) handleAddWebhook(w http.ResponseWriter, r *http.Request) {
	b, ok := s.branchAs(w, r, r.PathValue("repository"), r.PathValue("branch"), store.PermNotify)
	if !ok {
		return
	}
	var body struct {
		URL string `json:"url"`
	}
	if !s.decode(w, r, &body) {
		return
	}
	webhooks, err := chatWebhooks([]string{body.URL})
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	if len(webhooks) == 0 {
		s.fail(w, http.StatusBadRequest, errors.New("url is required"))
		return
	}
	s.addTarget(w, b, store.Target{Medium: store.MediumGoogleChat, Address: webhooks[0]}, "webhook added", "webhook")
}

// handleRemoveWebhook removes one Google Chat webhook of a branch, given by its id.
func (s *Server) handleRemoveWebhook(w http.ResponseWriter, r *http.Request) {
	s.removeTarget(w, r, store.MediumGoogleChat, errors.New("no such webhook"))
}

// handleAddJSONWebhook adds one webhook, which receives every message as a JSON event, to
// a branch.  Its host must be one the configuration allows; the URL is not given back.
func (s *Server) handleAddJSONWebhook(w http.ResponseWriter, r *http.Request) {
	b, ok := s.branchAs(w, r, r.PathValue("repository"), r.PathValue("branch"), store.PermNotify)
	if !ok {
		return
	}
	var body struct {
		URL string `json:"url"`
	}
	if !s.decode(w, r, &body) {
		return
	}
	hosts, err := s.webhookHosts()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	address, err := notify.ParseWebhook(body.URL, hosts)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	s.addTarget(w, b, store.Target{Medium: store.MediumWebhook, Address: address}, "webhook added", "webhook")
}

// handleRemoveJSONWebhook removes one webhook of a branch, given by its id.
func (s *Server) handleRemoveJSONWebhook(w http.ResponseWriter, r *http.Request) {
	s.removeTarget(w, r, store.MediumWebhook, errors.New("no such webhook"))
}

// addTarget stores a target already validated on a branch, logs it as said, its address
// reduced to its label, and answers the branch's targets.
func (s *Server) addTarget(w http.ResponseWriter, b store.Branch, target store.Target, message, labelKey string) {
	if _, err := s.Store.AddTarget(b.ID, target.Medium, target.Address); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.Log.Info(message, "repository", b.Repository, "branch", b.Name, labelKey, notify.Label(target))
	s.writeTargets(w, b)
}

// removeTarget removes the target of a medium that a path's id names from the path's branch,
// and answers the targets left.  An id that names none of that medium answers missing.
func (s *Server) removeTarget(w http.ResponseWriter, r *http.Request, medium string, missing error) {
	b, ok := s.branchAs(w, r, r.PathValue("repository"), r.PathValue("branch"), store.PermNotify)
	if !ok {
		return
	}
	id, ok := pathID(r)
	if !ok {
		s.fail(w, http.StatusBadRequest, fmt.Errorf("id %q is not a number", r.PathValue("id")))
		return
	}
	targets, err := s.Store.Targets(b.ID)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	i := slices.IndexFunc(targets, func(t store.Target) bool { return t.ID == id && t.Medium == medium })
	if i < 0 {
		s.fail(w, http.StatusNotFound, missing)
		return
	}
	if err := s.Store.RemoveTarget(b.ID, targets[i].ID); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.Log.Info("webhook removed", "repository", b.Repository, "branch", b.Name,
		"webhook", notify.Label(targets[i]))
	s.writeTargets(w, b)
}

// decode reads the JSON body into v, refusing unknown fields, and answers the request
// itself when the body does not decode.
func (s *Server) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	return s.decodeUpTo(w, r, v, maxRequestBody)
}

// decodeUpTo is decode for a body that may run to limit bytes.
func (s *Server) decodeUpTo(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return false
	}
	return true
}

// webhook is a Google Chat target as the dashboard shows it.
type webhook struct {
	ID    int64  `json:"id"`
	Label string `json:"label"`
}

func (s *Server) writeTargets(w http.ResponseWriter, b store.Branch) {
	targets, err := s.Store.Targets(b.ID)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	addresses, webhooks, hooks := []string{}, []webhook{}, []webhook{}
	// Each chat service offered, with its targets; a target of one no longer offered is
	// still shown, under its medium, so it can be removed.
	type channelTargets struct {
		notify.Channel
		Targets []webhook `json:"targets"`
	}
	channels := []channelTargets{}
	for _, c := range s.Channels {
		channels = append(channels, channelTargets{Channel: c, Targets: []webhook{}})
	}
	for _, t := range targets {
		switch t.Medium {
		case store.MediumEmail:
			addresses = append(addresses, t.Address)
		case store.MediumGoogleChat:
			webhooks = append(webhooks, webhook{ID: t.ID, Label: notify.Label(t)})
		case store.MediumWebhook:
			hooks = append(hooks, webhook{ID: t.ID, Label: notify.Label(t)})
		default:
			i := slices.IndexFunc(channels, func(c channelTargets) bool { return c.Medium == t.Medium })
			if i < 0 {
				channels = append(channels, channelTargets{Channel: notify.Channel{Medium: t.Medium, Name: t.Medium}})
				i = len(channels) - 1
			}
			channels[i].Targets = append(channels[i].Targets, webhook{ID: t.ID, Label: notify.Label(t)})
		}
	}
	hosts, err := s.webhookHosts()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if hosts == nil {
		hosts = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"repository":  b.Repository,
		"branch":      b.Name,
		"notify":      addresses,
		"google_chat": webhooks,
		"webhooks":    hooks,
		// The hosts a webhook may point at; none, and the dashboard offers no webhook.
		"webhook_hosts": hosts,
		"channels":      channels,
	})
}

// channel is the channel of a medium, nil when the server does not offer it.
func (s *Server) channel(medium string) *notify.Channel {
	for i := range s.Channels {
		if s.Channels[i].Medium == medium {
			return &s.Channels[i]
		}
	}
	return nil
}

// handleAddChannelTarget adds a target of a chat service to a branch: POST
// /v1/vulns/<repository>/<branch>/notify/<slack|teams|discord|telegram> with {"address": …},
// a webhook's URL or a Telegram chat.  The address is validated, and not given back.
func (s *Server) handleAddChannelTarget(w http.ResponseWriter, r *http.Request) {
	b, ok := s.branchAs(w, r, r.PathValue("repository"), r.PathValue("branch"), store.PermNotify)
	if !ok {
		return
	}
	c := s.channel(r.PathValue("medium"))
	if c == nil {
		s.fail(w, http.StatusNotFound, fmt.Errorf("the server posts to no %q", r.PathValue("medium")))
		return
	}
	var body struct {
		Address string `json:"address"`
	}
	if !s.decode(w, r, &body) {
		return
	}
	address, err := c.Parse(body.Address)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	s.addTarget(w, b, store.Target{Medium: c.Medium, Address: address}, "notification target added", "target")
}

// handleRemoveChannelTarget removes a target of a chat service from a branch, by its id.
func (s *Server) handleRemoveChannelTarget(w http.ResponseWriter, r *http.Request) {
	s.removeTarget(w, r, r.PathValue("medium"), errors.New("no such target"))
}
