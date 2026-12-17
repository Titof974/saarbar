package store

import (
	"errors"
	"testing"
)

func TestIncomingWebhooksAreKeptByForge(t *testing.T) {
	s := open(t)
	if _, err := s.IncomingWebhookOf("github"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unset forge = %v", err)
	}
	if err := s.SetIncomingWebhook(IncomingWebhook{Forge: "github", Secret: "sealed", SecretHint: "…abcd",
		Events: []string{"push"}, UpdatedBy: "a@example.org"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetIncomingWebhook(IncomingWebhook{Forge: "gitlab", Secret: "sealed too", UpdatedBy: "a@example.org"}); err != nil {
		t.Fatal(err)
	}
	// Kept again, it is replaced rather than added.
	if err := s.SetIncomingWebhook(IncomingWebhook{Forge: "github", Secret: "resealed", SecretHint: "…ef01",
		Events: []string{"push", "pull_request"}, Hosts: []string{"github.example.com", "github.com"}, UpdatedBy: "b@example.org"}); err != nil {
		t.Fatal(err)
	}
	all, err := s.IncomingWebhooks()
	if err != nil || len(all) != 2 || all[0].Forge != "github" || all[1].Events != nil || all[1].Hosts != nil {
		t.Fatalf("IncomingWebhooks = %+v, %v", all, err)
	}
	h, err := s.IncomingWebhookOf("github")
	if err != nil || h.Secret != "resealed" || h.SecretHint != "…ef01" || len(h.Events) != 2 ||
		len(h.Hosts) != 2 || h.Hosts[0] != "github.example.com" ||
		h.UpdatedBy != "b@example.org" || h.UpdatedAt == "" {
		t.Errorf("github = %+v, %v", h, err)
	}
	if err := s.DeleteIncomingWebhook("github"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteIncomingWebhook("github"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting twice = %v", err)
	}
}

func TestOutgoingWebhookSettingsAreKeptOnceSaved(t *testing.T) {
	s := open(t)
	if _, saved, err := s.OutgoingWebhookSettingsKept(); saved || err != nil {
		t.Fatalf("before saving = %v, %v", saved, err)
	}
	for _, o := range []OutgoingWebhookSettings{
		{Hosts: []string{"hooks.example.org", "automation.example.com"}, Secret: "sealed", SecretHint: "…abcd", UpdatedBy: "a"},
		{Hosts: nil, UpdatedBy: "b"},
	} {
		if err := s.SetOutgoingWebhookSettings(o); err != nil {
			t.Fatal(err)
		}
		got, saved, err := s.OutgoingWebhookSettingsKept()
		if !saved || err != nil || len(got.Hosts) != len(o.Hosts) || got.Secret != o.Secret || got.UpdatedBy != o.UpdatedBy {
			t.Errorf("kept %+v, %v, %v; want %+v", got, saved, err, o)
		}
	}
}
