package main

import (
	"fmt"

	"github.com/canarytech-io/saarbar/internal/config"
	"github.com/canarytech-io/saarbar/internal/models"
	"github.com/canarytech-io/saarbar/internal/secrets"
)

// buildModels opens the secret key, turns the configuration's models into the settings
// the first time it names any, and loads the model each task uses.
func (s *subsystems) buildModels() error {
	cfg := s.cfg
	var sealer *secrets.Sealer
	if cfg.Secrets.Key != "" {
		var err error
		if sealer, err = secrets.Parse(cfg.Secrets.Key); err != nil {
			return fmt.Errorf("secrets: %w", err)
		}
	} else {
		s.log.Info("no secret key is set: the settings keep no API key and no repository credential until " +
			"secrets.key_file or " + config.SecretKeyVariable + " gives one")
	}
	if s.repositories != nil {
		s.repositories.Sealer = sealer
	}
	if s.webhooks != nil {
		s.webhooks.Sealer = sealer
	}
	if s.logins != nil {
		s.logins.Sealer = sealer
	}
	registry, settings, seeded, err := models.Open(s.db, cfg, sealer, s.log)
	if err != nil {
		return err
	}
	s.models = registry
	if seeded {
		s.log.Info("the configuration's models are now the settings' own: change them on the settings page")
	}
	for _, d := range settings.Drift {
		s.log.Warn(d)
	}
	for _, t := range settings.Tasks {
		if t.Model != "" {
			s.log.Info("model", "task", t.Task, "provider", t.ProviderName, "model", t.Model)
		}
	}
	return nil
}
