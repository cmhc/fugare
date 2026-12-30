package application

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

// SettingDefaultRulesSeeded records that the built-in common rules have been
// offered once for this database, so deleting or disabling them later is not
// undone by a restart or upgrade.
const SettingDefaultRulesSeeded = "default_rules_seeded"

// DefaultRulesActor is the creator recorded for rules seeded at startup.
const DefaultRulesActor = "system"

// defaultRules mirrors the built-in templates in web/src/lib/rules.js. They
// stay enabled out of the box so a newly enrolled agent immediately receives a
// useful baseline policy from its first policy_snapshot.
var defaultRules = []protocol.Rule{
	{
		ID:               "builtin-ssh-brute-force",
		Name:             "SSH 暴力破解",
		Enabled:          true,
		Parser:           protocol.ParserSSHD,
		Conditions:       []protocol.Condition{{Field: "result", Operator: protocol.OperatorEq, Value: "failed"}},
		Threshold:        5,
		WindowSeconds:    60,
		BanSeconds:       3600,
		Scope:            protocol.ScopeLocal,
		MaxBansPerMinute: 30,
	},
	{
		ID:      "builtin-ssh-invalid-user",
		Name:    "SSH 无效用户尝试",
		Enabled: true,
		Parser:  protocol.ParserSSHD,
		Conditions: []protocol.Condition{
			{Field: "result", Operator: protocol.OperatorEq, Value: "invalid_user"},
			{Field: "user", Operator: protocol.OperatorIn, Value: "root,admin,test,guest,oracle,postgres,ubuntu"},
		},
		Threshold:        5,
		WindowSeconds:    60,
		BanSeconds:       3600,
		Scope:            protocol.ScopeLocal,
		MaxBansPerMinute: 30,
	},
	{
		ID:      "builtin-nginx-sensitive-path",
		Name:    "nginx 敏感路径扫描",
		Enabled: true,
		Parser:  protocol.ParserNginx,
		Conditions: []protocol.Condition{
			{Field: "path", Operator: protocol.OperatorIn, Value: "/.env,/.git/config,/wp-login.php,/phpmyadmin,/admin,/xmlrpc.php"},
		},
		Threshold:        5,
		WindowSeconds:    60,
		BanSeconds:       3600,
		Scope:            protocol.ScopeLocal,
		MaxBansPerMinute: 30,
	},
	{
		ID:               "builtin-nginx-error-flood",
		Name:             "nginx 404/403 高频扫描",
		Enabled:          true,
		Parser:           protocol.ParserNginx,
		Conditions:       []protocol.Condition{{Field: "status", Operator: protocol.OperatorIn, Value: "404,403"}},
		Threshold:        20,
		WindowSeconds:    60,
		BanSeconds:       1800,
		Scope:            protocol.ScopeLocal,
		MaxBansPerMinute: 30,
	},
	{
		ID:               "builtin-nginx-request-flood",
		Name:             "nginx 请求洪水",
		Enabled:          true,
		Parser:           protocol.ParserNginx,
		Conditions:       []protocol.Condition{{Field: "status", Operator: protocol.OperatorGte, Value: "400"}},
		Threshold:        100,
		WindowSeconds:    60,
		BanSeconds:       600,
		Scope:            protocol.ScopeLocal,
		MaxBansPerMinute: 30,
	},
}

// DefaultRules returns a copy of the built-in common ban rules.
func DefaultRules() []protocol.Rule {
	rules := make([]protocol.Rule, len(defaultRules))
	for i, rule := range defaultRules {
		rules[i] = rule
		rules[i].Conditions = append([]protocol.Condition(nil), rule.Conditions...)
	}
	return rules
}

// DefaultRuleService seeds built-in common ban rules once per database.
type DefaultRuleService struct {
	serviceBase
}

// NewDefaultRuleService constructs a DefaultRuleService. logger may be nil.
func NewDefaultRuleService(st *store.Store, logger Logger) *DefaultRuleService {
	return &DefaultRuleService{serviceBase: newServiceBase(st, logger)}
}

// Seed inserts the built-in common ban rules once for this database. It is
// safe to call on every startup: an existing setting skips the work, existing
// rule IDs are never overwritten, and disabled or deleted rules are not
// restored on later starts.
func (s *DefaultRuleService) Seed(ctx context.Context, createdBy string) ([]protocol.Rule, error) {
	if s.store == nil {
		return nil, errors.New("application: store is required")
	}
	createdBy = strings.TrimSpace(createdBy)
	if createdBy == "" {
		return nil, errors.New("store: default rule created_by is required")
	}
	seeded, err := s.store.GetSetting(ctx, SettingDefaultRulesSeeded)
	switch {
	case err == nil && seeded == "1":
		return []protocol.Rule{}, nil
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return nil, fmt.Errorf("store: read %s: %w", SettingDefaultRulesSeeded, err)
	}

	created := make([]protocol.Rule, 0, len(defaultRules))
	for _, rule := range DefaultRules() {
		if _, err := s.store.GetRule(ctx, rule.ID); err == nil {
			continue
		} else if !errors.Is(err, store.ErrRuleNotFound) {
			return created, fmt.Errorf("store: check default rule %q: %w", rule.ID, err)
		}
		inserted, err := s.store.CreateRule(ctx, rule, createdBy)
		if errors.Is(err, store.ErrRuleExists) {
			continue
		}
		if err != nil {
			return created, fmt.Errorf("store: seed default rule %q: %w", rule.ID, err)
		}
		created = append(created, inserted)
	}
	if err := s.store.SetSetting(ctx, SettingDefaultRulesSeeded, "1"); err != nil {
		return created, fmt.Errorf("store: mark default rules seeded: %w", err)
	}
	return created, nil
}
