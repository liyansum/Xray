// Package rule is to control the audit rule behaviors
package rule

import (
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/liyansum/Xray/api"
	log "github.com/sirupsen/logrus"
)

type Manager struct {
	inboundRules        sync.Map  // Key: tag, value: *ruleSet
	InboundDetectResult *sync.Map // key: Tag, value: *detectResultState
}

type ruleSet struct{ rules []api.DetectRule }

type decision struct {
	rejected bool
	ruleID   int
}

// DecisionCache belongs to one inbound tag and destination. The caller
// serializes access. A different immutable rule set invalidates the decision.
type DecisionCache struct {
	rules *ruleSet
	match decision
}

type detectResultState struct {
	mu      sync.Mutex
	results map[api.DetectResult]struct{}
}

func New() *Manager {
	return &Manager{
		InboundDetectResult: new(sync.Map),
	}
}

func (r *Manager) UpdateRule(tag string, newRuleList []api.DetectRule) error {
	if old, ok := r.inboundRules.Load(tag); !ok || !reflect.DeepEqual(old.(*ruleSet).rules, newRuleList) {
		r.inboundRules.Store(tag, &ruleSet{rules: slices.Clone(newRuleList)})
	}
	return nil
}

func (r *Manager) RemoveRule(tag string) {
	r.inboundRules.Delete(tag)
	r.InboundDetectResult.Delete(tag)
}

func (r *Manager) GetDetectResult(tag string) (*[]api.DetectResult, error) {
	detectResult := make([]api.DetectResult, 0)
	if value, ok := r.InboundDetectResult.Load(tag); ok {
		state := value.(*detectResultState)
		state.mu.Lock()
		detectResult = make([]api.DetectResult, 0, len(state.results))
		for result := range state.results {
			detectResult = append(detectResult, result)
		}
		clear(state.results)
		state.mu.Unlock()
	}
	return &detectResult, nil
}

func (r *Manager) Detect(tag, destination, email string) bool {
	return r.DetectCached(tag, destination, email, nil)
}

func (r *Manager) DetectCached(tag, destination, email string, cache *DecisionCache) bool {
	value, _ := r.inboundRules.Load(tag)
	rules, _ := value.(*ruleSet)
	var match decision
	if cache != nil && cache.rules == rules {
		match = cache.match
	} else {
		if rules != nil {
			for _, rule := range rules.rules {
				if rule.Pattern.MatchString(destination) {
					match = decision{rejected: true, ruleID: rule.ID}
					break
				}
			}
		}
		if cache != nil {
			cache.rules, cache.match = rules, match
		}
	}
	// Cached rejections still count toward the current panel reporting interval.
	if match.rejected && match.ruleID != -1 {
		r.record(tag, email, match.ruleID)
	}
	return match.rejected
}

func (r *Manager) record(tag, email string, ruleID int) {
	uid, err := strconv.Atoi(email[strings.LastIndexByte(email, '|')+1:])
	if err != nil {
		log.Debugf("Record illegal behavior failed! Cannot find user's uid: %s", email)
		return
	}
	value, ok := r.InboundDetectResult.Load(tag)
	if !ok {
		value, _ = r.InboundDetectResult.LoadOrStore(tag, &detectResultState{results: make(map[api.DetectResult]struct{})})
	}
	state := value.(*detectResultState)
	state.mu.Lock()
	state.results[api.DetectResult{UID: uid, RuleID: ruleID}] = struct{}{}
	state.mu.Unlock()
}
