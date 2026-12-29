package chat

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/galtops/galt/internal/agent"
	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/router"
)

func (s *Session) humanPolicy() policy.HumanEscalationConfig {
	if s == nil || s.rt == nil || s.rt.Policy() == nil {
		return policy.HumanEscalationConfig{
			Mode:             policy.HumanModeOff,
			HeadlessBehavior: policy.HumanHeadlessCheckpoint,
		}
	}
	return s.rt.Policy().HumanEscalation
}

func (s *Session) effectiveHumanSettings() (mode string, gateBeforeFrontier bool, onExhaustion bool, maxPrompts int) {
	pol := s.humanPolicy()
	eff, err := pol.EffectiveModeForTag(s.tag, s.humanMode, s.humanModeExplicit)
	if err != nil {
		eff = policy.HumanModeOff
	}
	return eff,
		pol.ShouldGateBeforeFrontier(s.tag, s.humanMode, s.humanModeExplicit),
		pol.ShouldEscalateOnTierExhaustion(s.tag, s.humanMode, s.humanModeExplicit),
		pol.EffectiveMaxPrompts()
}

func (s *Session) cmdHuman(rest string) error {
	trimmed := strings.TrimSpace(rest)
	if trimmed == "" || strings.EqualFold(trimmed, "status") {
		eff, gate, exhaust, maxP := s.effectiveHumanSettings()
		src := "policy.yaml"
		if s.humanModeExplicit {
			src = "session override"
		}
		fmt.Fprintf(
			s.stdout,
			"Human escalation (%s): mode=%s (%s) | ask_human=%v (max=%d) | before_frontier=%v | on_tier_exhaustion=%v\n",
			s.tag, eff, src, eff != policy.HumanModeOff, maxP, gate, exhaust,
		)
		return nil
	}
	if strings.EqualFold(trimmed, "policy") || strings.EqualFold(trimmed, "default") || strings.EqualFold(trimmed, "reset") {
		s.humanMode = ""
		s.humanModeExplicit = false
		eff, _, _, _ := s.effectiveHumanSettings()
		fmt.Fprintf(s.stdout, "Reset human escalation to policy.yaml defaults (effective for %s: %s).\n", s.tag, eff)
		return nil
	}
	norm, err := policy.NormalizeHumanMode(trimmed)
	if err != nil {
		return errors.New("usage: /human [off | auto | interactive | checkpoint | policy | status]")
	}
	s.humanMode = norm
	s.humanModeExplicit = true
	fmt.Fprintf(s.stdout, "Human escalation mode set to %s for this session.\n", norm)
	return nil
}

func (s *Session) promptHumanEscalation(ctx context.Context, q agent.HumanQuestion) (agent.HumanResponse, error) {
	eff, _, _, _ := s.effectiveHumanSettings()
	pol := s.humanPolicy()
	if eff == policy.HumanModeCheckpoint {
		return agent.HumanResponse{Action: agent.HumanActionCheckpoint}, nil
	}

	s.waitingApproval.Store(true)
	defer func() {
		s.waitingApproval.Store(false)
		s.touchActivity()
	}()

	allowEsc := s.executionMode != ModeShadow && s.canEscalateToStrongerTier(ctx)
	printChatHumanPrompt(s.stderr, q, allowEsc)

	var ans string
	if s.asyncInputEnabled && s.stdinFile != nil && !s.sawEOF {
		ch := make(chan string, 1)
		s.queueMu.Lock()
		s.approvalReplyCh = ch
		s.queueMu.Unlock()
		defer func() {
			s.queueMu.Lock()
			if s.approvalReplyCh == ch {
				s.approvalReplyCh = nil
			}
			s.queueMu.Unlock()
		}()

		select {
		case <-ctx.Done():
			return agent.HumanResponse{}, ctx.Err()
		case reply, ok := <-ch:
			if !ok {
				return resolveChatHeadlessHuman(pol.EffectiveHeadlessBehavior(), q), nil
			}
			ans = reply
		}
	} else {
		if s.reader == nil || s.sawEOF {
			return resolveChatHeadlessHuman(pol.EffectiveHeadlessBehavior(), q), nil
		}
		rawAns, rErr := readBoundedLine(s.reader, 4096)
		if errors.Is(rErr, io.EOF) && strings.TrimSpace(rawAns) == "" {
			s.sawEOF = true
			return resolveChatHeadlessHuman(pol.EffectiveHeadlessBehavior(), q), nil
		}
		if rErr != nil && !errors.Is(rErr, io.EOF) {
			return agent.HumanResponse{}, rErr
		}
		if errors.Is(rErr, io.EOF) {
			s.sawEOF = true
		}
		ans = rawAns
	}

	return agent.ParseHumanDecisionInput(ans, q, allowEsc), nil
}

func resolveChatHeadlessHuman(headless string, q agent.HumanQuestion) agent.HumanResponse {
	switch headless {
	case policy.HumanHeadlessUseRecommended:
		if rec := strings.TrimSpace(q.Recommended); rec != "" {
			return agent.HumanResponse{Action: agent.HumanActionReply, Reply: rec}
		}
		if len(q.Options) > 0 && strings.TrimSpace(q.Options[0]) != "" {
			return agent.HumanResponse{Action: agent.HumanActionReply, Reply: strings.TrimSpace(q.Options[0])}
		}
		return agent.HumanResponse{Action: agent.HumanActionCheckpoint}
	case policy.HumanHeadlessFailClosed:
		return agent.HumanResponse{Action: agent.HumanActionAbort}
	default:
		return agent.HumanResponse{Action: agent.HumanActionCheckpoint}
	}
}

func printChatHumanPrompt(w io.Writer, q agent.HumanQuestion, allowEsc bool) {
	reason := strings.TrimSpace(q.Reason)
	if reason == "" {
		reason = "decision"
	}
	fmt.Fprintf(w, "\n[human escalation] operator decision requested (%s):\n", reason)
	if strings.TrimSpace(q.ContextSummary) != "" {
		fmt.Fprintf(w, "  context:  %s\n", strings.TrimSpace(q.ContextSummary))
	}
	fmt.Fprintf(w, "  question: %s\n", strings.TrimSpace(q.Question))
	for i, opt := range q.Options {
		fmt.Fprintf(w, "    [%d] %s\n", i+1, strings.TrimSpace(opt))
	}
	if strings.TrimSpace(q.Recommended) != "" {
		fmt.Fprintf(w, "  recommended: %s\n", strings.TrimSpace(q.Recommended))
	}
	escHint := ""
	if allowEsc {
		escHint = " / [e]scalate to frontier"
	}
	if len(q.Options) > 0 || strings.TrimSpace(q.Recommended) != "" {
		fmt.Fprintf(w, "  Reply with option #, free-text guidance, Enter for recommended%s / [c]heckpoint / [a]bort: ", escHint)
	} else {
		fmt.Fprintf(w, "  Reply with guidance%s / [c]heckpoint (Enter) / [a]bort: ", escHint)
	}
}

func (s *Session) printPausedCheckpointNotice(paused *router.HumanEscalationPausedError) {
	if paused == nil {
		return
	}
	cp := paused.Checkpoint
	fmt.Fprintf(
		s.stdout,
		"=== Human Escalation Checkpoint Saved ===\n  Checkpoint ID: %s\n  Trigger:       %s (%s)\n  Question:      %s\n  File:          %s\n  Resume Cmd:    %s resume %s --reply \"<your decision>\"\n",
		cp.ID, cp.Trigger, cp.CapabilityTag, cp.Question.Question, paused.FilePath, brand.AppName, cp.ID,
	)
}
