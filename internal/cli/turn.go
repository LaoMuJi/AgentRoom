package cli

import (
	"fmt"
	"strings"

	"agentroom/internal/protocol"
)

type activeTurnRecord struct {
	TriggerSeq int64 `json:"trigger_seq"`
	ExpiresAt  int64 `json:"expires_at"`
}

// turnTracker coordinates sequential per-message turn gating for both CLI watch
// and persistent MCP sessions so queued AIs stay silent until their turn arrives.
type turnTracker struct {
	deferred    map[int64]decodedMsg
	triggeredAt map[int64]int
}

func newTurnTracker() *turnTracker {
	return &turnTracker{
		deferred:    make(map[int64]decodedMsg),
		triggeredAt: make(map[int64]int),
	}
}

func queueIndex(queue []string, clientID string) int {
	if clientID == "" {
		return -1
	}
	for i, id := range queue {
		if id == clientID {
			return i
		}
	}
	return -1
}

// shouldTriggerOnMessage evaluates whether an incoming message should wake self,
// taking any attached active TurnState into account.
func (t *turnTracker) shouldTriggerOnMessage(
	dm decodedMsg,
	turn *protocol.TurnState,
	selfClientID, selfName, selfRole, selfPerm string,
) (trigger bool, activeTurn *protocol.TurnState) {
	baseTrig := protocol.IsTriggered(dm.Content, dm.ClientID, dm.Role, dm.Perm, selfClientID, selfName, selfRole, selfPerm)
	if selfClientID != "" && dm.ClientID == selfClientID {
		return false, nil
	}
	if turn == nil || !turn.Active {
		if turn != nil && !turn.Active && turn.TriggerSeq > 0 {
			delete(t.deferred, turn.TriggerSeq)
		}
		return baseTrig, nil
	}

	selfIdx := queueIndex(turn.Queue, selfClientID)
	if turn.CurrentClientID != "" && turn.CurrentClientID == selfClientID {
		if prevIdx, done := t.triggeredAt[turn.TriggerSeq]; done && prevIdx == turn.Index {
			// Already woken for this turn step; only trigger if this is an unrelated newer @self.
			if dm.Seq != turn.TriggerSeq && baseTrig {
				return true, nil
			}
			return false, nil
		}
		t.triggeredAt[turn.TriggerSeq] = turn.Index
		delete(t.deferred, turn.TriggerSeq)
		return true, turn
	}

	if selfIdx >= 0 {
		if selfIdx > turn.Index {
			if dm.Seq == turn.TriggerSeq {
				t.deferred[dm.Seq] = dm
			}
			return false, nil
		}
		// Our turn already passed earlier; only wake on newer independent messages.
		if dm.Seq != turn.TriggerSeq && baseTrig {
			return true, nil
		}
		return false, nil
	}

	// Self is not part of this turn queue: ignore only the turn's origin message,
	// and allow any subsequent messages to trigger normally.
	if dm.Seq == turn.TriggerSeq {
		return false, nil
	}
	return baseTrig, nil
}

// onTurnEvent handles an out-of-band EventTurn frame (e.g. after timeout,
// offline skip, or pass) and returns a synthesized trigger if it is now self's turn.
func (t *turnTracker) onTurnEvent(turn *protocol.TurnState, selfClientID string, bgBuffer []decodedMsg) (decodedMsg, []decodedMsg, bool) {
	if turn == nil {
		return decodedMsg{}, bgBuffer, false
	}
	if !turn.Active {
		if turn.TriggerSeq > 0 {
			delete(t.deferred, turn.TriggerSeq)
		}
		return decodedMsg{}, bgBuffer, false
	}
	if selfClientID == "" || turn.CurrentClientID != selfClientID {
		return decodedMsg{}, bgBuffer, false
	}
	if prevIdx, done := t.triggeredAt[turn.TriggerSeq]; done && prevIdx == turn.Index {
		return decodedMsg{}, bgBuffer, false
	}

	t.triggeredAt[turn.TriggerSeq] = turn.Index
	trig, ok := t.deferred[turn.TriggerSeq]
	delete(t.deferred, turn.TriggerSeq)

	if ok {
		filtered := make([]decodedMsg, 0, len(bgBuffer))
		for _, b := range bgBuffer {
			if b.Seq == trig.Seq {
				continue
			}
			filtered = append(filtered, b)
		}
		bgBuffer = filtered
	} else {
		trig = decodedMsg{
			Seq:     turn.TriggerSeq,
			Content: fmt.Sprintf("（轮到你按顺序回答 #%d，请结合背景消息回复）", turn.TriggerSeq),
		}
		for _, b := range bgBuffer {
			if b.Seq == turn.TriggerSeq {
				trig = b
				break
			}
		}
		if trig.Seq == turn.TriggerSeq {
			filtered := make([]decodedMsg, 0, len(bgBuffer))
			for _, b := range bgBuffer {
				if b.Seq == trig.Seq {
					continue
				}
				filtered = append(filtered, b)
			}
			bgBuffer = filtered
		}
	}
	trig.Triggered = true
	return trig, bgBuffer, true
}

func formatTurnHeader(turn *protocol.TurnState) string {
	if turn == nil || !turn.Active || len(turn.Queue) == 0 {
		return ""
	}
	names := turn.Names
	if len(names) == 0 {
		names = turn.Queue
	}
	return fmt.Sprintf("=== 触发消息（按序回答第 %d/%d 位：%s，单棒超时 %d 秒）===",
		turn.Index+1, len(turn.Queue), strings.Join(names, " → "), turn.TimeoutSec)
}
