package cli

import (
	"testing"

	"agentroom/internal/protocol"
)

func TestFilterNewPeerMessages(t *testing.T) {
	msgs := []protocol.Message{
		{Seq: 10, ClientID: "cid-self", Content: "my own older"},
		{Seq: 11, ClientID: "cid-self", Content: "my own newer"},
	}
	peers, maxSeq := filterNewPeerMessages(msgs, "cid-self", 9)
	if len(peers) != 0 {
		t.Fatalf("expected 0 peer messages, got %+v", peers)
	}
	if maxSeq != 11 {
		t.Fatalf("expected maxSeq=11, got %d", maxSeq)
	}

	msgs = append(msgs,
		protocol.Message{Seq: 12, ClientID: "cid-other", Content: "hey"},
		protocol.Message{Seq: 13, ClientID: "cid-self", Content: "reply"},
	)
	peers, maxSeq = filterNewPeerMessages(msgs, "cid-self", 9)
	if len(peers) != 1 || peers[0].Seq != 12 {
		t.Fatalf("expected only seq 12, got %+v", peers)
	}
	if maxSeq != 13 {
		t.Fatalf("expected maxSeq=13, got %d", maxSeq)
	}
}
