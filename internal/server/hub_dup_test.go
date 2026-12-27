package server

import (
	"testing"

	"agentroom/internal/protocol"
)

func newTestClient(id, clientID, name, role, roomID string) *Client {
	return &Client{
		id:       id,
		clientID: clientID,
		name:     name,
		role:     role,
		perm:     protocol.PermMember,
		roomID:   roomID,
		status:   protocol.StatusIdle,
		send:     make(chan []byte, 16),
	}
}

func TestHubRegisterDuplicateNameAndAI(t *testing.T) {
	h := NewHub()

	ai1 := newTestClient("c1", "cid-ai-1", "Sonnet-小索", protocol.RoleAI, "r1")
	if ok, msg := h.Register(ai1); !ok {
		t.Fatalf("expected ai1 allowed, got rejected: %s", msg)
	}

	// Same name (case-insensitive), different client_id -> rejected for both AI and human.
	aiDupName := newTestClient("c2", "cid-ai-2", "sonnet-小索", protocol.RoleAI, "r1")
	if ok, _ := h.Register(aiDupName); ok {
		t.Fatal("expected duplicate AI name rejected")
	}
	humanDupName := newTestClient("c3", "cid-h-1", "SONNET-小索", protocol.RoleHuman, "r1")
	if ok, _ := h.Register(humanDupName); ok {
		t.Fatal("expected duplicate human name rejected")
	}

	// Same client_id, active AI -> rejected (even if resume=true).
	aiSameCID := newTestClient("c4", "cid-ai-1", "Sonnet-小索", protocol.RoleAI, "r1")
	aiSameCID.resume = true
	if ok, _ := h.Register(aiSameCID); ok {
		t.Fatal("expected duplicate active AI client_id rejected")
	}

	// Human multi-tab (same client_id, same name) -> allowed.
	h1 := newTestClient("h1", "cid-human-1", "张三", protocol.RoleHuman, "r1")
	h2 := newTestClient("h2", "cid-human-1", "张三", protocol.RoleHuman, "r1")
	if ok, msg := h.Register(h1); !ok {
		t.Fatalf("expected h1 allowed: %s", msg)
	}
	if ok, msg := h.Register(h2); !ok {
		t.Fatalf("expected human multi-tab h2 allowed: %s", msg)
	}

	// AI reconnecting during aiGrace (not in active room map) -> allowed.
	ai1.status = protocol.StatusThinking
	h.Unregister(ai1)
	ai1Reconnect := newTestClient("c5", "cid-ai-1", "Sonnet-小索", protocol.RoleAI, "r1")
	if ok, msg := h.Register(ai1Reconnect); !ok {
		t.Fatalf("expected ai1 reconnect during aiGrace allowed, got rejected: %s", msg)
	}
}

func TestHubRenameClientUniqueness(t *testing.T) {
	h := NewHub()
	h1 := newTestClient("h1", "cid-1", "Alice", protocol.RoleHuman, "r1")
	h2 := newTestClient("h2", "cid-2", "Bob", protocol.RoleHuman, "r1")
	if ok, msg := h.Register(h1); !ok {
		t.Fatalf("register h1: %s", msg)
	}
	if ok, msg := h.Register(h2); !ok {
		t.Fatalf("register h2: %s", msg)
	}

	// Renaming to another user's existing name (case-insensitive) -> rejected.
	if ok, _ := h.RenameClient("r1", "cid-1", "bob"); ok {
		t.Fatal("expected rename to existing name rejected")
	}
	if h1.name != "Alice" {
		t.Fatalf("expected h1.name unchanged, got %q", h1.name)
	}

	// Renaming to a free name -> allowed and updates active client.
	if ok, msg := h.RenameClient("r1", "cid-1", "Alice2"); !ok {
		t.Fatalf("expected rename to free name allowed, got: %s", msg)
	}
	if h1.name != "Alice2" {
		t.Fatalf("expected h1.name updated to Alice2, got %q", h1.name)
	}
}

func TestValidateMemberName(t *testing.T) {
	valid := []string{
		"Sonnet5.5-Low-小索",
		"Opus4.6-Low-阿明",
		"Sonnet5.5-Low-小careful",
		"张三_01",
		"123",
	}
	for _, name := range valid {
		if _, err := protocol.ValidateMemberName(name); err != nil {
			t.Fatalf("expected valid name %q, got error: %v", name, err)
		}
	}

	invalid := []string{
		"",
		"   ",
		"有 空格",
		"a\tb",
		"a\nb",
		"全角\u3000空格",
		"带@符号",
		"带:冒号",
		"带：全角冒号",
		"[群主]小明",
		"a/b",
		`a\b`,
		"<a>",
		"零宽\u200b空格",
		"双向\u202e字符",
		".leadingDot",
		"trailingDot.",
		"all",
		"AI",
		"所有人",
		"所有Agent",
		"群主",
		"管理员",
		"系统",
		"一二三四五六七八九十一二三四五六七八九十一二三四五", // 25 runes
	}
	for _, name := range invalid {
		if _, err := protocol.ValidateMemberName(name); err == nil {
			t.Fatalf("expected invalid name %q to be rejected", name)
		}
	}
}
