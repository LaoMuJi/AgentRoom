package cli

import (
	"testing"

	"agentroom/internal/protocol"
)

func TestSnapshotMembersDedupeAndFilter(t *testing.T) {
	in := []protocol.Member{
		{ID: "conn-1", ClientID: "cid-b", Name: "Bot", Role: protocol.RoleAI, Perm: protocol.PermMember, Status: protocol.StatusIdle},
		{ID: "conn-2", ClientID: "cid-b", Name: "Bot", Role: protocol.RoleAI, Perm: protocol.PermAdmin, Status: protocol.StatusThinking},
		{ID: "conn-3", ClientID: "cid-a", Name: "Owner", Role: protocol.RoleHuman, Perm: protocol.PermOwner, IPVer: "v6"},
		{ID: "conn-4", ClientID: "", Name: "NoID", Role: protocol.RoleHuman, Perm: protocol.PermMember},
	}

	got := snapshotMembers(in)
	if len(got) != 2 {
		t.Fatalf("len(snapshotMembers) = %d, want 2: %+v", len(got), got)
	}
	if got[0].ClientID != "cid-a" || got[0].Perm != protocol.PermOwner {
		t.Fatalf("got[0] = %+v, want cid-a owner", got[0])
	}
	if got[1].ClientID != "cid-b" || got[1].Perm != protocol.PermAdmin {
		t.Fatalf("got[1] = %+v, want cid-b admin (highest perm)", got[1])
	}
}

func TestSnapshotMembersIgnoresStatusAndConnChanges(t *testing.T) {
	s1 := snapshotMembers([]protocol.Member{
		{ID: "conn-1", ClientID: "cid-1", Name: "Alice", Role: protocol.RoleHuman, Perm: protocol.PermOwner, Status: protocol.StatusIdle, StatusAt: 100},
	})
	s2 := snapshotMembers([]protocol.Member{
		{ID: "conn-99", ClientID: "cid-1", Name: "Alice", Role: protocol.RoleHuman, Perm: protocol.PermOwner, Status: protocol.StatusThinking, StatusAt: 200},
	})
	d := diffMembers(s1, s2)
	if d.hasChanges() {
		t.Fatalf("expected no changes for status/conn churn, got %+v", d)
	}
}

func TestDiffMembersJoinLeaveUpdate(t *testing.T) {
	prev := []memberSnapshot{
		{ClientID: "cid-1", Name: "Owner", Role: protocol.RoleHuman, Perm: protocol.PermOwner},
		{ClientID: "cid-2", Name: "Bot", Role: protocol.RoleAI, Perm: protocol.PermMember},
		{ClientID: "cid-3", Name: "Guest", Role: protocol.RoleHuman, Perm: protocol.PermMember},
	}
	curr := []memberSnapshot{
		{ClientID: "cid-1", Name: "Owner", Role: protocol.RoleHuman, Perm: protocol.PermOwner},
		{ClientID: "cid-2", Name: "Bot", Role: protocol.RoleAI, Perm: protocol.PermAdmin},
		{ClientID: "cid-4", Name: "NewAI", Role: protocol.RoleAI, Perm: protocol.PermMember},
	}

	d := diffMembers(prev, curr)
	if !d.hasChanges() {
		t.Fatal("expected changes, got none")
	}
	if len(d.Joined) != 1 || d.Joined[0].ClientID != "cid-4" {
		t.Fatalf("Joined = %+v, want [cid-4]", d.Joined)
	}
	if len(d.Left) != 1 || d.Left[0].ClientID != "cid-3" {
		t.Fatalf("Left = %+v, want [cid-3]", d.Left)
	}
	if len(d.Updated) != 1 || d.Updated[0].After.ClientID != "cid-2" ||
		d.Updated[0].Before.Perm != protocol.PermMember ||
		d.Updated[0].After.Perm != protocol.PermAdmin {
		t.Fatalf("Updated = %+v, want cid-2 member->admin", d.Updated)
	}
}
