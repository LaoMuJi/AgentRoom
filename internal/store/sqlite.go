package store

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"agentroom/internal/protocol"

	_ "modernc.org/sqlite"
)

var (
	ErrRoomNotFound  = errors.New("room not found")
	ErrDuplicateCode = errors.New("passcode already in use")
)

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	dsn := path
	if !strings.Contains(dsn, "?") {
		dsn += "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rooms (
	id TEXT PRIMARY KEY,
	title TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	lookup_hash TEXT NOT NULL UNIQUE,
	salt TEXT NOT NULL,
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS room_admins (
	room_id TEXT NOT NULL,
	client_id TEXT NOT NULL,
	name TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	PRIMARY KEY(room_id, client_id),
	FOREIGN KEY(room_id) REFERENCES rooms(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS room_bans (
	room_id TEXT NOT NULL,
	client_id TEXT NOT NULL,
	name TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	PRIMARY KEY(room_id, client_id),
	FOREIGN KEY(room_id) REFERENCES rooms(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS messages (
	seq INTEGER PRIMARY KEY AUTOINCREMENT,
	msg_id TEXT NOT NULL DEFAULT '',
	room_id TEXT NOT NULL,
	sender TEXT NOT NULL,
	client_id TEXT NOT NULL DEFAULT '',
	role TEXT NOT NULL,
	perm TEXT NOT NULL DEFAULT 'member',
	content TEXT NOT NULL,
	enc INTEGER NOT NULL DEFAULT 1,
	reply_to INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	FOREIGN KEY(room_id) REFERENCES rooms(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_messages_room_seq ON messages(room_id, seq);
CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_room_msgid ON messages(room_id, msg_id) WHERE msg_id != '';
`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("migrate sqlite: %w", err)
	}

	// Smooth migration for existing databases created before perm column existed.
	if err := s.ensureMessagePermColumn(); err != nil {
		return err
	}

	// Ensure a persistent local-only owner_secret exists.
	if s.GetSetting("owner_secret", "") == "" {
		var b [24]byte
		_, _ = rand.Read(b[:])
		if err := s.SetSetting("owner_secret", hex.EncodeToString(b[:])); err != nil {
			return fmt.Errorf("init owner_secret: %w", err)
		}
	}
	return nil
}

func (s *Store) ensureMessagePermColumn() error {
	rows, err := s.db.Query(`PRAGMA table_info(messages)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return err
		}
		if name == "perm" {
			return nil
		}
	}
	_, err = s.db.Exec(`ALTER TABLE messages ADD COLUMN perm TEXT NOT NULL DEFAULT 'member'`)
	return err
}

func makeRoomID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "room-" + hex.EncodeToString(b[:])
}

func (s *Store) GetSetting(key, fallback string) string {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if err != nil {
		return fallback
	}
	return v
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(
		`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		key, strings.TrimSpace(value),
	)
	return err
}

func (s *Store) OwnerSecret() string {
	return s.GetSetting("owner_secret", "")
}

func ownerPasswordHash(pw string) string {
	sum := sha256.Sum256([]byte("agentroom-owner-pw-v1:" + strings.TrimSpace(pw)))
	return hex.EncodeToString(sum[:])
}

func (s *Store) HasOwnerPassword() bool {
	return s.GetSetting("owner_password_hash", "") != ""
}

func (s *Store) SetOwnerPassword(pw string) error {
	trimmed := strings.TrimSpace(pw)
	if trimmed == "" {
		return s.SetSetting("owner_password_hash", "")
	}
	if len([]rune(trimmed)) < 8 {
		return errors.New("群主口令至少需要 8 位")
	}
	return s.SetSetting("owner_password_hash", ownerPasswordHash(trimmed))
}

func (s *Store) VerifyOwnerPassword(pw string) bool {
	stored := s.GetSetting("owner_password_hash", "")
	if stored == "" || strings.TrimSpace(pw) == "" {
		return false
	}
	got := ownerPasswordHash(pw)
	return subtle.ConstantTimeCompare([]byte(stored), []byte(got)) == 1
}

func (s *Store) IsRoomAdmin(roomID, clientID string) bool {
	if roomID == "" || clientID == "" {
		return false
	}
	var exists int
	err := s.db.QueryRow(`SELECT 1 FROM room_admins WHERE room_id = ? AND client_id = ?`, roomID, clientID).Scan(&exists)
	return err == nil
}

func (s *Store) SetRoomAdmin(roomID, clientID, name string, promote bool) error {
	if roomID == "" || clientID == "" {
		return fmt.Errorf("room_id and client_id are required")
	}
	if !promote {
		_, err := s.db.Exec(`DELETE FROM room_admins WHERE room_id = ? AND client_id = ?`, roomID, clientID)
		return err
	}
	_, err := s.db.Exec(
		`INSERT INTO room_admins (room_id, client_id, name, created_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT(room_id, client_id) DO UPDATE SET name = excluded.name`,
		roomID, clientID, strings.TrimSpace(name), time.Now().UTC().UnixNano(),
	)
	return err
}

func (s *Store) ListRoomAdmins(roomID string) ([]protocol.RoomAdmin, error) {
	rows, err := s.db.Query(
		`SELECT room_id, client_id, name, created_at FROM room_admins WHERE room_id = ? ORDER BY created_at ASC`,
		roomID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]protocol.RoomAdmin, 0)
	for rows.Next() {
		var a protocol.RoomAdmin
		var created int64
		if err := rows.Scan(&a.RoomID, &a.ClientID, &a.Name, &created); err != nil {
			return nil, err
		}
		a.CreatedAt = time.Unix(0, created).UTC()
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) CreateRoom(title, description, lookupHash, salt string) (*protocol.Room, error) {
	title = strings.TrimSpace(title)
	if title == "" {
		return nil, fmt.Errorf("room title is required")
	}
	if lookupHash == "" || salt == "" {
		return nil, fmt.Errorf("lookup hash and salt are required")
	}
	id := makeRoomID()
	now := time.Now().UTC()
	_, err := s.db.Exec(
		`INSERT INTO rooms (id, title, description, lookup_hash, salt, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		id, title, strings.TrimSpace(description), lookupHash, salt, now.UnixNano(),
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrDuplicateCode
		}
		return nil, fmt.Errorf("create room: %w", err)
	}
	return &protocol.Room{
		ID:          id,
		Title:       title,
		Description: strings.TrimSpace(description),
		Salt:        salt,
		CreatedAt:   now,
	}, nil
}

func (s *Store) ListRooms() ([]protocol.Room, error) {
	rows, err := s.db.Query(`
SELECT r.id, r.title, r.description, r.salt, r.created_at,
       (SELECT COUNT(*) FROM messages m WHERE m.room_id = r.id) AS msg_count
FROM rooms r
ORDER BY r.created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list rooms: %w", err)
	}
	defer rows.Close()

	var out []protocol.Room
	for rows.Next() {
		var r protocol.Room
		var created int64
		if err := rows.Scan(&r.ID, &r.Title, &r.Description, &r.Salt, &created, &r.MsgCount); err != nil {
			return nil, err
		}
		r.CreatedAt = time.Unix(0, created).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetRoomByID(roomID string) (*protocol.Room, error) {
	return s.scanRoom(`SELECT r.id, r.title, r.description, r.salt, r.created_at,
		(SELECT COUNT(*) FROM messages m WHERE m.room_id = r.id)
		FROM rooms r WHERE r.id = ?`, roomID)
}

func (s *Store) GetRoomByLookupHash(lookupHash string) (*protocol.Room, error) {
	if strings.TrimSpace(lookupHash) == "" {
		return nil, ErrRoomNotFound
	}
	return s.scanRoom(`SELECT r.id, r.title, r.description, r.salt, r.created_at,
		(SELECT COUNT(*) FROM messages m WHERE m.room_id = r.id)
		FROM rooms r WHERE r.lookup_hash = ?`, strings.TrimSpace(lookupHash))
}

func (s *Store) scanRoom(query, arg string) (*protocol.Room, error) {
	var r protocol.Room
	var created int64
	err := s.db.QueryRow(query, arg).Scan(&r.ID, &r.Title, &r.Description, &r.Salt, &created, &r.MsgCount)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRoomNotFound
	}
	if err != nil {
		return nil, err
	}
	r.CreatedAt = time.Unix(0, created).UTC()
	return &r, nil
}

func (s *Store) DeleteRoom(roomID string) error {
	res, err := s.db.Exec(`DELETE FROM rooms WHERE id = ?`, roomID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrRoomNotFound
	}
	return nil
}

func (s *Store) MaxSeq(roomID string) (int64, error) {
	var seq sql.NullInt64
	if err := s.db.QueryRow(`SELECT MAX(seq) FROM messages WHERE room_id = ?`, roomID).Scan(&seq); err != nil {
		return 0, err
	}
	if !seq.Valid {
		return 0, nil
	}
	return seq.Int64, nil
}

func (s *Store) SaveMessage(msg *protocol.Message) (*protocol.Message, error) {
	if msg.Role != protocol.RoleHuman && msg.Role != protocol.RoleAI && msg.Role != protocol.RoleSystem {
		msg.Role = protocol.RoleHuman
	}
	if msg.Perm != protocol.PermOwner && msg.Perm != protocol.PermAdmin {
		msg.Perm = protocol.PermMember
	}
	if msg.CreatedAt.IsZero() {
		msg.CreatedAt = time.Now().UTC()
	}

	var exists int
	if err := s.db.QueryRow(`SELECT 1 FROM rooms WHERE id = ?`, msg.RoomID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrRoomNotFound
		}
		return nil, err
	}

	if msg.MsgID != "" {
		var existing protocol.Message
		var encInt int
		var created int64
		err := s.db.QueryRow(
			`SELECT seq, msg_id, room_id, sender, client_id, role, perm, content, enc, reply_to, created_at
			 FROM messages WHERE room_id = ? AND msg_id = ?`,
			msg.RoomID, msg.MsgID,
		).Scan(&existing.Seq, &existing.MsgID, &existing.RoomID, &existing.Sender, &existing.ClientID, &existing.Role, &existing.Perm, &existing.Content, &encInt, &existing.ReplyTo, &created)
		if err == nil {
			existing.Enc = encInt != 0
			existing.CreatedAt = time.Unix(0, created).UTC()
			return &existing, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}

	encInt := 0
	if msg.Enc {
		encInt = 1
	}
	res, err := s.db.Exec(
		`INSERT INTO messages (msg_id, room_id, sender, client_id, role, perm, content, enc, reply_to, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		msg.MsgID, msg.RoomID, msg.Sender, msg.ClientID, msg.Role, msg.Perm, msg.Content, encInt, msg.ReplyTo, msg.CreatedAt.UnixNano(),
	)
	if err != nil {
		return nil, fmt.Errorf("insert message: %w", err)
	}
	seq, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	out := *msg
	out.Seq = seq
	return &out, nil
}

func (s *Store) ListMessagesAfter(roomID string, afterSeq int64, limit int) ([]protocol.Message, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.db.Query(
		`SELECT seq, msg_id, room_id, sender, client_id, role, perm, content, enc, reply_to, created_at
		 FROM messages WHERE room_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?`,
		roomID, afterSeq, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list messages: %w", err)
	}
	defer rows.Close()
	return scanMessages(rows)
}

// ListMessagesBefore returns up to limit messages strictly older than beforeSeq
// and strictly newer than minSeq (Scheme A: never exposes history before join_seq),
// ordered ascending by seq for easy prepending in chat UIs.
func (s *Store) ListMessagesBefore(roomID string, beforeSeq, minSeq int64, limit int) ([]protocol.Message, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.Query(
		`SELECT seq, msg_id, room_id, sender, client_id, role, perm, content, enc, reply_to, created_at
		 FROM messages WHERE room_id = ? AND seq < ? AND seq > ? ORDER BY seq DESC LIMIT ?`,
		roomID, beforeSeq, minSeq, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list messages before: %w", err)
	}
	defer rows.Close()
	out, err := scanMessages(rows)
	if err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

func (s *Store) ExportRoomMessages(roomID string) ([]protocol.Message, error) {
	rows, err := s.db.Query(
		`SELECT seq, msg_id, room_id, sender, client_id, role, perm, content, enc, reply_to, created_at
		 FROM messages WHERE room_id = ? ORDER BY seq ASC`,
		roomID,
	)
	if err != nil {
		return nil, fmt.Errorf("export messages: %w", err)
	}
	defer rows.Close()
	return scanMessages(rows)
}

func scanMessages(rows *sql.Rows) ([]protocol.Message, error) {
	var out []protocol.Message
	for rows.Next() {
		var m protocol.Message
		var encInt int
		var created int64
		if err := rows.Scan(&m.Seq, &m.MsgID, &m.RoomID, &m.Sender, &m.ClientID, &m.Role, &m.Perm, &m.Content, &encInt, &m.ReplyTo, &created); err != nil {
			return nil, err
		}
		m.Enc = encInt != 0
		m.CreatedAt = time.Unix(0, created).UTC()
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) IsRoomBanned(roomID, clientID string) (bool, error) {
	if strings.TrimSpace(roomID) == "" || strings.TrimSpace(clientID) == "" {
		return false, nil
	}
	var exists int
	err := s.db.QueryRow(`SELECT 1 FROM room_bans WHERE room_id = ? AND client_id = ?`, roomID, clientID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) BanRoomClient(roomID, clientID, name string) error {
	roomID = strings.TrimSpace(roomID)
	clientID = strings.TrimSpace(clientID)
	if roomID == "" || clientID == "" {
		return errors.New("room_id and client_id are required")
	}
	_, err := s.db.Exec(
		`INSERT INTO room_bans (room_id, client_id, name, created_at)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(room_id, client_id) DO UPDATE SET name = excluded.name`,
		roomID, clientID, strings.TrimSpace(name), time.Now().UTC().UnixNano(),
	)
	return err
}

func (s *Store) UnbanRoomClient(roomID, clientID string) error {
	_, err := s.db.Exec(`DELETE FROM room_bans WHERE room_id = ? AND client_id = ?`,
		strings.TrimSpace(roomID), strings.TrimSpace(clientID))
	return err
}

func (s *Store) ListRoomBans(roomID string) ([]protocol.RoomBan, error) {
	rows, err := s.db.Query(
		`SELECT room_id, client_id, name, created_at FROM room_bans WHERE room_id = ? ORDER BY created_at DESC`,
		strings.TrimSpace(roomID),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []protocol.RoomBan{}
	for rows.Next() {
		var b protocol.RoomBan
		var created int64
		if err := rows.Scan(&b.RoomID, &b.ClientID, &b.Name, &created); err != nil {
			return nil, err
		}
		b.CreatedAt = time.Unix(0, created).UTC()
		out = append(out, b)
	}
	return out, rows.Err()
}
