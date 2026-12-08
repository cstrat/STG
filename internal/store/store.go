// Package store persists runs and results in SQLite (pure Go driver).
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"stg/internal/model"
)

const schema = `
CREATE TABLE IF NOT EXISTS runs (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  name      TEXT NOT NULL,
  started   TEXT NOT NULL,
  ended     TEXT NOT NULL DEFAULT '',
  status    TEXT NOT NULL,
  egress_ip TEXT NOT NULL DEFAULT '',
  campaign  TEXT NOT NULL DEFAULT '',
  note      TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS results (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id    INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  parent_id INTEGER NOT NULL DEFAULT 0,
  ts        TEXT NOT NULL,
  category  TEXT NOT NULL,
  url       TEXT NOT NULL,
  verdict   TEXT NOT NULL,
  data      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS results_run ON results(run_id, id);
CREATE TABLE IF NOT EXISTS sent (
  result_id INTEGER PRIMARY KEY,
  run_id    INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  data      TEXT NOT NULL
);
`

// Store is the results database.
type Store struct {
	mu sync.Mutex
	db *sql.DB
}

// Open opens (creating if needed) the database at path.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "cache_size(-2000)") // 2MB page cache keeps idle memory low
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	// Columns added after the first release; "duplicate column" is expected
	// on every start but the first.
	for _, col := range []string{"tunnel", "tunnel_pop"} {
		_, _ = db.Exec(`ALTER TABLE runs ADD COLUMN ` + col + ` TEXT NOT NULL DEFAULT ''`)
	}
	// A run left "running" belongs to a process that died.
	_, _ = db.Exec(`UPDATE runs SET status='stopped', note='interrupted' WHERE status='running'`)
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func ts(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTS(v string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, v)
	return t.Local()
}

func (s *Store) CreateRun(r *model.Run) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`INSERT INTO runs(name, started, status, egress_ip, campaign, note, tunnel, tunnel_pop) VALUES(?,?,?,?,?,?,?,?)`,
		r.Name, ts(r.Started), r.Status, r.EgressIP, r.Campaign, r.Note, r.Tunnel, r.TunnelPoP)
	if err != nil {
		return err
	}
	r.ID, err = res.LastInsertId()
	return err
}

func (s *Store) FinishRun(r *model.Run) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE runs SET ended=?, status=?, note=? WHERE id=?`, ts(r.Ended), r.Status, r.Note, r.ID)
	return err
}

func (s *Store) SaveResult(r *model.Result) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO results(run_id, parent_id, ts, category, url, verdict, data) VALUES(?,?,?,?,?,?,'')`,
		r.RunID, r.ParentID, ts(r.Time), r.Category, r.URL, r.Verdict)
	if err != nil {
		return err
	}
	if r.ID, err = res.LastInsertId(); err != nil {
		return err
	}
	r.HasSent = r.Sent != nil
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE results SET data=? WHERE id=?`, string(data), r.ID); err != nil {
		return err
	}
	if r.Sent != nil {
		sent, err := json.Marshal(r.Sent)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO sent(result_id, run_id, data) VALUES(?,?,?)`, r.ID, r.RunID, string(sent)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Sent returns what the simulation behind a result uploaded, or nil if
// nothing was kept for it.
func (s *Store) Sent(resultID int64) (*model.Sent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var data string
	err := s.db.QueryRow(`SELECT data FROM sent WHERE result_id=?`, resultID).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out model.Sent
	if err := json.Unmarshal([]byte(data), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateResult rewrites a stored result (e.g. to attach a screenshot).
func (s *Store) UpdateResult(r *model.Result) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE results SET verdict=?, data=? WHERE id=?`, r.Verdict, string(data), r.ID)
	return err
}

const runCols = `id, name, started, ended, status, egress_ip, campaign, note, tunnel, tunnel_pop`

func scanRun(sc interface{ Scan(...any) error }) (*model.Run, error) {
	var r model.Run
	var started, ended string
	if err := sc.Scan(&r.ID, &r.Name, &started, &ended, &r.Status, &r.EgressIP, &r.Campaign, &r.Note, &r.Tunnel, &r.TunnelPoP); err != nil {
		return nil, err
	}
	r.Started = parseTS(started)
	if ended != "" {
		r.Ended = parseTS(ended)
	}
	return &r, nil
}

// Runs lists all runs, newest first.
func (s *Store) Runs() ([]*model.Run, error) {
	rows, err := s.db.Query(`SELECT ` + runCols + ` FROM runs ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Run returns one run; sql.ErrNoRows if it does not exist.
func (s *Store) Run(id int64) (*model.Run, error) {
	return scanRun(s.db.QueryRow(`SELECT `+runCols+` FROM runs WHERE id=?`, id))
}

// Results returns a run's results in the order they were recorded.
func (s *Store) Results(runID int64) ([]model.Result, error) {
	rows, err := s.db.Query(`SELECT data FROM results WHERE run_id=? ORDER BY id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Result
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		var r model.Result
		if err := json.Unmarshal([]byte(data), &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteRun removes a run and its results.
func (s *Store) DeleteRun(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM runs WHERE id=?`, id)
	return err
}

// Tallies returns verdict counts per run id.
func (s *Store) Tallies() (map[int64]map[string]int, error) {
	rows, err := s.db.Query(`SELECT run_id, verdict, COUNT(*) FROM results GROUP BY run_id, verdict`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]map[string]int{}
	for rows.Next() {
		var id int64
		var v string
		var n int
		if err := rows.Scan(&id, &v, &n); err != nil {
			return nil, err
		}
		if out[id] == nil {
			out[id] = map[string]int{}
		}
		out[id][v] = n
	}
	return out, rows.Err()
}
