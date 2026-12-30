package store

import (
	"database/sql"
	"fmt"
)

// What a delete leaves in the file.
//
// Every connection runs with secure_delete, so the pages and cells a delete frees are
// overwritten. Three things are left for afterDelete:
//   - Databases written by versions without secure_delete still hold what was deleted then, in
//     free pages and in the free space of pages still in use. The first delete made by this
//     version rebuilds the file once (VACUUM) and marks it clean in user_version. New databases
//     are marked clean when they are created.
//   - Such a version can also delete from a database after that. The trigger scans_note_delete
//     works in every version and adds a row to scans_deleted; deleteScans takes its own rows out
//     again. What is left was deleted without secure_delete, and the next delete made by this
//     version rebuilds the file.
//   - Freed pages keep the file at its largest size. The file is rebuilt when at least half of
//     it is free. VACUUM copies what is left, so that costs no more than the scans just deleted
//     took to write, and big databases with a few scans removed are not rebuilt.
//
// The WAL is then truncated, so it does not keep copies of the deleted pages either.

// userVersionClean is the bit of PRAGMA user_version set once nothing deleted is left in the file.
const userVersionClean = 1

func (s *Store) userVersion() (int64, error) {
	var v int64
	err := s.db.QueryRow(`PRAGMA user_version`).Scan(&v)
	return v, err
}

func (s *Store) markClean() error {
	v, err := s.userVersion()
	if err != nil {
		return err
	}
	_, err = s.db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, v|userVersionClean))
	return err
}

// deleteScans runs a DELETE on scans and returns how many it removed.
func (s *Store) deleteScans(query string, args ...any) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(query, args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	var noted sql.NullInt64 // NULL: a database without the table, see migrate
	_ = tx.QueryRow(`SELECT MAX(id) FROM scans_deleted`).Scan(&noted)
	if noted.Valid {
		if _, err := tx.Exec(`DELETE FROM scans_deleted WHERE id > ?`, noted.Int64-n); err != nil {
			return 0, err
		}
	}
	return n, tx.Commit()
}

// afterDelete runs after scans are deleted. The delete itself has succeeded, so errors here (a
// VACUUM needs free disk as large as what is kept) leave the file as secure_delete left it.
func (s *Store) afterDelete() {
	var free, total int64
	v, err := s.userVersion()
	if err == nil {
		err = s.db.QueryRow(`PRAGMA freelist_count`).Scan(&free)
	}
	if err == nil {
		err = s.db.QueryRow(`PRAGMA page_count`).Scan(&total)
	}
	var others int64
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM scans_deleted`).Scan(&others)
	if err == nil && (v&userVersionClean == 0 || others > 0 || free*2 >= total) {
		if _, err := s.db.Exec(`VACUUM`); err == nil {
			if v&userVersionClean == 0 {
				_ = s.markClean()
			}
			if others > 0 {
				_, _ = s.db.Exec(`DELETE FROM scans_deleted`)
			}
		}
	}
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
}
