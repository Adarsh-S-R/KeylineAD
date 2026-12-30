package store

import "fmt"

// What a delete leaves in the file.
//
// Every connection runs with secure_delete, so the pages and cells a delete frees are
// overwritten. Two things are left for afterDelete:
//   - Databases written by versions without secure_delete still hold what was deleted then, in
//     free pages and in the free space of pages still in use. The first delete made by this
//     version rebuilds the file once (VACUUM) and marks it clean in user_version. New databases
//     are marked clean when they are created.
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
	if err == nil && (v&userVersionClean == 0 || free*2 >= total) {
		if _, err := s.db.Exec(`VACUUM`); err == nil && v&userVersionClean == 0 {
			_ = s.markClean()
		}
	}
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
}
