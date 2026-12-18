package discovery

import (
	"bytes"
	"context"
	"database/sql"
	"io/fs"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
	"modernc.org/sqlite/vfs"
)

// SQLite sees only the already-bounded image file, never a host path, sibling
// database, journal, or WAL. The VFS is read-only and unique to this scan.
type (
	rpmFS   []byte
	rpmFile struct{ *bytes.Reader }
)

func (db rpmFS) Open(name string) (fs.File, error) {
	if name != rpmSQLiteName {
		return nil, fs.ErrNotExist
	}
	return rpmFile{bytes.NewReader(db)}, nil
}

func (f rpmFile) Stat() (fs.FileInfo, error) { return f, nil }
func (rpmFile) Close() error                 { return nil }
func (rpmFile) Name() string                 { return rpmSQLiteName }
func (rpmFile) Mode() fs.FileMode            { return 0o400 }
func (rpmFile) ModTime() time.Time           { return time.Time{} }
func (rpmFile) IsDir() bool                  { return false }
func (rpmFile) Sys() any                     { return nil }

func rpmSQLite(ctx context.Context, data []byte, visit func([]byte) error) error {
	name, files, err := vfs.New(rpmFS(data))
	if err != nil {
		return err
	}
	defer files.Close()
	db, err := sql.Open("sqlite", "file:rpmdb.sqlite?mode=ro&immutable=1&_defensive=1&_pragma=trusted_schema(OFF)&vfs="+name)
	if err != nil {
		return err
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := sqlite.Limit(conn, sqlite3.SQLITE_LIMIT_LENGTH, maxRPMHeader); err != nil {
		return err
	}
	// Do not run a view or evaluate a generated column from an image.
	const schema = `SELECT 1 FROM pragma_table_list('Packages') WHERE type='table' AND schema='main'
		AND EXISTS (SELECT 1 FROM pragma_table_xinfo('Packages') WHERE name='blob' AND hidden=0)`
	var ok int
	if err := conn.QueryRowContext(ctx, schema).Scan(&ok); err != nil {
		return errRPM
	}
	rows, err := conn.QueryContext(ctx, `SELECT blob FROM main.Packages NOT INDEXED`)
	if err != nil {
		return errRPM
	}
	defer rows.Close()
	for rows.Next() {
		var blob []byte
		if err := rows.Scan(&blob); err != nil {
			return errRPM
		}
		if err := visit(blob); err != nil {
			return err
		}
	}
	return rows.Err()
}
