package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"iter"
	"log/slog"
	"strings"
)

// rowScanner is one row, from a query of one or of many.
type rowScanner = interface{ Scan(...any) error }

// eachRow runs a query and yields its rows, closing them however the loop ends.  A failure,
// of the query or of reading on, is yielded with no row and ends the loop.
func eachRow(db queryer, query string, args ...any) iter.Seq2[*sql.Rows, error] {
	return func(yield func(*sql.Rows, error) bool) {
		rows, err := db.Query(query, args...)
		if err != nil {
			yield(nil, err)
			return
		}
		defer rows.Close()
		for rows.Next() {
			if !yield(rows, nil) {
				return
			}
		}
		if err := rows.Err(); err != nil {
			yield(nil, err)
		}
	}
}

// queryAll reads every row of a query through scan, and answers nil when there is none.
func queryAll[T any](db queryer, scan func(rowScanner) (T, error), query string, args ...any) ([]T, error) {
	var out []T
	for rows, err := range eachRow(db, query, args...) {
		if err != nil {
			return nil, err
		}
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// queryList is queryAll for a list an API serializes as it is, where none is [] and not null.
func queryList[T any](db queryer, scan func(rowScanner) (T, error), query string, args ...any) ([]T, error) {
	out, err := queryAll(db, scan, query, args...)
	if err == nil && out == nil {
		out = []T{}
	}
	return out, err
}

// countBy reads a query of a name and a count.
func (s *Store) countBy(query string, args ...any) (map[string]int, error) {
	out := map[string]int{}
	for rows, err := range eachRow(s.db, query, args...) {
		if err != nil {
			return nil, err
		}
		var name string
		var n int
		if err := rows.Scan(&name, &n); err != nil {
			return nil, err
		}
		out[name] = n
	}
	return out, nil
}

// changed turns an update that changed no row into ErrNotFound.
func changed(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// affected reports whether a statement changed any row.
func affected(res sql.Result) (bool, error) {
	n, err := res.RowsAffected()
	return n > 0, err
}

// claim runs the insert that reserves sending a message, and reports false when the message
// is already recorded, so a restart does not send it twice.
func (s *Store) claim(insert string, args ...any) (bool, error) {
	res, err := s.db.Exec(insert, args...)
	if err != nil {
		return false, err
	}
	return affected(res)
}

// finishSend records how a claimed message went, through an update whose first two
// parameters are its sent_at and its error.
func (s *Store) finishSend(update string, cause error, keys ...any) error {
	var sentAt, errText any
	if cause != nil {
		errText = cause.Error()
	} else {
		sentAt = Now()
	}
	_, err := s.db.Exec(update, append([]any{sentAt, errText}, keys...)...)
	return err
}

// Placeholders is the parameters of an IN list of n values.
func Placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?, ", n), ", ")
}

// inList is the parameters of an IN list, and the arguments to bind them to.
func inList[T any](values []T) (string, []any) {
	args := make([]any, len(values))
	for i, v := range values {
		args[i] = v
	}
	return Placeholders(len(values)), args
}

// toJSON is the text of a JSON column.
func toJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

// listToJSON is the text of a JSON column holding a list, NULL for an empty one.
func listToJSON[T any](list []T) (any, error) {
	if len(list) == 0 {
		return nil, nil
	}
	return toJSON(list)
}

// FromJSON reads a JSON column into a value, which an empty column leaves as it is.  A corrupt
// one reads as empty too and is logged: an answer goes on without that one column, and the
// log is where someone finds out it is missing.
func FromJSON(column string, into any) {
	if column == "" {
		return
	}
	if err := json.Unmarshal([]byte(column), into); err != nil {
		slog.Error("a JSON column does not parse", "into", fmt.Sprintf("%T", into), "err", err)
	}
}

// scanColumn reads a row of a single column.
func scanColumn[T any](row rowScanner) (T, error) {
	var v T
	err := row.Scan(&v)
	return v, err
}
