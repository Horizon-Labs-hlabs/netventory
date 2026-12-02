package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// apiError is rendered as {"error": code, "message": msg}. Codes are stable
// and translated in the UI; messages are English fallbacks.
type apiError struct {
	Status  int
	Code    string
	Message string
}

func (e *apiError) Error() string { return e.Message }

func errBad(code, msg string) error { return &apiError{http.StatusBadRequest, code, msg} }
func errNotFound() error            { return &apiError{http.StatusNotFound, "not_found", "not found"} }
func errForbidden() error {
	return &apiError{http.StatusForbidden, "forbidden", "insufficient permissions"}
}
func errConflict(code, msg string) error { return &apiError{http.StatusConflict, code, msg} }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func writeErr(w http.ResponseWriter, r *http.Request, err error) {
	var ae *apiError
	var pe *pgconn.PgError
	switch {
	case errors.As(err, &ae):
	case errors.Is(err, pgx.ErrNoRows):
		_ = errors.As(errNotFound(), &ae)
	case errors.As(err, &pe) && pe.Code == "23505":
		ae = &apiError{http.StatusConflict, "duplicate", "an entry with these values already exists"}
	case errors.As(err, &pe) && (pe.Code == "23503"):
		ae = &apiError{http.StatusConflict, "in_use", "the entry is still referenced"}
	case errors.As(err, &pe) && (pe.Code == "23514" || pe.Code == "22P02" || pe.Code == "22007" || pe.Code == "22008"):
		ae = &apiError{http.StatusBadRequest, "invalid_value", "a value is invalid"}
	case errors.Is(err, context.Canceled):
		return
	default:
		slog.Error("request failed", "method", r.Method, "path", r.URL.Path, "err", err)
		ae = &apiError{http.StatusInternalServerError, "internal", "internal error"}
	}
	writeJSON(w, ae.Status, map[string]string{"error": ae.Code, "message": ae.Message})
}

// decode reads a JSON body (max 1 MiB unless the route set a larger limit),
// rejecting unknown fields and non-JSON content types.
func decode(r *http.Request, v any) error {
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt != "application/json" {
		return &apiError{http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json"}
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return &apiError{http.StatusRequestEntityTooLarge, "too_large", "request body too large"}
		}
		return errBad("invalid_json", "invalid JSON: "+strings.TrimPrefix(err.Error(), "json: "))
	}
	if dec.More() {
		return errBad("invalid_json", "trailing data")
	}
	_, _ = io.Copy(io.Discard, r.Body)
	return nil
}
