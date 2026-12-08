package server

import (
	"context"
	"log/slog"
	"net/http"
	"time"
)

// Every request gets one log line when it finishes: method, path, status,
// duration and client IP, plus whatever the handlers noted about it (with
// note), such as why a request was refused. The query string is left out:
// it can carry authorization codes, tokens and state.
//
// Successful requests are logged at Info, refused ones (4xx) at Warn and
// failures (5xx) at Error.

type logNotesKey struct{}

type logNotes struct{ attrs []any }

// note adds key-value pairs to the request's log line.
func note(r *http.Request, kv ...any) {
	if n, ok := r.Context().Value(logNotesKey{}).(*logNotes); ok {
		n.attrs = append(n.attrs, kv...)
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (w *statusRecorder) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusRecorder) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusRecorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// accessLog logs each request handled by next. server names the listener
// ("http" or "management"). quiet requests are logged only when they fail.
func (s *Server) accessLog(server string, quiet func(*http.Request) bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		notes := &logNotes{}
		rec := &statusRecorder{ResponseWriter: w}
		r = r.WithContext(context.WithValue(r.Context(), logNotesKey{}, notes))
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		level := slog.LevelInfo
		switch {
		case status >= 500:
			level = slog.LevelError
		case status >= 400:
			level = slog.LevelWarn
		case quiet != nil && quiet(r):
			return
		}
		attrs := append([]any{"server", server, "method", r.Method, "path", r.URL.Path, "status", status,
			"duration", time.Since(start).Round(time.Microsecond), "ip", s.clientIP(r)}, notes.attrs...)
		s.log.Log(r.Context(), level, "request", attrs...)
	})
}
