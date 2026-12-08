package route

import (
	"context"
	"encoding/json"
	"io"

	"github.com/metacubex/mihomo/component/profile/cachefile"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
)

func storageRouter(withRun func(func()) bool) http.Handler {
	r := chi.NewRouter()
	r.Get("/{key}", getStorage)
	put, remove := http.HandlerFunc(setStorage), http.HandlerFunc(deleteStorage)
	if withRun != nil {
		put = mobileMutation(withRun, put)
		remove = mobileMutation(withRun, remove)
	}
	r.With(readStorage).Put("/{key}", put)
	r.Delete("/{key}", remove)
	return r
}

func getStorage(w http.ResponseWriter, r *http.Request) {
	key := getEscapeParam(r, "key")
	data := cachefile.Cache().GetStorage(key)
	w.Header().Set("Content-Type", "application/json")
	if len(data) == 0 {
		w.Write([]byte("null"))
		return
	}
	w.Write(data)
}

type storageBodyKey struct{}

func readStorage(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024*1024))
		if err != nil {
			if _, limited := err.(*http.MaxBytesError); limited {
				render.Status(r, http.StatusRequestEntityTooLarge)
				render.JSON(w, r, newError("payload exceeds 1MB limit"))
				return
			}
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, newError(err.Error()))
			return
		}
		if !json.Valid(data) {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, ErrBadRequest)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), storageBodyKey{}, data)))
	})
}

func setStorage(w http.ResponseWriter, r *http.Request) {
	cachefile.Cache().SetStorage(getEscapeParam(r, "key"), r.Context().Value(storageBodyKey{}).([]byte))
	render.NoContent(w, r)
}

func deleteStorage(w http.ResponseWriter, r *http.Request) {
	key := getEscapeParam(r, "key")
	cachefile.Cache().DeleteStorage(key)
	render.NoContent(w, r)
}
