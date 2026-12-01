// Baseline: stock Go net/http 404 responder with the standard logger.
// HTTP only: non-HTTP input gets net/http's own 400, and is not journaled.
package main

import (
	"fmt"
	"net/http"
	"os"
	"time"
)

func main() {
	f, err := os.OpenFile(os.Args[2], os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	srv := &http.Server{Addr: os.Args[1], ReadTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(f, "%d\t%s\thttp\t%q\t%q\n", time.Now().Unix(), r.RemoteAddr, r.Method+" "+r.RequestURI, r.UserAgent())
			w.Header().Set("Connection", "close")
			w.WriteHeader(404)
		})}
	panic(srv.ListenAndServe())
}
